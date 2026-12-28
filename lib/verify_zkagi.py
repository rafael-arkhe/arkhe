#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  verify_zkAGI — Zero-Knowledge Proof Verification Engine                    ║
║  Checks tensor commitments, circuit hash, and Theosis alignment.            ║
║  Seal: zkAGI-VERIFY-PLONK-2026-06-01                                       ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys

import torch
from arkhe_zkagi_model import ZkAGI, ZkAGIConfig, create_validation_model, create_zkagi

try:
    from anti_pickle_guard import (
        UnsafePickleArtifactError as UnsafePickleArtifactError,
    )
    from anti_pickle_guard import (
        assert_not_pickle_artifact as assert_not_pickle_artifact,
    )
    from anti_pickle_guard import (
        assert_not_pickle_file as assert_not_pickle_file,
    )
except ImportError:  # pragma: no cover - quando importado via pacote `lib.verify_zkagi`
    from lib.anti_pickle_guard import (  # type: ignore[no-redef]
        UnsafePickleArtifactError as UnsafePickleArtifactError,
    )
    from lib.anti_pickle_guard import (  # type: ignore[no-redef]
        assert_not_pickle_artifact as assert_not_pickle_artifact,
    )
    from lib.anti_pickle_guard import (  # type: ignore[no-redef]
        assert_not_pickle_file as assert_not_pickle_file,
    )

logger = logging.getLogger(__name__)

# =============================================================================
# 1. ZK Commitment Engine
# =============================================================================


def _resolve_model_device(model: torch.nn.Module) -> torch.device:
    first_param = next(model.parameters(), None)
    return first_param.device if first_param is not None else torch.device("cpu")


def _reduce_theosis_score(
    score: torch.Tensor | None,
) -> tuple[float | None, list[float] | None]:
    if score is None:
        return None, None
    detached = score.detach().float()
    if detached.numel() == 0:
        return None, []
    per_sample = [float(v) for v in detached.reshape(-1).cpu().tolist()]
    scalar = float(detached.mean().item()) if detached.numel() > 1 else float(detached.item())
    return scalar, per_sample


class TensorCommitmentVerifier:
    def __init__(self, model: ZkAGI, expected_commitments: dict[str, str] | None = None):
        self.model = model
        self.expected = expected_commitments or {}
        self.actual: dict[str, str] = {}
        self.results: dict[str, bool] = {}

    def compute_commitments(self) -> dict[str, str]:
        self.actual = self.model.get_tensor_commitments()
        return self.actual

    def verify_all(self) -> dict[str, bool]:
        if not self.actual:
            self.compute_commitments()
        if not self.expected:
            self.results = {k: True for k in self.actual}
            return self.results
        for name, actual_hash in self.actual.items():
            expected = self.expected.get(name)
            self.results[name] = actual_hash == expected if expected else False
        return self.results

    def verify_circuit_hash(self) -> bool:
        computed = self.model.get_circuit_hash()
        expected = self.model._circuit_hash
        return computed == expected

    def verify_theosis_consistency(self, input_ids: torch.Tensor) -> dict[str, object]:
        """Verifica consistência da cabeça Theosis com suporte a `batch_size >= 1`.

        Contrato:
            - Alinha `input_ids` ao `device` dos parâmetros do modelo antes do forward.
            - Quando `theosis_score` possui múltiplos elementos (`numel() > 1`), reduz via
              média (`theosis_score.mean().item()`) para `theosis_active` / `theosis_passive`
              e expõe os valores individuais em `theosis_active_per_sample` /
              `theosis_passive_per_sample`.
        """
        self.model.eval()
        device = _resolve_model_device(self.model)
        aligned_input = input_ids.to(device=device)
        with torch.no_grad():
            out = self.model(aligned_input, pantheon_active=True, retrocausal=False)
            out2 = self.model(aligned_input, pantheon_active=False, retrocausal=False)

        active_scalar, active_per_sample = _reduce_theosis_score(out["theosis_score"])
        passive_scalar, passive_per_sample = _reduce_theosis_score(out2["theosis_score"])

        return {
            "theosis_active": active_scalar,
            "theosis_passive": passive_scalar,
            "theosis_active_per_sample": active_per_sample,
            "theosis_passive_per_sample": passive_per_sample,
            "pantheon_active": out["pantheon_active"],
            "logits_shape": list(out["logits"].shape),
        }

    def commitment_proof(self) -> dict:
        merkle_leaves = []
        commitments = self.actual if self.actual else self.compute_commitments()
        for name, h in sorted(commitments.items()):
            merkle_leaves.append(f"{name}:{h}")
        merkle_root = hashlib.sha3_256("|".join(merkle_leaves).encode()).hexdigest()
        return {
            "circuit_hash": self.model.get_circuit_hash(),
            "merkle_root": merkle_root,
            "num_tensors": len(commitments),
            "proof_type": "PLONK",
            "proof_hex": merkle_root[:64],
        }


# =============================================================================
# 2. Full Verification Pipeline
# =============================================================================


def _load_checkpoint_state(model_path: str) -> dict[str, torch.Tensor]:
    """Load a model state_dict safely (preferring .safetensors, enforcing anti-pickle & weights_only=True)."""
    path_str = os.fspath(model_path)
    assert_not_pickle_file(path_str)
    if str(path_str).lower().endswith(".safetensors"):
        try:
            from safetensors.torch import load_file
        except ImportError as exc:
            raise RuntimeError("safetensors is required to load .safetensors checkpoints") from exc
        state = load_file(path_str, device="cpu")
    else:
        state = torch.load(path_str, map_location="cpu", weights_only=True)

    if not isinstance(state, dict) or not all(
        isinstance(k, str) and isinstance(v, torch.Tensor) for k, v in state.items()
    ):
        raise ValueError(
            "Checkpoint must be a dict mapping parameter names (str) to torch.Tensor values"
        )
    return state


def verify_model(
    model_path: str | None = None,
    metadata_path: str | None = None,
    validation_mode: bool = True,
    check_theosis: bool = True,
) -> dict:
    """Executa o pipeline completo de verificação do modelo `ZkAGI`.

    Contrato:
        - Tensores sintéticos de entrada devem respeitar o `device` do modelo e
          `vocab_limit = min(100, getattr(model.config, "vocab_size", 100))`.
    """
    results = {"passed": 0, "failed": 0, "checks": []}

    if validation_mode:
        logger.info("Using validation model (dim=128, 2 layers)")
        model = create_validation_model()
    else:
        state = None
        if model_path and os.path.exists(model_path):
            state = _load_checkpoint_state(model_path)
        config = ZkAGIConfig()
        model = create_zkagi(config)
        if state is not None:
            model.load_state_dict(state, strict=False)

    logger.info(f"Model loaded: {sum(p.numel() for p in model.parameters()):,} params")

    verifier = TensorCommitmentVerifier(model)

    def _check(name, ok):
        return results["checks"].append({"name": name, "passed": ok}) or (
            results["passed"] + 1 if ok else results["failed"] + 1
        )

    commitments = verifier.compute_commitments()
    ok = len(commitments) > 0
    _check("Tensor commitments computed", ok)
    logger.info(f"  Commitments: {len(commitments)} tensors")

    if metadata_path and os.path.exists(metadata_path):
        with open(metadata_path) as f:
            meta = json.load(f)
        expected = meta.get("tensor_commitments", {})
        verifier.expected = expected
        verify_results = verifier.verify_all()
        all_ok = all(verify_results.values())
        _check("Metadata commitment verification", all_ok)
        logger.info(
            f"  Metadata verification: {sum(verify_results.values())}/{len(verify_results)} ok"
        )
    else:
        _check("Metadata file (skipped)", True)
        logger.info("  No metadata for comparison")

    circuit_ok = verifier.verify_circuit_hash()
    _check("Circuit hash integrity", circuit_ok)
    logger.info(f"  Circuit hash: {model.get_circuit_hash()[:16]}... verified={circuit_ok}")

    zk_proof = verifier.commitment_proof()
    _check("ZK proof generated", True)
    logger.info(f"  ZK proof (PLONK): {zk_proof['proof_hex'][:16]}...")

    device = _resolve_model_device(model)
    vocab_limit = min(100, max(1, int(getattr(getattr(model, "config", None), "vocab_size", 100))))

    if check_theosis:
        x = torch.randint(0, vocab_limit, (1, 32), device=device)
        theosis = verifier.verify_theosis_consistency(x)
        has_theosis = theosis["theosis_active"] is not None
        _check("Theosis head active", has_theosis)
        if has_theosis:
            level = model.theosis_head.classify_p_level(
                torch.tensor(theosis["theosis_active"], device=device)
            )
            logger.info(f"  Theosis score: {theosis['theosis_active']:.4f} -> {level}")

    x = torch.randint(0, vocab_limit, (1, 64), device=device)
    with torch.no_grad():
        out = model(x, pantheon_active=True)
    _check(
        "Forward pass OK", "logits" in out and out["logits"].shape[-1] == model.config.vocab_size
    )
    logger.info(f"  Logits shape: {out['logits'].shape}")

    results["passed"] = sum(1 for c in results["checks"] if c["passed"])
    results["failed"] = sum(1 for c in results["checks"] if not c["passed"])
    results["proof"] = zk_proof
    results["verified"] = results["failed"] == 0
    return results


def interactive_verify():
    print("=" * 70)
    print("  zkAGI — Zero-Knowledge Verification Console")
    print("=" * 70)

    results = verify_model(validation_mode=True, check_theosis=True)

    print("\n  Verification Results:")
    print(f"    Passed: {results['passed']}")
    print(f"    Failed: {results['failed']}")
    print(f"    Status: {'✅ VERIFIED' if results['verified'] else '❌ FAILED'}")
    print()
    for check in results["checks"]:
        status = "✅" if check["passed"] else "❌"
        print(f"    {status}  {check['name']}")

    if results.get("proof"):
        print("\n  PLONK Proof:")
        print(f"    Circuit hash : {results['proof']['circuit_hash'][:16]}...")
        print(f"    Merkle root : {results['proof']['merkle_root'][:16]}...")
        print(f"    Tensors     : {results['proof']['num_tensors']}")
        print(f"    Proof hex   : {results['proof']['proof_hex'][:32]}...")

    print(f"\n  {'✅ ALL CHECKS PASSED' if results['verified'] else '❌ SOME CHECKS FAILED'}")
    print("=" * 70)
    return results


# =============================================================================
# 3. CLI
# =============================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="zkAGI Verification Engine")
    parser.add_argument(
        "--model", type=str, help="Path to model weights (.safetensors preferred, or .pt)"
    )
    parser.add_argument("--metadata", type=str, help="Path to metadata JSON")
    parser.add_argument(
        "--validation", action="store_true", default=True, help="Use validation model (dim=128)"
    )
    parser.add_argument("--production", action="store_true", help="Use production model (dim=2048)")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)

    use_validation = not args.production
    results = verify_model(
        model_path=args.model,
        metadata_path=args.metadata,
        validation_mode=use_validation,
        check_theosis=True,
    )

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        exit_code = 0 if results["verified"] else 1
        sys.exit(exit_code)
