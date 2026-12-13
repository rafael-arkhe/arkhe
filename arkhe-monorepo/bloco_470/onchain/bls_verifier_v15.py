# =============================================================================
# BLOCO 470 v15 — VERIFICAÇÃO BLS12-381 ON-CHAIN (B1)
# bls_verifier_v15.py
#
# Verificador BLS12-381 on-chain via EIP-2537 (precompiles Pectra 0x0f / 0x10).
# Ativo no Sepolia após o hardfork Pectra.
#
# O contrato BLS12_381Verifier.sol fixa a chave pública G2 (256 bytes) em estado
# imutável, deriva H(publicInput[0]) on-chain via 0x10 (BLS12_MAP_FP_TO_G1) e
# monta o pareamento de 768 bytes para 0x0f (BLS12_PAIRING_CHECK):
#   e(signature, -G2) * e(H(publicInput[0]), verifyingKey) == 1
#
# Cada coordenada Fp (381 bits) é codificada em 64 bytes big-endian com os
# 16 bytes mais significativos zerados e valor estritamente menor que p.
#
# Requer: pip install web3
# Env:    BLS_VERIFIER_ADDRESS, SEPOLIA_RPC_URL
# =============================================================================
import json
import os
from typing import Any

from web3 import Web3

BLS12_381_FIELD_MODULUS = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
BLS_FP_BYTES = 64  # 16 bytes zero + 48 bytes big-endian (< p)
BLS_G1_BYTES = 128  # 2 x 64 bytes
BLS_G2_BYTES = 256  # 4 x 64 bytes
BLS_PAIRING_PAIR_BYTES = 384  # 1 par = G1(128B) + G2(256B)
BLS12_PAIRING_PRECOMPILE = "0x000000000000000000000000000000000000000f"
BLS12_MAP_FP_TO_G1_PRECOMPILE = "0x0000000000000000000000000000000000000010"


class BLSVerifierOnChain:
    """Verificador BLS12-381 on-chain via EIP-2537 (Pectra)."""

    def __init__(self, rpc_url: str | None = None):
        self.rpc_url = rpc_url or os.environ.get("SEPOLIA_RPC_URL", "https://rpc.sepolia.org")
        self.w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        self.verifier_address = os.environ.get("BLS_VERIFIER_ADDRESS")

        if not self.verifier_address:
            raise ValueError(
                "BLS_VERIFIER_ADDRESS é obrigatória (use o deploy do DeployBLSVerifier.s.sol)"
            )

        self.abi = [
            {
                "inputs": [
                    {"internalType": "bytes", "name": "signature", "type": "bytes"},
                    {"internalType": "bytes32[1]", "name": "publicInput", "type": "bytes32[1]"},
                ],
                "name": "verify",
                "outputs": [{"internalType": "bool", "name": "ok", "type": "bool"}],
                "stateMutability": "nonpayable",
                "type": "function",
            },
            {
                "inputs": [],
                "name": "isEip2537Active",
                "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
                "stateMutability": "view",
                "type": "function",
            },
            {
                "inputs": [],
                "name": "verifyingKey",
                "outputs": [{"internalType": "bytes", "name": "", "type": "bytes"}],
                "stateMutability": "view",
                "type": "function",
            },
        ]

        self.contract = self.w3.eth.contract(
            address=self.verifier_address,
            abi=self.abi,
        )

    # ------------------------------------------------------------------------
    # HELPERS DE CODIFICAÇÃO EIP-2537 (elementos Fp -> 64 bytes big-endian)
    # ------------------------------------------------------------------------
    @staticmethod
    def _be64(value: int | str) -> bytes:
        """Codifica um elemento de campo Fp (< p) como 64 bytes big-endian (padding de 16B)."""
        v = int(value, 0) if isinstance(value, str) else int(value)
        if v < 0 or v >= BLS12_381_FIELD_MODULUS:
            raise ValueError("Elemento de campo BLS12-381 deve estar entre 0 e p - 1")
        return v.to_bytes(BLS_FP_BYTES, "big")

    @classmethod
    def g1_point_bytes(cls, x: int | str, y: int | str) -> bytes:
        """Codifica um ponto G1 no formato EIP-2537 (2 x 64 bytes = 128 bytes)."""
        return cls._be64(x) + cls._be64(y)

    @classmethod
    def g2_point_bytes(
        cls,
        x0: int | str,
        x1: int | str,
        y0: int | str,
        y1: int | str,
    ) -> bytes:
        """Codifica um ponto G2 no formato EIP-2537 (4 x 64 bytes = 256 bytes)."""
        return cls._be64(x0) + cls._be64(x1) + cls._be64(y0) + cls._be64(y1)

    @classmethod
    def encode_signature(
        cls, signature: bytes | bytearray | str | list[Any] | tuple[Any, ...]
    ) -> bytes:
        """Normaliza e valida uma assinatura G1 EIP-2537 (128 bytes não-nulos)."""
        if isinstance(signature, (bytes, bytearray)):
            raw = bytes(signature)
        elif isinstance(signature, str):
            hex_str = signature[2:] if signature.startswith(("0x", "0X")) else signature
            raw = bytes.fromhex(hex_str)
        elif isinstance(signature, (list, tuple)) and len(signature) == 2:
            raw = cls.g1_point_bytes(signature[0], signature[1])
        else:
            raise ValueError(
                "Assinatura deve ser hex/bytes de 128 bytes ou par de coordenadas [x, y]"
            )

        if len(raw) != BLS_G1_BYTES:
            raise ValueError(f"Assinatura G1 EIP-2537 deve ter exatamente {BLS_G1_BYTES} bytes")
        if raw == bytes(BLS_G1_BYTES):
            raise ValueError("Assinatura não pode ser o ponto no infinito (todos zeros)")
        return raw

    # ------------------------------------------------------------------------
    # VERIFICAÇÃO
    # ------------------------------------------------------------------------
    def verify(self, proof_data: dict[str, Any]) -> dict[str, Any]:
        """
        Verifica uma assinatura BLS12-381 on-chain contra a chave pública fixada.

        proof_data = {
          "proof": {"signature": "0x...128-byte-G1..."},  # ou [x, y]
          "public_signals": {"phi": 85},
        }
        """
        try:
            proof = proof_data["proof"]
            if "signature" not in proof:
                raise ValueError("Campo 'proof.signature' é obrigatório (ponto G1 de 128 bytes)")

            signature_bytes = self.encode_signature(proof["signature"])

            public = proof_data.get("public_signals", {})
            phi = int(public.get("phi", 0))
            if phi < 0 or phi >= (1 << 256):
                raise ValueError("Sinal público 'phi' deve caber em uint256 / bytes32")
            public_input = [phi.to_bytes(32, "big")]  # bytes32[1]

            result = self.contract.functions.verify(signature_bytes, public_input).call()

            return {
                "verified": bool(result),
                "curve": "BLS12-381",
                "eip": "EIP-2537",
                "network": "sepolia",
                "verifier_address": self.verifier_address,
                "phi": phi,
            }
        except Exception as e:
            return {
                "verified": False,
                "error": str(e),
                "curve": "BLS12-381",
                "eip": "EIP-2537",
            }

    def is_eip2537_active(self) -> bool:
        """
        Delega ao contrato BLS12_381Verifier.isEip2537Active().
        Sem contrato implantado, sonda a precompile 0x0f com 1 par de pontos no infinito (384B).
        """
        try:
            return bool(self.contract.functions.isEip2537Active().call())
        except Exception:
            try:
                out = self.w3.eth.call(
                    {
                        "to": self.w3.to_checksum_address(BLS12_PAIRING_PRECOMPILE),
                        "data": "0x" + "00" * BLS_PAIRING_PAIR_BYTES,
                    }
                )
                return len(out) == 32 and int.from_bytes(out, "big") == 1
            except Exception:
                return False


if __name__ == "__main__":
    verifier = BLSVerifierOnChain()
    print("EIP-2537 ativo:", verifier.is_eip2537_active())
    signature_env = os.environ.get("BLS_SIGNATURE")
    if signature_env:
        phi_env = int(os.environ.get("BLS_PUBLIC_PHI", "85"))
        payload = {
            "proof": {"signature": signature_env},
            "public_signals": {"phi": phi_env},
        }
        print("Resultado:", json.dumps(verifier.verify(payload), indent=2))
    else:
        print(
            "Defina BLS_SIGNATURE (128 bytes G1 em hex) e opcionalmente BLS_PUBLIC_PHI "
            "para verificar uma assinatura real on-chain."
        )
