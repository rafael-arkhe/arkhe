#!/usr/bin/env python3
"""Executor de testes diferenciais compartilhados entre Lean, C e Python.

Verifica:
  1. Todos os testes unitários C99 (-std=c99 -Wall -Wextra -Werror).
  2. Todos os autotestes Python (toon_ledger, likelihood_analysis, thermodynamics_simulator).
  3. Vetores diferenciais compartilhados (`differential_vectors.json`) comparando
     os validadores executáveis em Lean (`src/Governance/`) contra C e Python.
"""

from __future__ import annotations

import importlib.util
import json
import math
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
GOVERNANCE_DIR = ROOT / "src" / "Governance"
GOVERNANCE_PY_DIR = ROOT / "tools" / "governance_py"
VECTORS_PATH = pathlib.Path(__file__).resolve().parent / "differential_vectors.json"
HARNESS_C = pathlib.Path(__file__).resolve().parent / "c_differential_harness.c"

for _candidate in (
    ROOT / ".arkhe-validators" / "python" / "arkhe-validators" / "src",
    ROOT.parent / "arkhe-chain" / "python" / "arkhe-validators" / "src",
):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from arkhe_validators import likelihood_analysis  # noqa: E402

if importlib.util.find_spec("arkhe_validators") is not None:
    from arkhe_validators import (  # noqa: E402
        thermodynamics_simulator,
        toon_ledger,
    )
else:
    if str(GOVERNANCE_PY_DIR) not in sys.path:
        sys.path.insert(0, str(GOVERNANCE_PY_DIR))
    import thermodynamics_simulator  # noqa: E402
    import toon_ledger  # noqa: E402


def run_cmd(
    cmd: list[str],
    cwd: pathlib.Path | None = None,
    stdin_text: str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=stdin_text,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"ERRO executando {' '.join(cmd)} (exit {proc.returncode}):", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise SystemExit(proc.returncode)
    return proc.stdout


def lean_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def run_c_unit_tests(tmpdir: pathlib.Path) -> None:
    print("==> Executando testes unitários C99...")
    units = [
        ("arpa_randcast.c", ["-DARPA_UNIT_TEST"], []),
        ("likelihood_kernel.c", ["-DLIKELIHOOD_UNIT_TEST"], ["-lm"]),
        ("cluster_client.c", ["-DCLUSTER_UNIT_TEST"], []),
        ("thermodynamics_kernel.c", ["-DTHERMO_UNIT_TEST"], []),
        ("metatron_unitary_kernel.c", ["-DMETATRON_UNIT_TEST"], ["-lm"]),
    ]
    for src, defs, libs in units:
        out = tmpdir / src.replace(".c", "_unit")
        run_cmd(
            [
                "gcc",
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                *defs,
                "-o",
                str(out),
                str(ROOT / src),
                *libs,
            ],
            cwd=ROOT,
        )
        run_cmd([str(out)], cwd=ROOT)
    print("OK: Todos os 5 testes unitários C99 passaram.")


def run_python_selftests() -> None:
    print("==> Executando autotestes Python...")
    if importlib.util.find_spec("arkhe_validators") is not None:
        for module in (
            "arkhe_validators.toon_ledger",
            "arkhe_validators.likelihood_analysis",
            "arkhe_validators.thermodynamics_simulator",
        ):
            run_cmd([sys.executable, "-m", module], cwd=ROOT)
    else:
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{GOVERNANCE_PY_DIR}{os.pathsep}{existing_pp}"
            if existing_pp
            else str(GOVERNANCE_PY_DIR)
        )
        for module in ("toon_ledger", "thermodynamics_simulator"):
            run_cmd([sys.executable, "-m", module], cwd=ROOT, env=env)
        run_cmd([sys.executable, "-m", "arkhe_validators.likelihood_analysis"], cwd=ROOT, env=env)
    print("OK: Todos os autotestes Python passaram.")


def compile_c_harnesses(tmpdir: pathlib.Path) -> dict[str, pathlib.Path]:
    harnesses = {}
    specs = [
        ("arpa", ["-DDIF_ARPA"], []),
        ("cluster", ["-DDIF_CLUSTER"], []),
        ("likelihood", ["-DDIF_LIKELIHOOD"], ["-lm"]),
        ("thermo", ["-DDIF_THERMO"], []),
    ]
    for name, defs, libs in specs:
        out = tmpdir / f"harness_{name}"
        run_cmd(
            ["gcc", "-std=c99", "-Wall", "-Wextra", *defs, "-o", str(out), str(HARNESS_C), *libs],
            cwd=ROOT,
        )
        harnesses[name] = out
    return harnesses


def eval_lean_lines(lines: list[str]) -> list[str]:
    script = "\n".join(
        [
            "import External.ClusterProtocol",
            "import Integrity.ToonLedgerTheorems",
            "import Metatron.CubeTheorems",
            "import Randomness.ARPAVerifiable",
            "import Statistics.LikelihoodTheorems",
            "import Thermodynamics.ExactInequalities",
            *lines,
            "",
        ]
    )
    out = run_cmd(["lake", "env", "lean", "--stdin"], cwd=GOVERNANCE_DIR, stdin_text=script)
    return [line.strip() for line in out.splitlines() if line.strip()]


def check_arpa_vectors(vectors: list[dict], c_bin: pathlib.Path) -> None:
    lean_cmds = []
    c_results = []
    for v in vectors:
        r_int = int(v["randomness_hex"], 16)
        req_id = v["request_id"]
        lean_cmds.append(
            f"#eval (ARPAVerifiable.validateFulfillment {{ requestId := {req_id}, randomness := {r_int} }}, "
            f"ARPAVerifiable.seedBits {r_int})"
        )
        c_out = run_cmd([str(c_bin), v["randomness_hex"]]).strip().split()
        c_ok = c_out[0] == "1"
        c_bits = int(c_out[1])
        c_float = float(c_out[2])
        c_results.append((v, c_ok, c_bits, c_float))

    lean_out = eval_lean_lines(lean_cmds)
    assert len(lean_out) == len(vectors), (
        f"ARPA: esperado {len(vectors)} linhas Lean, obtido {len(lean_out)}"
    )

    for (v, c_ok, c_bits, c_float), l_line in zip(c_results, lean_out):
        expected_lean = f"({str(v['expected_valid']).lower()}, {v['expected_seed_bits']})"
        assert l_line == expected_lean, (
            f"ARPA Lean divergiu em {v['name']}: {l_line} != {expected_lean}"
        )
        assert c_ok == v["expected_valid"], (
            f"ARPA C valid divergiu em {v['name']}: {c_ok} != {v['expected_valid']}"
        )
        if v["expected_valid"]:
            assert c_bits == v["expected_seed_bits"], (
                f"ARPA C seedBits divergiu em {v['name']}: {c_bits} != {v['expected_seed_bits']}"
            )
            expected_f = min(v["expected_seed_bits"] / 9007199254740992.0, 0.9999999999999999)
            assert math.isclose(c_float, expected_f, rel_tol=0.0, abs_tol=1e-15), (
                f"ARPA C float divergiu em {v['name']}: {c_float} != {expected_f}"
            )
    print(f"OK: ARPA diferencial ({len(vectors)} vetores 256-bit) idêntico entre Lean e C.")


def check_cluster_vectors(
    vectors: list[dict], neg_vectors: list[dict], c_bin: pathlib.Path
) -> None:
    lean_cmds = []
    c_results = []
    for v in vectors:
        body = json.dumps(
            {
                "choices": [
                    {
                        "finish_reason": v["finish_reason"],
                        "message": {"content": v["content"]},
                    }
                ],
                "usage": {
                    "prompt_tokens": v["prompt_tokens"],
                    "completion_tokens": v["completion_tokens"],
                    "total_tokens": v["total_tokens"],
                },
            },
            separators=(",", ":"),
        )
        c_out = run_cmd([str(c_bin), str(v["max_tokens"]), body]).strip().split()
        c_ok = c_out[0] == "1"
        c_fr = "" if c_out[1] == "-" else c_out[1]
        c_results.append((v, c_ok, c_fr))
        lean_cmds.append(
            "#eval ClusterProtocol.validateResponseBounds "
            f"{v['max_tokens']} "
            "{ "
            f'content := "{lean_escape(v["content"])}", '
            f'finish_reason := "{lean_escape(v["finish_reason"])}", '
            f"prompt_tokens := {v['prompt_tokens']}, "
            f"completion_tokens := {v['completion_tokens']}, "
            f"total_tokens := {v['total_tokens']}, "
            "ok := true }"
        )

    lean_out = eval_lean_lines(lean_cmds)
    assert len(lean_out) == len(vectors)

    for (v, c_ok, c_fr), l_line in zip(c_results, lean_out):
        expected_lean = str(v["expected_ok"]).lower()
        assert l_line == expected_lean, (
            f"Cluster Lean divergiu em {v['name']}: {l_line} != {expected_lean}"
        )
        assert c_ok == v["expected_ok"], (
            f"Cluster C divergiu em {v['name']}: {c_ok} != {v['expected_ok']}"
        )
        assert c_fr == v["finish_reason"], (
            f"Cluster C finish_reason divergiu em {v['name']}: {c_fr!r}"
        )

    for nv in neg_vectors:
        c_out = run_cmd([str(c_bin), str(nv["max_tokens"]), nv["json"]]).strip().split()
        c_ok = c_out[0] == "1"
        assert c_ok == nv["expected_ok"], f"Cluster C negativo falhou em {nv['name']}"

    print(
        f"OK: ClusterProtocol diferencial ({len(vectors)} vetores + {len(neg_vectors)} negativos) "
        "idêntico entre Lean e C."
    )


def check_likelihood_vectors(lik_cfg: dict, c_bin: pathlib.Path) -> None:
    lean_cmds = []
    expected = []

    for v in lik_cfg["signal_gate"]:
        lean_cmds.append(
            f"#eval Likelihood.isSignalBool {v['sig_global_thousandths']} {v['mu_hat_ppm']}"
        )
        expected.append(str(v["expected_is_signal"]).lower())
        # Verifica equivalência com a regra de runtime em Python/C
        py_gate = (v["sig_global_thousandths"] / 1000.0 > 2.5) and (
            v["mu_hat_ppm"] / 1_000_000.0 > 0.1
        )
        assert py_gate == v["expected_is_signal"], f"Likelihood gate Python divergiu em {v['name']}"

    for v in lik_cfg["clamp_p_global"]:
        lean_cmds.append(f"#eval Likelihood.clampPGlobal {v['p_local_ppm']} {v['p_toy_ppm']}")
        expected.append(str(v["expected_p_global_ppm"]))

    for v in lik_cfg["test_statistic"]:
        lean_cmds.append(
            f"#eval Likelihood.testStatistic ({v['ll_0_thousandths']}) ({v['ll_max_thousandths']})"
        )
        expected.append(str(v["expected_ts"]))

    lean_out = eval_lean_lines(lean_cmds)
    assert lean_out == expected, f"Likelihood Lean divergiu: {lean_out} != {expected}"

    # Executa o kernel C e o módulo Python nos mesmos dados sintéticos e valida o relatório em Lean
    c_lines = run_cmd([str(c_bin)]).strip().splitlines()
    py_bg = likelihood_analysis.analyze(likelihood_analysis._fill(False), 0.85, toy_seed=0xCACA)
    py_sig = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
    for label, res in (("py_bg", py_bg), ("py_sig", py_sig)):
        assert res.p_global >= res.p_value_local, f"{label}: p_global < p_local"
        assert res.p_global <= 1.0, f"{label}: p_global > 1.0"
        assert res.significance_global <= res.significance_local + 1e-12

    report_lean_cmds = []
    for line in c_lines:
        parts = line.split()
        _, mu_s, pl_s, pg_s, zl_s, zg_s, sig_s = parts
        mu, pl, pg, zl, zg = map(float, (mu_s, pl_s, pg_s, zl_s, zg_s))
        is_sig = sig_s == "1"
        assert pg >= pl, f"Likelihood C violou p_global >= p_local: {pg} < {pl}"
        assert pg <= 1.0
        mu_ppm = int(round(mu * 1_000_000))
        pl_ppm = int(round(pl * 1_000_000))
        pg_ppm = int(round(pg * 1_000_000))
        zl_th = int(round(zl * 1_000))
        zg_th = int(round(zg * 1_000))
        report_lean_cmds.append(
            "#eval (Likelihood.validateReport "
            f"{{ mu_hat_ppm := {mu_ppm}, p_local_ppm := {pl_ppm}, p_global_ppm := {pg_ppm}, "
            f"sig_local_thousandths := {zl_th}, sig_global_thousandths := {zg_th}, "
            "chi2_thousandths := 0, num_events := 48 }, "
            f"Likelihood.isSignalBool {zg_th} {mu_ppm})"
        )
        expected_sig = str(is_sig).lower()
        report_lean_cmds.append(f'#eval "{expected_sig}"')

    rep_out = eval_lean_lines(report_lean_cmds)
    for i in range(0, len(rep_out), 2):
        expected_sig = rep_out[i + 1].strip('"')
        assert rep_out[i] == f"(true, {expected_sig})", (
            f"Relatório C divergiu do Lean: {rep_out[i]}"
        )

    print(
        "OK: Likelihood diferencial (gate duplo, clamp p_global, testStatistic e relatório C/Python) validado."
    )


def check_toon_ledger_vectors(cfg: dict) -> None:
    ledger = toon_ledger.ToonLedger()
    for rec in cfg["records"]:
        ledger.append(rec)
    assert ledger.verify_chain() is True

    # Monta tabela exata de hashes SHA-256 produzidos pelo Python para o Hasher Lean
    entries = []
    payloads = []
    for blk in ledger.chain:
        payload = json.dumps(blk["record"], sort_keys=True)
        payloads.append(payload)
        entries.append(
            f'if i == {blk["index"]} && p == "{lean_escape(blk["prev_hash"])}" && c == "{lean_escape(payload)}" '
            f'then "{blk["block_hash"]}" else'
        )
    hasher_body = " ".join(entries) + ' "INVALID"'
    lean_lines = [
        f"def pySha256Hasher : Hasher := {{ hash := fun i p c => {hasher_body} }}",
        f'def l0 : ToonLedger := genesisLedger pySha256Hasher "{lean_escape(payloads[0])}"',
    ]
    for idx, payload in enumerate(payloads[1:], start=1):
        lean_lines.append(
            f'def l{idx} : ToonLedger := appendBlock pySha256Hasher l{idx - 1} "{lean_escape(payload)}"'
        )
    last_l = f"l{len(payloads) - 1}"
    lean_lines.append(f"#eval verifyChain pySha256Hasher {last_l}.blocks")
    lean_lines.append(f"#eval {last_l}.blocks.map ToonBlock.height")
    lean_lines.append(f'#eval String.intercalate "," ({last_l}.blocks.map ToonBlock.block_hash)')

    # Caso adulterado (altera payload do bloco 2 mantendo o hash antigo)
    tampered_blocks = []
    for blk in ledger.chain:
        payload = json.dumps(blk["record"], sort_keys=True)
        if blk["index"] == 2:
            payload = payload.replace("0.84", "0.99")
        tampered_blocks.append(
            "{ "
            f"height := {blk['index']}, "
            f'prev_hash := "{blk["prev_hash"]}", '
            f'block_hash := "{blk["block_hash"]}", '
            f'record_content := "{lean_escape(payload)}" '
            "}"
        )
    lean_lines.append(f"#eval verifyChain pySha256Hasher [{', '.join(tampered_blocks)}]")

    out = eval_lean_lines(lean_lines)
    assert out[0] == "true", f"ToonLedger Lean verifyChain falhou: {out[0]}"
    expected_heights = str(list(range(len(ledger.chain))))
    assert out[1] == expected_heights, (
        f"ToonLedger ordem de alturas divergiu: {out[1]} != {expected_heights}"
    )
    expected_hashes = '"' + ",".join(b["block_hash"] for b in ledger.chain) + '"'
    assert out[2] == expected_hashes, (
        f"ToonLedger hashes de tail-append divergiram entre Lean e Python: {out[2]} != {expected_hashes}"
    )
    assert out[3] == "false", f"ToonLedger Lean não detectou adulteração: {out[3]}"

    print(
        f"OK: ToonLedger diferencial ({len(ledger.chain)} blocos tail-append + adulteração) idêntico entre Lean e Python."
    )


def check_thermo_vectors(vectors: list[dict], c_bin: pathlib.Path) -> None:
    lean_cmds = []
    for idx, v in enumerate(vectors):
        # C harness
        args = []
        for s in v["steps"]:
            args.extend([str(s["energy_cut"]), str(s["bits_erased"])])
        c_e, c_b, c_breach, c_valid = map(int, run_cmd([str(c_bin), *args]).strip().split())
        assert c_e == v["expected_total_energy"]
        assert c_b == v["expected_total_bits"]
        assert (c_breach == 1) == v["expected_breach"]
        assert (c_valid == 1) == v["expected_valid"]

        # Python simulator
        py_l = thermodynamics_simulator.ThermodynamicsLedger()
        py_breach = False
        for s in v["steps"]:
            try:
                py_l.add(s["label"], s["energy_cut"], s["bits_erased"])
            except RuntimeError:
                py_breach = True
        assert py_breach == v["expected_breach"]
        if not py_breach:
            assert py_l.total_energy == v["expected_total_energy"]
            assert py_l.total_bits == v["expected_total_bits"]

        # Lean ThermoLedger
        expr = "Thermodynamics.emptyLedger"
        for s in v["steps"]:
            expr = (
                f"(Thermodynamics.addStep {expr} "
                f"{{ energyCut := {s['energy_cut']}, bitsErased := {s['bits_erased']} }})"
            )
        lean_cmds.append(f"def tl{idx} := {expr}")
        lean_cmds.append(
            f"#eval (tl{idx}.totalEnergy, tl{idx}.totalBits, tl{idx}.landauerBreach, "
            f"Thermodynamics.validateLedger tl{idx})"
        )

    out = eval_lean_lines(lean_cmds)
    assert len(out) == len(vectors)
    for v, line in zip(vectors, out):
        want = (
            f"({v['expected_total_energy']}, {v['expected_total_bits']}, "
            f"{str(v['expected_breach']).lower()}, {str(v['expected_valid']).lower()})"
        )
        assert line == want, f"Thermodynamics Lean divergiu em {v['name']}: {line} != {want}"
    print(
        f"OK: Thermodynamics diferencial ({len(vectors)} ledgers) idêntico entre Lean, C e Python."
    )


def check_metatron_vectors(vectors: list[dict]) -> None:
    lean_cmds = []
    for idx, v in enumerate(vectors):
        lean_cmds.append(
            f"def mc{idx} : MetatronCube := {{ "
            f"handover_millionths := {v['handover_millionths']}, "
            f"norm_millionths := {v['norm_millionths']}, "
            f"steps := {v['steps']} }}"
        )
        lean_cmds.append(
            f"#eval (validateCube mc{idx}, "
            f"(evolveCube mc{idx} {v['k']} {v['next_handover']}).isSome, "
            f"match evolveCube mc{idx} {v['k']} {v['next_handover']} with "
            f"| some c' => toCoherence c' | none => toCoherence mc{idx})"
        )
    out = eval_lean_lines(lean_cmds)
    assert len(out) == len(vectors)
    for v, line in zip(vectors, out):
        want = (
            f"({str(v['expected_valid']).lower()}, {str(v['expected_evolved_ok']).lower()}, "
            f"{v['expected_phi_c']}, {v['expected_phi_delta']})"
        )
        assert line == want, f"Metatron Lean divergiu em {v['name']}: {line} != {want}"
    print(f"OK: Metatron diferencial ({len(vectors)} vetores) validado em Lean.")


def main() -> int:
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="arkhe_gov_diff_") as tmp:
        tmpdir = pathlib.Path(tmp)
        run_c_unit_tests(tmpdir)
        run_python_selftests()
        harnesses = compile_c_harnesses(tmpdir)
        check_arpa_vectors(vectors["arpa"], harnesses["arpa"])
        check_cluster_vectors(
            vectors["cluster"], vectors["cluster_negative_json"], harnesses["cluster"]
        )
        check_likelihood_vectors(vectors["likelihood"], harnesses["likelihood"])
        check_toon_ledger_vectors(vectors["toon_ledger"])
        check_thermo_vectors(vectors["thermodynamics"], harnesses["thermo"])
        check_metatron_vectors(vectors["metatron"])
    print("=== TODOS OS TESTES DIFERENCIAIS DE GOVERNANÇA PASSARAM ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
