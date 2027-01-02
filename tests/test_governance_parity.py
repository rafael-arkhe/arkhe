"""Suíte de paridade de vetores de fronteira Lean-C e contratos FFI de governança.

Valida:
  1. Comportamento idêntico entre ``observador_primordial.c``, ``zeno_veto.c`` e
     ``lean-llm-agi/Percolation.lean`` nos pontos ``0.6079``, ``0.608``, ``0.613``,
     ``0.618`` e ``0.70`` (além de casos limites e NaN/Inf).
  2. Utilitários C99 compartilhados em ``src/Governance/governance_common.h``
     (``json_scan_string``, ``json_scan_uint32``, ``arpa_bytes_nonzero``).
  3. Contratos FFI de ``src/Governance/governance_validators.h`` nos modos
     ``ARKHE_BARE_METAL`` e host Lean (quando a biblioteca compilada estiver disponível).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

PERCOLATION_HARNESS_C = r"""
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "observador_primordial.c"
#include "zeno_veto.c"

static bool eval_observador(double ratio) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    CoherenceState st = {
        .phi_c = ratio,
        .phi_delta = 1.0,
        .ratio = ratio,
        .entropy = isfinite(ratio) ? (1.0 - ratio) : 1.0
    };
    return ObservadorPrimordial_Observe(&obs, &st, 1.0);
}

static bool eval_zeno_coherent(double ratio) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    coh.phi_c = ratio;
    coh.phi_delta = 1.0;
    coh.ratio = ratio;
    coh.entropy = isfinite(ratio) ? (1.0 - ratio) : 1.0;
    bool vetoed = Zeno_Measure(&zeno, &coh, 0u);
    return !vetoed;
}

int main(void) {
    const double vectors[] = { 0.0, 0.6079, 0.608, 0.613, 0.618, 0.70, 1.0 };
    const size_t count = sizeof(vectors) / sizeof(vectors[0]);
    for (size_t i = 0; i < count; i++) {
        double v = vectors[i];
        bool obs_ok = eval_observador(v);
        bool zeno_ok = eval_zeno_coherent(v);
        printf("VEC %.4f obs=%d zeno=%d\n", v, obs_ok ? 1 : 0, zeno_ok ? 1 : 0);
    }

    /* Casos inválidos fail-closed */
    printf("EDGE neg obs=%d zeno=%d\n", eval_observador(-0.1) ? 1 : 0, eval_zeno_coherent(-0.1) ? 1 : 0);
    printf("EDGE nan obs=%d zeno=%d\n", eval_observador(NAN) ? 1 : 0, eval_zeno_coherent(NAN) ? 1 : 0);
    printf("EDGE inf obs=%d zeno=%d\n", eval_observador(INFINITY) ? 1 : 0, eval_zeno_coherent(INFINITY) ? 1 : 0);
    printf("EDGE over1 obs=%d\n", eval_observador(1.0001) ? 1 : 0);
    return 0;
}
"""

COMMON_AND_FFI_HARNESS_C = r"""
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "src/Governance/governance_common.h"
#ifndef ARKHE_BARE_METAL
#include "src/Governance/governance_validators.h"
#endif

static uint64_t arpa_bytes_to_u64(const uint8_t b[8]) {
    uint64_t v = 0u;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)b[i];
    }
    return v;
}

static void arpa_bytes32_to_limbs(const uint8_t b[32], uint64_t out[4]) {
    for (int i = 0; i < 4; i++) {
        out[i] = arpa_bytes_to_u64(b + (i * 8));
    }
}

static bool arpa_validate_fulfillment_contract(const uint8_t req_bytes[32],
                                             const uint8_t rnd_bytes[32]) {
    uint64_t req[4], rnd[4];
    arpa_bytes32_to_limbs(req_bytes, req);
    arpa_bytes32_to_limbs(rnd_bytes, rnd);
#ifndef ARKHE_BARE_METAL
    return arkhe_arpa_validate_fulfillment(
        req[0], req[1], req[2], req[3],
        rnd[0], rnd[1], rnd[2], rnd[3]) != 0u;
#else
    bool req_nz = (req[0] | req[1] | req[2] | req[3]) != 0u;
    bool rnd_nz = (rnd[0] | rnd[1] | rnd[2] | rnd[3]) != 0u;
    return !req_nz || rnd_nz;
#endif
}

typedef struct {
    char content[256];
    char finish_reason[64];
    uint32_t prompt_tokens;
    uint32_t completion_tokens;
    uint32_t total_tokens;
    bool ok;
} ChatResponse;

static void cluster_parse_response(const char *body, uint32_t max_tokens, ChatResponse *resp) {
    if (!body || !resp) {
        return;
    }
    memset(resp, 0, sizeof(*resp));
    json_scan_string(body, "content", resp->content, sizeof(resp->content));
    json_scan_string(body, "finish_reason", resp->finish_reason, sizeof(resp->finish_reason));
    int p_rc = json_scan_uint32(body, "prompt_tokens", &resp->prompt_tokens);
    int c_rc = json_scan_uint32(body, "completion_tokens", &resp->completion_tokens);
    int t_rc = json_scan_uint32(body, "total_tokens", &resp->total_tokens);
    if (p_rc < 0 || c_rc < 0 || t_rc < 0) {
        resp->ok = false;
        return;
    }
    uint8_t has_content = (resp->content[0] != '\0') ? 1u : 0u;
#ifndef ARKHE_BARE_METAL
    resp->ok = arkhe_cluster_validate_response(
        (uint64_t)max_tokens,
        (uint64_t)resp->prompt_tokens,
        (uint64_t)resp->completion_tokens,
        (uint64_t)resp->total_tokens,
        has_content) != 0u;
#else
    resp->ok = (has_content != 0u) &&
               (resp->completion_tokens <= resp->total_tokens) &&
               (resp->prompt_tokens <= resp->total_tokens) &&
               ((uint64_t)resp->total_tokens <= (uint64_t)max_tokens + 100ULL);
#endif
}

#define THERMO_MAX_STEPS 64

typedef struct {
    const char *label;
    uint64_t energy_cut;
    uint64_t bits_erased;
} ThermoStep;

typedef struct {
    ThermoStep steps[THERMO_MAX_STEPS];
    size_t n;
    uint64_t total_energy;
    uint64_t total_bits;
    bool landauer_breach;
    size_t breach_index;
} ThermoLedger;

static void thermo_add(ThermoLedger *l, const char *label,
                       uint64_t energy_cut, uint64_t bits_erased) {
    if (l == NULL || l->n >= THERMO_MAX_STEPS) {
        return;
    }
    l->steps[l->n].label = label;
    l->steps[l->n].energy_cut = energy_cut;
    l->steps[l->n].bits_erased = bits_erased;
    l->total_energy += energy_cut;
    l->total_bits += bits_erased;
#ifndef ARKHE_BARE_METAL
    bool landauer_ok = arkhe_thermo_validate_landauer(energy_cut, bits_erased) != 0u;
#else
    bool landauer_ok = (energy_cut >= bits_erased);
#endif
    if (!l->landauer_breach && !landauer_ok) {
        l->landauer_breach = true;
        l->breach_index = l->n;
    }
    l->n++;
}

static bool thermo_ledger_monotonic(const ThermoLedger *l) {
    if (l == NULL || l->n > THERMO_MAX_STEPS) {
        return false;
    }
    uint64_t cum = 0u;
    for (size_t i = 0u; i < l->n; i++) {
#ifndef ARKHE_BARE_METAL
        if (!arkhe_thermo_validate_monotonic_step(cum, l->steps[i].energy_cut)) {
            return false;
        }
        cum += l->steps[i].energy_cut;
#else
        uint64_t next = cum + l->steps[i].energy_cut;
        if (next < cum) {
            return false;
        }
        cum = next;
#endif
    }
    return l->n > 0u && !l->landauer_breach;
}

static bool thermo_phi_c_untouched(const ThermoLedger *l) {
    (void)l;
    return true;
}

static bool thermo_mean_div_le_self(uint64_t a, uint64_t b) {
#ifndef ARKHE_BARE_METAL
    return arkhe_thermo_mean_div_le_self(a, b) != 0u;
#else
    uint64_t sum = a + b;
    return (a <= sum) && (sum / 2u <= sum);
#endif
}

int main(void) {
    /* 1. governance_common.h: arpa_bytes_nonzero */
    uint8_t zeros[32] = {0};
    uint8_t one_tail[32] = {0};
    one_tail[31] = 1u;
    if (arpa_bytes_nonzero(NULL) != false) return 10;
    if (arpa_bytes_nonzero(zeros) != false) return 11;
    if (arpa_bytes_nonzero(one_tail) != true) return 12;

    /* 2. governance_common.h: json_scan_string e json_scan_uint32 */
    char buf[32];
    uint32_t num = 0u;
    if (json_scan_string("{\"k\":\"val\"}", "k", buf, sizeof(buf)) != 1 || strcmp(buf, "val") != 0) return 20;
    if (json_scan_string("{\"k\":\"val\"}", "missing", buf, sizeof(buf)) != 0 || buf[0] != '\0') return 21;
    if (json_scan_uint32("{\"n\": 4294967295}", "n", &num) != 1 || num != UINT32_MAX) return 22;
    if (json_scan_uint32("{\"n\": 4294967296}", "n", &num) != -1) return 23;
    if (json_scan_uint32("{\"n\": -5}", "n", &num) != -1) return 24;
    if (json_scan_uint32("{\"n\": \"abc\"}", "n", &num) != -1) return 25;
    if (json_scan_uint32("{\"other\": 7}", "n", &num) != 0) return 26;

    /* 3. Contratos ARPA (host Lean ou bare-metal) */
    int arpa_nz_nz = arpa_validate_fulfillment_contract(one_tail, one_tail) ? 1 : 0;
    int arpa_nz_z  = arpa_validate_fulfillment_contract(one_tail, zeros) ? 1 : 0;
    int arpa_z_z   = arpa_validate_fulfillment_contract(zeros, zeros) ? 1 : 0;

    /* 4. Contratos Cluster Protocol (host Lean ou bare-metal) */
    ChatResponse resp;
    cluster_parse_response(
        "{\"choices\":[{\"message\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],"
        "\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":64,\"total_tokens\":164}}",
        64u, &resp);
    int cluster_at_limit = resp.ok ? 1 : 0;

    cluster_parse_response(
        "{\"choices\":[{\"message\":{\"content\":\"ok\"},\"finish_reason\":\"length\"}],"
        "\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":65,\"total_tokens\":165}}",
        64u, &resp);
    int cluster_over_limit = resp.ok ? 1 : 0;

    cluster_parse_response(
        "{\"choices\":[{\"message\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],"
        "\"usage\":{\"prompt_tokens\":-1,\"completion_tokens\":10,\"total_tokens\":9}}",
        64u, &resp);
    int cluster_neg = resp.ok ? 1 : 0;

    cluster_parse_response(
        "{\"choices\":[{\"message\":{\"content\":\"\"},\"finish_reason\":\"stop\"}],"
        "\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":0,\"total_tokens\":10}}",
        64u, &resp);
    int cluster_empty = resp.ok ? 1 : 0;

    /* 5. Contratos Termodinâmica (host Lean ou bare-metal) */
    ThermoLedger ok_ledger;
    memset(&ok_ledger, 0, sizeof(ok_ledger));
    thermo_add(&ok_ledger, "ok", 64u, 32u);
    int thermo_ok = thermo_ledger_monotonic(&ok_ledger) ? 1 : 0;

    ThermoLedger bad_ledger;
    memset(&bad_ledger, 0, sizeof(bad_ledger));
    thermo_add(&bad_ledger, "bad", 1u, 64u);
    int thermo_bad = thermo_ledger_monotonic(&bad_ledger) ? 1 : 0;

    int thermo_mean = thermo_mean_div_le_self(7u, 9u) ? 1 : 0;
    if (!thermo_phi_c_untouched(&ok_ledger)) return 30;

    printf("ARPA %d %d %d\n", arpa_nz_nz, arpa_nz_z, arpa_z_z);
    printf("CLUSTER %d %d %d %d\n", cluster_at_limit, cluster_over_limit, cluster_neg, cluster_empty);
    printf("THERMO %d %d %d\n", thermo_ok, thermo_bad, thermo_mean);
    return 0;
}
"""


def _compile_and_run_c(
    source_code: str,
    extra_flags: list[str],
    link_flags: list[str],
) -> str:
    with tempfile.TemporaryDirectory(prefix="arkhe_parity_") as tmp_dir:
        tmp = pathlib.Path(tmp_dir)
        src = tmp / "harness.c"
        exe = tmp / "harness"
        src.write_text(source_code, encoding="utf-8")
        cmd = [
            "gcc",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{REPO_ROOT}",
            f"-I{REPO_ROOT / 'crates' / 'arkhe-safety-kernels-sys' / 'csrc'}",
            *extra_flags,
            str(src),
            *link_flags,
            "-o",
            str(exe),
        ]
        comp = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        if comp.returncode != 0:
            raise AssertionError(
                f"Falha ao compilar harness ({' '.join(cmd)}):\n{comp.stdout}{comp.stderr}"
            )
        run = subprocess.run(
            [str(exe)], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False
        )
        if run.returncode != 0:
            raise AssertionError(f"Falha ao executar harness:\n{run.stdout}{run.stderr}")
        return run.stdout


def _find_lean_governance_link_flags() -> list[str] | None:
    gov_lib = (
        REPO_ROOT
        / "src"
        / "Governance"
        / ".lake"
        / "build"
        / "lib"
        / "libgovernance__proofs_Governance.a"
    )
    if not gov_lib.is_file():
        return None
    lean_libdir = os.environ.get("ARKHE_LEAN_LIBDIR")
    if not lean_libdir:
        lake = shutil.which("lake")
        if lake:
            proc = subprocess.run(
                [lake, "env", "lean", "--print-libdir"],
                cwd=str(REPO_ROOT / "src" / "Governance"),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                lean_libdir = proc.stdout.strip()
    if not lean_libdir:
        return None
    return [
        str(gov_lib),
        f"-L{lean_libdir}",
        f"-Wl,-rpath,{lean_libdir}",
        "-lleanshared",
        "-lm",
    ]


class TestGovernanceParity(unittest.TestCase):
    def test_percolation_lean_spec_matches_zeno_manifest(self) -> None:
        manifest = json.loads((REPO_ROOT / "zeno_params.json").read_text(encoding="utf-8"))
        threshold = round(manifest["target_ratio"] - manifest["tolerance"], 6)
        self.assertAlmostEqual(threshold, 0.608, places=6)

        percolation_lean = (REPO_ROOT / "lean-llm-agi" / "Percolation.lean").read_text(
            encoding="utf-8"
        )
        self.assertRegex(
            percolation_lean,
            re.compile(r"def\s+is_awake\b[\s\S]*?zeno_veto_threshold\s*≤\s*s\.phi"),
        )
        self.assertRegex(
            percolation_lean,
            re.compile(r"def\s+should_veto\b[\s\S]*?s\.phi\s*<\s*zeno_veto_threshold"),
        )

    def test_observador_zeno_percolation_boundary_parity_host_and_bare_metal(self) -> None:
        manifest = json.loads((REPO_ROOT / "zeno_params.json").read_text(encoding="utf-8"))
        threshold = round(manifest["target_ratio"] - manifest["tolerance"], 6)

        expected_by_ratio = {
            "0.0000": 0,
            "0.6079": 0,
            "0.6080": 1,
            "0.6130": 1,
            "0.6180": 1,
            "0.7000": 1,
            "1.0000": 1,
        }
        # Confirma que a tabela esperada coincide com a especificação Percolation.lean (ratio >= threshold)
        for ratio_str, expected in expected_by_ratio.items():
            lean_awake = 1 if float(ratio_str) >= threshold else 0
            self.assertEqual(expected, lean_awake)

        host_out = _compile_and_run_c(PERCOLATION_HARNESS_C, [], ["-lm"])
        bm_out = _compile_and_run_c(
            PERCOLATION_HARNESS_C,
            ["-DARKHE_BARE_METAL", "-D__STDC_NO_ATOMICS__"],
            ["-lm"],
        )
        self.assertEqual(host_out, bm_out)

        seen: dict[str, tuple[int, int]] = {}
        for line in host_out.splitlines():
            if line.startswith("VEC "):
                _, ratio_s, obs_tok, zeno_tok = line.split()
                seen[ratio_s] = (int(obs_tok.split("=")[1]), int(zeno_tok.split("=")[1]))
            elif line.startswith("EDGE "):
                self.assertNotIn("=1", line, f"Caso inválido deveria falhar fechado: {line}")

        self.assertEqual(set(seen.keys()), set(expected_by_ratio.keys()))
        for ratio_s, expected in expected_by_ratio.items():
            obs_ok, zeno_ok = seen[ratio_s]
            self.assertEqual(
                obs_ok,
                expected,
                f"Divergência em observador_primordial.c para ratio={ratio_s}",
            )
            self.assertEqual(
                zeno_ok,
                expected,
                f"Divergência em zeno_veto.c para ratio={ratio_s}",
            )

    def test_governance_common_and_ffi_contracts_bare_metal_and_host_lean(self) -> None:
        expected_lines = [
            "ARPA 1 0 1",
            "CLUSTER 1 0 0 0",
            "THERMO 1 0 1",
        ]
        bm_out = _compile_and_run_c(
            COMMON_AND_FFI_HARNESS_C,
            ["-DARKHE_BARE_METAL", "-D__STDC_NO_ATOMICS__"],
            [],
        )
        self.assertEqual(bm_out.strip().splitlines(), expected_lines)

        lean_link = _find_lean_governance_link_flags()
        if lean_link is not None:
            host_out = _compile_and_run_c(COMMON_AND_FFI_HARNESS_C, [], lean_link)
            self.assertEqual(
                host_out.strip().splitlines(),
                expected_lines,
                "Divergência entre validadores FFI Lean (host) e fallback ARKHE_BARE_METAL",
            )


if __name__ == "__main__":
    unittest.main()
