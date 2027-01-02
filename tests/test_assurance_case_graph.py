"""Testes unitários de regressão para o verificador do Assurance Case Graph (`INV-ARKHE-*`)."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_assurance_case_graph as acg  # noqa: E402

SCRIPT_PATH = SCRIPTS_DIR / "check_assurance_case_graph.py"


def _run_checker(
    *,
    repo_root: Path = ROOT,
    graph_path: Path | None = None,
    catalog_path: Path | None = None,
    extra_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPT_PATH), "--repo-root", str(repo_root)]
    if graph_path is not None:
        cmd.extend(["--graph", str(graph_path)])
    if catalog_path is not None:
        cmd.extend(["--catalog", str(catalog_path)])
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _emit_canonical_graph() -> dict[str, object]:
    proc = _run_checker(extra_args=["--emit-graph"])
    if proc.returncode != 0:
        raise AssertionError(f"--emit-graph falhou: {proc.stdout}\n{proc.stderr}")
    return json.loads(proc.stdout)


def _materialize_sandbox_repo(tmp_dir: Path, graph: dict[str, object]) -> Path:
    """Copia apenas os arquivos Lean e de teste referenciados pelo grafo para mutação isolada."""
    sandbox = tmp_dir / "repo"
    sandbox.mkdir(parents=True, exist_ok=True)
    nodes = graph["nodes"]
    assert isinstance(nodes, list)
    for node in nodes:
        assert isinstance(node, dict)
        lean_rel = Path(str(node["lean_module"]))
        test_rel = Path(str(node["consumer_test"]).split("::", 1)[0])
        for rel in (lean_rel, test_rel):
            src = ROOT / rel
            dst = sandbox / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.exists():
                shutil.copy2(src, dst)
    return sandbox


class TestAssuranceCaseGraph(unittest.TestCase):
    """Garante fechamento bidirecional `INV-ARKHE-* -> Lean -> teste consumidor` sem brechas."""

    def test_repository_assurance_case_graph_passes(self) -> None:
        proc = _run_checker()
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("18/18 invariantes", proc.stdout)

    def test_missing_theorem_or_test_link_fails_graph_check(self) -> None:
        """Guardrail obrigatório: falha (rc=1) se qualquer vínculo teorema ou teste for removido."""
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sandbox = _materialize_sandbox_repo(tmp_path, graph)

            # 1. Remover o nó completo de um invariante do grafo quebra o fechamento bidirecional.
            missing_node_graph = copy.deepcopy(graph)
            nodes = missing_node_graph["nodes"]
            assert isinstance(nodes, list)
            missing_node_graph["nodes"] = [n for n in nodes if n["invariant_id"] != "INV-ARKHE-15"]
            graph_file = tmp_path / "missing_node.json"
            graph_file.write_text(json.dumps(missing_node_graph, indent=2), encoding="utf-8")

            proc_missing_node = _run_checker(repo_root=sandbox, graph_path=graph_file)
            self.assertEqual(proc_missing_node.returncode, 1)
            self.assertIn("INV-ARKHE-15", proc_missing_node.stderr)

            # 2. Apagar `lean_theorem` em um nó deve falhar com rc=1.
            empty_theorem_graph = copy.deepcopy(graph)
            assert isinstance(empty_theorem_graph["nodes"], list)
            empty_theorem_graph["nodes"][0]["lean_theorem"] = ""
            empty_theorem_file = tmp_path / "empty_theorem.json"
            empty_theorem_file.write_text(
                json.dumps(empty_theorem_graph, indent=2), encoding="utf-8"
            )

            proc_empty_theorem = _run_checker(repo_root=sandbox, graph_path=empty_theorem_file)
            self.assertEqual(proc_empty_theorem.returncode, 1)
            self.assertIn("lean_theorem", proc_empty_theorem.stderr)

            # 3. Apagar `consumer_test` em um nó deve falhar com rc=1.
            empty_test_graph = copy.deepcopy(graph)
            assert isinstance(empty_test_graph["nodes"], list)
            empty_test_graph["nodes"][0]["consumer_test"] = ""
            empty_test_file = tmp_path / "empty_test.json"
            empty_test_file.write_text(json.dumps(empty_test_graph, indent=2), encoding="utf-8")

            proc_empty_test = _run_checker(repo_root=sandbox, graph_path=empty_test_file)
            self.assertEqual(proc_empty_test.returncode, 1)
            self.assertIn("consumer_test", proc_empty_test.stderr)

            # 4. Remover o teorema Lean do arquivo `.lean` real deve falhar com rc=1.
            agi_kernel = sandbox / "lean-llm-agi" / "AGIKernel.lean"
            original_lean = agi_kernel.read_text(encoding="utf-8")
            mutated_lean = original_lean.replace(
                "theorem validateStateC_sound",
                "theorem validateStateC_sound_removed",
            )
            self.assertNotEqual(mutated_lean, original_lean)
            agi_kernel.write_text(mutated_lean, encoding="utf-8")

            proc_deleted_thm = _run_checker(repo_root=sandbox)
            self.assertEqual(proc_deleted_thm.returncode, 1)
            self.assertIn("validateStateC_sound", proc_deleted_thm.stderr)
            agi_kernel.write_text(original_lean, encoding="utf-8")

            # 5. Remover o teste consumidor Rust real deve falhar com rc=1.
            rust_test = (
                sandbox
                / "safe-core-monorepo"
                / "crates"
                / "arkhe-agi"
                / "tests"
                / "lean_invariant_gate.rs"
            )
            original_rs = rust_test.read_text(encoding="utf-8")
            mutated_rs = original_rs.replace(
                "fn lean_gate_validates_state_and_rejects_violations()",
                "fn lean_gate_validates_state_removed()",
            )
            self.assertNotEqual(mutated_rs, original_rs)
            rust_test.write_text(mutated_rs, encoding="utf-8")

            proc_deleted_rs = _run_checker(repo_root=sandbox)
            self.assertEqual(proc_deleted_rs.returncode, 1)
            self.assertIn(
                "lean_gate_validates_state_and_rejects_violations", proc_deleted_rs.stderr
            )
            rust_test.write_text(original_rs, encoding="utf-8")

            # 6. Remover o teste consumidor Python real deve falhar com rc=1.
            py_test = sandbox / "tests" / "test_agi_validators.py"
            original_py = py_test.read_text(encoding="utf-8")
            mutated_py = original_py.replace(
                "def test_validate_contracting_step(",
                "def test_validate_contracting_step_removed(",
            )
            self.assertNotEqual(mutated_py, original_py)
            py_test.write_text(mutated_py, encoding="utf-8")

            proc_deleted_py = _run_checker(repo_root=sandbox)
            self.assertEqual(proc_deleted_py.returncode, 1)
            self.assertIn("test_validate_contracting_step", proc_deleted_py.stderr)

    def test_lean_theorem_with_sorry_fails_graph_check(self) -> None:
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = _materialize_sandbox_repo(Path(tmp), graph)
            agi_kernel = sandbox / "lean-llm-agi" / "AGIKernel.lean"
            original = agi_kernel.read_text(encoding="utf-8")
            mutated = original.replace(
                "  unfold validateContractingStepC isSafeFixed at h",
                "  sorry",
                1,
            )
            self.assertNotEqual(mutated, original)
            agi_kernel.write_text(mutated, encoding="utf-8")

            proc = _run_checker(repo_root=sandbox)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("sorry", proc.stderr)

    def test_bidirectional_closure_rejects_orphan_node(self) -> None:
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sandbox = _materialize_sandbox_repo(tmp_path, graph)
            orphan_graph = copy.deepcopy(graph)
            assert isinstance(orphan_graph["nodes"], list)
            orphan_node = copy.deepcopy(orphan_graph["nodes"][0])
            orphan_node["invariant_id"] = "INV-ARKHE-99"
            orphan_graph["nodes"].append(orphan_node)

            graph_file = tmp_path / "orphan_graph.json"
            graph_file.write_text(json.dumps(orphan_graph, indent=2), encoding="utf-8")

            proc = _run_checker(repo_root=sandbox, graph_path=graph_file)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("INV-ARKHE-99", proc.stderr)

    def test_catalog_derivation_detects_uncovered_canonical_invariant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            catalog = {
                "schema_version": 1,
                "invariants": [{"id": f"INV-ARKHE-{i:02d}"} for i in range(1, 20)],
            }
            catalog_file = tmp_path / "constitutional_invariants.json"
            catalog_file.write_text(json.dumps(catalog, indent=2), encoding="utf-8")

            proc = _run_checker(catalog_path=catalog_file)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("INV-ARKHE-19", proc.stderr)

    def test_invalid_schema_or_empty_residual_envelope_fails(self) -> None:
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_graph = copy.deepcopy(graph)
            assert isinstance(bad_graph["nodes"], list)
            bad_graph["nodes"][0]["residual_envelope"] = "   "
            graph_file = tmp_path / "bad_envelope.json"
            graph_file.write_text(json.dumps(bad_graph, indent=2), encoding="utf-8")

            proc = _run_checker(graph_path=graph_file)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("residual_envelope", proc.stderr)

    def test_graph_rejects_unknown_top_level_keys_and_placeholder_envelope(self) -> None:
        """Fail-closed F0.1/F0.2: rejeita chaves desconhecidas na raiz, placeholders e NaN."""
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Chave desconhecida na raiz deve falhar com rc=1.
            extra_top = copy.deepcopy(graph)
            extra_top["unexpected_top_key"] = "injetada"
            extra_top_file = tmp_path / "extra_top.json"
            extra_top_file.write_text(json.dumps(extra_top, indent=2), encoding="utf-8")

            proc_top = _run_checker(graph_path=extra_top_file)
            self.assertEqual(proc_top.returncode, 1)
            self.assertIn("unexpected_top_key", proc_top.stderr)

            # 2. Placeholder em residual_envelope deve falhar com rc=1.
            placeholder_graph = copy.deepcopy(graph)
            assert isinstance(placeholder_graph["nodes"], list)
            placeholder_graph["nodes"][0]["residual_envelope"] = "TODO: preencher depois"
            placeholder_file = tmp_path / "placeholder_envelope.json"
            placeholder_file.write_text(json.dumps(placeholder_graph, indent=2), encoding="utf-8")

            proc_ph = _run_checker(graph_path=placeholder_file)
            self.assertEqual(proc_ph.returncode, 1)
            self.assertIn("residual_envelope", proc_ph.stderr)
            self.assertIn("TODO", proc_ph.stderr)

            # 3. Constante JSON não padronizada (NaN) deve falhar fechado no parser estrito.
            raw_valid = json.dumps(graph, indent=2)
            raw_nan = raw_valid.replace(
                '"schema_version": "assurance-case-graph-v1",',
                '"schema_version": "assurance-case-graph-v1", "nan_field": NaN,',
                1,
            )
            self.assertNotEqual(raw_nan, raw_valid)
            nan_file = tmp_path / "nan_graph.json"
            nan_file.write_text(raw_nan, encoding="utf-8")

            proc_nan = _run_checker(graph_path=nan_file)
            self.assertEqual(proc_nan.returncode, 1)
            self.assertIn("NaN", proc_nan.stderr)

    def test_graph_and_catalog_reject_duplicate_keys_nfc_collision_and_infinity(self) -> None:
        """Fail-closed F0.1: rejeita chaves duplicadas, colisão NFC e Infinity/-Infinity."""
        graph = _emit_canonical_graph()
        raw_valid = json.dumps(graph, indent=2)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Chave duplicada no grafo JSON (sobrescrita silenciosa bloqueada).
            raw_dup = raw_valid.replace(
                '"schema_version": "assurance-case-graph-v1",',
                '"schema_version": "forged-v0",\n  "schema_version": "assurance-case-graph-v1",',
                1,
            )
            self.assertNotEqual(raw_dup, raw_valid)
            dup_file = tmp_path / "dup_graph.json"
            dup_file.write_text(raw_dup, encoding="utf-8")
            proc_dup = _run_checker(graph_path=dup_file)
            self.assertEqual(proc_dup.returncode, 1)
            self.assertIn("duplicada", proc_dup.stderr)

            # 2. Colisão NFC de chaves JSON (composta vs decomposta).
            raw_nfc = raw_valid.replace(
                '"schema_version": "assurance-case-graph-v1",',
                '"schema_version": "assurance-case-graph-v1", "chave\\u00e9": 1, "chavee\\u0301": 2,',
                1,
            )
            self.assertNotEqual(raw_nfc, raw_valid)
            nfc_file = tmp_path / "nfc_graph.json"
            nfc_file.write_text(raw_nfc, encoding="utf-8")
            proc_nfc = _run_checker(graph_path=nfc_file)
            self.assertEqual(proc_nfc.returncode, 1)
            self.assertIn("NFC", proc_nfc.stderr)

            # 3. Constantes Infinity e -Infinity rejeitadas no grafo.
            for token in ("Infinity", "-Infinity"):
                raw_inf = raw_valid.replace(
                    '"schema_version": "assurance-case-graph-v1",',
                    f'"schema_version": "assurance-case-graph-v1", "inf_field": {token},',
                    1,
                )
                inf_file = tmp_path / f"inf_{token}.json"
                inf_file.write_text(raw_inf, encoding="utf-8")
                proc_inf = _run_checker(graph_path=inf_file)
                self.assertEqual(proc_inf.returncode, 1)
                self.assertIn(token, proc_inf.stderr)

            # 4. Catálogo canônico com chave duplicada ou colisão NFC também falha fechado.
            catalog_dup = tmp_path / "catalog_dup.json"
            catalog_dup.write_text(
                '{"allowed_axioms": ["sorryAx"], "allowed_axioms": ["propext"], "invariants": []}',
                encoding="utf-8",
            )
            proc_cat_dup = _run_checker(catalog_path=catalog_dup)
            self.assertEqual(proc_cat_dup.returncode, 1)
            self.assertIn("duplicada", proc_cat_dup.stderr)

    def test_rejects_trailing_newline_in_invariant_id_for_graph_and_catalog(self) -> None:
        """Fail-closed: INVARIANT_ID_RE com \\Z + fullmatch deve rejeitar '\\n' final."""
        graph = _emit_canonical_graph()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Grafo com invariant_id contendo '\n' final deve ser rejeitado com rc=1.
            nl_graph = copy.deepcopy(graph)
            assert isinstance(nl_graph["nodes"], list)
            nl_graph["nodes"][0]["invariant_id"] = f"{nl_graph['nodes'][0]['invariant_id']}\n"
            nl_graph_file = tmp_path / "trailing_nl_graph.json"
            nl_graph_file.write_text(json.dumps(nl_graph, indent=2), encoding="utf-8")
            proc_graph = _run_checker(graph_path=nl_graph_file)
            self.assertEqual(proc_graph.returncode, 1, proc_graph.stdout + proc_graph.stderr)
            self.assertIn("invariant_id", proc_graph.stderr)

            # 2. Catálogo com id contendo '\n' final deve ser rejeitado com rc=1.
            nl_catalog = {
                "schema_version": 1,
                "invariants": [
                    {"id": "INV-ARKHE-01\n"},
                    *[{"id": f"INV-ARKHE-{i:02d}"} for i in range(2, 19)],
                ],
            }
            nl_catalog_file = tmp_path / "trailing_nl_catalog.json"
            nl_catalog_file.write_text(json.dumps(nl_catalog, indent=2), encoding="utf-8")
            proc_cat = _run_checker(catalog_path=nl_catalog_file)
            self.assertEqual(proc_cat.returncode, 1, proc_cat.stdout + proc_cat.stderr)
            self.assertIn("ID de invariante inválido", proc_cat.stderr)

    def test_rejects_invariant_id_with_trailing_newline_or_edge_spaces(self) -> None:
        """Fail-closed F0.1/V-01: rejeita `invariant_id` com `\\n` final ou espaços nas bordas."""
        graph = _emit_canonical_graph()
        malformed_ids = (
            "INV-ARKHE-01\n",
            " INV-ARKHE-01",
            "INV-ARKHE-01 ",
            " INV-ARKHE-01\n",
        )

        # 1. `validate_graph_schema()` deve rejeitar todos os casos sem `.strip()` silencioso.
        for bad_id in malformed_ids:
            mutated_graph = copy.deepcopy(graph)
            assert isinstance(mutated_graph["nodes"], list)
            mutated_graph["nodes"][0]["invariant_id"] = bad_id
            _nodes, errors = acg.validate_graph_schema(
                mutated_graph,
                acg.CANONICAL_INVARIANT_IDS,
            )
            self.assertTrue(
                any("invariant_id" in err for err in errors),
                f"validate_graph_schema deveria rejeitar invariant_id={bad_id!r}; erros={errors}",
            )

        # 2. `load_canonical_invariant_ids()` deve rejeitar `\n` ou espaços nas bordas no catálogo.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for idx, bad_id in enumerate(malformed_ids):
                catalog = {
                    "schema_version": 1,
                    "invariants": [
                        {"id": bad_id},
                        *[{"id": f"INV-ARKHE-{i:02d}"} for i in range(2, 19)],
                    ],
                }
                catalog_file = tmp_path / f"bad_catalog_{idx}.json"
                catalog_file.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Deveria rejeitar id={bad_id!r}"):
                    acg.load_canonical_invariant_ids(catalog_file)


if __name__ == "__main__":
    unittest.main()
