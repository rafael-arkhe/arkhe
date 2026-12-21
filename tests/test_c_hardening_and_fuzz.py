"""Verificação automatizada OSEE de hardening binário ELF e fuzzing C (ASan/UBSan/libFuzzer).

Valida a fronteira C de contenção (`zeno_veto.c`, `observador_primordial.c` e
`safety_kernel_session.c`) sob duas frentes:
  1. Hardening binário ELF inspecionado via ``readelf``:
     - Full RELRO (segmento ``GNU_RELRO`` + flag dinâmica ``BIND_NOW`` / ``NOW``);
     - PIE (executável do tipo ``DYN`` com flag ``PIE``; ``DYN`` para bibliotecas ``.so``);
     - Stack Canaries (símbolo ``__stack_chk_fail``);
     - ``_FORTIFY_SOURCE=2`` (símbolos ``*_chk``, ex. ``__snprintf_chk``).
     Inclui casos negativos reais (binários compilados sem PIE, sem RELRO, com Partial
     RELRO e sem Stack Canaries) comprovando que o validador rejeita binários inseguros.
  2. Fuzzing contínuo e sanitizers (``libFuzzer`` + ASan/UBSan):
     - Executa ``fuzz_safety_kernels.c`` com ``clang -fsanitize=fuzzer,address,undefined``
       quando ``libclang_rt.fuzzer`` está disponível no ambiente;
     - Executa sempre o driver determinístico standalone sob ``-fsanitize=address,undefined``
       e valida os alvos ``make test-safety-asan`` e ``make test-safety-fuzz``.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SAFETY_CSRC = REPO_ROOT / "crates" / "arkhe-safety-kernels-sys" / "csrc"
SAFETY_TESTS = REPO_ROOT / "crates" / "arkhe-safety-kernels-sys" / "tests"
MAKEFILE_PATH = REPO_ROOT / "Makefile"

HARDEN_CPPFLAGS = ["-D_FORTIFY_SOURCE=2"]
HARDEN_CFLAGS = ["-fstack-protector-strong"]
HARDEN_PIE_CFLAGS = ["-fPIE"]
HARDEN_PIE_LDFLAGS = ["-pie", "-Wl,-z,relro,-z,now"]
HARDEN_SHARED_LDFLAGS = ["-Wl,-z,relro,-z,now"]
BASE_C_FLAGS = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", f"-I{SAFETY_CSRC}"]


@dataclasses.dataclass(frozen=True)
class ElfHardeningReport:
    """Resultado estruturado da inspeção ELF via ``readelf``."""

    path: pathlib.Path
    is_shared: bool
    has_gnu_relro: bool
    has_bind_now: bool
    is_pie: bool
    has_stack_canary: bool
    has_fortify: bool

    @property
    def has_full_relro(self) -> bool:
        return self.has_gnu_relro and self.has_bind_now

    def missing_controls(self, *, require_fortify: bool = False) -> list[str]:
        missing: list[str] = []
        if not self.has_full_relro:
            detail = (
                "Partial RELRO (sem BIND_NOW)"
                if self.has_gnu_relro
                else "sem GNU_RELRO e sem BIND_NOW"
            )
            missing.append(f"Full RELRO ({detail})")
        if not self.is_pie:
            missing.append("PIE (executável não relocável / sem tipo DYN+PIE)")
        if not self.has_stack_canary:
            missing.append("Stack Canaries (símbolo __stack_chk_fail ausente)")
        if require_fortify and not self.has_fortify:
            missing.append("FORTIFY_SOURCE (símbolo *_chk ausente)")
        return missing


def _run_cmd(cmd: list[str], *, cwd: pathlib.Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def inspect_elf_hardening(
    binary_path: pathlib.Path, *, is_shared: bool = False
) -> ElfHardeningReport:
    """Inspeciona cabeçalhos, segmentos, seção dinâmica e símbolos ELF usando ``readelf``."""
    readelf = shutil.which("readelf")
    if readelf is None:
        raise RuntimeError("Ferramenta obrigatória 'readelf' não encontrada no PATH.")

    hdr = _run_cmd([readelf, "-h", str(binary_path)])
    phdr = _run_cmd([readelf, "-l", str(binary_path)])
    dyn = _run_cmd([readelf, "-d", str(binary_path)])
    syms = _run_cmd([readelf, "-sW", str(binary_path)])

    for label, proc in (("-h", hdr), ("-l", phdr), ("-d", dyn), ("-sW", syms)):
        if proc.returncode != 0:
            raise RuntimeError(
                f"readelf {label} falhou para {binary_path} (rc={proc.returncode}): {proc.stderr}"
            )

    elf_type_match = re.search(r"^\s*Type:\s+([A-Z]+)\s*(.*)$", hdr.stdout, re.MULTILINE)
    elf_type = elf_type_match.group(1) if elf_type_match else ""
    elf_type_desc = elf_type_match.group(2) if elf_type_match else ""

    has_gnu_relro = bool(re.search(r"^\s*GNU_RELRO\b", phdr.stdout, re.MULTILINE))
    has_bind_now = bool(
        re.search(r"\(BIND_NOW\)|\bBIND_NOW\b", dyn.stdout)
        or re.search(r"\(FLAGS_1\).*\bNOW\b", dyn.stdout)
    )

    if is_shared:
        is_pie = elf_type == "DYN"
    else:
        has_pie_flag = bool(re.search(r"\(FLAGS_1\).*\bPIE\b", dyn.stdout))
        is_pie = elf_type == "DYN" and (
            has_pie_flag or "Position-Independent Executable" in elf_type_desc
        )

    has_stack_canary = bool(re.search(r"\b__stack_chk_fail(?:@|\b)", syms.stdout))
    has_fortify = bool(
        re.search(
            r"\b__(?:snprintf|vsnprintf|sprintf|memcpy|memmove|memset|strcpy|strncpy)_chk(?:@|\b)",
            syms.stdout,
        )
    )

    return ElfHardeningReport(
        path=binary_path,
        is_shared=is_shared,
        has_gnu_relro=has_gnu_relro,
        has_bind_now=has_bind_now,
        is_pie=is_pie,
        has_stack_canary=has_stack_canary,
        has_fortify=has_fortify,
    )


def assert_elf_hardened(
    binary_path: pathlib.Path, *, is_shared: bool = False, require_fortify: bool = True
) -> ElfHardeningReport:
    """Falha com diagnóstico explícito se qualquer controle de hardening ELF estiver ausente."""
    report = inspect_elf_hardening(binary_path, is_shared=is_shared)
    missing = report.missing_controls(require_fortify=require_fortify)
    if missing:
        raise AssertionError(
            f"Hardening ELF insuficiente em {binary_path}: faltando {', '.join(missing)}"
        )
    return report


def _probe_clang_libfuzzer() -> str | None:
    """Retorna o caminho de ``clang`` se ``-fsanitize=fuzzer,address,undefined`` linkar."""
    clang = shutil.which("clang")
    if clang is None:
        return None
    with tempfile.TemporaryDirectory(prefix="arkhe_libfuzzer_probe_") as tmp_dir:
        tmp = pathlib.Path(tmp_dir)
        src = tmp / "probe.c"
        out = tmp / "probe"
        src.write_text(
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { (void)d; (void)s; return 0; }\n",
            encoding="utf-8",
        )
        proc = _run_cmd([clang, "-fsanitize=fuzzer,address,undefined", str(src), "-o", str(out)])
        return clang if proc.returncode == 0 else None


class TestCHardeningAndFuzz(unittest.TestCase):
    """Testes OSEE de hardening ELF (positivo e negativo), ASan/UBSan e fuzzing C."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cc = shutil.which("gcc") or shutil.which("cc")
        if cls.cc is None:
            raise RuntimeError("Nenhum compilador C (gcc/cc) disponível no PATH.")
        if shutil.which("readelf") is None:
            raise RuntimeError("Ferramenta 'readelf' indisponível no PATH.")

    def test_makefile_enforces_hardening_and_sanitizer_controls(self) -> None:
        """Falha se as flags obrigatórias de hardening ou sanitizer forem removidas do Makefile."""
        makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")
        for required_token in (
            "-Wl,-z,relro,-z,now",
            "-fPIE",
            "-pie",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
            "-fsanitize=address,undefined",
            "-fsanitize=fuzzer,address,undefined",
            "test-safety-asan:",
            "test-safety-fuzz:",
            "test-safety-hardening:",
        ):
            self.assertIn(
                required_token,
                makefile_text,
                f"Controle OSEE obrigatório removido do Makefile: {required_token}",
            )

    def test_hardened_c_binaries_and_shared_lib_pass_readelf_audit(self) -> None:
        """Compila zeno_veto, observador_primordial, fuzzer e libarkhe_safety.so endurecidos e audita ELF."""
        with tempfile.TemporaryDirectory(prefix="arkhe_elf_harden_ok_") as tmp_dir:
            tmp = pathlib.Path(tmp_dir)

            # 1. Executável endurecido de zeno_veto.c
            zeno_bin = tmp / "test_zeno_hardened"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    *HARDEN_PIE_CFLAGS,
                    *HARDEN_PIE_LDFLAGS,
                    "-DZENO_UNIT_TEST",
                    str(SAFETY_CSRC / "zeno_veto.c"),
                    "-o",
                    str(zeno_bin),
                    "-lm",
                ]
            )
            self.assertEqual(proc.returncode, 0, f"Falha ao compilar zeno_veto:\n{proc.stderr}")
            assert_elf_hardened(zeno_bin, is_shared=False, require_fortify=True)
            run_zeno = _run_cmd([str(zeno_bin)])
            self.assertEqual(
                run_zeno.returncode, 0, f"test_zeno falhou:\n{run_zeno.stdout}{run_zeno.stderr}"
            )

            # 2. Executável endurecido de observador_primordial.c
            obs_bin = tmp / "test_obs_hardened"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    *HARDEN_PIE_CFLAGS,
                    *HARDEN_PIE_LDFLAGS,
                    "-DOBSERVADOR_UNIT_TEST",
                    str(SAFETY_CSRC / "observador_primordial.c"),
                    "-o",
                    str(obs_bin),
                    "-lm",
                ]
            )
            self.assertEqual(
                proc.returncode, 0, f"Falha ao compilar observador_primordial:\n{proc.stderr}"
            )
            assert_elf_hardened(obs_bin, is_shared=False, require_fortify=True)
            run_obs = _run_cmd([str(obs_bin)])
            self.assertEqual(
                run_obs.returncode, 0, f"test_obs falhou:\n{run_obs.stdout}{run_obs.stderr}"
            )

            # 3. Biblioteca compartilhada libarkhe_safety.so endurecida
            shared_lib = tmp / "libarkhe_safety.so"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    "-fPIC",
                    "-shared",
                    "-Wl,--no-undefined",
                    *HARDEN_SHARED_LDFLAGS,
                    str(SAFETY_CSRC / "zeno_veto.c"),
                    str(SAFETY_CSRC / "observador_primordial.c"),
                    str(SAFETY_CSRC / "safety_kernel_session.c"),
                    "-o",
                    str(shared_lib),
                    "-lm",
                ]
            )
            self.assertEqual(
                proc.returncode, 0, f"Falha ao compilar libarkhe_safety.so:\n{proc.stderr}"
            )
            assert_elf_hardened(shared_lib, is_shared=True, require_fortify=True)

            # 4. Smoke-driver endurecido do fuzzer
            fuzz_hardened = tmp / "fuzz_safety_kernels_hardened"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    *HARDEN_PIE_CFLAGS,
                    *HARDEN_PIE_LDFLAGS,
                    "-DARKHE_FUZZ_STANDALONE_MAIN",
                    str(SAFETY_TESTS / "fuzz_safety_kernels.c"),
                    str(SAFETY_CSRC / "zeno_veto.c"),
                    str(SAFETY_CSRC / "observador_primordial.c"),
                    str(SAFETY_CSRC / "safety_kernel_session.c"),
                    "-o",
                    str(fuzz_hardened),
                    "-lm",
                ]
            )
            self.assertEqual(
                proc.returncode, 0, f"Falha ao compilar fuzzer endurecido:\n{proc.stderr}"
            )
            assert_elf_hardened(fuzz_hardened, is_shared=False, require_fortify=True)
            run_fuzz = _run_cmd([str(fuzz_hardened)])
            self.assertEqual(
                run_fuzz.returncode,
                0,
                f"Fuzzer endurecido falhou:\n{run_fuzz.stdout}{run_fuzz.stderr}",
            )

    def test_negative_cases_reject_unhardened_elf_binaries(self) -> None:
        """Prova determinística de que o validador ELF rejeita binários sem PIE, RELRO ou Canary."""
        with tempfile.TemporaryDirectory(prefix="arkhe_elf_harden_neg_") as tmp_dir:
            tmp = pathlib.Path(tmp_dir)
            src = str(SAFETY_CSRC / "zeno_veto.c")

            # Caso negativo 1: totalmente sem hardening
            unhardened = tmp / "zeno_unhardened"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    "-fno-pie",
                    "-no-pie",
                    "-fno-stack-protector",
                    "-U_FORTIFY_SOURCE",
                    "-Wl,-z,norelro",
                    "-DZENO_UNIT_TEST",
                    src,
                    "-o",
                    str(unhardened),
                    "-lm",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = inspect_elf_hardening(unhardened, is_shared=False)
            self.assertFalse(report.has_full_relro)
            self.assertFalse(report.is_pie)
            self.assertFalse(report.has_stack_canary)
            with self.assertRaises(AssertionError):
                assert_elf_hardened(unhardened, is_shared=False, require_fortify=False)

            # Caso negativo 2: sem PIE (mesmo com Full RELRO e Stack Canaries)
            no_pie = tmp / "zeno_no_pie"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    "-fno-pie",
                    "-no-pie",
                    "-Wl,-z,relro,-z,now",
                    "-DZENO_UNIT_TEST",
                    src,
                    "-o",
                    str(no_pie),
                    "-lm",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report_no_pie = inspect_elf_hardening(no_pie, is_shared=False)
            self.assertFalse(report_no_pie.is_pie)
            with self.assertRaisesRegex(AssertionError, "PIE"):
                assert_elf_hardened(no_pie, is_shared=False, require_fortify=False)

            # Caso negativo 3: Partial RELRO (RELRO sem BIND_NOW)
            partial_relro = tmp / "zeno_partial_relro"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    *HARDEN_CFLAGS,
                    *HARDEN_PIE_CFLAGS,
                    "-pie",
                    "-Wl,-z,relro,-z,lazy",
                    "-DZENO_UNIT_TEST",
                    src,
                    "-o",
                    str(partial_relro),
                    "-lm",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report_partial = inspect_elf_hardening(partial_relro, is_shared=False)
            self.assertTrue(report_partial.has_gnu_relro)
            self.assertFalse(report_partial.has_bind_now)
            self.assertFalse(report_partial.has_full_relro)
            with self.assertRaisesRegex(AssertionError, "Full RELRO"):
                assert_elf_hardened(partial_relro, is_shared=False, require_fortify=False)

            # Caso negativo 4: sem Stack Canaries
            no_canary = tmp / "zeno_no_canary"
            proc = _run_cmd(
                [
                    self.cc,
                    *BASE_C_FLAGS,
                    *HARDEN_CPPFLAGS,
                    "-fno-stack-protector",
                    *HARDEN_PIE_CFLAGS,
                    *HARDEN_PIE_LDFLAGS,
                    "-DZENO_UNIT_TEST",
                    src,
                    "-o",
                    str(no_canary),
                    "-lm",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report_no_canary = inspect_elf_hardening(no_canary, is_shared=False)
            self.assertFalse(report_no_canary.has_stack_canary)
            with self.assertRaisesRegex(AssertionError, "Stack Canaries"):
                assert_elf_hardened(no_canary, is_shared=False, require_fortify=False)

    def test_fuzz_harness_asan_ubsan_and_libfuzzer_smoke(self) -> None:
        """Compila e executa o harness de fuzzing sob ASan/UBSan (e libFuzzer quando disponível)."""
        sources = [
            str(SAFETY_TESTS / "fuzz_safety_kernels.c"),
            str(SAFETY_CSRC / "zeno_veto.c"),
            str(SAFETY_CSRC / "observador_primordial.c"),
            str(SAFETY_CSRC / "safety_kernel_session.c"),
        ]
        with tempfile.TemporaryDirectory(prefix="arkhe_fuzz_smoke_") as tmp_dir:
            tmp = pathlib.Path(tmp_dir)

            # 1. Smoke-test determinístico com ASan + UBSan (sempre executado)
            asan_bin = tmp / "fuzz_safety_kernels_asan"
            compile_asan = _run_cmd(
                [
                    self.cc,
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-O1",
                    "-g",
                    "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                    f"-I{SAFETY_CSRC}",
                    "-DARKHE_FUZZ_STANDALONE_MAIN",
                    *sources,
                    "-o",
                    str(asan_bin),
                    "-lm",
                ]
            )
            self.assertEqual(
                compile_asan.returncode,
                0,
                f"Falha ao compilar fuzzer ASan/UBSan:\n{compile_asan.stderr}",
            )
            run_asan = _run_cmd([str(asan_bin)])
            self.assertEqual(
                run_asan.returncode,
                0,
                f"Falha no smoke-test ASan/UBSan:\n{run_asan.stdout}{run_asan.stderr}",
            )
            self.assertIn("fuzz_safety_kernels standalone smoke PASSED", run_asan.stdout)

            # 2. Alvo libFuzzer real quando clang + libclang_rt.fuzzer estiverem disponíveis
            clang = _probe_clang_libfuzzer()
            if clang is not None:
                libfuzz_bin = tmp / "fuzz_safety_kernels_libfuzzer"
                compile_libfuzz = _run_cmd(
                    [
                        clang,
                        "-std=c11",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-O1",
                        "-g",
                        "-fsanitize=fuzzer,address,undefined",
                        "-fno-omit-frame-pointer",
                        f"-I{SAFETY_CSRC}",
                        *sources,
                        "-o",
                        str(libfuzz_bin),
                        "-lm",
                    ]
                )
                self.assertEqual(
                    compile_libfuzz.returncode,
                    0,
                    f"Falha ao compilar alvo libFuzzer:\n{compile_libfuzz.stderr}",
                )
                run_libfuzz = _run_cmd([str(libfuzz_bin), "-runs=1000", "-max_len=512"])
                self.assertEqual(
                    run_libfuzz.returncode,
                    0,
                    f"Falha na execução libFuzzer:\n{run_libfuzz.stdout}{run_libfuzz.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
