#!/usr/bin/env python3
"""Validador centralizado de governança linguística pt-BR e cobertura i18n.

Zero dependências externas (apenas biblioteca padrão Python 3.10+).
Consumido localmente e via `.github/workflows/reusable-ptbr-guard.yml`.

Uso:
  python3 tools/scripts/ptbr_guard.py --repo-root . --glossary governance/ptbr-glossary.v1.json
  python3 tools/scripts/ptbr_guard.py --repo-root . --glossary governance/ptbr-glossary.v1.json \
    --baseline .github/ptbr-baseline.json --report-out ptbr-audit-report.json
  python3 tools/scripts/ptbr_guard.py --repo-root . --glossary governance/ptbr-glossary.v1.json \
    --baseline .github/ptbr-baseline.json --update-baseline
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from generate_ptbr_glossary_doc import validate_glossary  # noqa: E402
from strict_json_f01 import (  # noqa: E402
    StrictJsonError,
    dumps_strict_json,
    parse_strict_json,
)

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".github",
    ".lake",
    ".mypy_cache",
    ".next",
    ".ptbr-guard-tools",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "dist-app",
    "node_modules",
    "pkg-web",
    "quarantine",
    "storybook-static",
    "target",
    "tmp",
    "upstream",
    "vendor",
    "venv",
}

DEFAULT_EXCLUDED_DOC_NAMES = {
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "LICENSE.md",
    "SECURITY.md",
}

HUB_GLOSSARY_SELF_FILES = {
    "docs/GLOSSARIO-PT-BR.md",
    "docs/i18n/ptbr-glossary.json",
    "governance/ptbr-glossary.schema.json",
    "governance/ptbr-glossary.v1.json",
}

GLOSSARY_SELF_FILES = HUB_GLOSSARY_SELF_FILES | {
    "i18n/glossary/ptbr-glossary.json",
}

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_HEX_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z", re.ASCII)
SOURCE_EXT_RE = re.compile(r"^\.[A-Za-z0-9]+$")
WILDCARD_CHARS = set("*?[")

PT_PT_LOCALE_FILE_RE = re.compile(r"^pt[-_]pt\.(ts|tsx|js|mjs|cjs|json)$", re.IGNORECASE)
PT_PT_FILENAME_RE = re.compile(r"(?:^|[/_.-])pt[-_]pt(?:[/_.-]|$)", re.IGNORECASE)
PT_PT_VERBAL_PERIPHRASIS_TERM_RE = re.compile(
    r"^a\s+[a-zà-öø-ÿ]+(?:ar|er|ir|or)$",
    re.IGNORECASE,
)
PT_BR_VERBAL_LOCUTION_PREFIXES: tuple[str, ...] = (
    "passa",
    "passam",
    "passou",
    "passava",
    "passavam",
    "passará",
    "passarão",
    "passar",
    "começa",
    "começam",
    "começou",
    "começava",
    "começavam",
    "começará",
    "começarão",
    "começar",
    "volta",
    "voltam",
    "voltou",
    "voltava",
    "voltavam",
    "voltará",
    "voltarão",
    "voltar",
    "continua",
    "continuam",
    "continuou",
    "continuava",
    "continuavam",
    "continuará",
    "continuarão",
    "continuar",
    "tende",
    "tendem",
    "tendia",
    "tendiam",
    "tenderá",
    "tenderão",
    "tender",
)
PT_BR_VERBAL_LOCUTION_PREFIXES_CF: frozenset[str] = frozenset(
    prefix.casefold() for prefix in PT_BR_VERBAL_LOCUTION_PREFIXES
)
_MAX_LOCUTION_PREFIX_LEN = max(len(prefix) for prefix in PT_BR_VERBAL_LOCUTION_PREFIXES_CF)
PT_PT_PROGRESSIVE_CONTEXT_REQUIRED_TERMS: frozenset[str] = frozenset({"a consultar"})
PT_PT_PROGRESSIVE_AUXILIARIES: tuple[str, ...] = (
    # estar
    "estar",
    "estou",
    "estás",
    "está",
    "estamos",
    "estão",
    "estava",
    "estavas",
    "estávamos",
    "estavam",
    "estive",
    "estiveste",
    "esteve",
    "estivemos",
    "estiveram",
    "estarei",
    "estarás",
    "estará",
    "estaremos",
    "estarão",
    "estaria",
    "estarias",
    "estaríamos",
    "estariam",
    "esteja",
    "estejas",
    "estejamos",
    "estejam",
    "estivesse",
    "estivesses",
    "estivéssemos",
    "estivessem",
    "estiver",
    "estiveres",
    "estivermos",
    "estiverem",
    "estando",
    # ficar
    "ficar",
    "fico",
    "ficas",
    "fica",
    "ficamos",
    "ficam",
    "ficava",
    "ficavas",
    "ficávamos",
    "ficavam",
    "fiquei",
    "ficaste",
    "ficou",
    "ficaram",
    "ficarei",
    "ficarás",
    "ficará",
    "ficaremos",
    "ficarão",
    "ficaria",
    "ficarias",
    "ficaríamos",
    "ficariam",
    "fique",
    "fiques",
    "fiquemos",
    "fiquem",
    "ficasse",
    "ficasses",
    "ficássemos",
    "ficassem",
    "ficarmos",
    "ficarem",
    "ficando",
    # andar
    "andar",
    "ando",
    "andas",
    "anda",
    "andamos",
    "andam",
    "andava",
    "andavas",
    "andávamos",
    "andavam",
    "andei",
    "andaste",
    "andou",
    "andaram",
    "andarei",
    "andarás",
    "andará",
    "andaremos",
    "andarão",
    "andaria",
    "andarias",
    "andaríamos",
    "andariam",
    "ande",
    "andes",
    "andemos",
    "andem",
    "andasse",
    "andasses",
    "andássemos",
    "andassem",
    "andarmos",
    "andarem",
    "andando",
)
PT_PT_PROGRESSIVE_AUXILIARIES_CF: frozenset[str] = frozenset(
    aux.casefold() for aux in PT_PT_PROGRESSIVE_AUXILIARIES
)
_MAX_PROGRESSIVE_AUX_LEN = max(len(aux) for aux in PT_PT_PROGRESSIVE_AUXILIARIES_CF)
_TRAILING_WORD_RE = re.compile(r"\w+$")
MINIFIED_JS_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs")
LOCALE_FORMAT_EXTENSIONS = {".ts", ".tsx", ".js", ".mjs", ".html"}
LOCALE_FORMAT_TEST_DIRS = {"tests", "__tests__", "test", "e2e"}
LOCALE_FORMAT_CALL_RE = re.compile(
    r"\.(toLocale(?:Date|Time)?String)\s*\(\s*(?:(['\"])en-US\2\s*(?:,|\))|\))"
)
EN_CATALOG_NAMES = {"en.json", "en-us.json", "en_us.json"}
PT_BR_CATALOG_NAMES = {"pt-br.json", "pt_br.json"}

HTML_TAG_RE = re.compile(r"<html\b[^>]*>", re.IGNORECASE | re.DOTALL)
LANG_ATTR_RE = re.compile(r"""\blang\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

STRIP_HTML_BLOCKS_RE = re.compile(
    r"<!--[\s\S]*?-->"
    r"|<script\b[^>]*>[\s\S]*?</script>"
    r"|<style\b[^>]*>[\s\S]*?</style>"
    r"|<pre\b[^>]*>[\s\S]*?</pre>"
    r"|<svg\b[^>]*>[\s\S]*?</svg>"
    r"|<code\b[^>]*>[\s\S]*?</code>",
    re.IGNORECASE,
)
HTML_ANY_TAG_RE = re.compile(r"<[^>]+>")
MD_FENCE_RE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
MD_HEADING_SPLIT_RE = re.compile(r"(?m)^#{1,6}\s+")
MD_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
URL_RE = re.compile(r"https?://\S+")
WORD_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ]{2,}")

PT_STOPWORDS = {
    "para",
    "com",
    "uma",
    "que",
    "não",
    "nao",
    "como",
    "por",
    "dos",
    "das",
    "nos",
    "nas",
    "mais",
    "pelo",
    "pela",
    "entre",
    "sobre",
    "quando",
    "onde",
    "apenas",
    "todos",
    "todas",
    "cada",
    "este",
    "esta",
    "esse",
    "essa",
    "isso",
    "aqui",
    "sem",
    "ser",
    "são",
    "sao",
    "está",
    "esta",
    "pode",
    "deve",
    "arquivo",
    "arquivos",
    "sistema",
    "projeto",
    "verificação",
    "validação",
    "documentação",
    "execução",
    "governança",
}

EN_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "are",
    "was",
    "were",
    "have",
    "has",
    "not",
    "but",
    "you",
    "your",
    "all",
    "can",
    "will",
    "should",
    "must",
    "when",
    "where",
    "which",
    "their",
    "there",
    "these",
    "those",
    "into",
    "only",
    "also",
    "using",
    "used",
    "file",
    "files",
    "run",
    "build",
    "test",
    "tests",
    "repository",
    "workflow",
}

PT_DIACRITIC_RE = re.compile(r"[áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ]")
SHA256_MANIFEST_LINE_RE = re.compile(r"\A([0-9a-fA-F]{64})\s+\*?(.+)\Z", re.ASCII)


@dataclass(frozen=True)
class Finding:
    rule: str
    file: str
    line: int
    message: str
    fingerprint: str


@dataclass(frozen=True)
class GuardConfig:
    schema_version: str = "1.0.0"
    glossary_files: tuple[str, ...] = ()
    html_lang_ignore_globs: tuple[str, ...] = ()
    html_lang_allowed_placeholders: tuple[str, ...] = ()
    docs_language_ignore_globs: tuple[str, ...] = ()
    governed_doc_globs: tuple[str, ...] = ()
    sealed_manifest_paths: tuple[str, ...] = ()
    parallel_pt_pt_catalogs: tuple[str, ...] = ()
    lexicon_source_extensions: tuple[str, ...] = ()
    lexicon_ignore_globs: tuple[str, ...] = ()
    include_tests_in_lexicon: bool = False


def _normalize_rel_pattern(pattern: str) -> str:
    cleaned = pattern.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def _is_overly_broad_glob(pattern: str) -> bool:
    cleaned = _normalize_rel_pattern(pattern)
    if not cleaned or cleaned == ".":
        return True
    parts = cleaned.split("/")
    first = parts[0]
    if not first or first in {".", ".."}:
        return True
    if any(ch in WILDCARD_CHARS for ch in first):
        return True
    return False


@lru_cache(maxsize=256)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    cleaned = _normalize_rel_pattern(pattern)
    i = 0
    n = len(cleaned)
    out: list[str] = ["^"]
    while i < n:
        if cleaned[i : i + 4] == "/**/":
            out.append("(?:/|/.+/)")
            i += 4
        elif cleaned[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif cleaned[i] == "*":
            out.append("[^/]*")
            i += 1
        elif cleaned[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(cleaned[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _matches_any_glob(rel: str, globs: tuple[str, ...]) -> bool:
    return any(_glob_to_regex(pat).match(rel) is not None for pat in globs)


def validate_guard_config(
    config: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Valida .github/ptbr-guard.json de forma determinística usando apenas stdlib."""
    errors: list[str] = []
    if not isinstance(config, dict):
        return ["O manifesto .github/ptbr-guard.json deve ser um objeto JSON."]

    required_keys = ["schemaVersion"]
    allowed_keys = {
        "schemaVersion",
        "glossaryFiles",
        "htmlLangIgnoreGlobs",
        "htmlLangAllowedPlaceholders",
        "docsLanguageIgnoreGlobs",
        "governedDocGlobs",
        "sealedManifestPaths",
        "parallelPtPtCatalogs",
        "lexiconSourceExtensions",
        "lexiconIgnoreGlobs",
        "includeTestsInLexicon",
    }
    if schema and isinstance(schema.get("required"), list):
        required_keys = list(schema["required"])
    if schema and isinstance(schema.get("properties"), dict):
        allowed_keys = set(schema["properties"].keys())

    for key in required_keys:
        if key not in config:
            errors.append(f"Campo obrigatório ausente no manifesto: '{key}'.")

    extra = sorted(set(config.keys()) - allowed_keys)
    if extra:
        errors.append(f"Campos não permitidos no manifesto: {', '.join(extra)}.")

    schema_ver = config.get("schemaVersion")
    if "schemaVersion" in config and (
        not isinstance(schema_ver, str) or not SEMVER_RE.match(schema_ver)
    ):
        errors.append("Campo 'schemaVersion' do manifesto deve seguir SemVer (ex.: 1.0.0).")

    def _validate_string_list(field_name: str) -> list[str] | None:
        if field_name not in config:
            return None
        val = config[field_name]
        if not isinstance(val, list):
            errors.append(f"Campo '{field_name}' deve ser uma lista de strings.")
            return None
        seen: set[str] = set()
        items: list[str] = []
        for idx, item in enumerate(val):
            if not isinstance(item, str) or not item.strip():
                errors.append(
                    f"Item inválido em '{field_name}[{idx}]': deve ser uma string não vazia."
                )
                continue
            if item in seen:
                errors.append(f"Valor duplicado em '{field_name}': '{item}'.")
                continue
            seen.add(item)
            items.append(item)
        return items

    for path_field in ("glossaryFiles", "sealedManifestPaths", "parallelPtPtCatalogs"):
        rel_paths = _validate_string_list(path_field)
        if rel_paths is None:
            continue
        for item in rel_paths:
            if item.startswith("/") or ".." in item.replace("\\", "/").split("/"):
                errors.append(
                    f"Caminho inválido em '{path_field}': '{item}' deve ser relativo à raiz."
                )
            elif any(ch in WILDCARD_CHARS for ch in item):
                errors.append(
                    f"Caminho inválido em '{path_field}': '{item}' não pode conter coringas."
                )

    for glob_field in (
        "htmlLangIgnoreGlobs",
        "docsLanguageIgnoreGlobs",
        "governedDocGlobs",
        "lexiconIgnoreGlobs",
    ):
        globs = _validate_string_list(glob_field)
        if globs is None:
            continue
        for pat in globs:
            normalized = pat.strip().replace("\\", "/")
            if normalized.startswith("/") or ".." in normalized.split("/"):
                errors.append(
                    f"Padrão inválido em '{glob_field}': '{pat}' deve ser relativo à raiz."
                )
            elif _is_overly_broad_glob(normalized):
                errors.append(
                    f"Padrão excessivamente amplo em '{glob_field}': '{pat}' "
                    "(exige prefixo de diretório concreto; coringas na raiz são proibidos)."
                )

    source_exts = _validate_string_list("lexiconSourceExtensions")
    if source_exts is not None:
        seen_lower: set[str] = set()
        for ext in source_exts:
            cleaned = ext.strip()
            if not SOURCE_EXT_RE.match(cleaned):
                errors.append(
                    f"Extensão inválida em 'lexiconSourceExtensions': '{ext}' "
                    "(deve iniciar com '.' seguido apenas de letras/dígitos, ex.: '.ts')."
                )
            elif cleaned.lower() in seen_lower:
                errors.append(f"Valor duplicado em 'lexiconSourceExtensions': '{ext}'.")
            else:
                seen_lower.add(cleaned.lower())

    if "includeTestsInLexicon" in config and not isinstance(config["includeTestsInLexicon"], bool):
        errors.append("Campo 'includeTestsInLexicon' deve ser um booleano (true/false).")

    placeholders = _validate_string_list("htmlLangAllowedPlaceholders")
    if placeholders is not None:
        for ph in placeholders:
            if ph.strip() in {"*", "**"}:
                errors.append(
                    f"Placeholder inválido em 'htmlLangAllowedPlaceholders': '{ph}' não pode ser coringa."
                )

    return errors


def load_guard_config(
    path: Path | None,
    schema: dict[str, Any] | None = None,
) -> tuple[GuardConfig | None, list[str]]:
    if path is None or not path.exists():
        return None, []
    try:
        raw = parse_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, StrictJsonError) as exc:
        return None, [f"Falha ao ler manifesto '{path}': {exc}"]

    errors = validate_guard_config(raw, schema)
    if errors:
        return None, errors

    return (
        GuardConfig(
            schema_version=raw["schemaVersion"],
            glossary_files=tuple(_normalize_rel_pattern(p) for p in raw.get("glossaryFiles", [])),
            html_lang_ignore_globs=tuple(
                _normalize_rel_pattern(p) for p in raw.get("htmlLangIgnoreGlobs", [])
            ),
            html_lang_allowed_placeholders=tuple(
                p.strip() for p in raw.get("htmlLangAllowedPlaceholders", [])
            ),
            docs_language_ignore_globs=tuple(
                _normalize_rel_pattern(p) for p in raw.get("docsLanguageIgnoreGlobs", [])
            ),
            governed_doc_globs=tuple(
                _normalize_rel_pattern(p) for p in raw.get("governedDocGlobs", [])
            ),
            sealed_manifest_paths=tuple(
                _normalize_rel_pattern(p) for p in raw.get("sealedManifestPaths", [])
            ),
            parallel_pt_pt_catalogs=tuple(
                _normalize_rel_pattern(p) for p in raw.get("parallelPtPtCatalogs", [])
            ),
            lexicon_source_extensions=tuple(
                p.strip().lower() for p in raw.get("lexiconSourceExtensions", [])
            ),
            lexicon_ignore_globs=tuple(
                _normalize_rel_pattern(p) for p in raw.get("lexiconIgnoreGlobs", [])
            ),
            include_tests_in_lexicon=bool(raw.get("includeTestsInLexicon", False)),
        ),
        [],
    )


def _preserve_newlines(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def _rel_posix(path: Path, repo_root: Path) -> str:
    p_str = str(path)
    r_str = str(repo_root)
    r_len = len(r_str)
    if p_str.startswith(r_str) and len(p_str) > r_len and p_str[r_len] == os.sep:
        rel = p_str[r_len + 1 :]
        return rel if os.sep == "/" else rel.replace(os.sep, "/")
    return path.relative_to(repo_root).as_posix()


def _is_ignored(
    path: Path,
    repo_root: Path,
    extra_excludes: list[str],
    rel: str | None = None,
) -> bool:
    if rel is None:
        rel = _rel_posix(path, repo_root)
    parts = rel.split("/")
    if any(part in DEFAULT_IGNORED_DIRS for part in parts[:-1]):
        return True
    if path.name.lower() == "third_party_licenses.html":
        return True
    for pat in extra_excludes:
        pat_clean = pat.strip().strip("/")
        if pat_clean and (rel == pat_clean or rel.startswith(pat_clean + "/") or pat_clean in rel):
            return True
    return False


def _walk_files(
    repo_root: Path,
    extra_excludes: list[str],
    rel_cache: dict[Path, str] | None = None,
) -> list[Path]:
    result: list[Path] = []
    for root, dirs, files in os.walk(repo_root):
        root_path = Path(root)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in DEFAULT_IGNORED_DIRS
            and not _is_ignored(root_path / d / "_", repo_root, extra_excludes)
        )
        for fname in sorted(files):
            fpath = root_path / fname
            rel = _rel_posix(fpath, repo_root)
            if not _is_ignored(fpath, repo_root, extra_excludes, rel=rel):
                if rel_cache is not None:
                    rel_cache[fpath] = rel
                result.append(fpath)
    return result


def _read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


class _ScanCache:
    """Cache por execução de caminhos POSIX normalizados, leituras de texto e manifestos selados."""

    def __init__(
        self,
        repo_root: Path,
        rel_paths: dict[Path, str] | None = None,
    ) -> None:
        self.repo_root = repo_root
        self._rel_paths: dict[Path, str] = dict(rel_paths) if rel_paths else {}
        self._texts: dict[Path, str | None] = {}
        self._stripped_md: dict[Path, str] = {}
        self._masked_md: dict[tuple[Path, tuple[str, ...]], str] = {}
        self._auto_sealed: _LazySealedFiles | None = None
        self._sealed_manifests: dict[
            tuple[str, ...], tuple[dict[str, tuple[str, str]], list[Finding]]
        ] = {}

    def rel_posix(self, path: Path) -> str:
        rel = self._rel_paths.get(path)
        if rel is None:
            rel = _rel_posix(path, self.repo_root)
            self._rel_paths[path] = rel
        return rel

    def read_text(self, path: Path) -> str | None:
        if path not in self._texts:
            self._texts[path] = _read_text_safe(path)
        return self._texts[path]

    def stripped_markdown(self, path: Path, raw: str) -> str:
        cached = self._stripped_md.get(path)
        if cached is None:
            cached = _strip_markdown_preserving_lines(raw)
            self._stripped_md[path] = cached
        return cached

    def masked_markdown(
        self,
        path: Path,
        raw: str,
        preserved_terms: tuple[str, ...],
        compiled_pattern: re.Pattern[str] | None = None,
    ) -> str:
        key = (path, preserved_terms)
        cached = self._masked_md.get(key)
        if cached is None:
            cleaned = self.stripped_markdown(path, raw)
            cached = _mask_preserved_terms(
                cleaned, preserved_terms, compiled_pattern=compiled_pattern
            )
            self._masked_md[key] = cached
        return cached

    def auto_sealed_files(self, files: list[Path]) -> _LazySealedFiles:
        if self._auto_sealed is None:
            self._auto_sealed = _discover_sealed_files(files, self.repo_root, scan_cache=self)
        return self._auto_sealed

    def sealed_manifests(
        self,
        manifest_paths: tuple[str, ...],
    ) -> tuple[dict[str, tuple[str, str]], list[Finding]]:
        cached = self._sealed_manifests.get(manifest_paths)
        if cached is None:
            cached = _load_sealed_manifests(self.repo_root, manifest_paths, scan_cache=self)
            self._sealed_manifests[manifest_paths] = cached
        return cached[0], list(cached[1])


@lru_cache(maxsize=64)
def _compile_preserved_terms_regex(
    preserved_terms: tuple[str, ...],
) -> re.Pattern[str] | None:
    if not preserved_terms:
        return None
    ordered = sorted(preserved_terms, key=len, reverse=True)
    alternation = "|".join(re.escape(term.casefold()) for term in ordered)
    return re.compile(rf"(?<!\w)(?:{alternation})(?!\w)")


@lru_cache(maxsize=64)
def _compile_preserved_terms_regex_icase(
    preserved_terms: tuple[str, ...],
) -> re.Pattern[str] | None:
    if not preserved_terms:
        return None
    ordered = sorted(preserved_terms, key=len, reverse=True)
    alternation = "|".join(re.escape(term) for term in ordered)
    return re.compile(rf"(?<!\w)(?:{alternation})(?!\w)", re.IGNORECASE)


def _mask_preserved_terms(
    text: str,
    preserved_terms: list[str] | tuple[str, ...],
    compiled_pattern: re.Pattern[str] | None = None,
) -> str:
    if not preserved_terms and compiled_pattern is None:
        return text
    terms_key = preserved_terms if isinstance(preserved_terms, tuple) else tuple(preserved_terms)
    text_cf = text.casefold()
    if len(text_cf) != len(text):
        icase_pattern = _compile_preserved_terms_regex_icase(terms_key)
        return text if icase_pattern is None else icase_pattern.sub(" ", text)
    pattern = (
        compiled_pattern
        if compiled_pattern is not None
        else _compile_preserved_terms_regex(terms_key)
    )
    if pattern is None:
        return text
    parts: list[str] = []
    last_end = 0
    for match in pattern.finditer(text_cf):
        parts.append(text[last_end : match.start()])
        parts.append(" ")
        last_end = match.end()
    if not parts:
        return text
    parts.append(text[last_end:])
    return "".join(parts)


def _is_template_fragment(rel: str) -> bool:
    return rel.startswith("i18n/templates/") and rel.lower().endswith(".tpl.html")


def check_html_lang(
    files: list[Path],
    repo_root: Path,
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    cache = scan_cache or _ScanCache(repo_root)
    html_files = [f for f in files if f.suffix.lower() == ".html"]
    findings: list[Finding] = []
    compliant = 0

    for fpath in html_files:
        text = cache.read_text(fpath)
        if text is None:
            continue
        rel = cache.rel_posix(fpath)
        if config is not None and _matches_any_glob(rel, config.html_lang_ignore_globs):
            compliant += 1
            continue

        match = HTML_TAG_RE.search(text)
        if not match:
            if config is None and _is_template_fragment(rel):
                compliant += 1
                continue
            findings.append(
                Finding(
                    rule="html-lang",
                    file=rel,
                    line=1,
                    message='Elemento raiz <html> ausente; esperado <html lang="pt-BR">.',
                    fingerprint=f"html-lang:{rel}",
                )
            )
            continue

        line_no = text[: match.start()].count("\n") + 1
        lang_match = LANG_ATTR_RE.search(match.group(0))
        lang_val = lang_match.group(1).strip() if lang_match else ""
        if config is not None:
            is_template_placeholder = lang_val in config.html_lang_allowed_placeholders
        else:
            is_template_placeholder = lang_val.startswith("{{") and lang_val.endswith("}}")
        if not lang_match or (lang_val != "pt-BR" and not is_template_placeholder):
            found = f'lang="{lang_match.group(1)}"' if lang_match else "sem atributo lang"
            findings.append(
                Finding(
                    rule="html-lang",
                    file=rel,
                    line=line_no,
                    message=f'Esperado <html lang="pt-BR">, encontrado {found}.',
                    fingerprint=f"html-lang:{rel}",
                )
            )
        else:
            compliant += 1

    total = len(html_files)
    pct = round((compliant / total) * 100.0, 2) if total > 0 else 100.0
    metrics = {
        "totalFiles": total,
        "compliantFiles": compliant,
        "compliancePct": pct,
    }
    return findings, metrics


def _strip_html_preserving_lines(text: str) -> str:
    cleaned = STRIP_HTML_BLOCKS_RE.sub(_preserve_newlines, text)
    cleaned = HTML_ANY_TAG_RE.sub(_preserve_newlines, cleaned)
    return cleaned


def _strip_markdown_preserving_lines(text: str) -> str:
    cleaned = MD_FENCE_RE.sub(_preserve_newlines, text)
    cleaned = MD_INLINE_CODE_RE.sub(" ", cleaned)
    cleaned = URL_RE.sub(" ", cleaned)
    return cleaned


def _is_i18n_file(rel: str) -> bool:
    parts = [p.lower() for p in rel.split("/")]
    return any(p in {"i18n", "locales", "locale"} for p in parts[:-1])


def _has_valid_pt_br_sibling(fpath: Path, repo_root: Path) -> bool:
    suffix = fpath.suffix.lower()
    if not suffix:
        return False
    sibling_re = re.compile(rf"^pt[-_]br{re.escape(suffix)}$", re.IGNORECASE)
    resolved_root = repo_root.resolve()
    try:
        candidates = sorted(fpath.parent.iterdir())
    except OSError:
        return False
    for candidate in candidates:
        if not candidate.is_file() or not sibling_re.match(candidate.name):
            continue
        resolved = candidate.resolve()
        if not resolved.is_relative_to(resolved_root):
            continue
        raw = _read_text_safe(resolved)
        if raw is None or not raw.strip():
            continue
        if suffix == ".json":
            try:
                data = parse_strict_json(raw)
            except (json.JSONDecodeError, StrictJsonError):
                continue
            if isinstance(data, dict) and bool(data):
                return True
        else:
            return True
    return False


def _is_valid_parallel_pt_pt_catalog(
    fpath: Path,
    rel: str,
    repo_root: Path,
    parallel_catalogs: set[str],
) -> bool:
    if rel not in parallel_catalogs:
        return False
    if not PT_PT_LOCALE_FILE_RE.match(fpath.name):
        return False
    return _has_valid_pt_br_sibling(fpath, repo_root)


def _is_test_file(name: str) -> bool:
    lower = name.lower()
    return ".test." in lower or ".spec." in lower or lower.startswith("test_")


def _is_governed_doc(
    rel: str,
    name: str,
    governed_doc_globs: tuple[str, ...] = (),
) -> bool:
    if name in DEFAULT_EXCLUDED_DOC_NAMES:
        return False
    parts = rel.split("/")
    if any(part in DEFAULT_IGNORED_DIRS for part in parts[:-1]):
        return False
    return rel.lower().endswith(".md") or (
        bool(governed_doc_globs) and _matches_any_glob(rel, governed_doc_globs)
    )


def _file_matches_sha256(path: Path, expected_digest: str) -> bool:
    try:
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return False
    return actual == expected_digest.lower()


class _LazySealedFiles:
    """Verifica SHA-256 de entradas em MANIFEST.sha256/T0.json sob demanda no primeiro lookup."""

    def __init__(
        self,
        candidates: dict[str, list[tuple[str, str]]],
        root_prefix: str,
    ) -> None:
        self._candidates = candidates
        self._root_prefix = root_prefix
        self._verified: dict[str, bool] = {}

    def __contains__(self, rel: object) -> bool:
        if not isinstance(rel, str):
            return False
        cached = self._verified.get(rel)
        if cached is not None:
            return cached
        entries = self._candidates.get(rel)
        if not entries:
            return False
        for raw_target, digest in entries:
            target_str = os.path.realpath(raw_target)
            if not target_str.startswith(self._root_prefix) or not os.path.isfile(target_str):
                continue
            if _file_matches_sha256(Path(target_str), digest):
                self._verified[rel] = True
                return True
        self._verified[rel] = False
        return False


def _discover_sealed_files(
    files: list[Path],
    repo_root: Path,
    scan_cache: _ScanCache | None = None,
) -> _LazySealedFiles:
    """Descobre arquivos selados por MANIFEST.sha256 ou T0.json com verificação SHA-256 sob demanda."""
    candidates: dict[str, list[tuple[str, str]]] = {}
    resolved_root_str = os.path.realpath(repo_root)
    root_prefix = resolved_root_str + os.sep
    root_prefix_len = len(root_prefix)
    read_text = scan_cache.read_text if scan_cache is not None else _read_text_safe

    def _register_candidate(parent_str: str, rel_entry: str, digest: str) -> None:
        joined = os.path.normpath(os.path.join(parent_str, rel_entry))
        if not joined.startswith(root_prefix):
            return
        rel_posix = joined[root_prefix_len:]
        if os.sep != "/":
            rel_posix = rel_posix.replace(os.sep, "/")
        candidates.setdefault(rel_posix, []).append((joined, digest))

    for fpath in files:
        if fpath.name == "MANIFEST.sha256":
            text = read_text(fpath)
            if text is None:
                continue
            parent_str = str(fpath.parent)
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                match = SHA256_MANIFEST_LINE_RE.fullmatch(line)
                if not match:
                    continue
                digest, rel_entry = match.group(1), match.group(2).strip()
                _register_candidate(parent_str, rel_entry, digest)
        elif fpath.name == "T0.json":
            text = read_text(fpath)
            if text is None:
                continue
            try:
                data = parse_strict_json(text)
            except (json.JSONDecodeError, StrictJsonError):
                continue
            if not isinstance(data, dict):
                continue
            artifacts = data.get("artifacts")
            if not isinstance(artifacts, list):
                continue
            parent_str = str(fpath.parent)
            for artifact in artifacts:
                if not isinstance(artifact, dict):
                    continue
                rel_entry = artifact.get("path")
                digest = artifact.get("sha256")
                if (
                    not isinstance(rel_entry, str)
                    or not rel_entry.strip()
                    or not isinstance(digest, str)
                    or not SHA256_HEX_RE.fullmatch(digest.strip())
                ):
                    continue
                _register_candidate(parent_str, rel_entry.strip(), digest.strip())

    return _LazySealedFiles(candidates, root_prefix)


def _discover_i18n_mirrors(repo_root: Path) -> set[str]:
    """Lê docs/i18n-manifest.json e isenta espelhos cujo par canônico em pt-BR exista."""
    manifest_path = repo_root / "docs" / "i18n-manifest.json"
    if not manifest_path.is_file():
        return set()
    text = _read_text_safe(manifest_path)
    if text is None:
        return set()
    try:
        data = parse_strict_json(text)
    except (json.JSONDecodeError, StrictJsonError):
        return set()
    if not isinstance(data, dict):
        return set()
    pairs = data.get("pairs")
    if not isinstance(pairs, list):
        return set()

    resolved_root = repo_root.resolve()
    mirrors: set[str] = set()
    for pair in pairs:
        if not isinstance(pair, dict):
            continue
        canonical = pair.get("canonical")
        mirror = pair.get("mirror")
        if not isinstance(canonical, str) or not isinstance(mirror, str):
            continue
        canonical_rel = _normalize_rel_pattern(canonical)
        mirror_rel = _normalize_rel_pattern(mirror)
        if not canonical_rel or not mirror_rel:
            continue
        canonical_path = (resolved_root / canonical_rel).resolve()
        mirror_path = (resolved_root / mirror_rel).resolve()
        if (
            canonical_path.is_file()
            and canonical_path.is_relative_to(resolved_root)
            and mirror_path.is_file()
            and mirror_path.is_relative_to(resolved_root)
        ):
            mirrors.add(mirror_path.relative_to(resolved_root).as_posix())

    return mirrors


def _is_preceded_by_pt_br_locution_prefix(text_cf: str, start: int) -> bool:
    """Verifica em O(1) se o termo em `start` é precedido por `<prefixo_pt_br><espaço>`."""
    if start < 2 or not text_cf[start - 1].isspace():
        return False
    end = start - 1
    window_start = max(0, end - (_MAX_LOCUTION_PREFIX_LEN + 1))
    match = _TRAILING_WORD_RE.search(text_cf, window_start, end)
    return match is not None and match.group(0) in PT_BR_VERBAL_LOCUTION_PREFIXES_CF


def _is_preceded_by_pt_pt_progressive_auxiliary(text_cf: str, start: int) -> bool:
    """Verifica em O(1) se o termo em `start` é precedido por `<auxiliar_progressivo>\\s+`."""
    if start < 2 or not text_cf[start - 1].isspace():
        return False
    end = start - 1
    while end > 0 and text_cf[end - 1].isspace():
        end -= 1
    if end == 0:
        return False
    window_start = max(0, end - (_MAX_PROGRESSIVE_AUX_LEN + 1))
    match = _TRAILING_WORD_RE.search(text_cf, window_start, end)
    if match is None:
        return False
    if match.start() == window_start and window_start > 0:
        prev_ch = text_cf[window_start - 1]
        if prev_ch.isalnum() or prev_ch == "_":
            return False
    return match.group(0) in PT_PT_PROGRESSIVE_AUXILIARIES_CF


@lru_cache(maxsize=256)
def compile_pt_pt_term_regex(term: str) -> re.Pattern[str]:
    """Compila regex para termo pt-PT com contexto progressivo ou lookbehind negativo pt-BR."""
    escaped = re.escape(term)
    if term.casefold() in PT_PT_PROGRESSIVE_CONTEXT_REQUIRED_TERMS:
        auxiliaries = "|".join(re.escape(aux) for aux in PT_PT_PROGRESSIVE_AUXILIARIES)
        return re.compile(rf"(?<!\w)(?:{auxiliaries})\s+{escaped}(?!\w)", re.IGNORECASE)
    if PT_PT_VERBAL_PERIPHRASIS_TERM_RE.match(term):
        lookbehinds = "".join(
            rf"(?<!\b{re.escape(prefix)}\s)" for prefix in PT_BR_VERBAL_LOCUTION_PREFIXES
        )
        return re.compile(rf"{lookbehinds}(?<!\w){escaped}(?!\w)", re.IGNORECASE)
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)


@lru_cache(maxsize=64)
def _compile_pt_pt_lexicon_regex(terms_cf: tuple[str, ...]) -> re.Pattern[str] | None:
    """Compila regex única sem re.IGNORECASE para varredura em passe único sobre texto casefold."""
    if not terms_cf:
        return None
    ordered = sorted(terms_cf, key=len, reverse=True)
    return re.compile(r"(?<!\w)(?:" + "|".join(re.escape(term) for term in ordered) + r")(?!\w)")


def check_pt_pt_lexicon(
    files: list[Path],
    repo_root: Path,
    glossary: dict[str, Any],
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    cache = scan_cache or _ScanCache(repo_root)
    forbidden: dict[str, str] = glossary.get("forbiddenPtPtTerms") or {}
    preserved: list[str] = glossary.get("preservedTechnicalTerms") or []
    preserved_tuple = tuple(preserved)
    preserved_pattern = _compile_preserved_terms_regex(preserved_tuple)
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )
    source_extensions = (
        {ext.lower() for ext in config.lexicon_source_extensions} if config is not None else set()
    )
    lexicon_ignore_globs = config.lexicon_ignore_globs if config is not None else ()
    include_tests = config.include_tests_in_lexicon if config is not None else False
    parallel_pt_pt_catalogs = set(config.parallel_pt_pt_catalogs) if config is not None else set()
    auto_sealed_files = cache.auto_sealed_files(files)
    sealed_manifest_paths = config.sealed_manifest_paths if config is not None else ()
    sealed_hashes, manifest_findings = cache.sealed_manifests(sealed_manifest_paths)

    ordered_terms: list[tuple[str, str, str, bool]] = [
        (
            term.casefold(),
            term,
            replacement,
            PT_PT_VERBAL_PERIPHRASIS_TERM_RE.match(term) is not None,
        )
        for term, replacement in sorted(forbidden.items(), key=lambda kv: kv[0].casefold())
    ]
    terms_by_casefold: dict[str, tuple[str, str, bool]] = {
        term_key: (term, replacement, is_periphrasis)
        for term_key, term, replacement, is_periphrasis in ordered_terms
    }
    combined_lexicon_re = _compile_pt_pt_lexicon_regex(
        tuple(term_key for term_key, _, _, _ in ordered_terms)
    )

    findings: list[Finding] = list(manifest_findings)
    scanned = 0
    files_with_violations: set[str] = set()

    for fpath in files:
        rel = cache.rel_posix(fpath)
        if rel in glossary_files:
            continue
        if _matches_any_glob(rel, lexicon_ignore_globs):
            continue
        if _is_test_file(fpath.name) and not include_tests:
            continue
        if _is_valid_parallel_pt_pt_catalog(fpath, rel, repo_root, parallel_pt_pt_catalogs):
            continue

        if PT_PT_FILENAME_RE.search(rel):
            files_with_violations.add(rel)
            findings.append(
                Finding(
                    rule="pt-pt-file",
                    file=rel,
                    line=1,
                    message=(
                        f'Arquivo de variante pt-PT "{rel}" detectado; '
                        "padronize o catálogo para pt-BR."
                    ),
                    fingerprint=f"pt-pt-file:{rel}",
                )
            )

        suffix = fpath.suffix.lower()
        in_docs = (
            suffix == ".md"
            and _is_governed_doc(rel, fpath.name)
            and not rel.startswith("docs/en/")
            and fpath.name not in DEFAULT_EXCLUDED_DOC_NAMES
        )
        in_html = suffix in {".html", ".htm"}
        in_i18n = _is_i18n_file(rel) and suffix in {".ts", ".tsx", ".js", ".mjs", ".json"}
        in_source = suffix in source_extensions and not fpath.name.lower().endswith(
            MINIFIED_JS_SUFFIXES
        )

        if not (in_html or in_docs or in_i18n or in_source):
            continue

        if rel in sealed_hashes:
            expected_sha256, manifest_rel = sealed_hashes[rel]
            actual_sha256 = _sha256_file(fpath)
            if actual_sha256 == expected_sha256:
                continue
            files_with_violations.add(rel)
            findings.append(
                Finding(
                    rule="sealed-manifest",
                    file=rel,
                    line=1,
                    message=(
                        f'Selo SHA-256 inválido para "{rel}" (manifesto "{manifest_rel}"); '
                        f"esperado {expected_sha256}, encontrado {actual_sha256}."
                    ),
                    fingerprint=f"sealed-manifest:{rel}",
                )
            )
            continue

        if rel in auto_sealed_files:
            continue

        raw = cache.read_text(fpath)
        if raw is None:
            continue

        scanned += 1
        if combined_lexicon_re is None:
            continue

        if in_html:
            sanitized = _mask_preserved_terms(
                _strip_html_preserving_lines(raw),
                preserved_tuple,
                compiled_pattern=preserved_pattern,
            )
        elif in_docs:
            sanitized = cache.masked_markdown(
                fpath,
                raw,
                preserved_tuple,
                compiled_pattern=preserved_pattern,
            )
        else:
            sanitized = _mask_preserved_terms(
                URL_RE.sub(" ", raw),
                preserved_tuple,
                compiled_pattern=preserved_pattern,
            )

        sanitized_cf = sanitized.casefold()
        if len(sanitized_cf) == len(sanitized):
            first_hits: dict[str, tuple[int, int]] = {}
            total_terms = len(terms_by_casefold)
            for match in combined_lexicon_re.finditer(sanitized_cf):
                term_key = match.group(0)
                if term_key in first_hits:
                    continue
                entry = terms_by_casefold.get(term_key)
                if entry is None:
                    continue
                _, _, is_periphrasis = entry
                if term_key in PT_PT_PROGRESSIVE_CONTEXT_REQUIRED_TERMS:
                    if not _is_preceded_by_pt_pt_progressive_auxiliary(sanitized_cf, match.start()):
                        continue
                elif is_periphrasis and _is_preceded_by_pt_br_locution_prefix(
                    sanitized_cf, match.start()
                ):
                    continue
                first_hits[term_key] = (match.start(), match.end())
                if len(first_hits) == total_terms:
                    break

            if first_hits:
                files_with_violations.add(rel)
                for term_key, _, replacement, _ in ordered_terms:
                    span = first_hits.get(term_key)
                    if span is None:
                        continue
                    start_idx, end_idx = span
                    line_no = sanitized[:start_idx].count("\n") + 1
                    findings.append(
                        Finding(
                            rule="pt-pt-term",
                            file=rel,
                            line=line_no,
                            message=(
                                f'Termo pt-PT proibido "{sanitized[start_idx:end_idx]}" '
                                f'encontrado; substitua por "{replacement}".'
                            ),
                            fingerprint=f"pt-pt-term:{rel}:{term_key}",
                        )
                    )
        else:
            for term_key, term, replacement, _ in ordered_terms:
                match = compile_pt_pt_term_regex(term).search(sanitized)
                if match:
                    line_no = sanitized[: match.start()].count("\n") + 1
                    files_with_violations.add(rel)
                    findings.append(
                        Finding(
                            rule="pt-pt-term",
                            file=rel,
                            line=line_no,
                            message=(
                                f'Termo pt-PT proibido "{match.group(0)}" encontrado; '
                                f'substitua por "{replacement}".'
                            ),
                            fingerprint=f"pt-pt-term:{rel}:{term_key}",
                        )
                    )

    metrics = {
        "scannedFiles": scanned,
        "filesWithViolations": len(files_with_violations),
        "totalViolations": len(findings),
    }
    return findings, metrics


def _flatten_json_keys(obj: Any, prefix: str = "") -> dict[str, str]:
    flat: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                flat.update(_flatten_json_keys(v, full_key))
            elif isinstance(v, str):
                flat[full_key] = v
            else:
                flat[full_key] = str(v)
    return flat


def _find_json_key_line(raw_text: str, key: str) -> int:
    leaf = key.split(".")[-1]
    for candidate in (key, leaf):
        pat = re.compile(rf'"{re.escape(candidate)}"\s*:')
        match = pat.search(raw_text)
        if match:
            return raw_text[: match.start()].count("\n") + 1
    return 1


def check_i18n_catalogs(
    files: list[Path],
    repo_root: Path,
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    cache = scan_cache or _ScanCache(repo_root)
    findings: list[Finding] = []
    non_ptbr_locale_files = 0
    dirs_by_path: dict[Path, list[Path]] = {}
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )
    parallel_pt_pt_catalogs = set(config.parallel_pt_pt_catalogs) if config is not None else set()

    for fpath in files:
        rel = cache.rel_posix(fpath)
        if not _is_i18n_file(rel) or _is_test_file(fpath.name):
            continue
        if rel in glossary_files:
            continue

        if PT_PT_LOCALE_FILE_RE.match(fpath.name) and not _is_valid_parallel_pt_pt_catalog(
            fpath, rel, repo_root, parallel_pt_pt_catalogs
        ):
            non_ptbr_locale_files += 1
            findings.append(
                Finding(
                    rule="i18n-locale-name",
                    file=rel,
                    line=1,
                    message=(
                        f'Catálogo i18n "{fpath.name}" usa locale pt-PT; padronize para "pt-BR".'
                    ),
                    fingerprint=f"i18n-locale-name:{rel}",
                )
            )

        if fpath.suffix.lower() == ".json":
            dirs_by_path.setdefault(fpath.parent, []).append(fpath)

    catalog_groups = 0
    total_source_keys = 0
    total_translated_keys = 0

    for dir_path, json_files in sorted(dirs_by_path.items()):
        by_lower = {f.name.lower(): f for f in json_files}
        en_file = next((by_lower[n] for n in EN_CATALOG_NAMES if n in by_lower), None)
        if en_file is None:
            continue

        en_raw = cache.read_text(en_file)
        if en_raw is None:
            continue
        en_rel = cache.rel_posix(en_file)
        try:
            en_data = parse_strict_json(en_raw)
        except (json.JSONDecodeError, StrictJsonError) as exc:
            findings.append(
                Finding(
                    rule="i18n-invalid-json",
                    file=en_rel,
                    line=1,
                    message=f'Catálogo "{en_rel}" contém JSON inválido: {exc}.',
                    fingerprint=f"i18n-invalid-json:{en_rel}",
                )
            )
            continue
        if not isinstance(en_data, dict):
            continue

        en_keys = _flatten_json_keys(en_data)
        if not en_keys:
            continue

        catalog_groups += 1
        total_source_keys += len(en_keys)

        pt_file = next((by_lower[n] for n in PT_BR_CATALOG_NAMES if n in by_lower), None)
        if pt_file is None:
            dir_rel = cache.rel_posix(dir_path)
            findings.append(
                Finding(
                    rule="i18n-missing-catalog",
                    file=en_rel,
                    line=1,
                    message=(
                        f'Catálogo de origem "{en_file.name}" em "{dir_rel}" '
                        'não possui arquivo correspondente "pt-br.json" ou "pt-BR.json".'
                    ),
                    fingerprint=f"i18n-missing-catalog:{dir_rel}",
                )
            )
            continue

        pt_raw = cache.read_text(pt_file)
        pt_rel = cache.rel_posix(pt_file)
        try:
            pt_data = parse_strict_json(pt_raw or "{}")
        except (json.JSONDecodeError, StrictJsonError) as exc:
            findings.append(
                Finding(
                    rule="i18n-invalid-json",
                    file=pt_rel,
                    line=1,
                    message=f'Catálogo "{pt_rel}" contém JSON inválido: {exc}.',
                    fingerprint=f"i18n-invalid-json:{pt_rel}",
                )
            )
            continue

        pt_keys = _flatten_json_keys(pt_data) if isinstance(pt_data, dict) else {}
        for key in sorted(en_keys.keys()):
            val = pt_keys.get(key)
            if val is not None and val.strip():
                total_translated_keys += 1
            else:
                line_no = _find_json_key_line(en_raw, key)
                findings.append(
                    Finding(
                        rule="i18n-missing-key",
                        file=en_rel,
                        line=line_no,
                        message=(f'Chave i18n "{key}" sem tradução em "{pt_rel}".'),
                        fingerprint=f"i18n-missing-key:{pt_rel}:{key}",
                    )
                )

    coverage_pct = (
        round((total_translated_keys / total_source_keys) * 100.0, 2)
        if total_source_keys > 0
        else 100.0
    )
    metrics = {
        "catalogGroups": catalog_groups,
        "sourceKeys": total_source_keys,
        "translatedKeys": total_translated_keys,
        "coveragePct": coverage_pct,
        "nonPtBrLocaleFiles": non_ptbr_locale_files,
    }
    return findings, metrics


def _is_english_segment(words: list[str], min_words: int, min_en_hits: int) -> bool:
    if len(words) < min_words:
        return False
    pt_hits = sum(1 for w in words if w in PT_STOPWORDS)
    en_hits = sum(1 for w in words if w in EN_STOPWORDS)
    diacritic_words = sum(1 for w in words if not w.isascii() and PT_DIACRITIC_RE.search(w))

    pt_score = pt_hits + (diacritic_words * 0.75)
    en_score = float(en_hits)
    en_density = en_score / len(words)
    return en_score >= min_en_hits and en_score > pt_score * 1.35 and en_density >= 0.06


def _is_portuguese_doc(
    text: str,
    preserved_terms: list[str] | tuple[str, ...],
    *,
    pre_cleaned: str | None = None,
    compiled_pattern: re.Pattern[str] | None = None,
) -> bool:
    if pre_cleaned is not None:
        cleaned = pre_cleaned
    else:
        cleaned = _strip_markdown_preserving_lines(text)
        cleaned = _mask_preserved_terms(cleaned, preserved_terms, compiled_pattern=compiled_pattern)
    cleaned_lower = cleaned.lower()
    words = WORD_RE.findall(cleaned_lower)
    if len(words) < 20:
        return True

    if _is_english_segment(words, min_words=20, min_en_hits=5):
        return False

    pt_hits = sum(1 for w in words if w in PT_STOPWORDS)
    en_hits = sum(1 for w in words if w in EN_STOPWORDS)
    en_density = en_hits / len(words)
    if en_hits >= 25 and en_hits > pt_hits and en_density >= 0.045:
        return False

    sections = MD_HEADING_SPLIT_RE.split(cleaned_lower)
    if len(sections) < 3:
        return True
    evaluated_sections = 0
    english_sections = 0
    evaluated_words = 0
    english_section_words = 0
    for section in sections:
        sec_words = WORD_RE.findall(section)
        if len(sec_words) < 20:
            continue
        evaluated_sections += 1
        evaluated_words += len(sec_words)
        if _is_english_segment(sec_words, min_words=20, min_en_hits=4):
            english_sections += 1
            english_section_words += len(sec_words)

    if evaluated_sections >= 3 and english_sections >= 2:
        section_ratio = english_sections / evaluated_sections
        word_ratio = english_section_words / max(evaluated_words, 1)
        if section_ratio >= 0.25 or word_ratio >= 0.25:
            return False
    return True


def _load_sealed_manifests(
    repo_root: Path,
    manifest_paths: tuple[str, ...],
    scan_cache: _ScanCache | None = None,
) -> tuple[dict[str, tuple[str, str]], list[Finding]]:
    """Carrega manifestos SHA-256 (MANIFEST.sha256 e T0.json) e mapeia caminhos selados."""
    sealed_hashes: dict[str, tuple[str, str]] = {}
    findings: list[Finding] = []
    repo_root_resolved = repo_root.resolve()
    read_text = scan_cache.read_text if scan_cache is not None else _read_text_safe

    for manifest_rel in manifest_paths:
        manifest_path = (repo_root_resolved / manifest_rel).resolve()
        if not manifest_path.is_file():
            findings.append(
                Finding(
                    rule="sealed-manifest",
                    file=manifest_rel,
                    line=1,
                    message=f'Manifesto selado "{manifest_rel}" não encontrado.',
                    fingerprint=f"sealed-manifest:{manifest_rel}",
                )
            )
            continue

        raw_text = read_text(manifest_path)
        if raw_text is None:
            findings.append(
                Finding(
                    rule="sealed-manifest",
                    file=manifest_rel,
                    line=1,
                    message=f'Não foi possível ler o manifesto selado "{manifest_rel}".',
                    fingerprint=f"sealed-manifest:{manifest_rel}",
                )
            )
            continue

        entries: list[tuple[int, str, str]] = []
        if manifest_path.suffix.lower() == ".json":
            try:
                data = parse_strict_json(raw_text)
            except (json.JSONDecodeError, StrictJsonError) as exc:
                findings.append(
                    Finding(
                        rule="sealed-manifest",
                        file=manifest_rel,
                        line=1,
                        message=f'Manifesto selado "{manifest_rel}" contém JSON inválido: {exc}.',
                        fingerprint=f"sealed-manifest:{manifest_rel}",
                    )
                )
                continue
            artifacts = data.get("artifacts") if isinstance(data, dict) else None
            if not isinstance(artifacts, list) or not artifacts:
                findings.append(
                    Finding(
                        rule="sealed-manifest",
                        file=manifest_rel,
                        line=1,
                        message=(
                            f'Manifesto selado "{manifest_rel}" deve conter lista não vazia '
                            'em "artifacts".'
                        ),
                        fingerprint=f"sealed-manifest:{manifest_rel}",
                    )
                )
                continue
            for idx, art in enumerate(artifacts, start=1):
                if not isinstance(art, dict):
                    findings.append(
                        Finding(
                            rule="sealed-manifest",
                            file=manifest_rel,
                            line=1,
                            message=f'Entrada inválida em "{manifest_rel}" (artifacts[{idx - 1}]).',
                            fingerprint=f"sealed-manifest:{manifest_rel}:artifact-{idx}",
                        )
                    )
                    continue
                rel_target = str(art.get("path", "")).strip()
                digest = str(art.get("sha256", "")).strip().lower()
                if not rel_target or not SHA256_HEX_RE.fullmatch(digest):
                    findings.append(
                        Finding(
                            rule="sealed-manifest",
                            file=manifest_rel,
                            line=1,
                            message=(
                                f'Entrada inválida em "{manifest_rel}" para "{rel_target}": '
                                "esperado hash SHA-256 de 64 caracteres hexadecimais."
                            ),
                            fingerprint=f"sealed-manifest:{manifest_rel}:artifact-{idx}",
                        )
                    )
                    continue
                entries.append((1, digest, rel_target))
        else:
            for lineno, line in enumerate(raw_text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split(None, 1)
                if len(parts) != 2 or not SHA256_HEX_RE.fullmatch(parts[0]):
                    findings.append(
                        Finding(
                            rule="sealed-manifest",
                            file=manifest_rel,
                            line=lineno,
                            message=(
                                f'Linha malformada no manifesto selado "{manifest_rel}:{lineno}".'
                            ),
                            fingerprint=f"sealed-manifest:{manifest_rel}:{lineno}",
                        )
                    )
                    continue
                digest = parts[0].lower()
                rel_target = parts[1].strip()
                if rel_target.startswith("*"):
                    rel_target = rel_target[1:].strip()
                entries.append((lineno, digest, rel_target))

        for lineno, digest, rel_target in entries:
            target_path = (manifest_path.parent / rel_target).resolve()
            try:
                target_rel = target_path.relative_to(repo_root_resolved).as_posix()
            except ValueError:
                findings.append(
                    Finding(
                        rule="sealed-manifest",
                        file=manifest_rel,
                        line=lineno,
                        message=(
                            f'Caminho selado "{rel_target}" em "{manifest_rel}" '
                            "escapa a raiz do repositório."
                        ),
                        fingerprint=f"sealed-manifest:{manifest_rel}:{rel_target}",
                    )
                )
                continue
            sealed_hashes[target_rel] = (digest, manifest_rel)

    return sealed_hashes, findings


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_docs_language(
    files: list[Path],
    repo_root: Path,
    glossary: dict[str, Any],
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    cache = scan_cache or _ScanCache(repo_root)
    preserved: list[str] = glossary.get("preservedTechnicalTerms") or []
    preserved_tuple = tuple(preserved)
    preserved_pattern = _compile_preserved_terms_regex(preserved_tuple)
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )
    docs_ignore_globs = config.docs_language_ignore_globs if config is not None else ("docs/en/**",)
    auto_sealed_files = cache.auto_sealed_files(files)
    i18n_mirror_files = _discover_i18n_mirrors(repo_root)
    governed_doc_globs = config.governed_doc_globs if config is not None else ()
    sealed_manifest_paths = config.sealed_manifest_paths if config is not None else ()
    sealed_hashes, findings = cache.sealed_manifests(sealed_manifest_paths)

    doc_files: list[tuple[Path, str]] = []
    for fpath in files:
        if fpath.suffix.lower() != ".md" or fpath.name in DEFAULT_EXCLUDED_DOC_NAMES:
            continue
        rel = cache.rel_posix(fpath)
        if (
            rel in glossary_files
            or rel in i18n_mirror_files
            or _matches_any_glob(rel, docs_ignore_globs)
            or not _is_governed_doc(rel, fpath.name, governed_doc_globs)
        ):
            continue
        doc_files.append((fpath, rel))

    pt_docs = 0
    sealed_docs = 0
    evaluated_docs = 0

    for fpath, rel in doc_files:
        text = cache.read_text(fpath)
        if text is None:
            continue
        cleaned = cache.masked_markdown(
            fpath,
            text,
            preserved_tuple,
            compiled_pattern=preserved_pattern,
        )
        if _is_portuguese_doc(text, preserved_tuple, pre_cleaned=cleaned):
            evaluated_docs += 1
            pt_docs += 1
            continue

        if rel in sealed_hashes:
            expected_sha256, manifest_rel = sealed_hashes[rel]
            actual_sha256 = _sha256_file(fpath)
            if actual_sha256 == expected_sha256:
                sealed_docs += 1
                continue
            evaluated_docs += 1
            findings.append(
                Finding(
                    rule="sealed-manifest",
                    file=rel,
                    line=1,
                    message=(
                        f'Selo SHA-256 inválido para "{rel}" (manifesto "{manifest_rel}"); '
                        f"esperado {expected_sha256}, encontrado {actual_sha256}."
                    ),
                    fingerprint=f"sealed-manifest:{rel}",
                )
            )
            continue

        if rel in auto_sealed_files:
            sealed_docs += 1
            continue

        evaluated_docs += 1
        findings.append(
            Finding(
                rule="docs-language",
                file=rel,
                line=1,
                message=(
                    f'Documento "{rel}" parece redigido majoritariamente fora de pt-BR; '
                    "padronize ou registre na linha de base (.github/ptbr-baseline.json)."
                ),
                fingerprint=f"docs-language:{rel}",
            )
        )

    total = evaluated_docs
    pct = round((pt_docs / total) * 100.0, 2) if total > 0 else 100.0
    metrics = {
        "totalDocs": total,
        "portugueseDocs": pt_docs,
        "sealedDocs": sealed_docs,
        "portuguesePct": pct,
    }
    return findings, metrics


def _is_locale_format_test_path(rel: str, name: str) -> bool:
    if _is_test_file(name):
        return True
    parts = rel.lower().split("/")[:-1]
    return any(part in LOCALE_FORMAT_TEST_DIRS for part in parts)


def check_locale_format(
    files: list[Path],
    repo_root: Path,
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Audita chamadas toLocale*String() sem locale explícito ou com 'en-US' fixo.

    Contrato de Finding emitido:
      - rule: "locale-format"
      - file: caminho relativo POSIX a partir de repo_root
      - line: número da linha (1-indexed) da chamada detectada
      - message: mensagem explicativa em pt-BR com o método e a correção sugerida
      - fingerprint: "locale-format:<file>:<method>:<reason>"
        onde <reason> é "en-US" ou "missing-locale"
    """
    _ = config
    cache = scan_cache or _ScanCache(repo_root)
    findings: list[Finding] = []
    scanned = 0
    files_with_violations: set[str] = set()

    for fpath in files:
        if fpath.suffix.lower() not in LOCALE_FORMAT_EXTENSIONS:
            continue
        if fpath.name.lower().endswith(MINIFIED_JS_SUFFIXES):
            continue
        rel = cache.rel_posix(fpath)
        if any(part in DEFAULT_IGNORED_DIRS for part in rel.split("/")[:-1]):
            continue
        if _is_locale_format_test_path(rel, fpath.name):
            continue

        raw = cache.read_text(fpath)
        if raw is None:
            continue

        scanned += 1
        for line_no, line in enumerate(raw.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            for match in LOCALE_FORMAT_CALL_RE.finditer(line):
                method = match.group(1)
                has_en_us = match.group(2) is not None
                reason = "en-US" if has_en_us else "missing-locale"
                if has_en_us:
                    message = (
                        f"Chamada \"{method}('en-US')\" detectada; "
                        "substitua por 'pt-BR' ou por um formatador sensível ao locale."
                    )
                else:
                    message = (
                        f'Chamada "{method}()" sem locale explícito detectada; '
                        "passe 'pt-BR' ou use um formatador sensível ao locale."
                    )
                files_with_violations.add(rel)
                findings.append(
                    Finding(
                        rule="locale-format",
                        file=rel,
                        line=line_no,
                        message=message,
                        fingerprint=f"locale-format:{rel}:{method}:{reason}",
                    )
                )

    metrics: dict[str, Any] = {
        "scannedFiles": scanned,
        "filesWithViolations": len(files_with_violations),
        "totalViolations": len(findings),
    }
    return findings, metrics


JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
JS_LINE_COMMENT_RE = re.compile(r"(?m)//[^\n]*$")
EPISTEMIC_REPORT_EXTENSIONS: frozenset[str] = frozenset({".md", ".json", ".html", ".htm", ".txt"})
EPISTEMIC_REPORT_PATH_TOKEN_RE = re.compile(
    r"(?:^|[/_.-])"
    r"(?:ood|report|reports|relatorio|relatorios|relatório|relatórios"
    r"|eval|evals|evaluation|evaluations|avaliacao|avaliação|benchmark|benchmarks)"
    r"(?:[/_.-]|$)",
    re.IGNORECASE,
)
EPISTEMIC_TAU_TAXONOMY_RULE = "epistemic-tau-taxonomy"
EPISTEMIC_TAU_SOURCE_EXTENSIONS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".mjs"})
EPISTEMIC_TAU_EN_FILENAMES: frozenset[str] = frozenset(
    {
        "en.ts",
        "en.tsx",
        "en.js",
        "en.mjs",
        "en-us.ts",
        "en_us.ts",
        "en-us.tsx",
        "en_us.tsx",
        "en-us.js",
        "en_us.js",
        "en-us.mjs",
        "en_us.mjs",
    }
)
EPISTEMIC_TAU_JSON_KEYS: frozenset[str] = frozenset(
    {"tau", "taulabel", "tau_label", "canonicaltau", "canonical_tau", "canonical_tau_label"}
)
TAU_ARRAY_DECL_RE = re.compile(
    r"\b(?:export\s+)?const\s+"
    r"(?P<name>(?:[A-Z0-9_]*_)?TAU(?:_(?:STATES|LABELS)(?:_[A-Z0-9_]+)?)?)"
    r"(?:\s*:\s*[^=]+?)?\s*=\s*"
    r"(?:Object\.freeze\s*\(\s*)?\[(?P<body>[^\]]*)\]",
    re.DOTALL,
)
TAU_OBJECT_CONST_DECL_RE = re.compile(
    r"\b(?:export\s+)?const\s+"
    r"(?P<name>(?:[A-Z0-9_]*_)?(?:TAU_LABELS(?:_[A-Z0-9_]+)?|CANONICAL_TAU))"
    r"(?:\s*:\s*[^=]+?)?\s*=\s*"
    r"(?:Object\.freeze\s*\(\s*)?\{(?P<body>[^{}]*)\}",
    re.DOTALL,
)
TAU_OBJECT_PROP_DECL_RE = re.compile(
    r"\b(?P<name>acalTau|tauLabels|tau)\s*:\s*(?:Object\.freeze\s*\(\s*)?\{(?P<body>[^{}]*)\}",
    re.DOTALL,
)
JS_STRING_LITERAL_RE = re.compile(
    r"""(?P<quote>['"])(?P<value>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)"""
)
JS_OBJECT_STRING_PAIR_RE = re.compile(
    r"""(?:['"](?P<qkey>[^'"]+)['"]|(?P<ikey>[A-Za-zÀ-ÖØ-öø-ÿ_$][\wÀ-ÖØ-öø-ÿ$-]*))"""
    r"""\s*:\s*(?P<quote>['"])(?P<value>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)"""
)


def _strip_js_comments_preserving_lines(text: str) -> str:
    cleaned = JS_BLOCK_COMMENT_RE.sub(_preserve_newlines, text)
    cleaned = JS_LINE_COMMENT_RE.sub("", cleaned)
    return cleaned


@lru_cache(maxsize=256)
def _compile_epistemic_term_regex(term: str) -> re.Pattern[str]:
    prefix = r"(?<!\w)" if term and term[0].isalnum() else ""
    suffix = r"(?!\w)" if term and term[-1].isalnum() else ""
    return re.compile(f"{prefix}{re.escape(term)}{suffix}", re.IGNORECASE)


@lru_cache(maxsize=64)
def _compile_epistemic_terms_regex(terms: tuple[str, ...]) -> re.Pattern[str] | None:
    if not terms:
        return None
    ordered = sorted(terms, key=len, reverse=True)
    with_prefix: list[str] = []
    without_prefix: list[str] = []
    for term in ordered:
        escaped = re.escape(term)
        suffix = r"(?!\w)" if term and term[-1].isalnum() else ""
        if term and term[0].isalnum():
            with_prefix.append(f"{escaped}{suffix}")
        else:
            without_prefix.append(f"{escaped}{suffix}")
    branches: list[str] = []
    if with_prefix:
        branches.append(r"(?<!\w)(?:" + "|".join(with_prefix) + r")")
    branches.extend(without_prefix)
    return re.compile("|".join(branches), re.IGNORECASE)


def _is_epistemic_tau_source_target(fpath: Path, rel: str) -> bool:
    """Identifica módulos JS/TS de produção elegíveis para auditoria de taxonomia τ."""
    suffix = fpath.suffix.lower()
    if suffix not in EPISTEMIC_TAU_SOURCE_EXTENSIONS:
        return False
    name_lower = fpath.name.lower()
    if any(name_lower.endswith(s) for s in MINIFIED_JS_SUFFIXES):
        return False
    if rel.startswith("docs/en/"):
        return False
    if name_lower in EPISTEMIC_TAU_EN_FILENAMES or name_lower.endswith(
        (".en.ts", ".en.tsx", ".en.js", ".en.mjs")
    ):
        return False
    if PT_PT_LOCALE_FILE_RE.match(fpath.name):
        return False
    parts = [part.lower() for part in rel.split("/")[:-1]]
    if any(part in LOCALE_FORMAT_TEST_DIRS for part in parts):
        return False
    return True


def build_epistemic_tau_taxonomy_finding(
    rel: str,
    line: int,
    symbol: str,
    label: str,
    canonical_labels: list[str] | tuple[str, ...],
) -> Finding:
    """Constrói o finding canônico da regra `epistemic-tau-taxonomy`."""
    expected = ", ".join(canonical_labels)
    return Finding(
        rule=EPISTEMIC_TAU_TAXONOMY_RULE,
        file=rel,
        line=line,
        message=(
            f'Rótulo τ não canônico "{label}" em "{symbol}" '
            "(regra ACAL epistemicClarity.canonicalTauLabels); "
            f"use exclusivamente um dos rótulos canônicos: {expected}."
        ),
        fingerprint=f"{EPISTEMIC_TAU_TAXONOMY_RULE}:{rel}:{symbol}:{label.casefold()}",
    )


def check_epistemic_tau_taxonomy_in_text(
    rel: str,
    raw: str,
    suffix: str,
    canonical_labels: list[str],
    canonical_set: set[str],
) -> tuple[list[Finding], bool]:
    """Audita rótulos τ declarados em JSON ou JS/TS contra `canonicalTauLabels`."""
    findings: list[Finding] = []
    if not canonical_labels:
        return findings, False

    if suffix == ".json":
        try:
            parsed = parse_strict_json(raw)
        except (json.JSONDecodeError, StrictJsonError):
            return findings, False
        json_entries = _iter_json_string_entries(parsed) if isinstance(parsed, (dict, list)) else []
        found_decl = False
        for key, raw_key, value in sorted(json_entries, key=lambda item: item[0]):
            if raw_key.strip().lower() not in EPISTEMIC_TAU_JSON_KEYS:
                continue
            label = value.strip()
            if not label:
                continue
            found_decl = True
            if label not in canonical_set:
                line_no = _find_json_key_line(raw, raw_key) if raw_key else 1
                findings.append(
                    build_epistemic_tau_taxonomy_finding(
                        rel=rel,
                        line=line_no,
                        symbol=key,
                        label=label,
                        canonical_labels=canonical_labels,
                    )
                )
        return findings, found_decl

    if suffix not in EPISTEMIC_TAU_SOURCE_EXTENSIONS:
        return findings, False

    sanitized = _strip_js_comments_preserving_lines(raw)
    found_decl = False

    for match in TAU_ARRAY_DECL_RE.finditer(sanitized):
        found_decl = True
        symbol = match.group("name")
        body = match.group("body")
        body_offset = match.start("body")
        for item_match in JS_STRING_LITERAL_RE.finditer(body):
            label = item_match.group("value").strip()
            if not label or label in canonical_set:
                continue
            line_no = sanitized[: body_offset + item_match.start("value")].count("\n") + 1
            findings.append(
                build_epistemic_tau_taxonomy_finding(
                    rel=rel,
                    line=line_no,
                    symbol=symbol,
                    label=label,
                    canonical_labels=canonical_labels,
                )
            )

    for pattern in (TAU_OBJECT_CONST_DECL_RE, TAU_OBJECT_PROP_DECL_RE):
        for match in pattern.finditer(sanitized):
            symbol = match.group("name")
            body = match.group("body")
            body_offset = match.start("body")
            for pair_match in JS_OBJECT_STRING_PAIR_RE.finditer(body):
                found_decl = True
                label = pair_match.group("value").strip()
                if not label or label in canonical_set:
                    continue
                line_no = sanitized[: body_offset + pair_match.start("value")].count("\n") + 1
                findings.append(
                    build_epistemic_tau_taxonomy_finding(
                        rel=rel,
                        line=line_no,
                        symbol=symbol,
                        label=label,
                        canonical_labels=canonical_labels,
                    )
                )

    return findings, found_decl


def _is_epistemic_report_target(fpath: Path, rel: str) -> bool:
    """Contrato de escopo para relatórios de recuperação OOD e avaliação sob epistemic-clarity.

    Inclui artefatos de relatório (.md, .json, .html, .htm, .txt) cujo caminho relativo
    identifique recuperação OOD, avaliação ou benchmark, excluindo documentação em inglês
    (`docs/en/`) e documentos institucionais padrão (`DEFAULT_EXCLUDED_DOC_NAMES`).
    """
    if fpath.suffix.lower() not in EPISTEMIC_REPORT_EXTENSIONS:
        return False
    if fpath.name in DEFAULT_EXCLUDED_DOC_NAMES or rel.startswith("docs/en/"):
        return False
    return EPISTEMIC_REPORT_PATH_TOKEN_RE.search(rel) is not None


def _is_epistemic_clarity_target(fpath: Path, rel: str) -> bool:
    if _is_epistemic_report_target(fpath, rel):
        return True
    suffix = fpath.suffix.lower()
    name_lower = fpath.name.lower()
    if (
        suffix in {".ts", ".tsx", ".js", ".mjs"}
        and "epistemic" in name_lower
        and "tau" in name_lower
    ):
        return True
    if not _is_i18n_file(rel):
        return False
    if suffix == ".json":
        if name_lower in EN_CATALOG_NAMES or name_lower.endswith((".en.json", ".en-us.json")):
            return False
        if PT_PT_LOCALE_FILE_RE.match(fpath.name):
            return False
        return True
    if suffix in {".ts", ".tsx", ".js", ".mjs"}:
        return "pt-br" in name_lower or "pt_br" in name_lower
    if suffix in {".html", ".htm"}:
        return _is_template_fragment(rel)
    return False


INLINE_TAU_LABEL_RE = re.compile(
    r"τ\s*:\s*([A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*(?:\s+[A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*)*)"
)


def _iter_json_string_entries(
    obj: Any,
    prefix: str = "",
    parent_key: str = "",
) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            raw_key = str(k)
            full_key = f"{prefix}.{raw_key}" if prefix else raw_key
            if isinstance(v, (dict, list)):
                entries.extend(_iter_json_string_entries(v, full_key, raw_key))
            elif isinstance(v, str):
                entries.append((full_key, raw_key, v))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            full_key = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            if isinstance(item, (dict, list)):
                entries.extend(_iter_json_string_entries(item, full_key, parent_key))
            elif isinstance(item, str):
                entries.append((full_key, parent_key, item))
    return entries


def check_epistemic_clarity(
    files: list[Path],
    repo_root: Path,
    glossary: dict[str, Any],
    config: GuardConfig | None = None,
    scan_cache: _ScanCache | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Bloqueia linguagem antropomórfica enganosa e rótulos τ fora de canonicalTauLabels."""
    cache = scan_cache or _ScanCache(repo_root)
    epistemic_cfg = glossary.get("epistemicClarity") or {}
    forbidden_terms: list[str] = list(epistemic_cfg.get("forbiddenAnthropomorphicUiTerms") or [])
    canonical_tau_labels: list[str] = [
        str(label).strip()
        for label in (epistemic_cfg.get("canonicalTauLabels") or [])
        if str(label).strip()
    ]
    canonical_tau_set: set[str] = set(canonical_tau_labels)
    canonical_tau_display = ", ".join(canonical_tau_labels)
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )
    lexicon_ignore_globs = config.lexicon_ignore_globs if config is not None else ()
    parallel_pt_pt_catalogs = set(config.parallel_pt_pt_catalogs) if config is not None else set()

    sorted_forbidden_terms = sorted(forbidden_terms, key=str.casefold)
    compiled_terms: list[tuple[str, re.Pattern[str]]] = [
        (term, _compile_epistemic_term_regex(term)) for term in sorted_forbidden_terms
    ]
    combined_epistemic_re = _compile_epistemic_terms_regex(tuple(sorted_forbidden_terms))
    epistemic_terms_by_casefold: dict[str, str] = {
        term.casefold(): term for term in sorted_forbidden_terms
    }

    findings: list[Finding] = []
    scanned = 0
    tau_taxonomy_violations = 0
    files_with_violations: set[str] = set()

    if not compiled_terms and not canonical_tau_labels:
        return findings, {
            "scannedFiles": 0,
            "filesWithViolations": 0,
            "totalViolations": 0,
            "tauTaxonomyViolations": 0,
        }

    for fpath in files:
        rel = cache.rel_posix(fpath)
        if rel in glossary_files:
            continue
        if _matches_any_glob(rel, lexicon_ignore_globs):
            continue
        if _is_test_file(fpath.name):
            continue
        if _is_valid_parallel_pt_pt_catalog(fpath, rel, repo_root, parallel_pt_pt_catalogs):
            continue
        is_clarity_target = _is_epistemic_clarity_target(fpath, rel)
        is_tau_source_target = bool(canonical_tau_labels) and _is_epistemic_tau_source_target(
            fpath, rel
        )
        if not is_clarity_target and not is_tau_source_target:
            continue

        raw = cache.read_text(fpath)
        if raw is None:
            continue

        suffix = fpath.suffix.lower()
        has_tau_decl = False
        if canonical_tau_labels and (is_tau_source_target or suffix == ".json"):
            tau_findings, has_tau_decl = check_epistemic_tau_taxonomy_in_text(
                rel=rel,
                raw=raw,
                suffix=suffix,
                canonical_labels=canonical_tau_labels,
                canonical_set=canonical_tau_set,
            )
            if tau_findings:
                files_with_violations.add(rel)
                findings.extend(tau_findings)
                tau_taxonomy_violations += len(tau_findings)

        if is_clarity_target or has_tau_decl:
            scanned += 1

        if not is_clarity_target or (not compiled_terms and not canonical_tau_set):
            continue

        if suffix == ".json":
            try:
                parsed = parse_strict_json(raw)
            except (json.JSONDecodeError, StrictJsonError):
                continue
            json_entries = (
                _iter_json_string_entries(parsed) if isinstance(parsed, (dict, list)) else []
            )
            for key, raw_key, value in sorted(json_entries, key=lambda item: item[0]):
                for term, regex in compiled_terms:
                    match = regex.search(value)
                    if match:
                        line_no = _find_json_key_line(raw, raw_key) if raw_key else 1
                        files_with_violations.add(rel)
                        findings.append(
                            Finding(
                                rule="epistemic-clarity",
                                file=rel,
                                line=line_no,
                                message=(
                                    f'Chave "{key}" contém termo antropomórfico enganoso proibido '
                                    f'"{match.group(0)}" (regra ACAL epistemicClarity); '
                                    "use terminologia operacional/funcional com rótulo τ explícito."
                                ),
                                fingerprint=f"epistemic-clarity:{rel}:{key}:{term.casefold()}",
                            )
                        )
                if canonical_tau_set:
                    for tau_match in INLINE_TAU_LABEL_RE.finditer(value):
                        candidate = tau_match.group(1).strip()
                        if candidate not in canonical_tau_set:
                            line_no = _find_json_key_line(raw, raw_key) if raw_key else 1
                            files_with_violations.add(rel)
                            findings.append(
                                Finding(
                                    rule="epistemic-clarity",
                                    file=rel,
                                    line=line_no,
                                    message=(
                                        f'Chave "{key}" contém rótulo τ não canônico '
                                        f'"{candidate}" (regra ACAL epistemicClarity); '
                                        f"use apenas canonicalTauLabels ({canonical_tau_display})."
                                    ),
                                    fingerprint=(
                                        f"epistemic-clarity:{rel}:non-canonical-tau:"
                                        f"{key}:{candidate.casefold()}"
                                    ),
                                )
                            )
            continue

        if suffix in {".html", ".htm"}:
            sanitized = _strip_html_preserving_lines(raw)
        elif suffix == ".md":
            sanitized = cache.stripped_markdown(fpath, raw)
        elif suffix == ".txt":
            sanitized = URL_RE.sub(" ", raw)
        else:
            sanitized = _strip_js_comments_preserving_lines(raw)
        if combined_epistemic_re is not None:
            first_epistemic_match: dict[str, re.Match[str]] = {}
            total_epistemic = len(epistemic_terms_by_casefold)
            for match in combined_epistemic_re.finditer(sanitized):
                term_key = match.group(0).casefold()
                if term_key in first_epistemic_match or term_key not in epistemic_terms_by_casefold:
                    continue
                first_epistemic_match[term_key] = match
                if len(first_epistemic_match) == total_epistemic:
                    break
            if first_epistemic_match:
                files_with_violations.add(rel)
                for term in sorted_forbidden_terms:
                    term_key = term.casefold()
                    match = first_epistemic_match.get(term_key)
                    if match is None:
                        continue
                    line_no = sanitized[: match.start()].count("\n") + 1
                    findings.append(
                        Finding(
                            rule="epistemic-clarity",
                            file=rel,
                            line=line_no,
                            message=(
                                f'Termo antropomórfico enganoso proibido "{match.group(0)}" '
                                "(regra ACAL epistemicClarity); "
                                "use terminologia operacional/funcional com rótulo τ explícito."
                            ),
                            fingerprint=f"epistemic-clarity:{rel}:{term_key}",
                        )
                    )

        if canonical_tau_set:
            seen_non_canonical: set[tuple[str, int]] = set()
            for tau_match in INLINE_TAU_LABEL_RE.finditer(sanitized):
                candidate = tau_match.group(1).strip()
                if candidate not in canonical_tau_set:
                    line_no = sanitized[: tau_match.start()].count("\n") + 1
                    dedup_key = (candidate.casefold(), line_no)
                    if dedup_key in seen_non_canonical:
                        continue
                    seen_non_canonical.add(dedup_key)
                    files_with_violations.add(rel)
                    findings.append(
                        Finding(
                            rule="epistemic-clarity",
                            file=rel,
                            line=line_no,
                            message=(
                                f'Rótulo τ não canônico "{candidate}" '
                                "(regra ACAL epistemicClarity); "
                                f"use apenas canonicalTauLabels ({canonical_tau_display})."
                            ),
                            fingerprint=(
                                f"epistemic-clarity:{rel}:non-canonical-tau:{candidate.casefold()}"
                            ),
                        )
                    )

    metrics: dict[str, Any] = {
        "scannedFiles": scanned,
        "filesWithViolations": len(files_with_violations),
        "totalViolations": len(findings),
        "tauTaxonomyViolations": tau_taxonomy_violations,
    }
    return findings, metrics


def load_baseline(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    data = parse_strict_json(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Linha de base inválida em {path}: esperado objeto JSON.")
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError(f"Campo 'entries' inválido em {path}.")
    return {str(e) for e in entries}


def write_baseline(path: Path, fingerprints: set[str], glossary_version: str) -> None:
    payload = {
        "schemaVersion": "1.0.0",
        "glossaryVersion": glossary_version,
        "entries": sorted(fingerprints),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        dumps_strict_json(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validador centralizado de conformidade pt-BR e cobertura i18n."
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--glossary", type=Path, required=True)
    parser.add_argument("--schema", type=Path, default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--config-schema", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--report-out", type=Path, default=None)
    parser.add_argument("--check-html-lang", type=_parse_bool, default=True)
    parser.add_argument("--check-pt-pt-lexicon", type=_parse_bool, default=True)
    parser.add_argument("--check-i18n-catalogs", type=_parse_bool, default=True)
    parser.add_argument("--check-docs-language", type=_parse_bool, default=True)
    parser.add_argument("--check-locale-format", type=_parse_bool, default=True)
    parser.add_argument("--check-epistemic-clarity", type=_parse_bool, default=True)
    parser.add_argument("--fail-on-regression", type=_parse_bool, default=True)
    parser.add_argument("--fail-on-stale-baseline", type=_parse_bool, default=False)
    parser.add_argument("--exclude-paths", type=str, default="")
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--repository-name", type=str, default="")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    try:
        glossary = parse_strict_json(args.glossary.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, StrictJsonError) as exc:
        print(f"::error file={args.glossary}::Falha ao ler glossário '{args.glossary}': {exc}")
        return 1
    schema_path = args.schema
    if schema_path is None:
        candidate = args.glossary.parent / "ptbr-glossary.schema.json"
        if candidate.exists():
            schema_path = candidate
    try:
        schema = (
            parse_strict_json(schema_path.read_text(encoding="utf-8"))
            if schema_path and schema_path.exists()
            else None
        )
    except (OSError, json.JSONDecodeError, StrictJsonError) as exc:
        print(
            f"::error file={schema_path}::Falha ao ler schema do glossário '{schema_path}': {exc}"
        )
        return 1

    schema_errors = validate_glossary(glossary, schema)
    if schema_errors:
        for err in schema_errors:
            print(f"::error file={args.glossary}::{err}")
        return 1

    config_schema_path = args.config_schema
    if config_schema_path is None:
        candidate_cfg_schema = args.glossary.parent / "ptbr-guard-config.schema.json"
        if candidate_cfg_schema.exists():
            config_schema_path = candidate_cfg_schema
    try:
        config_schema = (
            parse_strict_json(config_schema_path.read_text(encoding="utf-8"))
            if config_schema_path and config_schema_path.exists()
            else None
        )
    except (OSError, json.JSONDecodeError, StrictJsonError) as exc:
        print(
            f"::error file={config_schema_path}::"
            f"Falha ao ler schema de configuração '{config_schema_path}': {exc}"
        )
        return 1

    guard_config, config_errors = load_guard_config(args.config, config_schema)
    if config_errors:
        for err in config_errors:
            print(f"::error file={args.config}::{err}")
        return 1

    extra_excludes = [p.strip() for p in args.exclude_paths.split(",") if p.strip()]
    rel_cache: dict[Path, str] = {}
    files = _walk_files(repo_root, extra_excludes, rel_cache=rel_cache)
    scan_cache = _ScanCache(repo_root, rel_paths=rel_cache)

    all_findings: list[Finding] = []
    metrics: dict[str, Any] = {}

    if args.check_html_lang:
        f_html, m_html = check_html_lang(files, repo_root, guard_config, scan_cache=scan_cache)
        all_findings.extend(f_html)
        metrics["html"] = m_html

    if args.check_pt_pt_lexicon:
        f_lex, m_lex = check_pt_pt_lexicon(
            files, repo_root, glossary, guard_config, scan_cache=scan_cache
        )
        all_findings.extend(f_lex)
        metrics["lexicon"] = m_lex

    if args.check_i18n_catalogs:
        f_i18n, m_i18n = check_i18n_catalogs(files, repo_root, guard_config, scan_cache=scan_cache)
        all_findings.extend(f_i18n)
        metrics["i18n"] = m_i18n

    if args.check_docs_language:
        f_docs, m_docs = check_docs_language(
            files, repo_root, glossary, guard_config, scan_cache=scan_cache
        )
        all_findings.extend(f_docs)
        metrics["docs"] = m_docs

    if args.check_locale_format:
        f_locale, m_locale = check_locale_format(
            files, repo_root, guard_config, scan_cache=scan_cache
        )
        all_findings.extend(f_locale)
        metrics["localeFormat"] = m_locale

    if args.check_epistemic_clarity:
        f_epistemic, m_epistemic = check_epistemic_clarity(
            files, repo_root, glossary, guard_config, scan_cache=scan_cache
        )
        all_findings.extend(f_epistemic)
        metrics["epistemicClarity"] = m_epistemic

    all_findings.sort(key=lambda f: (f.file, f.line, f.rule, f.fingerprint))
    deduped_findings: list[Finding] = []
    seen_fingerprints: set[str] = set()
    for finding in all_findings:
        if finding.fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(finding.fingerprint)
        deduped_findings.append(finding)
    all_findings = deduped_findings
    current_fingerprints = seen_fingerprints

    if args.update_baseline:
        if args.baseline is None:
            print("::error::--update-baseline exige --baseline.", file=sys.stderr)
            return 1
        write_baseline(args.baseline, current_fingerprints, glossary["version"])
        print(
            f"ok: baseline atualizado em {args.baseline} com {len(current_fingerprints)} entradas."
        )
        return 0

    try:
        baseline_entries = load_baseline(args.baseline)
    except (OSError, json.JSONDecodeError, StrictJsonError, ValueError) as exc:
        print(f"::error file={args.baseline}::Falha ao ler linha de base '{args.baseline}': {exc}")
        return 1
    regressions = [f for f in all_findings if f.fingerprint not in baseline_entries]
    baselined_count = len(all_findings) - len(regressions)
    resolved_entries = sorted(baseline_entries - current_fingerprints)

    for reg in regressions:
        print(f"::error file={reg.file},line={reg.line}::[{reg.rule}] {reg.message}")

    if resolved_entries:
        level = "error" if args.fail_on_stale_baseline else "notice"
        print(
            f"::{level}::{len(resolved_entries)} entrada(s) da linha de base foram resolvidas! "
            "Atualize .github/ptbr-baseline.json com --update-baseline."
        )

    stale_failed = bool(resolved_entries) and args.fail_on_stale_baseline
    passed = len(regressions) == 0 and not stale_failed
    report = {
        "schemaVersion": "1.0.0",
        "glossaryVersion": glossary["version"],
        "repository": args.repository_name or repo_root.name,
        "generatedAt": datetime.now(UTC).isoformat(),
        "summary": {
            "totalFindings": len(all_findings),
            "baselinedFindings": baselined_count,
            "newRegressions": len(regressions),
            "resolvedBaselineEntries": len(resolved_entries),
            "passed": passed,
        },
        "metrics": metrics,
        "regressions": [asdict(r) for r in regressions],
        "resolvedBaselineEntries": resolved_entries,
    }

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(
            dumps_strict_json(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    print(
        f"pt-BR guard summary ({report['repository']}): "
        f"total={len(all_findings)} baselined={baselined_count} "
        f"regressions={len(regressions)} resolved={len(resolved_entries)}"
    )
    if "html" in metrics:
        print(
            f"  HTML pt-BR: {metrics['html']['compliantFiles']}/{metrics['html']['totalFiles']} "
            f"({metrics['html']['compliancePct']}%)"
        )
    if "docs" in metrics:
        print(
            f"  Docs pt-BR: {metrics['docs']['portugueseDocs']}/{metrics['docs']['totalDocs']} "
            f"({metrics['docs']['portuguesePct']}%)"
        )
    if "i18n" in metrics:
        print(
            f"  i18n coverage: {metrics['i18n']['translatedKeys']}/{metrics['i18n']['sourceKeys']} "
            f"({metrics['i18n']['coveragePct']}%), non-pt-BR locale files={metrics['i18n']['nonPtBrLocaleFiles']}"
        )
    if "localeFormat" in metrics:
        print(
            f"  Locale format pt-BR: scanned={metrics['localeFormat']['scannedFiles']} "
            f"violations={metrics['localeFormat']['totalViolations']}"
        )
    if "epistemicClarity" in metrics:
        print(
            f"  Epistemic clarity ACAL: scanned={metrics['epistemicClarity']['scannedFiles']} "
            f"violations={metrics['epistemicClarity']['totalViolations']}"
        )

    if (len(regressions) > 0 and args.fail_on_regression) or stale_failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
