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
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from generate_ptbr_glossary_doc import validate_glossary  # noqa: E402

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".github",
    ".next",
    ".ptbr-guard-tools",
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
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SOURCE_EXT_RE = re.compile(r"^\.[A-Za-z0-9]+$")
WILDCARD_CHARS = set("*?[")

PT_PT_LOCALE_FILE_RE = re.compile(r"^pt[-_]pt\.(ts|tsx|js|mjs|cjs|json)$", re.IGNORECASE)
PT_PT_FILENAME_RE = re.compile(r"(?:^|[/_.-])pt[-_]pt(?:[/_.-]|$)", re.IGNORECASE)
MINIFIED_JS_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs")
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
SHA256_MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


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

    for path_field in ("glossaryFiles", "sealedManifestPaths"):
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
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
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
    return path.relative_to(repo_root).as_posix()


def _is_ignored(path: Path, repo_root: Path, extra_excludes: list[str]) -> bool:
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


def _walk_files(repo_root: Path, extra_excludes: list[str]) -> list[Path]:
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
            if not _is_ignored(fpath, repo_root, extra_excludes):
                result.append(fpath)
    return result


def _read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _mask_preserved_terms(text: str, preserved_terms: list[str]) -> str:
    if not preserved_terms:
        return text
    ordered = sorted(preserved_terms, key=len, reverse=True)
    pattern = re.compile(
        "|".join(rf"(?<!\w){re.escape(term)}(?!\w)" for term in ordered),
        re.IGNORECASE,
    )
    return pattern.sub(" ", text)


def _is_template_fragment(rel: str) -> bool:
    return rel.startswith("i18n/templates/") and rel.lower().endswith(".tpl.html")


def check_html_lang(
    files: list[Path],
    repo_root: Path,
    config: GuardConfig | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    html_files = [f for f in files if f.suffix.lower() == ".html"]
    findings: list[Finding] = []
    compliant = 0

    for fpath in html_files:
        text = _read_text_safe(fpath)
        if text is None:
            continue
        rel = _rel_posix(fpath, repo_root)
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


def _discover_sealed_files(files: list[Path], repo_root: Path) -> set[str]:
    """Descobre arquivos selados por MANIFEST.sha256 ou T0.json com verificação SHA-256."""
    sealed: set[str] = set()
    resolved_root = repo_root.resolve()

    for fpath in files:
        if fpath.name == "MANIFEST.sha256":
            text = _read_text_safe(fpath)
            if text is None:
                continue
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                match = SHA256_MANIFEST_LINE_RE.match(line)
                if not match:
                    continue
                digest, rel_entry = match.group(1), match.group(2).strip()
                target = (fpath.parent / rel_entry).resolve()
                if not target.is_file() or not target.is_relative_to(resolved_root):
                    continue
                if _file_matches_sha256(target, digest):
                    sealed.add(target.relative_to(resolved_root).as_posix())
        elif fpath.name == "T0.json":
            text = _read_text_safe(fpath)
            if text is None:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            artifacts = data.get("artifacts")
            if not isinstance(artifacts, list):
                continue
            for artifact in artifacts:
                if not isinstance(artifact, dict):
                    continue
                rel_entry = artifact.get("path")
                digest = artifact.get("sha256")
                if (
                    not isinstance(rel_entry, str)
                    or not rel_entry.strip()
                    or not isinstance(digest, str)
                    or not SHA256_HEX_RE.match(digest.strip())
                ):
                    continue
                target = (fpath.parent / rel_entry.strip()).resolve()
                if not target.is_file() or not target.is_relative_to(resolved_root):
                    continue
                if _file_matches_sha256(target, digest.strip()):
                    sealed.add(target.relative_to(resolved_root).as_posix())

    return sealed


def _discover_i18n_mirrors(repo_root: Path) -> set[str]:
    """Lê docs/i18n-manifest.json e isenta espelhos cujo par canônico em pt-BR exista."""
    manifest_path = repo_root / "docs" / "i18n-manifest.json"
    if not manifest_path.is_file():
        return set()
    text = _read_text_safe(manifest_path)
    if text is None:
        return set()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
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


def check_pt_pt_lexicon(
    files: list[Path],
    repo_root: Path,
    glossary: dict[str, Any],
    config: GuardConfig | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    forbidden: dict[str, str] = glossary.get("forbiddenPtPtTerms") or {}
    preserved: list[str] = glossary.get("preservedTechnicalTerms") or []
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

    compiled_terms: list[tuple[str, str, re.Pattern[str]]] = [
        (
            term,
            replacement,
            re.compile(rf"(?<!\w){re.escape(term)}(?!\w)", re.IGNORECASE),
        )
        for term, replacement in sorted(forbidden.items(), key=lambda kv: kv[0].casefold())
    ]

    findings: list[Finding] = []
    scanned = 0
    files_with_violations: set[str] = set()

    for fpath in files:
        rel = _rel_posix(fpath, repo_root)
        if rel in glossary_files:
            continue
        if _matches_any_glob(rel, lexicon_ignore_globs):
            continue
        if _is_test_file(fpath.name) and not include_tests:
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

        raw = _read_text_safe(fpath)
        if raw is None:
            continue

        scanned += 1
        if in_html:
            sanitized = _strip_html_preserving_lines(raw)
        elif in_docs:
            sanitized = _strip_markdown_preserving_lines(raw)
        else:
            sanitized = URL_RE.sub(" ", raw)

        sanitized = _mask_preserved_terms(sanitized, preserved)

        for term, replacement, regex in compiled_terms:
            match = regex.search(sanitized)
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
                        fingerprint=f"pt-pt-term:{rel}:{term.casefold()}",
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
) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    non_ptbr_locale_files = 0
    dirs_by_path: dict[Path, list[Path]] = {}
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )

    for fpath in files:
        rel = _rel_posix(fpath, repo_root)
        if not _is_i18n_file(rel) or _is_test_file(fpath.name):
            continue
        if rel in glossary_files:
            continue

        if PT_PT_LOCALE_FILE_RE.match(fpath.name):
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

        en_raw = _read_text_safe(en_file)
        if en_raw is None:
            continue
        try:
            en_data = json.loads(en_raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(en_data, dict):
            continue

        en_keys = _flatten_json_keys(en_data)
        if not en_keys:
            continue

        catalog_groups += 1
        total_source_keys += len(en_keys)
        en_rel = _rel_posix(en_file, repo_root)

        pt_file = next((by_lower[n] for n in PT_BR_CATALOG_NAMES if n in by_lower), None)
        if pt_file is None:
            dir_rel = _rel_posix(dir_path, repo_root)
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

        pt_raw = _read_text_safe(pt_file)
        pt_rel = _rel_posix(pt_file, repo_root)
        try:
            pt_data = json.loads(pt_raw or "{}")
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    rule="i18n-invalid-json",
                    file=pt_rel,
                    line=1,
                    message=f'Catálogo "{pt_rel}" contém JSON inválido.',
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
    diacritic_words = sum(1 for w in words if PT_DIACRITIC_RE.search(w))

    pt_score = pt_hits + (diacritic_words * 0.75)
    en_score = float(en_hits)
    en_density = en_score / len(words)
    return en_score >= min_en_hits and en_score > pt_score * 1.35 and en_density >= 0.06


def _is_portuguese_doc(text: str, preserved_terms: list[str]) -> bool:
    cleaned = _strip_markdown_preserving_lines(text)
    cleaned = _mask_preserved_terms(cleaned, preserved_terms)
    words = [w.lower() for w in WORD_RE.findall(cleaned)]
    if len(words) < 20:
        return True

    if _is_english_segment(words, min_words=20, min_en_hits=5):
        return False

    pt_hits = sum(1 for w in words if w in PT_STOPWORDS)
    en_hits = sum(1 for w in words if w in EN_STOPWORDS)
    en_density = en_hits / len(words)
    if en_hits >= 25 and en_hits > pt_hits and en_density >= 0.045:
        return False

    sections = MD_HEADING_SPLIT_RE.split(cleaned)
    evaluated_sections = 0
    english_sections = 0
    evaluated_words = 0
    english_section_words = 0
    for section in sections:
        sec_words = [w.lower() for w in WORD_RE.findall(section)]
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
) -> tuple[dict[str, tuple[str, str]], list[Finding]]:
    """Carrega manifestos SHA-256 (MANIFEST.sha256 e T0.json) e mapeia caminhos selados."""
    sealed_hashes: dict[str, tuple[str, str]] = {}
    findings: list[Finding] = []
    repo_root_resolved = repo_root.resolve()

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

        raw_text = _read_text_safe(manifest_path)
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
                data = json.loads(raw_text)
            except json.JSONDecodeError as exc:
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
                if not rel_target or not SHA256_HEX_RE.match(digest):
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
                if len(parts) != 2 or not SHA256_HEX_RE.match(parts[0]):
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
) -> tuple[list[Finding], dict[str, Any]]:
    preserved: list[str] = glossary.get("preservedTechnicalTerms") or []
    glossary_files = (
        HUB_GLOSSARY_SELF_FILES | set(config.glossary_files)
        if config is not None
        else GLOSSARY_SELF_FILES
    )
    docs_ignore_globs = config.docs_language_ignore_globs if config is not None else ("docs/en/**",)
    auto_sealed_files = _discover_sealed_files(files, repo_root)
    i18n_mirror_files = _discover_i18n_mirrors(repo_root)
    governed_doc_globs = config.governed_doc_globs if config is not None else ()
    sealed_manifest_paths = config.sealed_manifest_paths if config is not None else ()
    sealed_hashes, findings = _load_sealed_manifests(repo_root, sealed_manifest_paths)

    doc_files = [
        f
        for f in files
        if f.suffix.lower() == ".md"
        and f.name not in DEFAULT_EXCLUDED_DOC_NAMES
        and _rel_posix(f, repo_root) not in glossary_files
        and _rel_posix(f, repo_root) not in i18n_mirror_files
        and not _matches_any_glob(_rel_posix(f, repo_root), docs_ignore_globs)
        and _is_governed_doc(_rel_posix(f, repo_root), f.name, governed_doc_globs)
    ]

    pt_docs = 0
    sealed_docs = 0
    evaluated_docs = 0

    for fpath in doc_files:
        text = _read_text_safe(fpath)
        if text is None:
            continue
        rel = _rel_posix(fpath, repo_root)
        if _is_portuguese_doc(text, preserved):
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


HTTP_L10N_TEST_DIR_PARTS = {
    "tests",
    "test",
    "__tests__",
    "benches",
    "examples",
    "fixtures",
    "mocks",
    "spec",
    "specs",
    "quarantine",
}
HTTP_L10N_SOURCE_EXTS = {".rs", ".py", ".js", ".cjs", ".mjs", ".ts"}
HTTP_L10N_IGNORED_FILES = {
    "tools/scripts/ptbr_guard.py",
    "arkhe-monorepo/shared/http_l10n.py",
    "kernel/arkhe-http-l10n/src/lib.rs",
    "orchestration/arkhe-runtime/src/http_error.rs",
}
HTTP_L10N_LOG_LINE_RE = re.compile(
    r"\b(?:tracing::(?:error|warn|info|debug|trace)!|log::(?:error|warn|info|debug)!|"
    r"eprintln!|println!|logger\.(?:exception|error|warning|info|debug)|"
    r"logging\.(?:exception|error|warning|info|debug)|console\.(?:error|warn|log))\b"
)
RUST_JSON_ERROR_RE = re.compile(
    r"""Json\s*\(\s*(?:serde_json::)?json!\s*\(\s*\{\s*"error"\s*:\s*(?:"[^"]+"|format!\s*\([^)]*\))"""
)
RUST_ERROR_BODY_RE = re.compile(
    r"""Json\s*\(\s*ErrorBody\s*\{\s*error\s*:\s*"[^"]+"\.into\(\)"""
)
RUST_STATUS_TEXT_ERROR_RE = re.compile(
    r"""\(\s*(?:axum::http::)?StatusCode::(?:BAD_REQUEST|UNAUTHORIZED|FORBIDDEN|NOT_FOUND|"""
    r"""METHOD_NOT_ALLOWED|PAYLOAD_TOO_LARGE|UNPROCESSABLE_ENTITY|INTERNAL_SERVER_ERROR|"""
    r"""BAD_GATEWAY|SERVICE_UNAVAILABLE|NOT_IMPLEMENTED)\s*,\s*"[^"]+"\s*\)"""
)
RUST_L10N_ADAPTER_RE = re.compile(
    r"\b(?:HttpApiError|arkhe_http_l10n|arkhe_l10n::t_for|arkhe_l10n::t_fmt_for|apply_language_headers)\b"
)
PY_HTTP_EXCEPTION_LITERAL_RE = re.compile(
    r"""HTTPException\s*\([^)]*detail\s*=\s*(?:f)?["']([^"']+)["']"""
)
PY_SEND_JSON_ERROR_LITERAL_RE = re.compile(
    r"""_send_json_error\s*\([^)]*,\s*(?:4\d\d|5\d\d)\s*,\s*["']([^"']+)["']"""
)
PY_L10N_ADAPTER_RE = re.compile(
    r"\b(?:localized_http_exception|localized_detail|http_l10n|resolve_locale|Content-Language|content-language)\b"
)
NODE_SEND_ERROR_RE = re.compile(
    r"""\bsend\s*\(\s*(?:4\d\d|5\d\d)\s*,\s*['"][^'"]+['"]\s*,\s*['"]([^'"]+)['"]\s*\)"""
)
NODE_WRITEHEAD_ERROR_RE = re.compile(
    r"""writeHead\s*\(\s*(?:4\d\d|5\d\d)\b"""
)
NODE_L10N_ADAPTER_RE = re.compile(
    r"\b(?:sendError|sendLocalizedError|translateHttpError|Content-Language|content-language)\b"
)
ENGLISH_ERROR_HINT_RE = re.compile(
    r"\b(?:unauthorized|forbidden|not found|invalid|missing|failed|error|unavailable|"
    r"too large|rejected|read-only|unknown|unsupported|must be|cannot|duplicate|"
    r"empty_query|unsupported_claim|insufficient_support|unknown_evidence|"
    r"semantic_contradiction|receipt_not_found|proof_not_found|not_configured|"
    r"not configured|does not match|at most)\b",
    re.IGNORECASE,
)


def _is_http_l10n_test_path(rel: str, name: str) -> bool:
    parts = rel.lower().split("/")
    if any(part in HTTP_L10N_TEST_DIR_PARTS for part in parts[:-1]):
        return True
    lname = name.lower()
    if lname.startswith("test_") or lname == "conftest.py":
        return True
    return lname.endswith(
        (
            "_test.rs",
            "_tests.rs",
            "_test.py",
            ".test.js",
            ".test.mjs",
            ".test.cjs",
            ".test.ts",
            ".spec.js",
            ".spec.mjs",
            ".spec.ts",
        )
    )


def _http_l10n_fingerprint(rel: str, pattern_id: str, snippet: str) -> str:
    digest = hashlib.sha256(snippet.strip().encode("utf-8")).hexdigest()[:10]
    return f"http-l10n:{rel}:{pattern_id}:{digest}"


def _rust_test_line_mask(lines: list[str]) -> list[bool]:
    """Marks lines inside `#[cfg(test)]` blocks so unit tests in Rust source files are ignored."""
    mask = [False] * len(lines)
    pending_cfg_test = False
    in_test_block = False
    brace_depth = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not in_test_block:
            if stripped.startswith("#[cfg(test)]"):
                pending_cfg_test = True
                mask[idx] = True
                continue
            if pending_cfg_test:
                mask[idx] = True
                opens = line.count("{")
                closes = line.count("}")
                if opens > 0:
                    brace_depth = opens - closes
                    if brace_depth > 0:
                        in_test_block = True
                    pending_cfg_test = False
                elif stripped.endswith(";"):
                    pending_cfg_test = False
        else:
            mask[idx] = True
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                in_test_block = False
                brace_depth = 0
    return mask


def check_http_l10n(
    files: list[Path],
    repo_root: Path,
    config: GuardConfig | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    scanned = 0

    for fpath in files:
        suffix = fpath.suffix.lower()
        if suffix not in HTTP_L10N_SOURCE_EXTS:
            continue
        if fpath.name.lower().endswith(MINIFIED_JS_SUFFIXES):
            continue
        rel = _rel_posix(fpath, repo_root)
        if rel in HTTP_L10N_IGNORED_FILES or _is_http_l10n_test_path(rel, fpath.name):
            continue
        text = _read_text_safe(fpath)
        if text is None:
            continue
        scanned += 1
        lines = text.splitlines()

        if suffix == ".rs":
            test_mask = _rust_test_line_mask(lines)
            for idx, line in enumerate(lines):
                if test_mask[idx]:
                    continue
                stripped = line.strip()
                if not stripped or stripped.startswith("//") or HTTP_L10N_LOG_LINE_RE.search(line):
                    continue
                window = " ".join(lines[idx : min(len(lines), idx + 4)])
                if RUST_L10N_ADAPTER_RE.search(window):
                    continue
                if RUST_JSON_ERROR_RE.search(line) or RUST_ERROR_BODY_RE.search(line):
                    findings.append(
                        Finding(
                            rule="http-l10n",
                            file=rel,
                            line=idx + 1,
                            message=(
                                "Erro HTTP JSON em Rust sem HttpApiError/arkhe-http-l10n "
                                "e sem negociação Accept-Language/Content-Language."
                            ),
                            fingerprint=_http_l10n_fingerprint(rel, "rust-json-error", stripped),
                        )
                    )
                elif RUST_STATUS_TEXT_ERROR_RE.search(line) and ENGLISH_ERROR_HINT_RE.search(line):
                    findings.append(
                        Finding(
                            rule="http-l10n",
                            file=rel,
                            line=idx + 1,
                            message=(
                                "Resposta de erro HTTP em texto inglês em Rust sem HttpApiError "
                                "ou cabeçalho Content-Language."
                            ),
                            fingerprint=_http_l10n_fingerprint(rel, "rust-status-text", stripped),
                        )
                    )
        elif suffix == ".py":
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or HTTP_L10N_LOG_LINE_RE.search(line):
                    continue
                window = " ".join(lines[idx : min(len(lines), idx + 3)])
                if PY_L10N_ADAPTER_RE.search(window):
                    continue
                m_exc = PY_HTTP_EXCEPTION_LITERAL_RE.search(line)
                if not m_exc and "HTTPException(" in line:
                    m_exc = PY_HTTP_EXCEPTION_LITERAL_RE.search(window)
                if m_exc and ENGLISH_ERROR_HINT_RE.search(m_exc.group(1)):
                    findings.append(
                        Finding(
                            rule="http-l10n",
                            file=rel,
                            line=idx + 1,
                            message=(
                                f'HTTPException com mensagem em inglês ("{m_exc.group(1)}") '
                                "sem adaptador http_l10n/Content-Language."
                            ),
                            fingerprint=_http_l10n_fingerprint(
                                rel, "py-http-exception", m_exc.group(1)
                            ),
                        )
                    )
                    continue
                m_send = PY_SEND_JSON_ERROR_LITERAL_RE.search(line)
                if m_send and ENGLISH_ERROR_HINT_RE.search(m_send.group(1)):
                    findings.append(
                        Finding(
                            rule="http-l10n",
                            file=rel,
                            line=idx + 1,
                            message=(
                                f'Erro JSON ASGI em inglês ("{m_send.group(1)}") '
                                "sem adaptador http_l10n/Content-Language."
                            ),
                            fingerprint=_http_l10n_fingerprint(
                                rel, "py-asgi-error", m_send.group(1)
                            ),
                        )
                    )
        else:
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if not stripped or stripped.startswith("//") or HTTP_L10N_LOG_LINE_RE.search(line):
                    continue
                if NODE_L10N_ADAPTER_RE.search(line):
                    continue
                m_send = NODE_SEND_ERROR_RE.search(line)
                if m_send and ENGLISH_ERROR_HINT_RE.search(m_send.group(1)):
                    findings.append(
                        Finding(
                            rule="http-l10n",
                            file=rel,
                            line=idx + 1,
                            message=(
                                f'Resposta de erro HTTP em inglês ("{m_send.group(1)}") '
                                "sem cabeçalho Content-Language e tradução i18n."
                            ),
                            fingerprint=_http_l10n_fingerprint(
                                rel, "node-http-error", m_send.group(1)
                            ),
                        )
                    )

    metrics = {
        "scannedFiles": scanned,
        "violations": len(findings),
    }
    return findings, metrics


def load_baseline(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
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
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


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
    parser.add_argument(
        "--check-http-l10n",
        nargs="?",
        const=True,
        default=True,
        type=_parse_bool,
    )
    parser.add_argument("--fail-on-regression", type=_parse_bool, default=True)
    parser.add_argument("--fail-on-stale-baseline", type=_parse_bool, default=False)
    parser.add_argument("--exclude-paths", type=str, default="")
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--repository-name", type=str, default="")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    glossary = json.loads(args.glossary.read_text(encoding="utf-8"))
    schema_path = args.schema
    if schema_path is None:
        candidate = args.glossary.parent / "ptbr-glossary.schema.json"
        if candidate.exists():
            schema_path = candidate
    schema = (
        json.loads(schema_path.read_text(encoding="utf-8"))
        if schema_path and schema_path.exists()
        else None
    )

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
    config_schema = (
        json.loads(config_schema_path.read_text(encoding="utf-8"))
        if config_schema_path and config_schema_path.exists()
        else None
    )

    guard_config, config_errors = load_guard_config(args.config, config_schema)
    if config_errors:
        for err in config_errors:
            print(f"::error file={args.config}::{err}")
        return 1

    extra_excludes = [p.strip() for p in args.exclude_paths.split(",") if p.strip()]
    files = _walk_files(repo_root, extra_excludes)

    all_findings: list[Finding] = []
    metrics: dict[str, Any] = {}

    if args.check_html_lang:
        f_html, m_html = check_html_lang(files, repo_root, guard_config)
        all_findings.extend(f_html)
        metrics["html"] = m_html

    if args.check_pt_pt_lexicon:
        f_lex, m_lex = check_pt_pt_lexicon(files, repo_root, glossary, guard_config)
        all_findings.extend(f_lex)
        metrics["lexicon"] = m_lex

    if args.check_i18n_catalogs:
        f_i18n, m_i18n = check_i18n_catalogs(files, repo_root, guard_config)
        all_findings.extend(f_i18n)
        metrics["i18n"] = m_i18n

    if args.check_docs_language:
        f_docs, m_docs = check_docs_language(files, repo_root, glossary, guard_config)
        all_findings.extend(f_docs)
        metrics["docs"] = m_docs

    if args.check_http_l10n:
        f_http, m_http = check_http_l10n(files, repo_root, guard_config)
        all_findings.extend(f_http)
        metrics["httpL10n"] = m_http

    all_findings.sort(key=lambda f: (f.file, f.line, f.rule, f.fingerprint))
    current_fingerprints = {f.fingerprint for f in all_findings}

    if args.update_baseline:
        if args.baseline is None:
            print("::error::--update-baseline exige --baseline.", file=sys.stderr)
            return 1
        write_baseline(args.baseline, current_fingerprints, glossary["version"])
        print(
            f"ok: baseline atualizado em {args.baseline} com {len(current_fingerprints)} entradas."
        )
        return 0

    baseline_entries = load_baseline(args.baseline)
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
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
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
    if "httpL10n" in metrics:
        print(
            f"  HTTP l10n: {metrics['httpL10n']['violations']} violation(s) across "
            f"{metrics['httpL10n']['scannedFiles']} source file(s)"
        )

    if (len(regressions) > 0 and args.fail_on_regression) or stale_failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
