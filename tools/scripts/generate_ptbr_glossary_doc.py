#!/usr/bin/env python3
"""Validador de schema e gerador determinístico de docs/GLOSSARIO-PT-BR.md.

Zero dependências externas (apenas biblioteca padrão Python 3.10+).

Uso:
  python3 tools/scripts/generate_ptbr_glossary_doc.py
  python3 tools/scripts/generate_ptbr_glossary_doc.py --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GLOSSARY = ROOT / "governance" / "ptbr-glossary.v1.json"
DEFAULT_SCHEMA = ROOT / "governance" / "ptbr-glossary.schema.json"
DEFAULT_OUTPUT = ROOT / "docs" / "GLOSSARIO-PT-BR.md"

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


def validate_glossary(glossary: Any, schema: dict[str, Any] | None = None) -> list[str]:
    """Valida a estrutura do glossário contra as regras de ptbr-glossary.schema.json."""
    errors: list[str] = []
    if not isinstance(glossary, dict):
        return ["O documento de glossário deve ser um objeto JSON."]

    required_keys = [
        "schemaVersion",
        "version",
        "locale",
        "description",
        "preservedTechnicalTerms",
        "forbiddenPtPtTerms",
        "canonicalPtBrTerms",
    ]
    allowed_keys = set(required_keys) | {
        "unaccentedPtWords",
        "forbiddenEnglishUiLabels",
        "epistemicClarity",
    }
    if schema and isinstance(schema.get("properties"), dict):
        allowed_keys = set(schema["properties"].keys())
    if schema and isinstance(schema.get("required"), list):
        required_keys = list(schema["required"])

    for key in required_keys:
        if key not in glossary:
            errors.append(f"Campo obrigatório ausente: '{key}'.")

    extra = sorted(set(glossary.keys()) - allowed_keys)
    if extra:
        errors.append(f"Campos não permitidos no schema: {', '.join(extra)}.")

    for ver_field in ("schemaVersion", "version"):
        val = glossary.get(ver_field)
        if not isinstance(val, str) or not SEMVER_RE.match(val):
            errors.append(f"Campo '{ver_field}' deve seguir SemVer (ex.: 1.0.0).")

    if glossary.get("locale") != "pt-BR":
        errors.append("Campo 'locale' deve ser exatamente 'pt-BR'.")

    desc = glossary.get("description")
    if not isinstance(desc, str) or len(desc.strip()) < 10:
        errors.append("Campo 'description' deve ser uma string com pelo menos 10 caracteres.")

    preserved = glossary.get("preservedTechnicalTerms")
    if not isinstance(preserved, list) or not preserved:
        errors.append("Campo 'preservedTechnicalTerms' deve ser uma lista não vazia.")
    else:
        seen: set[str] = set()
        for item in preserved:
            if not isinstance(item, str) or not item.strip():
                errors.append(
                    "Todos os itens de 'preservedTechnicalTerms' devem ser strings não vazias."
                )
            elif item in seen:
                errors.append(f"Termo duplicado em 'preservedTechnicalTerms': '{item}'.")
            else:
                seen.add(item)

    forbidden = glossary.get("forbiddenPtPtTerms")
    if not isinstance(forbidden, dict) or not forbidden:
        errors.append("Campo 'forbiddenPtPtTerms' deve ser um objeto não vazio.")
    else:
        for k, v in forbidden.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
                errors.append(f"Entrada inválida em 'forbiddenPtPtTerms': {k!r} -> {v!r}.")

    canonical = glossary.get("canonicalPtBrTerms")
    if not isinstance(canonical, dict) or not canonical:
        errors.append("Campo 'canonicalPtBrTerms' deve ser um objeto não vazio.")
    else:
        for key, entry in canonical.items():
            if not isinstance(entry, dict):
                errors.append(f"Entrada '{key}' em 'canonicalPtBrTerms' deve ser um objeto.")
                continue
            extra_entry = sorted(set(entry.keys()) - {"ptBR", "avoid", "description"})
            if extra_entry:
                errors.append(
                    f"Campos não permitidos em 'canonicalPtBrTerms.{key}': {', '.join(extra_entry)}."
                )
            for req in ("ptBR", "description"):
                if not isinstance(entry.get(req), str) or not entry[req].strip():
                    errors.append(
                        f"Campo obrigatório '{req}' inválido em 'canonicalPtBrTerms.{key}'."
                    )
            if "avoid" in entry:
                avoid = entry["avoid"]
                if not isinstance(avoid, list) or any(
                    not isinstance(x, str) or not x.strip() for x in avoid
                ):
                    errors.append(
                        f"Campo 'avoid' em 'canonicalPtBrTerms.{key}' deve ser lista de strings não vazias."
                    )

    if "unaccentedPtWords" in glossary:
        unaccented = glossary["unaccentedPtWords"]
        if not isinstance(unaccented, dict) or any(
            not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
            for k, v in unaccented.items()
        ):
            errors.append("Campo 'unaccentedPtWords' deve mapear strings não vazias.")

    if "forbiddenEnglishUiLabels" in glossary:
        labels = glossary["forbiddenEnglishUiLabels"]
        if not isinstance(labels, list) or len(labels) != len(set(labels)):
            errors.append("Campo 'forbiddenEnglishUiLabels' deve ser uma lista sem duplicatas.")
        elif any(not isinstance(x, str) or not x.strip() for x in labels):
            errors.append("Itens de 'forbiddenEnglishUiLabels' devem ser strings não vazias.")

    if "epistemicClarity" in glossary:
        epistemic = glossary["epistemicClarity"]
        if not isinstance(epistemic, dict):
            errors.append("Campo 'epistemicClarity' deve ser um objeto JSON.")
        else:
            extra_ep = sorted(
                set(epistemic.keys()) - {"canonicalTauLabels", "forbiddenAnthropomorphicUiTerms"}
            )
            if extra_ep:
                errors.append(
                    f"Campos não permitidos em 'epistemicClarity': {', '.join(extra_ep)}."
                )
            tau_labels = epistemic.get("canonicalTauLabels")
            if (
                not isinstance(tau_labels, list)
                or len(tau_labels) < 5
                or len(tau_labels) != len(set(tau_labels))
                or any(not isinstance(x, str) or not x.strip() for x in tau_labels)
            ):
                errors.append(
                    "Campo 'epistemicClarity.canonicalTauLabels' deve ser uma lista com ao menos 5 rótulos τ únicos e não vazios."
                )
            forbidden_anthro = epistemic.get("forbiddenAnthropomorphicUiTerms")
            if (
                not isinstance(forbidden_anthro, list)
                or not forbidden_anthro
                or len(forbidden_anthro) != len(set(forbidden_anthro))
                or any(not isinstance(x, str) or not x.strip() for x in forbidden_anthro)
            ):
                errors.append(
                    "Campo 'epistemicClarity.forbiddenAnthropomorphicUiTerms' deve ser uma lista não vazia de termos únicos."
                )

    return errors


def render_glossary_markdown(glossary: dict[str, Any]) -> str:
    """Renderiza docs/GLOSSARIO-PT-BR.md de forma determinística."""
    lines: list[str] = [
        "<!-- ARQUIVO GERADO AUTOMATICAMENTE — NÃO EDITE MANUALMENTE. -->",
        "<!-- Fonte canônica: governance/ptbr-glossary.v1.json -->",
        "<!-- Regenerar: python3 tools/scripts/generate_ptbr_glossary_doc.py -->",
        "",
        "# Glossário Canônico pt-BR — Ecossistema Arkhe",
        "",
        f"- **Versão do glossário:** `{glossary['version']}`",
        f"- **Versão do schema:** `{glossary['schemaVersion']}`",
        f"- **Idioma canônico:** `{glossary['locale']}`",
        "- **Fonte única de verdade:** `governance/ptbr-glossary.v1.json` (validada por `governance/ptbr-glossary.schema.json`)",
        "",
        glossary["description"],
        "",
        "## Termos Canônicos em pt-BR",
        "",
        "| Conceito | Termo Canônico (`pt-BR`) | Evitar | Descrição |",
        "| --- | --- | --- | --- |",
    ]

    for key in sorted(glossary["canonicalPtBrTerms"].keys()):
        entry = glossary["canonicalPtBrTerms"][key]
        avoid_list = entry.get("avoid", [])
        avoid_text = ", ".join(f"`{a}`" for a in avoid_list) if avoid_list else "—"
        lines.append(f"| `{key}` | **{entry['ptBR']}** | {avoid_text} | {entry['description']} |")

    lines.extend(
        [
            "",
            "## Vocabulário pt-PT Proibido e Substituições pt-BR",
            "",
            "| Termo `pt-PT` proibido | Substituição canônica `pt-BR` |",
            "| --- | --- |",
        ]
    )

    for term in sorted(glossary["forbiddenPtPtTerms"].keys(), key=str.casefold):
        replacement = glossary["forbiddenPtPtTerms"][term]
        lines.append(f"| `{term}` | `{replacement}` |")

    lines.extend(
        [
            "",
            "## Termos Técnicos Preservados",
            "",
            "Os termos técnicos, siglas criptográficas e nomes próprios abaixo são preservados sem tradução:",
            "",
        ]
    )

    for term in sorted(glossary["preservedTechnicalTerms"], key=str.casefold):
        lines.append(f"- `{term}`")

    unaccented = glossary.get("unaccentedPtWords") or {}
    if unaccented:
        lines.extend(
            [
                "",
                "## Palavras em Português que Exigem Acentuação",
                "",
                "| Forma sem acento | Forma correta `pt-BR` |",
                "| --- | --- |",
            ]
        )
        for word in sorted(unaccented.keys(), key=str.casefold):
            lines.append(f"| `{word}` | `{unaccented[word]}` |")

    forbidden_en = glossary.get("forbiddenEnglishUiLabels") or []
    if forbidden_en:
        lines.extend(
            [
                "",
                "## Rótulos de Interface em Inglês Proibidos",
                "",
            ]
        )
        for label in sorted(forbidden_en, key=str.casefold):
            lines.append(f"- `{label}`")

    epistemic = glossary.get("epistemicClarity") or {}
    if epistemic:
        lines.extend(
            [
                "",
                "## Clareza Epistêmica ACAL e Disciplina τ",
                "",
                "Rótulos `τ` canônicos (alinhados a `AcalTauLabel` em `acal-ipc/v2`):",
                "",
            ]
        )
        for tau_label in epistemic.get("canonicalTauLabels") or []:
            lines.append(f"- `{tau_label}`")
        forbidden_anthro = epistemic.get("forbiddenAnthropomorphicUiTerms") or []
        if forbidden_anthro:
            lines.extend(
                [
                    "",
                    "Termos antropomórficos enganosos proibidos em interfaces e catálogos `pt-BR`:",
                    "",
                ]
            )
            for term in sorted(forbidden_anthro, key=str.casefold):
                lines.append(f"- `{term}`")

    lines.extend(
        [
            "",
            "## Como Atualizar Este Glossário",
            "",
            "1. Edite `governance/ptbr-glossary.v1.json` em `rafael-arkhe/arkhe`.",
            "2. Regenere este documento e valide o schema executando:",
            "",
            "```bash",
            "python3 tools/scripts/generate_ptbr_glossary_doc.py",
            "python3 tools/scripts/generate_ptbr_glossary_doc.py --check",
            "```",
            "",
            "3. Publique uma nova tag/commit e atualize o SHA fixado em `.github/workflows/ptbr-governance.yml` nos repositórios consumidores.",
            "",
        ]
    )

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida governance/ptbr-glossary.v1.json e gera docs/GLOSSARIO-PT-BR.md."
    )
    parser.add_argument("--glossary", type=Path, default=DEFAULT_GLOSSARY)
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Falha com código de saída 1 se o arquivo de saída divergir do conteúdo gerado.",
    )
    args = parser.parse_args(argv)

    glossary = json.loads(args.glossary.read_text(encoding="utf-8"))
    schema = json.loads(args.schema.read_text(encoding="utf-8")) if args.schema.exists() else None

    errors = validate_glossary(glossary, schema)
    if errors:
        for err in errors:
            print(f"::error file={args.glossary}::{err}", file=sys.stderr)
        return 1

    rendered = render_glossary_markdown(glossary)

    if args.check:
        if not args.output.exists():
            print(
                f"::error file={args.output}::Documento de glossário ausente. Execute generate_ptbr_glossary_doc.py.",
                file=sys.stderr,
            )
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"::error file={args.output}::docs/GLOSSARIO-PT-BR.md está dessincronizado com {args.glossary}. Execute python3 tools/scripts/generate_ptbr_glossary_doc.py.",
                file=sys.stderr,
            )
            return 1
        print(f"ok: {args.glossary} válido e {args.output} sincronizado.")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"ok: gerado {args.output} a partir de {args.glossary}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
