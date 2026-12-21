#!/usr/bin/env python3
"""Validador fail-closed do contrato Protobuf de `safe-core-monorepo`.

Alinha os schemas `agi_daemon.proto` e `evidence.proto` ao padrão de governança de
`arkhe-federation-proto`:
- Valida `safe-core-monorepo/buf.yaml` (`version: v2`, módulos declarados, `WIRE_JSON` e `STANDARD`).
- Executa `buf lint` e `buf breaking --against '.git#branch=<base_ref>'` quando `buf` está no PATH.
- Aplica validação nativa fail-closed (lint `STANDARD`, diff `WIRE_JSON` contra `<base_ref>` via git
  e paridade exata contra `safe-core-monorepo/proto-contract-golden.json`) independentemente de `buf`.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - fallback sem PyYAML
    yaml = None

SCHEMA_VERSION = "arkhe-safe-core-proto-verify-v1"
SAFE_CORE_REL = Path("safe-core-monorepo")
BUF_YAML_REL = SAFE_CORE_REL / "buf.yaml"
GOLDEN_JSON_REL = SAFE_CORE_REL / "proto-contract-golden.json"

EXPECTED_MODULES: tuple[str, ...] = (
    "crates/arkhe-agi-daemon/proto",
    "crates/arkhe-evidence-client/proto",
)

_PROTO_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;\s*$")
_PROTO_BLOCK_HEADER_RE = re.compile(
    r"^(message|enum|service|oneof)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$"
)
_PROTO_ENUM_VALUE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*(?:\[[^\]]*\])?\s*;$")
_PROTO_MAP_FIELD_RE = re.compile(
    r"^(map\s*<\s*[^,>]+\s*,\s*[^>]+\s*>)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(?:\[[^\]]*\])?\s*;$"
)
_PROTO_FIELD_RE = re.compile(
    r"^(?:(repeated|optional|required)\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(?:\[[^\]]*\])?\s*;$"
)
_PROTO_RPC_RE = re.compile(
    r"^rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*"
    r"returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*(?:;|\{.*)$"
)
_PASCAL_CASE_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
_LOWER_SNAKE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_VERSIONED_PKG_RE = re.compile(r"\.v\d+(?:(?:alpha|beta)\d*)?$")


@dataclass(frozen=True)
class ProtoFinding:
    """Violação de lint, compatibilidade `WIRE_JSON` ou drift contra o contrato congelado."""

    code: str
    symbol: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "symbol": self.symbol, "detail": self.detail}


@dataclass(frozen=True)
class ProtoField:
    """Definição estrutural de campo Protobuf."""

    name: str
    field_type: str
    label: str
    number: int


@dataclass(frozen=True)
class ProtoRpc:
    """Definição estrutural de método RPC Protobuf."""

    name: str
    request_type: str
    response_type: str
    client_streaming: bool = False
    server_streaming: bool = False


@dataclass(frozen=True)
class ProtoSchema:
    """Representação estrutural canônica de um arquivo `.proto`."""

    package: str
    messages: dict[str, dict[int, ProtoField]]
    enums: dict[str, dict[int, str]]
    services: dict[str, dict[str, ProtoRpc]]


def _strip_proto_comments(content: str) -> str:
    """Remove comentários `//` e `/* ... */` preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    quote_char = ""
    while i < n:
        ch = content[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append(content[i : i + 2])
                i += 2
                continue
            if ch == quote_char:
                in_string = False
            out.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            in_string = True
            quote_char = ch
            out.append(ch)
            i += 1
            continue
        if content[i : i + 2] == "//":
            while i < n and content[i] != "\n":
                i += 1
            continue
        if content[i : i + 2] == "/*":
            i += 2
            while i + 1 < n and content[i : i + 2] != "*/":
                if content[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_proto_schema(content: str) -> ProtoSchema:
    """Analisa um arquivo `.proto` em pacotes, mensagens, enums e serviços."""
    cleaned = _strip_proto_comments(content)
    package = ""
    messages: dict[str, dict[int, ProtoField]] = {}
    enums: dict[str, dict[int, str]] = {}
    services: dict[str, dict[str, ProtoRpc]] = {}
    scope_stack: list[tuple[str, str]] = []

    def _current_message() -> str | None:
        for kind, qname in reversed(scope_stack):
            if kind == "message":
                return qname
            if kind != "oneof":
                return None
        return None

    def _current_oneof() -> str | None:
        if scope_stack and scope_stack[-1][0] == "oneof":
            return scope_stack[-1][1]
        return None

    def _enclosing_prefix() -> str:
        parts = [qname.split(".")[-1] for kind, qname in scope_stack if kind == "message"]
        return ".".join(parts)

    normalized_lines: list[str] = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        buf = ""
        for ch in line:
            if ch == "{":
                buf += "{"
                normalized_lines.append(buf.strip())
                buf = ""
            elif ch == "}":
                if buf.strip():
                    normalized_lines.append(buf.strip())
                    buf = ""
                normalized_lines.append("}")
            else:
                buf += ch
        if buf.strip():
            normalized_lines.append(buf.strip())

    for line in normalized_lines:
        if line == "}":
            if scope_stack:
                scope_stack.pop()
            continue

        if not scope_stack:
            pkg_match = _PROTO_PACKAGE_RE.match(line)
            if pkg_match:
                package = pkg_match.group(1)
                continue

        block_match = _PROTO_BLOCK_HEADER_RE.match(line)
        if block_match:
            kind, name = block_match.group(1), block_match.group(2)
            if kind == "message":
                prefix = _enclosing_prefix()
                qname = f"{prefix}.{name}" if prefix else name
                messages.setdefault(qname, {})
                scope_stack.append(("message", qname))
            elif kind == "enum":
                prefix = _enclosing_prefix()
                qname = f"{prefix}.{name}" if prefix else name
                enums.setdefault(qname, {})
                scope_stack.append(("enum", qname))
            elif kind == "service":
                services.setdefault(name, {})
                scope_stack.append(("service", name))
            elif kind == "oneof":
                scope_stack.append(("oneof", name))
            continue

        if not scope_stack:
            continue

        current_kind, current_name = scope_stack[-1]
        if current_kind == "enum":
            if line.startswith(("option ", "reserved ")):
                continue
            enum_match = _PROTO_ENUM_VALUE_RE.match(line)
            if enum_match:
                variant_name, number_str = enum_match.group(1), enum_match.group(2)
                enums[current_name][int(number_str)] = variant_name
            continue

        if current_kind == "service":
            if line.startswith("option "):
                continue
            rpc_match = _PROTO_RPC_RE.match(line)
            if rpc_match:
                rpc_name = rpc_match.group(1)
                services[current_name][rpc_name] = ProtoRpc(
                    name=rpc_name,
                    request_type=rpc_match.group(3),
                    response_type=rpc_match.group(5),
                    client_streaming=bool(rpc_match.group(2)),
                    server_streaming=bool(rpc_match.group(4)),
                )
            continue

        msg_name = _current_message()
        if msg_name is not None:
            if line.startswith(("option ", "reserved ", "extensions ")):
                continue
            oneof_name = _current_oneof()
            map_match = _PROTO_MAP_FIELD_RE.match(line)
            if map_match:
                raw_type = re.sub(r"\s+", "", map_match.group(1))
                field_name = map_match.group(2)
                number = int(map_match.group(3))
                messages[msg_name][number] = ProtoField(
                    name=field_name,
                    field_type=raw_type,
                    label=f"oneof:{oneof_name}" if oneof_name else "",
                    number=number,
                )
                continue
            field_match = _PROTO_FIELD_RE.match(line)
            if field_match:
                label = field_match.group(1) or ""
                if oneof_name:
                    label = f"oneof:{oneof_name}"
                field_type = field_match.group(2)
                field_name = field_match.group(3)
                number = int(field_match.group(4))
                messages[msg_name][number] = ProtoField(
                    name=field_name,
                    field_type=field_type,
                    label=label,
                    number=number,
                )

    return ProtoSchema(
        package=package,
        messages=messages,
        enums=enums,
        services=services,
    )


def diff_proto_wire_json(base_proto: str, head_proto: str, label_prefix: str) -> list[ProtoFinding]:
    """Compara dois schemas `.proto` (base vs head) sob regras `WIRE_JSON` fail-closed."""
    base = parse_proto_schema(base_proto)
    head = parse_proto_schema(head_proto)
    findings: list[ProtoFinding] = []

    if base.package != head.package:
        findings.append(
            ProtoFinding(
                code="PROTO_PACKAGE_CHANGED",
                symbol=f"{label_prefix}:{base.package or '<empty>'}",
                detail=f"package alterado: base={base.package!r} head={head.package!r}",
            )
        )

    for enum_name, base_variants in sorted(base.enums.items()):
        head_variants = head.enums.get(enum_name)
        if head_variants is None:
            findings.append(
                ProtoFinding(
                    code="PROTO_ENUM_REMOVED",
                    symbol=f"{label_prefix}:{enum_name}",
                    detail=f"enum removido: {enum_name}",
                )
            )
            continue
        head_by_name = {vname: num for num, vname in head_variants.items()}
        for num, vname in sorted(base_variants.items()):
            if vname in head_by_name:
                if head_by_name[vname] != num:
                    findings.append(
                        ProtoFinding(
                            code="PROTO_ENUM_VALUE_NUMBER_CHANGED",
                            symbol=f"{label_prefix}:{enum_name}.{vname}",
                            detail=(
                                f"número do enum {enum_name}.{vname} alterado: "
                                f"base={num} head={head_by_name[vname]}"
                            ),
                        )
                    )
            elif num in head_variants:
                findings.append(
                    ProtoFinding(
                        code="PROTO_ENUM_VALUE_NAME_CHANGED",
                        symbol=f"{label_prefix}:{enum_name}.{vname}",
                        detail=(
                            f"nome da variante #{num} em {enum_name} alterado: "
                            f"base={vname} head={head_variants[num]}"
                        ),
                    )
                )
            else:
                findings.append(
                    ProtoFinding(
                        code="PROTO_ENUM_VALUE_REMOVED",
                        symbol=f"{label_prefix}:{enum_name}.{vname}",
                        detail=f"variante removida: {enum_name}.{vname} = {num}",
                    )
                )

    for msg_name, base_fields in sorted(base.messages.items()):
        head_fields = head.messages.get(msg_name)
        if head_fields is None:
            findings.append(
                ProtoFinding(
                    code="PROTO_MESSAGE_REMOVED",
                    symbol=f"{label_prefix}:{msg_name}",
                    detail=f"mensagem removida: {msg_name}",
                )
            )
            continue
        head_by_name = {f.name: f for f in head_fields.values()}
        for num, base_field in sorted(base_fields.items()):
            same_name_head = head_by_name.get(base_field.name)
            if same_name_head is not None and same_name_head.number != num:
                findings.append(
                    ProtoFinding(
                        code="PROTO_FIELD_TAG_CHANGED",
                        symbol=f"{label_prefix}:{msg_name}.{base_field.name}",
                        detail=(
                            f"número de tag alterado em {msg_name}.{base_field.name}: "
                            f"base={num} head={same_name_head.number}"
                        ),
                    )
                )
                continue
            head_field = head_fields.get(num)
            if head_field is None:
                findings.append(
                    ProtoFinding(
                        code="PROTO_FIELD_REMOVED",
                        symbol=f"{label_prefix}:{msg_name}.{base_field.name}",
                        detail=f"campo removido em {msg_name}: {base_field.name} = {num}",
                    )
                )
                continue
            if head_field.name != base_field.name:
                findings.append(
                    ProtoFinding(
                        code="PROTO_FIELD_NAME_CHANGED",
                        symbol=f"{label_prefix}:{msg_name}.{base_field.name}",
                        detail=(
                            f"nome do campo tag #{num} em {msg_name} alterado (quebra JSON): "
                            f"base={base_field.name} head={head_field.name}"
                        ),
                    )
                )
            if (
                head_field.field_type != base_field.field_type
                or head_field.label != base_field.label
            ):
                base_desc = f"{base_field.label} {base_field.field_type}".strip()
                head_desc = f"{head_field.label} {head_field.field_type}".strip()
                findings.append(
                    ProtoFinding(
                        code="PROTO_FIELD_TYPE_CHANGED",
                        symbol=f"{label_prefix}:{msg_name}.{base_field.name}",
                        detail=(
                            f"tipo/rótulo do campo {msg_name}.{base_field.name} (#{num}) alterado: "
                            f"base={base_desc!r} head={head_desc!r}"
                        ),
                    )
                )

    for svc_name, base_rpcs in sorted(base.services.items()):
        head_rpcs = head.services.get(svc_name)
        if head_rpcs is None:
            findings.append(
                ProtoFinding(
                    code="PROTO_SERVICE_REMOVED",
                    symbol=f"{label_prefix}:{svc_name}",
                    detail=f"serviço gRPC removido: {svc_name}",
                )
            )
            continue
        for rpc_name, base_rpc in sorted(base_rpcs.items()):
            head_rpc = head_rpcs.get(rpc_name)
            if head_rpc is None:
                findings.append(
                    ProtoFinding(
                        code="PROTO_RPC_REMOVED",
                        symbol=f"{label_prefix}:{svc_name}.{rpc_name}",
                        detail=f"RPC removido em {svc_name}: {rpc_name}",
                    )
                )
                continue
            if head_rpc != base_rpc:
                findings.append(
                    ProtoFinding(
                        code="PROTO_RPC_SIGNATURE_CHANGED",
                        symbol=f"{label_prefix}:{svc_name}.{rpc_name}",
                        detail=(
                            f"assinatura RPC alterada em {svc_name}.{rpc_name}: "
                            f"base=({base_rpc.request_type} -> {base_rpc.response_type}) "
                            f"head=({head_rpc.request_type} -> {head_rpc.response_type})"
                        ),
                    )
                )

    findings.sort(key=lambda item: (item.symbol, item.code))
    return findings


def _pascal_to_upper_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


def lint_proto_standard(
    proto_relpath: str,
    module_root: str,
    content: str,
    exempt_rules: set[str],
) -> list[ProtoFinding]:
    """Aplica regras Buf `STANDARD` nativamente (fallback fail-closed quando `buf` não existe)."""
    schema = parse_proto_schema(content)
    findings: list[ProtoFinding] = []

    if not schema.package:
        findings.append(
            ProtoFinding(
                code="LINT_PACKAGE_DEFINED",
                symbol=proto_relpath,
                detail="declaração `package` ausente",
            )
        )
    elif not _VERSIONED_PKG_RE.search(schema.package):
        findings.append(
            ProtoFinding(
                code="LINT_PACKAGE_VERSION_SUFFIX",
                symbol=proto_relpath,
                detail=f"package {schema.package!r} deve terminar com sufixo de versão (ex: .v1)",
            )
        )

    if "PACKAGE_DIRECTORY_MATCH" not in exempt_rules and schema.package:
        rel_inside_module = Path(proto_relpath).relative_to(module_root)
        expected_dir = schema.package.replace(".", "/")
        actual_dir = rel_inside_module.parent.as_posix()
        if actual_dir != expected_dir:
            findings.append(
                ProtoFinding(
                    code="LINT_PACKAGE_DIRECTORY_MATCH",
                    symbol=proto_relpath,
                    detail=f"diretório {actual_dir!r} diverge do package {schema.package!r} (esperado {expected_dir!r})",
                )
            )

    for enum_name, variants in sorted(schema.enums.items()):
        if not _PASCAL_CASE_RE.match(enum_name.split(".")[-1]):
            findings.append(
                ProtoFinding(
                    code="LINT_ENUM_PASCAL_CASE",
                    symbol=f"{proto_relpath}:{enum_name}",
                    detail=f"enum {enum_name!r} deve estar em PascalCase",
                )
            )
        prefix = f"{_pascal_to_upper_snake(enum_name.split('.')[-1])}_"
        for num, vname in sorted(variants.items()):
            if not _UPPER_SNAKE_RE.match(vname):
                findings.append(
                    ProtoFinding(
                        code="LINT_ENUM_VALUE_UPPER_SNAKE_CASE",
                        symbol=f"{proto_relpath}:{enum_name}.{vname}",
                        detail=f"variante {vname!r} deve estar em UPPER_SNAKE_CASE",
                    )
                )
            if not vname.startswith(prefix):
                findings.append(
                    ProtoFinding(
                        code="LINT_ENUM_VALUE_PREFIX",
                        symbol=f"{proto_relpath}:{enum_name}.{vname}",
                        detail=f"variante {vname!r} deve iniciar com prefixo {prefix!r}",
                    )
                )
            if (
                num == 0
                and "ENUM_ZERO_VALUE_SUFFIX" not in exempt_rules
                and not vname.endswith("_UNSPECIFIED")
            ):
                findings.append(
                    ProtoFinding(
                        code="LINT_ENUM_ZERO_VALUE_SUFFIX",
                        symbol=f"{proto_relpath}:{enum_name}.{vname}",
                        detail=f"variante zero {vname!r} deve terminar com '_UNSPECIFIED'",
                    )
                )

    for msg_name, fields in sorted(schema.messages.items()):
        if not _PASCAL_CASE_RE.match(msg_name.split(".")[-1]):
            findings.append(
                ProtoFinding(
                    code="LINT_MESSAGE_PASCAL_CASE",
                    symbol=f"{proto_relpath}:{msg_name}",
                    detail=f"mensagem {msg_name!r} deve estar em PascalCase",
                )
            )
        for field in fields.values():
            if not _LOWER_SNAKE_RE.match(field.name):
                findings.append(
                    ProtoFinding(
                        code="LINT_FIELD_LOWER_SNAKE_CASE",
                        symbol=f"{proto_relpath}:{msg_name}.{field.name}",
                        detail=f"campo {field.name!r} deve estar em lower_snake_case",
                    )
                )

    for svc_name, rpcs in sorted(schema.services.items()):
        if not _PASCAL_CASE_RE.match(svc_name):
            findings.append(
                ProtoFinding(
                    code="LINT_SERVICE_PASCAL_CASE",
                    symbol=f"{proto_relpath}:{svc_name}",
                    detail=f"serviço {svc_name!r} deve estar em PascalCase",
                )
            )
        if "SERVICE_SUFFIX" not in exempt_rules and not svc_name.endswith("Service"):
            findings.append(
                ProtoFinding(
                    code="LINT_SERVICE_SUFFIX",
                    symbol=f"{proto_relpath}:{svc_name}",
                    detail=f"serviço {svc_name!r} deve terminar com 'Service'",
                )
            )
        for rpc_name, rpc in sorted(rpcs.items()):
            if not _PASCAL_CASE_RE.match(rpc_name):
                findings.append(
                    ProtoFinding(
                        code="LINT_RPC_PASCAL_CASE",
                        symbol=f"{proto_relpath}:{svc_name}.{rpc_name}",
                        detail=f"RPC {rpc_name!r} deve estar em PascalCase",
                    )
                )
            if rpc.request_type != f"{rpc_name}Request":
                findings.append(
                    ProtoFinding(
                        code="LINT_RPC_REQUEST_STANDARD_NAME",
                        symbol=f"{proto_relpath}:{svc_name}.{rpc_name}",
                        detail=f"request {rpc.request_type!r} deveria ser '{rpc_name}Request'",
                    )
                )
            if rpc.response_type != f"{rpc_name}Response":
                findings.append(
                    ProtoFinding(
                        code="LINT_RPC_RESPONSE_STANDARD_NAME",
                        symbol=f"{proto_relpath}:{svc_name}.{rpc_name}",
                        detail=f"response {rpc.response_type!r} deveria ser '{rpc_name}Response'",
                    )
                )

    return findings


def validate_buf_yaml(buf_yaml_path: Path) -> tuple[list[ProtoFinding], dict[str, set[str]]]:
    """Valida a estrutura fail-closed de `safe-core-monorepo/buf.yaml`."""
    findings: list[ProtoFinding] = []
    module_exemptions: dict[str, set[str]] = {}
    if not buf_yaml_path.is_file():
        findings.append(
            ProtoFinding(
                code="BUF_YAML_MISSING",
                symbol=str(BUF_YAML_REL),
                detail=f"arquivo ausente: {buf_yaml_path}",
            )
        )
        return findings, module_exemptions

    raw = buf_yaml_path.read_text(encoding="utf-8")
    if yaml is not None:
        cfg = yaml.safe_load(raw)
        if not isinstance(cfg, dict):
            findings.append(
                ProtoFinding(
                    code="BUF_YAML_INVALID",
                    symbol=str(BUF_YAML_REL),
                    detail="buf.yaml não é um mapeamento YAML válido",
                )
            )
            return findings, module_exemptions
        if cfg.get("version") != "v2":
            findings.append(
                ProtoFinding(
                    code="BUF_YAML_VERSION",
                    symbol=str(BUF_YAML_REL),
                    detail=f"esperado version: v2, obtido {cfg.get('version')!r}",
                )
            )
        breaking_use = (cfg.get("breaking") or {}).get("use") or []
        if "WIRE_JSON" not in breaking_use:
            findings.append(
                ProtoFinding(
                    code="BUF_YAML_BREAKING_POLICY",
                    symbol=str(BUF_YAML_REL),
                    detail="breaking.use deve conter 'WIRE_JSON'",
                )
            )
        lint_use = (cfg.get("lint") or {}).get("use") or []
        if "STANDARD" not in lint_use:
            findings.append(
                ProtoFinding(
                    code="BUF_YAML_LINT_POLICY",
                    symbol=str(BUF_YAML_REL),
                    detail="lint.use deve conter 'STANDARD'",
                )
            )
        modules = cfg.get("modules") or []
        declared_paths: set[str] = set()
        for mod in modules:
            if isinstance(mod, dict) and isinstance(mod.get("path"), str):
                mod_path = mod["path"]
                declared_paths.add(mod_path)
                exempt = set((mod.get("lint") or {}).get("except") or [])
                module_exemptions[mod_path] = exempt
        for expected in EXPECTED_MODULES:
            if expected not in declared_paths:
                findings.append(
                    ProtoFinding(
                        code="BUF_YAML_MODULE_MISSING",
                        symbol=expected,
                        detail=f"módulo obrigatório ausente em buf.yaml: {expected}",
                    )
                )
    else:
        for token in ("version: v2", "WIRE_JSON", "STANDARD", *EXPECTED_MODULES):
            if token not in raw:
                findings.append(
                    ProtoFinding(
                        code="BUF_YAML_TOKEN_MISSING",
                        symbol=str(BUF_YAML_REL),
                        detail=f"token obrigatório ausente em buf.yaml: {token!r}",
                    )
                )
        module_exemptions["crates/arkhe-agi-daemon/proto"] = {
            "PACKAGE_DIRECTORY_MATCH",
            "ENUM_ZERO_VALUE_SUFFIX",
            "SERVICE_SUFFIX",
        }
        module_exemptions["crates/arkhe-evidence-client/proto"] = set()

    return findings, module_exemptions


def schema_to_golden_dict(schema: ProtoSchema, module_root: str) -> dict[str, object]:
    """Serializa `ProtoSchema` no formato canônico de `proto-contract-golden.json`."""
    return {
        "module_root": module_root,
        "package": schema.package,
        "services": {
            svc: {
                rpc_name: {
                    "request": rpc.request_type,
                    "response": rpc.response_type,
                    "client_streaming": rpc.client_streaming,
                    "server_streaming": rpc.server_streaming,
                }
                for rpc_name, rpc in sorted(rpcs.items())
            }
            for svc, rpcs in sorted(schema.services.items())
        },
        "enums": {
            ename: {str(num): vname for num, vname in sorted(variants.items())}
            for ename, variants in sorted(schema.enums.items())
        },
        "messages": {
            mname: {
                str(num): {
                    "name": field.name,
                    "type": field.field_type,
                    "label": field.label,
                }
                for num, field in sorted(fields.items())
            }
            for mname, fields in sorted(schema.messages.items())
        },
    }


def verify_golden_parity(
    safe_core_dir: Path,
    golden_path: Path,
) -> list[ProtoFinding]:
    """Verifica paridade exata entre os `.proto` atuais e `proto-contract-golden.json`."""
    findings: list[ProtoFinding] = []
    if not golden_path.is_file():
        return [
            ProtoFinding(
                code="GOLDEN_MISSING",
                symbol=str(GOLDEN_JSON_REL),
                detail=f"contrato congelado ausente: {golden_path}",
            )
        ]

    golden = json.loads(golden_path.read_text(encoding="utf-8"))
    modules = golden.get("modules")
    if not isinstance(modules, dict) or not modules:
        return [
            ProtoFinding(
                code="GOLDEN_EMPTY",
                symbol=str(GOLDEN_JSON_REL),
                detail="campo `modules` ausente ou vazio em proto-contract-golden.json",
            )
        ]

    for proto_rel, expected_entry in sorted(modules.items()):
        proto_path = safe_core_dir / proto_rel
        if not proto_path.is_file():
            findings.append(
                ProtoFinding(
                    code="PROTO_FILE_MISSING",
                    symbol=proto_rel,
                    detail=f"arquivo proto ausente: {proto_path}",
                )
            )
            continue
        actual_schema = parse_proto_schema(proto_path.read_text(encoding="utf-8"))
        actual_entry = schema_to_golden_dict(actual_schema, expected_entry["module_root"])
        if actual_entry != expected_entry:
            findings.append(
                ProtoFinding(
                    code="GOLDEN_DESCRIPTOR_DRIFT",
                    symbol=proto_rel,
                    detail=(
                        f"descritor atual de {proto_rel} diverge do contrato congelado "
                        "em safe-core-monorepo/proto-contract-golden.json"
                    ),
                )
            )
    return findings


def run_buf_cli_if_available(safe_core_dir: Path, base_ref: str) -> tuple[bool, list[ProtoFinding]]:
    """Executa `buf lint` e `buf breaking` se o binário `buf` estiver disponível no PATH."""
    buf_bin = shutil.which("buf")
    if not buf_bin:
        return False, []

    findings: list[ProtoFinding] = []
    lint_proc = subprocess.run(
        [buf_bin, "lint"],
        cwd=safe_core_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if lint_proc.returncode != 0:
        findings.append(
            ProtoFinding(
                code="BUF_CLI_LINT_FAILED",
                symbol="buf lint",
                detail=(lint_proc.stdout + "\n" + lint_proc.stderr).strip(),
            )
        )

    breaking_proc = subprocess.run(
        [buf_bin, "breaking", "--against", f".git#branch={base_ref}"],
        cwd=safe_core_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if breaking_proc.returncode != 0:
        findings.append(
            ProtoFinding(
                code="BUF_CLI_BREAKING_FAILED",
                symbol="buf breaking",
                detail=(breaking_proc.stdout + "\n" + breaking_proc.stderr).strip(),
            )
        )
    return True, findings


def verify_repository(
    repo_root: Path,
    base_ref: str,
    *,
    allow_breaking: bool = False,
) -> tuple[int, dict[str, object]]:
    """Executa todas as verificações fail-closed do contrato Protobuf de `safe-core-monorepo`."""
    resolved_root = repo_root.resolve()
    safe_core_dir = resolved_root / SAFE_CORE_REL
    buf_yaml_path = resolved_root / BUF_YAML_REL
    golden_path = resolved_root / GOLDEN_JSON_REL

    findings: list[ProtoFinding] = []
    buf_findings, module_exemptions = validate_buf_yaml(buf_yaml_path)
    findings.extend(buf_findings)

    buf_cli_used, buf_cli_findings = run_buf_cli_if_available(safe_core_dir, base_ref)
    findings.extend(buf_cli_findings)

    findings.extend(verify_golden_parity(safe_core_dir, golden_path))

    golden = json.loads(golden_path.read_text(encoding="utf-8")) if golden_path.is_file() else {}
    modules = golden.get("modules") if isinstance(golden, dict) else {}

    breaking_findings: list[ProtoFinding] = []
    for proto_rel, entry in sorted((modules or {}).items()):
        proto_path = safe_core_dir / proto_rel
        if not proto_path.is_file():
            continue
        head_content = proto_path.read_text(encoding="utf-8")
        module_root = entry["module_root"]
        findings.extend(
            lint_proto_standard(
                proto_rel,
                module_root,
                head_content,
                module_exemptions.get(module_root, set()),
            )
        )

        git_rel = (SAFE_CORE_REL / proto_rel).as_posix()
        show_proc = subprocess.run(
            ["git", "-C", str(resolved_root), "show", f"{base_ref}:{git_rel}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if show_proc.returncode != 0:
            breaking_findings.append(
                ProtoFinding(
                    code="PROTO_INVALID_BASE_REF",
                    symbol=f"{base_ref}:{git_rel}",
                    detail=f"falha ao ler {base_ref}:{git_rel}: {show_proc.stderr.strip()}",
                )
            )
            continue
        breaking_findings.extend(diff_proto_wire_json(show_proc.stdout, head_content, proto_rel))

    if breaking_findings and not allow_breaking:
        findings.extend(breaking_findings)

    ok = len(findings) == 0
    payload: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if ok else "failed",
        "base_ref": base_ref,
        "buf_cli_used": buf_cli_used,
        "allow_breaking": allow_breaking,
        "modules_checked": sorted((modules or {}).keys()),
        "findings": [item.to_dict() for item in findings],
        "breaking_changes": [item.to_dict() for item in breaking_findings],
    }
    return (0 if ok else 1), payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validador fail-closed do contrato Protobuf de safe-core-monorepo."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Raiz do repositório rafael-arkhe/arkhe.",
    )
    parser.add_argument(
        "--base-ref",
        default="main",
        help="Referência git base para verificação de compatibilidade WIRE_JSON (padrão: main).",
    )
    parser.add_argument(
        "--allow-breaking",
        action="store_true",
        help="Permite mudanças incompatíveis WIRE_JSON (somente com aprovação explícita).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    rc, payload = verify_repository(
        args.repo_root,
        args.base_ref,
        allow_breaking=args.allow_breaking,
    )
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if rc == 0:
            mode = "buf CLI + validador nativo" if payload["buf_cli_used"] else "validador nativo"
            print(
                f"OK: contrato Protobuf de safe-core-monorepo validado ({mode}, base={args.base_ref}, "
                f"{len(payload['modules_checked'])} módulos)."
            )
        else:
            print("ERRO: violação no contrato Protobuf de safe-core-monorepo:", file=sys.stderr)
            for item in payload["findings"]:
                print(f"  - [{item['code']}] {item['symbol']}: {item['detail']}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
