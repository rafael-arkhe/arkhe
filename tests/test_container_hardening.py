"""Testes de contrato fail-closed de hardening Prod-Hardened para Docker Compose e Dockerfiles.

Verifica todos os manifestos `*compose*.y*ml` e `Dockerfile*` do repositório quanto a:
1. Pinagem de imagens (sem `:latest`, sem tag ausente ou flutuante).
2. Ausência de segredos literais hardcoded em variáveis `environment`.
3. Publicação de portas restrita à interface de loopback (`127.0.0.1:` / `[::1]:`).
4. Controles de contenção obrigatórios (`read_only: true`, `cap_drop: [ALL]`,
   `security_opt: [no-new-privileges:true]`, `tmpfs` limitado em `/tmp` com
   `noexec,nosuid,nodev,size=...`, sem `privileged: true`).
5. Poda de serviços obsoletos sem consumidor em `manifold-8/docker-compose.integrated.yml`.
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "dist",
        "build",
        "__pycache__",
    }
)

EXPECTED_COMPOSE_FILES = (
    REPO_ROOT / "arkhe-monorepo" / "manifold-8" / "docker-compose.integrated.yml",
    REPO_ROOT / "arkhe-monorepo" / "litho-verifier" / "docker-compose.yml",
)

MANIFOLD8_OBSOLETE_SERVICES = frozenset(
    {
        "postgres",
        "redis",
        "minio",
        "kafka",
        "zookeeper",
        "prometheus",
        "grafana",
        "verbal-dashboard",
    }
)

MANIFOLD8_ACTIVE_SERVICES = frozenset(
    {
        "event-processor",
        "roquo-sim",
        "glass5d-sim",
        "sqc-sim",
    }
)

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|ROOT_USER|ADMIN_USER)(?:$|_)",
    re.IGNORECASE,
)

# Aceita interpolação sem valor literal embutido: ${VAR}, ${VAR:-}, ${VAR-}, ${VAR:?msg}
PURE_ENV_INTERPOLATION_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-|:\?[^}]*|\?[^}]*)?\}$")

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
PINNED_VERSION_TAG_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-._][A-Za-z0-9._-]+)?$")
FLOATING_TAGS = frozenset({"latest", "alpine", "slim", "stable", "edge", "main", "master", "dev"})

LOOPBACK_SHORT_PORT_RE = re.compile(
    r"^(?:127\.0\.0\.1|\[::1\]):\d+(?:-\d+)?:\d+(?:-\d+)?(?:/(?:tcp|udp))?$"
)

_FROM_RE = re.compile(r"^\s*FROM\s+(.+?)\s*$", re.IGNORECASE)
_SIZE_OPT_RE = re.compile(r"^size=\d+[kmgKMG]?$")


def _strip_yaml_comment(line: str) -> str:
    """Remove comentário YAML (`# ...`) fora de aspas simples ou duplas."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    """Converte escalar YAML simples ou lista inline em valor Python."""
    value = raw.strip()
    if not value or value in {"~", "null", "Null", "NULL"}:
        return None
    if value in {"true", "True", "TRUE"}:
        return True
    if value in {"false", "False", "FALSE"}:
        return False
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if value.startswith("{") and value.endswith("}"):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def _split_yaml_key_value(content: str) -> tuple[str, str] | None:
    """Divide `chave: valor` respeitando aspas."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip().strip('"').strip("'")
                rest = content[idx + 1 :].strip()
                return key, rest
    return None


def _parse_yaml_fallback(text: str) -> dict[str, Any]:
    """Parser YAML stdlib determinístico para manifestos Docker Compose."""
    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.lstrip(" ")))

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return {}, index
        first_indent, first_content = lines[index]
        if first_content.startswith("- ") or first_content == "-":
            return parse_seq(index, first_indent)
        return parse_map(index, first_indent)

    def parse_seq(index: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(lines):
            indent, content = lines[index]
            if indent < seq_indent:
                break
            if indent > seq_indent or not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            index += 1
            if not rest:
                if index < len(lines) and lines[index][0] > seq_indent:
                    child, index = parse_block(index, lines[index][0])
                    items.append(child)
                else:
                    items.append(None)
                continue
            kv = _split_yaml_key_value(rest)
            if kv is not None and not (rest.startswith('"') or rest.startswith("'")):
                k, v = kv
                entry: dict[str, Any] = {}
                if v in {">", "|", ">-", "|-"}:
                    block_lines: list[str] = []
                    while index < len(lines) and lines[index][0] > seq_indent + 2:
                        block_lines.append(lines[index][1])
                        index += 1
                    entry[k] = (
                        " ".join(block_lines) if v.startswith(">") else "\n".join(block_lines)
                    )
                elif v:
                    entry[k] = _parse_yaml_scalar(v)
                elif index < len(lines) and lines[index][0] > seq_indent + 2:
                    entry[k], index = parse_block(index, lines[index][0])
                else:
                    entry[k] = None
                if index < len(lines) and lines[index][0] >= seq_indent + 2:
                    extra, index = parse_map(index, lines[index][0])
                    if isinstance(extra, dict):
                        entry.update(extra)
                items.append(entry)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, index

    def parse_map(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(lines):
            indent, content = lines[index]
            if indent < map_indent:
                break
            if indent > map_indent:
                break
            if content.startswith("- ") or content == "-":
                break
            kv = _split_yaml_key_value(content)
            if kv is None:
                raise ValueError(f"FAIL_CLOSED: linha YAML inválida: {content!r}")
            key, rest = kv
            index += 1
            if rest in {">", "|", ">-", "|-"}:
                block_lines: list[str] = []
                while index < len(lines) and lines[index][0] > map_indent:
                    block_lines.append(lines[index][1])
                    index += 1
                mapping[key] = (
                    " ".join(block_lines) if rest.startswith(">") else "\n".join(block_lines)
                )
            elif rest:
                mapping[key] = _parse_yaml_scalar(rest)
            elif index < len(lines) and lines[index][0] > map_indent:
                child, index = parse_block(index, lines[index][0])
                mapping[key] = child
            else:
                mapping[key] = None
        return mapping, index

    parsed, _ = parse_block(0, 0)
    if not isinstance(parsed, dict):
        raise ValueError("FAIL_CLOSED: manifesto Docker Compose deve ter objeto raiz YAML")
    return parsed


def load_compose_document(text: str) -> dict[str, Any]:
    """Carrega YAML via PyYAML quando disponível, com fallback stdlib determinístico."""
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _parse_yaml_fallback(text)
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("FAIL_CLOSED: manifesto Docker Compose deve ter objeto raiz YAML")
    return data


def discover_compose_files(repo_root: pathlib.Path = REPO_ROOT) -> list[pathlib.Path]:
    """Descobre todos os arquivos Docker Compose do repositório."""
    found: list[pathlib.Path] = []
    for path in sorted(repo_root.rglob("*compose*.y*ml")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            found.append(path)
    return found


def discover_dockerfiles(repo_root: pathlib.Path = REPO_ROOT) -> list[pathlib.Path]:
    """Descobre todos os arquivos `Dockerfile*` no repositório."""
    found: list[pathlib.Path] = []
    for path in sorted(repo_root.rglob("Dockerfile*")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            found.append(path)
    return found


def _uses_latest_tag(image_ref: str) -> bool:
    """Retorna True se a referência de imagem usa `:latest`."""
    ref = image_ref.strip().strip("'\"")
    without_digest = ref.split("@", 1)[0]
    last_segment = without_digest.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    tag = last_segment.rsplit(":", 1)[1].lower()
    return tag == "latest"


def _has_bounded_tmpfs(tmpfs_cfg: Any) -> bool:
    """Verifica presença de `tmpfs` limitado em `/tmp` com `size=`, `noexec`, `nosuid`, `nodev`."""
    if tmpfs_cfg is None:
        return False
    entries = [tmpfs_cfg] if isinstance(tmpfs_cfg, str) else list(tmpfs_cfg)
    for raw in entries:
        text = str(raw).strip()
        if not text.startswith("/tmp:"):
            continue
        opts = [opt.strip() for opt in text.split(":", 1)[1].split(",") if opt.strip()]
        has_size = any(_SIZE_OPT_RE.match(opt) for opt in opts)
        required_flags = {"noexec", "nosuid", "nodev"}
        if has_size and required_flags.issubset(set(opts)):
            return True
    return False


def validate_dockerfile_no_latest(path: pathlib.Path) -> list[str]:
    """Audita instruções `FROM` de um Dockerfile contra `:latest`."""
    violations: list[str] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = _FROM_RE.match(raw_line)
        if not match:
            continue
        tokens = match.group(1).split()
        image_token: str | None = None
        for tok in tokens:
            if tok.startswith("--"):
                continue
            image_token = tok
            break
        if image_token and _uses_latest_tag(image_token):
            violations.append(
                f"FAIL_CLOSED [{path}:{lineno}]: instrução FROM usa tag mutável ':latest' ({image_token})"
            )
    return violations


def audit_compose_document(doc: dict[str, Any], source_label: str) -> list[str]:
    """Audita um documento Docker Compose segundo o contrato Prod-Hardened."""
    violations: list[str] = []
    services = doc.get("services")
    if not isinstance(services, dict) or not services:
        return [f"FAIL_CLOSED [{source_label}]: seção 'services' ausente ou vazia"]

    for svc_name, raw_svc in services.items():
        if not isinstance(raw_svc, dict):
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: definição de serviço inválida"
            )
            continue

        # 1. Pinagem de imagem (quando `image:` é declarado)
        image = raw_svc.get("image")
        if image is not None:
            image_str = str(image).strip()
            if not image_str:
                violations.append(f"FAIL_CLOSED [{source_label}:{svc_name}]: campo 'image' vazio")
            elif not DIGEST_RE.search(image_str):
                # Verifica tag explícita após a última barra
                last_segment = image_str.rsplit("/", 1)[-1]
                if ":" not in last_segment:
                    violations.append(
                        f"FAIL_CLOSED [{source_label}:{svc_name}]: imagem sem tag/digest pinado: {image_str!r}"
                    )
                else:
                    tag = last_segment.rsplit(":", 1)[-1]
                    if tag.lower() in FLOATING_TAGS or not PINNED_VERSION_TAG_RE.match(tag):
                        violations.append(
                            f"FAIL_CLOSED [{source_label}:{svc_name}]: tag de imagem mutável/não pinada: {image_str!r}"
                        )

        # 2. Ausência de segredos literais em `environment`
        env = raw_svc.get("environment")
        env_pairs: list[tuple[str, str | None]] = []
        if isinstance(env, dict):
            for k, v in env.items():
                env_pairs.append((str(k), None if v is None else str(v)))
        elif isinstance(env, list):
            for item in env:
                item_str = str(item)
                if "=" in item_str:
                    k, v = item_str.split("=", 1)
                    env_pairs.append((k.strip(), v.strip()))
                else:
                    env_pairs.append((item_str.strip(), None))

        for env_key, env_val in env_pairs:
            if not SENSITIVE_ENV_KEY_RE.search(env_key):
                continue
            if env_val is None or env_val == "":
                continue
            if not PURE_ENV_INTERPOLATION_RE.match(env_val):
                violations.append(
                    f"FAIL_CLOSED [{source_label}:{svc_name}]: segredo literal em '{env_key}' "
                    "(use referência de ambiente `${VAR}` sem valor hardcoded)"
                )

        # 3. Portas publicadas restritas a loopback (127.0.0.1 / [::1])
        ports = raw_svc.get("ports") or []
        if isinstance(ports, list):
            for port_entry in ports:
                if isinstance(port_entry, dict):
                    host_ip = str(port_entry.get("host_ip", "")).strip()
                    if host_ip not in {"127.0.0.1", "::1"}:
                        violations.append(
                            f"FAIL_CLOSED [{source_label}:{svc_name}]: porta longa sem host_ip loopback: {port_entry!r}"
                        )
                else:
                    port_str = str(port_entry).strip()
                    if not LOOPBACK_SHORT_PORT_RE.match(port_str):
                        violations.append(
                            f"FAIL_CLOSED [{source_label}:{svc_name}]: bind de porta exposto fora de 127.0.0.1: {port_str!r}"
                        )

        # 4. Controles Prod-Hardened obrigatórios
        if raw_svc.get("privileged") is True:
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: 'privileged: true' é proibido"
            )

        if raw_svc.get("read_only") is not True:
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: 'read_only: true' obrigatório"
            )

        cap_drop = raw_svc.get("cap_drop")
        cap_drop_values = (
            {str(c).upper() for c in cap_drop} if isinstance(cap_drop, list) else set()
        )
        if "ALL" not in cap_drop_values:
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: 'cap_drop: [ALL]' obrigatório"
            )

        security_opt = raw_svc.get("security_opt")
        sec_opt_values = (
            {str(opt).strip().lower() for opt in security_opt}
            if isinstance(security_opt, list)
            else set()
        )
        if not (sec_opt_values & {"no-new-privileges:true", "no-new-privileges=true"}):
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: 'security_opt: [no-new-privileges:true]' obrigatório"
            )

        if not _has_bounded_tmpfs(raw_svc.get("tmpfs")):
            violations.append(
                f"FAIL_CLOSED [{source_label}:{svc_name}]: 'tmpfs' limitado em '/tmp' com "
                "'noexec,nosuid,nodev,size=...' obrigatório"
            )

    return violations


def test_expected_compose_manifests_are_discovered() -> None:
    """Garante que os manifestos alvo do repositório são descobertos pelo contrato."""
    discovered = set(discover_compose_files())
    for expected in EXPECTED_COMPOSE_FILES:
        assert expected in discovered, f"Manifesto Compose esperado ausente: {expected}"

    dockerfiles = discover_dockerfiles()
    assert dockerfiles, "Nenhum Dockerfile encontrado no repositório"


def test_all_dockerfiles_forbid_latest_tag() -> None:
    """Garante que nenhum Dockerfile do repositório usa tag mutável `:latest`."""
    violations: list[str] = []
    for dockerfile in discover_dockerfiles():
        violations.extend(validate_dockerfile_no_latest(dockerfile))
    assert violations == [], "Violações em Dockerfiles:\n" + "\n".join(
        f"  - {item}" for item in violations
    )


def test_all_repository_compose_manifests_pass_prod_hardened_contract() -> None:
    """Teste consumidor fail-closed: todo manifesto Compose do repo deve cumprir Prod-Hardened."""
    compose_files = discover_compose_files()
    assert compose_files, "Nenhum manifesto Docker Compose encontrado no repositório"

    all_violations: list[str] = []
    for compose_path in compose_files:
        rel = compose_path.relative_to(REPO_ROOT).as_posix()
        doc = load_compose_document(compose_path.read_text(encoding="utf-8"))
        all_violations.extend(audit_compose_document(doc, rel))

    assert all_violations == [], "Violações Prod-Hardened detectadas:\n" + "\n".join(
        f"  - {item}" for item in all_violations
    )


def test_manifold8_compose_prunes_consumerless_obsolete_services() -> None:
    """Garante remoção dos serviços obsoletos sem consumidor e preservação dos simuladores ativos."""
    compose_path = REPO_ROOT / "arkhe-monorepo" / "manifold-8" / "docker-compose.integrated.yml"
    doc = load_compose_document(compose_path.read_text(encoding="utf-8"))
    services = doc.get("services")
    assert isinstance(services, dict)
    service_names = set(services.keys())

    leaked_obsolete = sorted(service_names & MANIFOLD8_OBSOLETE_SERVICES)
    assert leaked_obsolete == [], (
        f"FAIL_CLOSED: serviços obsoletos sem consumidor ainda presentes em manifold-8: {leaked_obsolete}"
    )

    missing_active = sorted(MANIFOLD8_ACTIVE_SERVICES - service_names)
    assert missing_active == [], (
        f"FAIL_CLOSED: serviços ativos de simulação ausentes em manifold-8: {missing_active}"
    )


def test_negative_guards_reject_latest_secrets_public_binds_and_missing_hardening(
    tmp_path: pathlib.Path,
) -> None:
    """Testes negativos sintéticos: cada controle deve falhar fechado diante de violações."""
    bad_dockerfile = tmp_path / "Dockerfile.bad"
    bad_dockerfile.write_text("FROM python:latest AS builder\n", encoding="utf-8")
    df_violations = validate_dockerfile_no_latest(bad_dockerfile)
    assert len(df_violations) == 1
    assert ":latest" in df_violations[0]

    bad_compose = """
services:
  legacy-app:
    image: minio/minio:latest
    environment:
      MINIO_ROOT_PASSWORD: minioadmin
      API_TOKEN: ${API_TOKEN:-hardcoded_fallback}
    ports:
      - "9000:9000"
    tmpfs:
      - /tmp
"""
    doc = load_compose_document(bad_compose)
    violations = audit_compose_document(doc, "synthetic/bad-compose.yml")
    joined = "\n".join(violations)

    assert "tag de imagem mutável/não pinada" in joined
    assert "segredo literal em 'MINIO_ROOT_PASSWORD'" in joined
    assert "segredo literal em 'API_TOKEN'" in joined
    assert "bind de porta exposto fora de 127.0.0.1" in joined
    assert "'read_only: true' obrigatório" in joined
    assert "'cap_drop: [ALL]' obrigatório" in joined
    assert "'security_opt: [no-new-privileges:true]' obrigatório" in joined
    assert "'tmpfs' limitado em '/tmp'" in joined


def test_positive_control_hardened_service_with_pinned_digest_passes() -> None:
    """Controle positivo: serviço endurecido com digest SHA-256, loopback e env interpolada passa."""
    good_compose = """
services:
  hardened-svc:
    image: python:3.12.8-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    environment:
      - ARKHE_API_KEY=${ARKHE_API_KEY:-}
      - PYTHONUNBUFFERED=1
    ports:
      - "127.0.0.1:8000:8000"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:noexec,nosuid,nodev,size=64m
"""
    doc = load_compose_document(good_compose)
    assert audit_compose_document(doc, "synthetic/good-compose.yml") == []
