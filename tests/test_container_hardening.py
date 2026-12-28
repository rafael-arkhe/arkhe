"""Contrato fail-closed de endurecimento Prod-Hardened para containers em `rafael-arkhe/arkhe`.

Valida todos os arquivos `docker-compose*.yml`/`docker-compose*.yaml` e `Dockerfile*`
do repositório contra regressões de segurança:
1. Proíbe tag `:latest` em qualquer `image:` de compose ou instrução `FROM` de Dockerfile.
2. Proíbe senhas hardcoded em `POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD` e
   `GF_SECURITY_ADMIN_PASSWORD` (exige interpolação fail-closed `${VAR:?...}`).
3. Exige bind loopback `127.0.0.1:` em todas as portas publicadas (`ports`).
4. Exige `security_opt: ["no-new-privileges:true"]`, `cap_drop: ["ALL"]`,
   `read_only: true` e `tmpfs` limitado (`/tmp:size=...,noexec,nosuid,nodev`) em todo serviço.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any

import pytest

try:
    import yaml as _pyyaml
except ImportError:
    _pyyaml = None  # type: ignore[assignment]

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

IGNORED_DIRS = {
    ".git",
    ".lake",
    ".venv",
    "node_modules",
    "target",
    "__pycache__",
}

REQUIRED_ENV_SECRET_VARS = (
    "POSTGRES_PASSWORD",
    "MINIO_ROOT_PASSWORD",
    "GF_SECURITY_ADMIN_PASSWORD",
)

EXPECTED_COMPOSE_FILES = (
    "arkhe-monorepo/manifold-8/docker-compose.integrated.yml",
    "arkhe-monorepo/litho-verifier/docker-compose.yml",
)

_FROM_RE = re.compile(r"^\s*FROM\s+(.+?)\s*$", re.IGNORECASE)
_SIZE_OPT_RE = re.compile(r"^size=\d+[kmgKMG]?$")


def _strip_yaml_comment(line: str) -> str:
    """Remove comentários `# ...` fora de aspas simples ou duplas."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    """Converte escalares e listas inline (flow sequence) de YAML em valores Python."""
    val = raw.strip()
    if val == "":
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        for ch in inner:
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
            elif ch == "," and not in_single and not in_double:
                items.append(_parse_yaml_scalar("".join(buf)))
                buf = []
            else:
                buf.append(ch)
        if buf:
            items.append(_parse_yaml_scalar("".join(buf)))
        return items
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    lower = val.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    return val


def _split_yaml_key_value(text: str) -> tuple[str, str] | None:
    """Divide `chave: valor` respeitando aspas."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip().strip("'\""), text[idx + 1 :].strip()
    return None


def _parse_compose_services_stdlib(text: str) -> dict[str, dict[str, Any]]:
    """Parser stdlib determinístico para extrair `services:` de arquivos docker-compose."""
    lines = text.splitlines()
    services: dict[str, dict[str, Any]] = {}
    in_services = False
    services_indent = -1
    current_service: str | None = None
    service_indent = -1
    current_attr: str | None = None
    attr_indent = -1
    skip_block_indent: int | None = None

    for raw_line in lines:
        if not raw_line.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = _strip_yaml_comment(raw_line).strip()
        if not stripped:
            continue

        if skip_block_indent is not None:
            if indent > skip_block_indent:
                continue
            skip_block_indent = None

        if not in_services:
            if stripped == "services:":
                in_services = True
                services_indent = indent
            continue

        if indent <= services_indent:
            break

        if current_service is None or indent <= service_indent:
            kv = _split_yaml_key_value(stripped)
            if kv is None:
                continue
            svc_name, svc_val = kv
            if svc_val == "":
                current_service = svc_name
                service_indent = indent
                services[current_service] = {}
                current_attr = None
                attr_indent = -1
            continue

        if current_attr is None or indent <= attr_indent:
            kv = _split_yaml_key_value(stripped)
            if kv is None:
                continue
            attr_name, attr_val = kv
            current_attr = attr_name
            attr_indent = indent
            if attr_val in (">", "|", ">-", "|-", ">+", "|+"):
                services[current_service][attr_name] = ""
                skip_block_indent = attr_indent
            elif attr_val == "":
                services[current_service][attr_name] = None
            else:
                services[current_service][attr_name] = _parse_yaml_scalar(attr_val)
            continue

        # Conteúdo aninhado do atributo atual (lista ou mapeamento)
        if stripped.startswith("- ") or stripped == "-":
            item_raw = stripped[2:].strip() if stripped.startswith("- ") else ""
            existing = services[current_service].get(current_attr)
            if not isinstance(existing, list):
                existing = []
                services[current_service][current_attr] = existing
            kv_item = _split_yaml_key_value(item_raw)
            if kv_item is not None and not (
                item_raw.startswith('"') or item_raw.startswith("'") or item_raw.startswith("/")
            ):
                k, v = kv_item
                if k in ("host_ip", "published", "target", "protocol", "mode"):
                    existing.append({k: _parse_yaml_scalar(v)})
                    continue
            existing.append(_parse_yaml_scalar(item_raw))
        else:
            existing = services[current_service].get(current_attr)
            kv = _split_yaml_key_value(stripped)
            if kv is not None:
                k, v = kv
                if isinstance(existing, list) and existing and isinstance(existing[-1], dict):
                    existing[-1][k] = _parse_yaml_scalar(v)
                else:
                    if not isinstance(existing, dict):
                        existing = {}
                        services[current_service][current_attr] = existing
                    existing[k] = _parse_yaml_scalar(v)

    return services


def load_compose_services(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    """Carrega o mapeamento `services` de um arquivo docker-compose."""
    text = path.read_text(encoding="utf-8")
    if _pyyaml is not None:
        doc = _pyyaml.safe_load(text)
        if not isinstance(doc, dict):
            return {}
        raw_services = doc.get("services") or {}
        if not isinstance(raw_services, dict):
            return {}
        return {
            str(name): (cfg if isinstance(cfg, dict) else {}) for name, cfg in raw_services.items()
        }
    return _parse_compose_services_stdlib(text)


def discover_compose_files(root: pathlib.Path = REPO_ROOT) -> list[pathlib.Path]:
    """Descobre todos os arquivos `docker-compose*.yml` e `docker-compose*.yaml` no repositório."""
    found: list[pathlib.Path] = []
    for path in root.rglob("docker-compose*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix in (".yml", ".yaml"):
            found.append(path)
    return sorted(found)


def discover_dockerfiles(root: pathlib.Path = REPO_ROOT) -> list[pathlib.Path]:
    """Descobre todos os arquivos `Dockerfile*` no repositório."""
    found: list[pathlib.Path] = []
    for path in root.rglob("Dockerfile*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file():
            found.append(path)
    return sorted(found)


def _uses_latest_tag(image_ref: str) -> bool:
    """Retorna True se a referência de imagem usa `:latest`."""
    ref = image_ref.strip().strip("'\"")
    without_digest = ref.split("@", 1)[0]
    last_segment = without_digest.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    tag = last_segment.rsplit(":", 1)[1].lower()
    return tag == "latest"


def _normalize_environment(env: Any) -> dict[str, str]:
    """Normaliza `environment` (dict ou lista KEY=VAL) para um dicionário plano."""
    result: dict[str, str] = {}
    if isinstance(env, dict):
        for k, v in env.items():
            result[str(k)] = "" if v is None else str(v)
    elif isinstance(env, list):
        for item in env:
            text = str(item)
            if "=" in text:
                k, v = text.split("=", 1)
                result[k.strip()] = v.strip()
            else:
                result[text.strip()] = ""
    return result


def _is_fail_closed_env_ref(var_name: str, value: str) -> bool:
    """Verifica se o valor usa interpolação obrigatória fail-closed `${VAR:?...}`."""
    pattern = rf"^\$\{{{re.escape(var_name)}:\?[^}}]+\}}$"
    return re.match(pattern, value.strip()) is not None


def _is_loopback_port_entry(entry: Any) -> bool:
    """Verifica se um mapeamento de porta está restrito a `127.0.0.1:`."""
    if isinstance(entry, dict):
        return str(entry.get("host_ip", "")).strip() == "127.0.0.1"
    return str(entry).strip().startswith("127.0.0.1:")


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
                f"{path}:{lineno}: instrução FROM usa tag mutável ':latest' ({image_token})"
            )
    return violations


def validate_compose_hardening(path: pathlib.Path) -> list[str]:
    """Valida todas as regras Prod-Hardened em um arquivo docker-compose."""
    services = load_compose_services(path)
    violations: list[str] = []
    if not services:
        violations.append(f"{path}: nenhum serviço encontrado sob 'services:'")
        return violations

    for svc_name, cfg in services.items():
        prefix = f"{path} [serviço '{svc_name}']"

        # 1. Imagem sem :latest
        image = cfg.get("image")
        if isinstance(image, str) and _uses_latest_tag(image):
            violations.append(f"{prefix}: 'image' usa tag mutável ':latest' ({image})")

        # 2. Senhas fail-closed sem valor hardcoded
        env_map = _normalize_environment(cfg.get("environment"))
        for secret_var in REQUIRED_ENV_SECRET_VARS:
            if secret_var in env_map and not _is_fail_closed_env_ref(
                secret_var, env_map[secret_var]
            ):
                violations.append(
                    f"{prefix}: variável sensível '{secret_var}' deve usar interpolação "
                    f"fail-closed '${{{secret_var}:?...}}' (encontrado: {env_map[secret_var]!r})"
                )

        # 3. Portas restritas ao loopback 127.0.0.1:
        ports = cfg.get("ports") or []
        if isinstance(ports, list):
            for port_entry in ports:
                if not _is_loopback_port_entry(port_entry):
                    violations.append(
                        f"{prefix}: porta publicada sem bind loopback '127.0.0.1:' ({port_entry!r})"
                    )

        # 4. security_opt: ["no-new-privileges:true"]
        sec_opt = cfg.get("security_opt") or []
        sec_opt_list = [sec_opt] if isinstance(sec_opt, str) else list(sec_opt)
        if "no-new-privileges:true" not in [str(x).strip() for x in sec_opt_list]:
            violations.append(f"{prefix}: ausente security_opt 'no-new-privileges:true'")

        # 5. cap_drop: ["ALL"]
        cap_drop = cfg.get("cap_drop") or []
        cap_drop_list = [cap_drop] if isinstance(cap_drop, str) else list(cap_drop)
        if "ALL" not in [str(x).strip() for x in cap_drop_list]:
            violations.append(f"{prefix}: ausente cap_drop 'ALL'")

        # 6. read_only: true
        if cfg.get("read_only") is not True:
            violations.append(f"{prefix}: ausente ou inválido 'read_only: true'")

        # 7. tmpfs limitado em /tmp
        if not _has_bounded_tmpfs(cfg.get("tmpfs")):
            violations.append(
                f"{prefix}: ausente tmpfs limitado em '/tmp:size=64m,noexec,nosuid,nodev'"
            )

    return violations


def test_expected_compose_and_dockerfiles_are_discovered() -> None:
    compose_files = discover_compose_files()
    rel_compose = {p.relative_to(REPO_ROOT).as_posix() for p in compose_files}
    for expected in EXPECTED_COMPOSE_FILES:
        assert expected in rel_compose, f"Arquivo compose esperado não encontrado: {expected}"

    dockerfiles = discover_dockerfiles()
    assert dockerfiles, "Nenhum Dockerfile encontrado no repositório"


def test_all_dockerfiles_forbid_latest_tag() -> None:
    violations: list[str] = []
    for dockerfile in discover_dockerfiles():
        violations.extend(validate_dockerfile_no_latest(dockerfile))
    assert not violations, "Violações em Dockerfiles:\n" + "\n".join(violations)


def test_all_compose_files_meet_prod_hardened_contract() -> None:
    violations: list[str] = []
    for compose_file in discover_compose_files():
        violations.extend(validate_compose_hardening(compose_file))
    assert not violations, "Violações Prod-Hardened em docker-compose:\n" + "\n".join(violations)


def test_negative_validator_rejects_latest_hardcoded_secrets_open_ports_and_missing_hardening(
    tmp_path: pathlib.Path,
) -> None:
    """Teste negativo fail-closed garantindo que o contrato detecta cada classe de regressão."""
    bad_dockerfile = tmp_path / "Dockerfile.bad"
    bad_dockerfile.write_text("FROM python:latest AS builder\n", encoding="utf-8")
    df_violations = validate_dockerfile_no_latest(bad_dockerfile)
    assert len(df_violations) == 1
    assert ":latest" in df_violations[0]

    bad_compose = tmp_path / "docker-compose.bad.yml"
    bad_compose.write_text(
        """
services:
  insecure-db:
    image: minio/minio:latest
    environment:
      POSTGRES_PASSWORD: arkhe_password
      MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:-minioadmin}
      GF_SECURITY_ADMIN_PASSWORD: admin
    ports:
      - "5432:5432"
      - "0.0.0.0:9000:9000"
    tmpfs:
      - "/tmp"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    violations = validate_compose_hardening(bad_compose)
    joined = "\n".join(violations)
    assert ":latest" in joined
    assert "POSTGRES_PASSWORD" in joined
    assert "MINIO_ROOT_PASSWORD" in joined
    assert "GF_SECURITY_ADMIN_PASSWORD" in joined
    assert "5432:5432" in joined
    assert "0.0.0.0:9000:9000" in joined
    assert "no-new-privileges:true" in joined
    assert "cap_drop 'ALL'" in joined
    assert "read_only: true" in joined
    assert "tmpfs limitado" in joined


@pytest.mark.parametrize(
    "compose_text",
    [
        """
services:
  hardened-svc:
    image: minio/minio:RELEASE.2025-04-22T22-12-26Z
    environment:
      MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:?Defina MINIO_ROOT_PASSWORD}
    ports:
      - "127.0.0.1:9000:9000"
    security_opt:
      - "no-new-privileges:true"
    cap_drop:
      - "ALL"
    read_only: true
    tmpfs:
      - "/tmp:size=64m,noexec,nosuid,nodev"
""",
        """
services:
  hardened-inline:
    image: postgres:15-alpine
    environment:
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?Defina POSTGRES_PASSWORD}
    ports:
      - "127.0.0.1:5432:5432"
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    read_only: true
    tmpfs: ["/tmp:size=64m,noexec,nosuid,nodev"]
""",
    ],
)
def test_positive_validator_accepts_prod_hardened_compose(
    tmp_path: pathlib.Path, compose_text: str
) -> None:
    good_compose = tmp_path / "docker-compose.good.yml"
    good_compose.write_text(compose_text.strip() + "\n", encoding="utf-8")
    assert validate_compose_hardening(good_compose) == []
