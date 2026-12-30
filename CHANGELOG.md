# Changelog — Arkhe

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Versionamento Semântico](https://semver.org/lang/pt-BR/spec/v2.0.0.html).

---

## [Não publicado]

### Adicionado
- Guarda *fail-closed* de branch padrão (`require_default_branch`, `allowed_branch`) e validação obrigatória de entrada em `CHANGELOG.md` (`require_changelog_entry`, `changelog_path`) no workflow reutilizável `.github/workflows/reusable-release-publish.yml`.
- Auditoria obrigatória de convergência de SHA de `reusable-release-publish.yml` contra o hub (`--max-lag-commits 0`) em `tools/scripts/guardrail-hub-manifest.json` e `tools/scripts/check_guardrail_hub_drift.py`.
- Arquivo `CHANGELOG.md` canônico em `pt-BR` na raiz do repositório hub `arkhe`.

### Segurança
- Bloqueio *fail-closed* de publicação de releases fora da branch padrão ou sem seção correspondente não vazia em `CHANGELOG.md`.
- Bloqueio de digests SHA-256 triviais (*placeholder*) em `validateUsfSignedArtifact()` e nos endpoints `/api/usf` e `/api/chain-inspect` do `arkhe-computer`.
