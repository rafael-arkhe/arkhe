# Contribuindo com o Arkhe

Obrigado pelo interesse em contribuir com o ecossistema Arkhe!

## Política Linguística `pt-BR` e Glossário Canônico

Todo conteúdo voltado a usuários, interfaces HTML (`<html lang="pt-BR">`), catálogos de tradução i18n e documentação em português deve seguir o glossário canônico centralizado:

- **Glossário versionado (JSON):** [`governance/ptbr-glossary.v1.json`](governance/ptbr-glossary.v1.json)
- **Referência legível:** [`docs/GLOSSARIO-PT-BR.md`](docs/GLOSSARIO-PT-BR.md)
- **Workflow de governança em CI:** `.github/workflows/ptbr-governance.yml` (invocando `.github/workflows/reusable-ptbr-guard.yml`)

### Validação Local Antes de Abrir um Pull Request

```bash
python3 tools/scripts/generate_ptbr_glossary_doc.py --check
python3 tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json
```

### Como Atualizar a Linha de Base (`.github/ptbr-baseline.json`)

O arquivo `.github/ptbr-baseline.json` registra exclusivamente dívidas legadas conhecidas para impedir novas regressões sem bloquear correções incrementais. Sempre que você quitar uma dívida legada (corrigir `lang="pt-BR"`, traduzir chaves i18n ou remover termos `pt-PT`), reduza a linha de base executando:

```bash
python3 tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json \
  --update-baseline
```

Consulte [`AGENTS.md`](AGENTS.md) para os demais comandos de lint, formatação e testes locais.
