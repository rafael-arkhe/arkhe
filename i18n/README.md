# Pipeline de Templates Compartilhados e Dicionário `pt-BR`

Este diretório contém os catálogos, templates e manifesto de localização em **português do Brasil (`pt-BR`)** do repositório `arkhe`, processados pelo pacote compartilhado `@arkhe/i18n-kit` v2.0.0 (mantido em `rafael-arkhe/arkhe-chain/packages/i18n-kit`).

## Estrutura

```text
i18n/
├── catalogs/
│   ├── common.pt-BR.json         # Termos canônicos compartilhados (Schema v2.0.0)
│   └── catedral.pt-BR.json       # Catálogo de dashboards Catedral OS / Sophia
├── templates/
│   └── catedral/*.tpl.html       # Templates parametrizados com marcadores {{t "chave"}}
├── manifest.json                 # Mapa de templates, catálogos e saídas HTML
└── package.json                  # Referência versionada a @arkhe/i18n-kit ^2.0.0
```

## Comandos

Com um clone local de `rafael-arkhe/arkhe-chain` ao lado deste repositório (ou via `@arkhe/i18n-kit` instalado):

### 1. Gerar artefatos HTML (build determinístico)

```bash
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs build --repo-root .
```

### 2. Verificar integridade, glossário e drift (usado em CI)

```bash
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs --check --repo-root .
```
