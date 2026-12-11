# Glossário Canônico e Política de Idioma (`pt-BR`)

Este documento define a política oficial de idioma em **português do Brasil (`pt-BR`)** para os cinco repositórios do ecossistema Arkhe (`arkhe`, `arkhe-chain`, `arkhe-os`, `arkhe-solana` e `quadratic-agi`).

## 1. Política Oficial de `pt-BR`

1. **Idioma padrão**: Toda nova documentação (`README.md`, `docs/**`), textos de interface (HTML, componentes de UI, catálogos i18n), guias operacionais (`AGENTS.md`, `CONTRIBUTING.md`, `CLAUDE.md`) e mensagens voltadas a pessoas usuárias ou desenvolvedoras devem ser escritos em **português do Brasil (`pt-BR`)**.
2. **Atributo de idioma em HTML**: Todo documento `.html` ou `.htm` deve declarar explicitamente `<html lang="pt-BR">` no elemento raiz.
3. **Proibição de variantes `pt-PT`**: Não introduzir arquivos de catálogo `pt-PT` (como `pt-PT.ts` ou `pt_PT.json`) nem termos exclusivos de português europeu (lusitanismos) em textos de interface ou documentação.
4. **Preservação de código e identificadores**: Blocos de código cercados (`` ``` `` / `~~~`), código inline (`` `...` ``), nomes de crates Rust, símbolos de API, flags de CLI, variáveis de ambiente e URLs permanecem em seu formato técnico original.
5. **Governança por baseline**: A dívida histórica já existente em cada repositório é registrada em `.github/ptbr-hygiene-expected.txt`. O verificador automatizado (`tools/scripts/check_ptbr_hygiene.py`) bloqueia qualquer nova regressão e exige a remoção da entrada no baseline assim que um arquivo legado for corrigido.

---

## 2. Tabela de Equivalências (`pt-PT` → `pt-BR`)

Utilize sempre o termo da coluna **`pt-BR` (oficial)** em vez da variante europeia:

| Termo `pt-PT` (evitar) | Termo `pt-BR` (oficial) | Contexto típico |
|---|---|---|
| `acção` / `acções` | `ação` / `ações` | Fluxos de UI, auditoria e governança |
| `actualização` / `actualizações` | `atualização` / `atualizações` | Releases, updater e notas de versão |
| `actualizar` | `atualizar` | Botões, instruções e CLI |
| `artefacto` / `artefactos` | `artefato` / `artefatos` | Builds, provas, bundles e CI |
| `canónico` / `canónica` | `canônico` / `canônica` | CBOR, glossário e representações |
| `consola` / `consolas` | `console` / `consoles` | Terminal e painéis operacionais |
| `controlo` / `controlos` | `controle` / `controles` | Segurança, acesso e HITL |
| `descarregar` | `baixar` | Downloads de bundles e provas |
| `directório` / `directórios` | `diretório` / `diretórios` | Estrutura de arquivos |
| `ecrã` / `ecrãs` | `tela` / `telas` | Interfaces gráficas e protótipos |
| `ficheiro` / `ficheiros` | `arquivo` / `arquivos` | Documentos, hashes e repositórios |
| `inspecção` / `inspecções` | `inspeção` / `inspeções` | Verificação de modelos e artefatos |
| `monotónico` / `monotónica` | `monotônico` / `monotônica` | Timestamps e invariantes (Gravity-1) |
| `paragem` / `paragens` | `parada` / `paradas` | Contenção e encerramento seguro |
| `protecção` / `protecções` | `proteção` / `proteções` | Núcleo, chaves e isolamento |
| `registo` / `registos` | `registro` / `registros` | Ledger, auditoria e logs |
| `registado` / `registada` | `registrado` / `registrada` | Entradas gravadas em cadeia |
| `reproducibilidade` | `reprodutibilidade` | Builds determinísticos e vetores |
| `secção` / `secções` | `seção` / `seções` | Navegação e documentação |
| `utilizador` / `utilizadores` | `usuário` / `usuários` | Contas, permissões e UX |
| `a aguardar` | `aguardando` | Estados de carregamento |
| `a auditar` | `auditando` | Estados de inspeção |
| `a consultar` | `consultando` | Estados de busca |
| `a verificar` | `verificando` | Estados de validação criptográfica |

---

## 3. Termos Técnicos Preservados em Inglês

Os termos abaixo são padrões internacionais de engenharia, criptografia, protocolos ou nomes próprios do ecossistema e **devem ser preservados em inglês** (sem tradução forçada):

- **Criptografia e provas**: `SHA-256`, `SHA3-256`, `SHA3`, `BLAKE3`, `Ed25519`, `ML-DSA`, `ECDSA`, `secp256k1`, `BIP-340`, `Schnorr`, `MMR` (Merkle Mountain Range), `STARK`, `ZK`, `CBOR`, `trust root`, `proof bundle`, `receipt`.
- **Execução, binários e WebAssembly**: `WASM`, `WebAssembly`, `FFI`, `ABI`, `C-ABI`, `GGUF`, `runtime`, `sandbox`, `container`, `workspace`, `crate`, `lockfile`.
- **Segurança, hardware e cadeia de suprimentos**: `TEE`, `TPM`, `HSM`, `SGX`, `SEV-SNP`, `TDX`, `PCR`, `TLS`, `TLSNotary`, `OIDC`, `PKCE`, `JWT`, `DID`, `KMS`, `OCSP`, `CRL`, `SLSA`, `RFC`, `NIST`, `ISO/IEC`, `FIPS`, `Cosign`, `Rekor`, `Fulcio`, `Fail-Closed`, `Zero-Copy`.
- **Protocolos, redes e componentes Arkhe**: `MCP`, `Nostr`, `Radicle`, `Hashtree`, `Blossom`, `WormGraph`, `TemporalChain`, `Diffoscope`, `Nix`, `Tauri`, `Arkhe OS`, `Arkhe Cockpit`, `Arkhe Protocol Engine`, `Catedral OS`, `PIX`, `SPI`.
- **Fluxo de desenvolvimento**: `git`, `commit`, `branch`, `pull request` (`PR`), `push`, `merge`, `CI`, `pre-commit`, `lint`, `clippy`, `rustfmt`, `ruff`, `biome`.

---

## 4. Verificação Local e Contrato de Baseline

Cada um dos cinco repositórios inclui:

- `tools/scripts/check_ptbr_hygiene.py`: verificador em Python 3.10+ usando exclusivamente a biblioteca padrão (sem dependências externas, execução offline).
- `.github/ptbr-hygiene-expected.txt`: contrato explícito de dívida conhecida no formato `<regra>:<caminho-relativo>`.

### Como executar localmente

Na raiz de qualquer um dos cinco repositórios:

```bash
python3 tools/scripts/check_ptbr_hygiene.py
```

Em `rafael-arkhe/arkhe`, o verificador também é executado via `pre-commit`:

```bash
pre-commit run ptbr-hygiene --all-files
```

### Regras verificadas automaticamente

1. **`html-lang`**: exige `<html lang="pt-BR">` em documentos `.html` e `.htm`.
2. **`pt-pt-file` e `pt-pt-term`**: bloqueia arquivos nomeados com `pt-PT`/`pt_PT` e termos da tabela `pt-PT` fora de blocos de código, apontando arquivo, linha e termo recomendado em `pt-BR`.
3. **`doc-lang`**: verifica se a documentação em `README.md` e `docs/**/*.md` está redigida em português (`pt-BR`) fora de blocos de código e termos técnicos preservados.

### Como reduzir o baseline

Quando um arquivo listado em `.github/ptbr-hygiene-expected.txt` for traduzido ou corrigido para `pt-BR`, o script detectará a entrada obsoleta e instruirá a remoção da linha correspondente em `.github/ptbr-hygiene-expected.txt`, garantindo evolução contínua rumo a 100% de conformidade.
