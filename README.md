> [!WARNING]
> **Repositório consolidado e em processo de arquivamento (somente leitura):**
> O desenvolvimento ativo do ecossistema Arkhe foi consolidado no monorepo unificado [**`rafael-arkhe/arkhe-chain`**](https://github.com/rafael-arkhe/arkhe-chain), preservando o histórico Git:
> - Provas formais Lean 4 (`lean-llm-agi/`) → [`formal/lean-llm-agi/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/formal/lean-llm-agi)
> - Modo bare-metal `no_std + alloc` (`kernel/`) → [`kernel/arkhe-kernel/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/kernel/arkhe-kernel)
> - Biblioteca de verificação e crates centrais (`arkhe-verify-core`) → [`kernel/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/kernel), [`verification/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification) e [`evidence/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence)

# Arkhe

**Camada aberta de evidência verificável com criptografia pós-quântica e verificação offline.**

[![Licença: MIT OR Apache-2.0](https://img.shields.io/badge/licen%C3%A7a-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Workspace Rust: 114 crates](https://img.shields.io/badge/workspace%20Rust-114%20crates-orange.svg)](Cargo.toml)
[![Criptografia PQC: ML-DSA-65 (FIPS 204)](https://img.shields.io/badge/PQC-ML--DSA--65%20(FIPS%20204)-green.svg)](safe-core-monorepo/crates/arkhe-pqc-core/Cargo.toml)
[![Idioma: pt-BR](https://img.shields.io/badge/idioma-pt--BR-brightgreen.svg)](docs/GLOSSARIO-PT-BR.md)

---

## Navegação rápida

- [O que é o Arkhe? (para qualquer pessoa)](#o-que-é-o-arkhe-para-qualquer-pessoa)
- [O que o Arkhe prova — e o que ele não prova](#o-que-o-arkhe-prova--e-o-que-ele-não-prova)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Início rápido para desenvolvedores](#início-rápido-para-desenvolvedores)
- [Status real de implementação](#status-real-de-implementação)
- [Validação local e guardrails](#validação-local-e-guardrails)
- [Documentação e licença](#documentação-e-licença)

---

## O que é o Arkhe? (para qualquer pessoa)

Em termos simples, o **Arkhe** cria **recibos digitais à prova de adulteração** para eventos de computação — como a execução de um modelo de inteligência artificial, a entrega de um software ou o registro de um conjunto de arquivos. Qualquer pessoa consegue conferir esses recibos por conta própria, **mesmo sem internet**, usando o navegador ou a linha de comando.

### Qual problema resolve?

Hoje, quando um sistema afirma *"esta resposta foi gerada pelo modelo X"* ou *"este arquivo não foi alterado"*, quem recebe a informação costuma ter de confiar apenas na palavra de quem opera o servidor. Se o servidor sair do ar, se um log for editado ou se um único byte mudar, não há prova independente do que aconteceu.

### Por que isso importa?

Em auditorias, saúde, finanças, setor público e uso de inteligência artificial, declarações verbais não substituem evidência técnica. O Arkhe transforma afirmações em **provas criptográficas portáteis**, construídas sobre padrões abertos e assinaturas pós-quânticas (**ML-DSA-65**, padrão NIST FIPS 204), projetadas para resistir inclusive a ataques futuros de computadores quânticos.

### Como funciona na prática?

1. **Impressão digital (hash):** cada arquivo, entrada ou registro recebe uma impressão digital criptográfica única (**BLAKE3** ou **SHA-256**). Qualquer alteração mínima gera um valor completamente diferente.
2. **Assinatura pós-quântica:** o registro é assinado com **ML-DSA-65 (FIPS 204)** e pode ser encadeado em uma estrutura somente-acréscimo (**MMR** — *Merkle Mountain Range*).
3. **Pacote portátil (`.ovb`):** manifesto, recibos e política de verificação são empacotados em um único arquivo autônomo (`OfflineVerificationBundle`, extensão `.ovb`).
4. **Verificação offline (*fail-closed*):** qualquer terceiro abre o pacote `.ovb` na interface web (`arkhe-ui`, executada localmente em WebAssembly) ou no terminal (`arkhe verify-ovb`). Se um único byte tiver sido adulterado ou se a chave não constar na raiz de confiança (*trust root*), a verificação recusa o pacote imediatamente.

---

## O que o Arkhe prova — e o que ele não prova

O projeto adota **transparência epistêmica estrita** e política **fail-closed**: *"ausência de veredito é tratada como recusa, nunca aprovação"*. A tabela abaixo separa com precisão o que a criptografia entrega do que está fora de escopo:

| Propriedade | Classificação | O que significa na prática | Mecanismo |
| --- | --- | --- | --- |
| **Integridade** | `CONFIRMADO` (`τ: LEMMA`) | Garante que o arquivo ou saída não foi alterado entre a emissão do recibo e a verificação. | `BLAKE3`, `SHA-256`, `ML-DSA-65`, `MMR` |
| **Proveniência** | `CONFIRMADO` (`τ: LEMMA`) | Vincula o registro ao artefato/modelo declarado e à chave pública presente na raiz de confiança (*trust root*). | Recibos `AFiR`, pacotes `.ovb`, `trust root` |
| **Atestação de ambiente** | `DERIVADO` (`τ: PROPOSAL`) | Comprova o ambiente de execução contra uma política declarada quando acoplado a evidência de hardware/TEE. | Primitivas em `arkhe-tee` + política de verificação |
| **Corretude semântica / ausência de alucinação** | **Não garantido** (`τ: REFUTED`) | **Fora de escopo.** Nenhum hash ou assinatura digital prova que uma resposta de IA é factualmente verdadeira. O recibo prova *o que ocorreu*, não que o conteúdo está certo. | Nenhuma primitiva criptográfica entrega essa garantia |

> **Escopo explícito:** o Arkhe **não** move dinheiro, **não** substitui comprovantes regulados, **não** é um oráculo de verdade e **não** faz alegações de consciência ou senciência em sistemas de IA. Indicadores técnicos e testes são métricas funcionais auditáveis.

---

## Estrutura do repositório

Este repositório mantém **um único workspace Cargo na raiz** ([`Cargo.toml`](Cargo.toml), com **114 membros**, protegido por [`.github/workflows/single-workspace-guard.yml`](.github/workflows/single-workspace-guard.yml)), além da interface web/desktop, contratos Solidity, provas Lean 4 e scripts de governança:

| Caminho | Papel no repositório |
| --- | --- |
| [`safe-core-monorepo/crates/`](safe-core-monorepo/crates/) | Núcleo de verificação, criptografia pós-quântica e CLIs: `arkhe-pqc-core` (`v0.2.0`), `arkhe-verify-primitives`, `arkhe-safe-verify-wasm` (`safe-core-monorepo/crates/arkhe-verify-wasm/`), `arkhe-verify`, `arkhe-safe-cli` (`safe-core-monorepo/crates/arkhe-cli/`), `arkhe-mmr`, `arkhe-evidence`, `arkhe-tee`, `arkhe-mcp`, `arkhe-agi-lean-bridge` e crates auxiliares. |
| [`arkhe-ui/`](arkhe-ui/) | Design system (`@arkhe/ui`), aplicação web de verificação offline (React + Vite + WebAssembly em Web Worker) e casco desktop Tauri v2 ([`arkhe-ui/src-tauri/`](arkhe-ui/src-tauri/)). |
| [`kernel/`](kernel/) e [`crates/arkhe-safety-kernels-sys/`](crates/arkhe-safety-kernels-sys/) | Kernels de segurança (`zeno-veto`, `observador-primordial`, `metatron-unitary-kernel`, `no-cloning`, `likelihood-kernel`, `thermodynamics-kernel`), biblioteca C `libarkhe_safety` ([`Makefile`](Makefile)) e bindings FFI/Python/WASM. |
| [`arkhe-monorepo/`](arkhe-monorepo/) | Pacotes de pesquisa e infraestrutura em Rust (`arkhe-monorepo/packages/`), módulos espectrais (`arkhe-monorepo/arkhe-spectral/`), provas/contratos (`arkhe-monorepo/bloco_470/`) e utilitários (`arkhe-monorepo/litho-verifier/`). |
| [`arkhe-allo/`](arkhe-allo/) | Contratos Solidity gerenciados com Foundry (`solc 0.8.24`). |
| [`lean-llm-agi/`](lean-llm-agi/) e [`src/Governance/`](src/Governance/) | Especificações e provas formais em Lean 4. |
| [`docs/`](docs/) | Documentação técnica, índice canônico ([`docs/INDEX.md`](docs/INDEX.md)), glossário `pt-BR`, guia de solução de problemas e stubs de especificações em [`docs/specs/`](docs/specs/). |
| [`tools/scripts/`](tools/scripts/) e [`.github/workflows/`](.github/workflows/) | Bootstrap de ambiente (`dev_bootstrap.py`), guardrails de documentação, governança `pt-BR`, segurança de cadeia de suprimentos e paridade de CI. |

### Primitivas criptográficas ativas no workspace

- **Assinatura pós-quântica (padrão):** `ML-DSA-65` (NIST FIPS 204) via [`arkhe-pqc-core`](safe-core-monorepo/crates/arkhe-pqc-core/Cargo.toml) (`fips204 = 0.4.6`), com suporte opt-in a `ML-KEM-768/1024` (FIPS 203) e `SLH-DSA-SHA2-128s` (FIPS 205).
- **Assinatura clássica e hashes:** `BLAKE3` (`1.5`), `SHA-256` (`sha2 0.10`) e `Ed25519` (`ed25519-dalek 2.2`).
- **Estruturas de evidência e verificação no navegador:** `arkhe-mmr` e [`arkhe-safe-verify-wasm`](safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml) (`wasm-bindgen = 0.2.126`).

---

## Início rápido para desenvolvedores

### Pré-requisitos (versões verificadas no repositório)

| Ferramenta | Versão / Requisito | Fonte de verdade |
| --- | --- | --- |
| **Rust / Cargo** | `1.96.0` (manifesto WASM/CI) ou `1.100.1` (Devcontainer) | [`toolchain-manifest.json`](toolchain-manifest.json), [`.devcontainer/Dockerfile`](.devcontainer/Dockerfile) |
| **WASM + `wasm-bindgen-cli`** | Alvo `wasm32-unknown-unknown` + `wasm-bindgen-cli` **`0.2.126`** | [`toolchain-manifest.json`](toolchain-manifest.json), [`Cargo.lock`](Cargo.lock) |
| **Node.js / npm** | Node `>=22.22.2` (CI usa `24.21.0`, npm `11.6.2`) | [`arkhe-ui/package.json`](arkhe-ui/package.json), [`toolchain-manifest.json`](toolchain-manifest.json) |
| **Python** | `3.10+` para guardrails (`>=3.11,<3.14` no pacote consumidor) | [`tools/scripts/dev_bootstrap.py`](tools/scripts/dev_bootstrap.py), [`pyproject.toml`](pyproject.toml) |

### 1. Preflight e bootstrap do ambiente (na raiz)

```bash
# Verifica todas as toolchains locais e imprime comandos de instalação se faltar algo
python3 tools/scripts/dev_bootstrap.py --check-only

# Preflight completo + preparo do pacote WASM (pkg-web/) para a interface web
python3 tools/scripts/dev_bootstrap.py
# Equivalente via Makefile: make bootstrap
```

### 2. Testar e usar os CLIs nativos (`arkhe` e `arkhe-verify`)

Todos os comandos Cargo executam diretamente na **raiz do repositório** (workspace único):

```bash
# Executar as suítes de teste dos CLIs nativos
cargo test -p arkhe-safe-cli
cargo test -p arkhe-verify

# Exportar, inspecionar e verificar um pacote .ovb de demonstração
cargo run -p arkhe-safe-cli --bin arkhe -- export-ovb --demo --output /tmp/demo.ovb
cargo run -p arkhe-safe-cli --bin arkhe -- inspect-ovb /tmp/demo.ovb --allow-untrusted-signer
cargo run -p arkhe-safe-cli --bin arkhe -- verify-ovb /tmp/demo.ovb --allow-untrusted-signer

# Simular adulteração de 1 byte e confirmar rejeição fail-closed
cargo run -p arkhe-safe-cli --bin arkhe -- tamper-ovb /tmp/demo.ovb --output /tmp/demo-tampered.ovb
cargo run -p arkhe-safe-cli --bin arkhe -- verify-ovb /tmp/demo-tampered.ovb --allow-untrusted-signer

# Consultar os comandos do verificador nativo de modelos GGUF e atestações
cargo run -p arkhe-verify -- --help
```

> **Dica de segurança:** em produção, use sempre `--trust-root <arquivo.json>` (ou inicialize uma raiz local com `arkhe init`) em vez de `--allow-untrusted-signer`, que realiza apenas verificação estrutural sem autenticar o signatário.

### 3. Executar a interface web offline (`arkhe-ui`)

A aplicação web em `arkhe-ui/` executa a verificação criptográfica em um Web Worker usando o pacote WASM `pkg-web/` gerado a partir de `safe-core-monorepo/crates/arkhe-verify-wasm`. O script [`arkhe-ui/scripts/ensure-wasm.mjs`](arkhe-ui/scripts/ensure-wasm.mjs) roda automaticamente em `dev:app`, `build:app`, `typecheck` e `test` — compilando localmente quando o Cargo está presente ou baixando o artefato pré-compilado com checagem SHA-256 *fail-closed* ([`arkhe-ui/scripts/wasm-prebuilt.json`](arkhe-ui/scripts/wasm-prebuilt.json)).

```bash
cd arkhe-ui
npm install
npm run dev:app
```

Para abrir diretamente o modo **USF P7 · Unified Studio** (9 visões normativas, 25 laboratórios A–F, hierarquia `/usf/`, artefatos WORM, revisão XCF e protocolo `USF-RPC/1`), acesse `/?mode=usf-studio` na interface web ou selecione a aba **USF P7 Studio** no aplicativo desktop. O modo preserva estritamente os portões normativos *fail-closed* (`Freeze Gate: NOT_AUTHORIZED`, `Sem autoridade de segurança` e mediação de política `USF-FND-003`), com contrato canônico em [`governance/usf-p7-contract.v1.json`](governance/usf-p7-contract.v1.json) validável via:

```bash
make validate-usf-p7
```

Mais detalhes sobre Storybook, build desktop Tauri v2 e fallback pré-compilado estão em [`arkhe-ui/README.md`](arkhe-ui/README.md#32-pré-requisito-wasm-arkhe-verify-wasm).

### Alternativa sem configuração manual (Devcontainer)

Abra o repositório no VS Code Dev Containers ou GitHub Codespaces usando [`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json), que prepara automaticamente Rust `1.100.1`, alvos WASM, `wasm-bindgen-cli 0.2.126`, Node `24.21.0` e o build inicial do WASM.

---

## Status real de implementação

| Área | Status atual | Onde verificar |
| --- | --- | --- |
| Criptografia pós-quântica (`ML-DSA-65`, `ML-KEM`, `SLH-DSA` opt-in) | Implementado neste repositório | [`safe-core-monorepo/crates/arkhe-pqc-core/`](safe-core-monorepo/crates/arkhe-pqc-core/) |
| Verificação offline WASM e nativa (`.ovb`, atestações, GGUF, MMR) | Implementado neste repositório | [`safe-core-monorepo/crates/arkhe-verify-wasm/`](safe-core-monorepo/crates/arkhe-verify-wasm/), [`safe-core-monorepo/crates/arkhe-verify/`](safe-core-monorepo/crates/arkhe-verify/) |
| CLI unificado `arkhe` (`keygen`, `pack-ovb`, `export-ovb`, `inspect-ovb`, `verify-ovb`, `tamper-ovb`, `trust-root`, `verify-replication`, entre outros) | Implementado neste repositório | [`safe-core-monorepo/crates/arkhe-cli/`](safe-core-monorepo/crates/arkhe-cli/) |
| Interface web offline + Design System + Casco Desktop Tauri v2 | Implementado neste repositório | [`arkhe-ui/`](arkhe-ui/), [`arkhe-ui/src-tauri/`](arkhe-ui/src-tauri/) |
| Kernels de segurança C/Rust + pipeline local de 7 estágios | Implementado neste repositório | [`kernel/`](kernel/), [`crates/arkhe-safety-kernels-sys/`](crates/arkhe-safety-kernels-sys/), [`Makefile`](Makefile) |
| `arkhe-verify-core`, `arkhe-federation-proto`, `arkhe-l10n` e desenvolvimento ativo | Consolidado em `rafael-arkhe/arkhe-chain` | [`Cargo.toml`](Cargo.toml) (pins por SHA), [`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain) |
| Especificações completas de protocolo (WormGraph, OVB, Vault, Recovery, Genesis, Situated Agency, Tor, ZK Identity) | Stubs normativos (`τ: PENDING`) | [`docs/INDEX.md` (§3)](docs/INDEX.md#3-especificações-de-protocolo-em-docsspecs-τ-pending) |

---

## Validação local e guardrails

Antes de enviar alterações, execute os verificadores oficiais de idioma `pt-BR`, higiene de documentação e guardrails na raiz do repositório:

```bash
# Governança linguística pt-BR e regressão de locale
python3 tools/scripts/ptbr_guard.py --repo-root . --glossary governance/ptbr-glossary.v1.json --config .github/ptbr-guard.json --baseline .github/ptbr-baseline.json --fail-on-stale-baseline true
python3 tools/scripts/check_pt_br_locale.py

# Higiene de links, caminhos locais e comandos Cargo na documentação
python3 tools/scripts/check_docs_hygiene.py

# Preflight unificado de guardrails do repositório
python3 tools/scripts/guardrail_preflight.py
```

Para o pipeline completo (`make pipeline-local`), lint Rust/Python/Biome/Foundry e paridade integral com os workflows do GitHub Actions, consulte [`AGENTS.md`](AGENTS.md).

---

## Documentação e licença

| Documento | Finalidade |
| --- | --- |
| [`docs/INDEX.md`](docs/INDEX.md) | Mapa completo da documentação commitada em `docs/` e dos stubs em `docs/specs/` (`τ: PENDING`). |
| [`docs/GLOSSARIO-PT-BR.md`](docs/GLOSSARIO-PT-BR.md) | Glossário canônico `pt-BR`, substituições obrigatórias e termos técnicos preservados. |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | Solução de problemas para WASM, atestações, modelos GGUF e aplicativo desktop. |
| [`docs/arquitetura-reconciliacao.md`](docs/arquitetura-reconciliacao.md) | Medição reconciliando a arquitetura declarada com a árvore real de crates. |
| [`arkhe-ui/README.md`](arkhe-ui/README.md) | Guia detalhado da interface web, Storybook e casco desktop Tauri v2. |
| [`AGENTS.md`](AGENTS.md) | Diretrizes operacionais e comandos de paridade com o CI. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Como contribuir seguindo a política linguística e os guardrails do projeto. |

**Licença:** licenciado duplamente sob [**MIT**](LICENSE) ou [**Apache-2.0**](LICENSE-APACHE), à sua escolha.
