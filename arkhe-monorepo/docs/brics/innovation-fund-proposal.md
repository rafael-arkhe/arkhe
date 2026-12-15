# ARKHE — Runtime Pós-Quântico de Consentimento e Segurança para IA de Código Aberto

**Proposta ao Fundo de Inovação dos BRICS para Startups (Zona de IA de Código Aberto)**

| | |
|---|---|
| **Projeto** | ARKHE — runtime validável para agentes de IA autônomos |
| **Status** | Código da Fase 1 concluído; workspace compila limpo em `rustc 1.94.0` |
| **Licença** | MIT OR Apache-2.0 (código aberto e auditável) |
| **Verificador** | Núcleo Lean 4 4.33.1 (sem Mathlib, sem `sorry`) |
| **Preparado em** | 2026-09-13 |

---

## Resumo executivo (pt-BR)

O projeto ARKHE entrega a fundação *validável* para agentes de IA autônomos em
código aberto: (1) identidade auto-soberana **pós-quântica** (`arkhe-identity` —
BIP39 → ML-DSA-65 via HKDF-SHA3-256, `did:arkhe`), (2) ancoragem de confiança em
**hardware real de TPM** (`TpmAnchor`, NCrypt/Windows, chave SRK lacrada) junto de
um **watchdog anti-alucinação** executável (`arkhe-safe-core`, política `vibe =
broadcast × weak_closure`, Zheng et al. 2026), e (3) **verificação formal** de
invariantes de segurança no núcleo Lean 4 (SEM Mathlib, SEM `sorry`) mais spec
TLA+ e ledger append-only SHA3-256 com monotonia de tempo nativa (Gravity-1).

Tudo verificado nesta rodada: `cargo build --workspace` e `lake build` limpos,
zero `sorry`/`axiom` no corpus Lean, zero placeholders (`todo!()`/`PLACEHOLDER`)
nos cinco crates críticos, `#![deny(unsafe_code)]` em `arkhe-pqc`, `arkhe-identity`
e `arkhe-safe-core`.

> **Honestidade de escopo:** o repositório **não** contém "Unfireable Safety
> Kernel", `barrier_is_unfireable`, `RealTpmProvider` (tss-esapi) nem mesh IBC/
> Tendermint. A proposta pede fundos com base no que **existe e compila** — nunca
> em nomes de fantasia.

---

## 1. Problema

- **A IA não possui identidade pós-quântica.** Chaves de agentes, DIDs e carteiras no
  ecossistema aberto dependem amplamente de ECC (`secp256k1`, `P-256`) e não resistem
  a ataques *harvest-now/decrypt-later*. Os países do BRICS estão migrando para FIPS 203/204;
  a zona aberta de IA precisa de componentes já disponíveis.
- **Políticas de segurança não são aplicáveis em tempo de execução.** "Guardrails" costumam
  ser apenas prompts e prosa, sem um ponto de aplicação executável, mensurável e com trilha de auditoria.
- **A verificação é narrativa.** A maioria dos projetos *afirma* ser segura; quase nenhum
  publica invariantes verificados por máquina para os núcleos críticos do sistema.

## 2. Solução

Três pilares, cada um implementado como crate real e compilável no monorepo ARKHE:

### Pilar A — Identidade auto-soberana pós-quântica (`arkhe-pqc`, `arkhe-identity`)

- `arkhe-pqc` — NIST PQC em Rust puro: FIPS 203 **ML-KEM** + FIPS 204 **ML-DSA**
  (RustCrypto `ml-kem 0.3.2`, `ml-dsa 0.1.1`), além de KEM autenticado, handshake PQC
  em três etapas (`initiator_hello`/`responder_ack`/`confirm_ss`) e `PqcWallet`, com `#![deny(unsafe_code)]`.
- `arkhe-identity` — mnemônico BIP39 → semente de 64 bytes → `HKDF-SHA3-256` → chave de
  assinatura **ML-DSA-65** (`libcrux-ml-dsa 0.0.10`). A impressão digital do DID vincula a
  *chave pública* ao identificador do agente: `SHA3-256("arkhe-did-v1" + agent_id + pk)[0..16]`,
  de modo que uma mesma semente com dois identificadores produz dois DIDs distintos. Suporta
  `no_std`, vetores KAT e testes de zeroização com `miri`. Prefixo: `did:arkhe:`.

### Pilar B — Confiança ancorada em hardware + política executável (`arkhe-observability`, `arkhe-safe-core`, `arkhe-safe-manifold`)

- `TpmAnchor` (`arkhe-observability/src/tpm.rs`) sela a chave de assinatura vinculada à SRK
  no **TPM real do sistema operacional** via Windows NCrypt/CNG e assina atestados. O uso de
  FFI `unsafe` fica confinado a esse único módulo, documentado localmente; o restante do crate
  proíbe `unsafe_code`.
- `arkhe-safe-core` é o ponto de aplicação: um watchdog gRPC sobre o fluxo `WatchTickets` do
  daemon de recorrência. Cada ticket passa por `RecurrencyPolicy`, que calcula a métrica
  constitucional `vibe = broadcast × weak_closure` (Zheng et al., 2026, Tabela 2) e converte
  violações em chamadas `SetRegime` (incluindo o colateral `DeepSleep`). Toda decisão é enviada
  para um log JSONL append-only de telemetria e para um servidor HTTP de métricas
  (`/api/v1/policy/metrics`, `/healthz`).
- `arkhe-safe-manifold` implementa a variedade segura ao redor do espaço de ações do agente
  (fronteira / região de escape) e a ponte de governança dispositivo↔host (C-01..C-08),
  projetando cada ação do host por meio de um backend Prolog real antes de autorizar a execução.

### Pilar C — Verificação formal checada, não apenas declarada

- **Núcleo Lean 4** (`src/lean/`) — kernel 4.33.1, **sem Mathlib e sem `sorry`**:
  invariantes provados I511–I523 (coerência de estabilidade de campo, modelo TLC→Lean,
  limites Gap-1, encadeamento append-only de ledger) e I647–I649 (monotonicidade de severidade
  da variedade segura, modo e desempate conservador), via `decide`/`native_decide`/`omega`.
- **Especificação TLA+** `ArkheCoherenceLedger` (estabilidade de campo) validada com TLC.
- **Ledger append-only SHA3-256** com **Gravity-1** nativo (rejeita timestamps não monotônicos)
  e encadeamento estrito de `previous_hash` — Loopseal-2 / Ghost-1.

## 3. Estado verificado do código (2026-09-13)

| Verificação | Resultado |
|---|---|
| `cargo build --workspace` | APROVADO — 2m43s, limpo |
| `lake build` (`src/lean/nuclei`) | APROVADO — Lean 4.33.1 |
| `sorry` / `axiom` / `admit` em `src/lean` | 0 (apenas menções em comentários sobre a convenção sem `sorry`) |
| Placeholders (`todo!`/`unimplemented!`/`PLACEHOLDER`/`FIXME`/`HACK`/`XXX`) em `arkhe-pqc`, `arkhe-identity`, `arkhe-safe-core` | 0 |
| `unsafe_code = "deny"` | `arkhe-pqc`, `arkhe-identity`, `arkhe-safe-core`, `arkhe-safe-manifold`; `arkhe-observability` (FFI do TPM confinado a `tpm.rs`) |
| Integrações PQC | FIPS 203 ML-KEM, FIPS 204 ML-DSA (RustCrypto + libcrux) |
| DID | `did:arkhe:` (impressão digital vinculada a ML-DSA-65); referência `did:web` + DNSSEC em Python (`bloco_470`) |

Observação de toolchain: o workspace exclui atualmente `arkhe-ia-dtn` e `arkhe-core` porque
`hardy-bpv7 0.6.0` exige `rustc >= 1.95` (a toolchain atual é 1.94); todos os demais pacotes compilam.

## 4. O que esta proposta não afirma

- ✗ Não há "Unfireable Safety Kernel", `barrier_is_unfireable` nem prova Lean ponta a ponta
  de todo o sistema. O resultado formal é um *conjunto de núcleos pequenos e prováveis* — escopo
  deliberado e honesto. (Item da Fase 2: expandir os núcleos.)
- ✗ Não há `RealTpmProvider` (`tss-esapi`) nem promessas de MEV zero para o TPM. A âncora TPM
  é mediada pelo sistema operacional (CNG) como linha de base portátil e honesta.
- ✗ Não há malha soberana IBC/Tendermint. A interoperabilidade atual ocorre em nível de protocolo
  (MCP sem estado, TLSNotary) e P2P (`arkhe-p2p`).
- ✗ Ainda não há publicações no crates.io — a publicação é um passo seguinte da Fase 1 (os READMEs
  estão incluídos nesta entrega para desbloqueá-la).

## 5. Plano de trabalho (12 meses, 4 frentes)

| # | Frente de trabalho | Entrega | Selo de marco |
|---|---|---|---|
| W1 | **Produtizar identidade PQC** | `arkhe-identity` 1.0 + `arkhe-pqc` 1.0 no crates.io; suíte de vetores KAT; strings de validação NIST PQC (ML-KEM/ML-DSA FIPS) | `CATEDRAL-OS-PQC-RELEASE` |
| W2 | **Operação de segurança executável** | Safe-Core como serviço implantável (Docker, HEALTHCHECK 60s); pacote de política como código; painel de observabilidade; âncora TPM multiplataforma (Linux `tss-rs`) | `CATEDRAL-OS-SAFEPOLICY-OPS` |
| W3 | **Expansão dos núcleos formais** | Novos núcleos Lean para a regra de decisão do safe-core (monotonicidade do limiar `vibe`) e formato de atestado TPM; TLA+ para máquina de estados do watchdog | `CATEDRAL-OS-NUCLEI-EXPANSION` |
| W4 | **Piloto da zona aberta BRICS** | Implantação de referência para um membro do BRICS (quiosque de IA com soberania de dados), conjunto de pacotes abertos, relatório de auditoria e guia de migração de ECC para ML-DSA-65 | `CATEDRAL-OS-BRICS-PILOT` |

## 6. Orçamento indicativo (a finalizar com o conselho)

| Item | Valor (USD) |
|---|---|
| W1 Produtização PQC + crates.io + auditoria | 90.000–120.000 |
| W2 Operação Safe-Core + TPM multiplataforma | 80.000–110.000 |
| W3 Expansão dos núcleos formais | 60.000–90.000 |
| W4 Piloto BRICS + documentação em EN/RU/PT | 50.000–80.000 |
| Auditoria de segurança independente (incl. revisão PQC) | 40.000–60.000 |
| **Total (estimativa)** | **320.000–460.000** |

## 7. Alinhamento com o BRICS

- **Zona de IA de Código Aberto** — todos os artefatos possuem licença dupla MIT/Apache-2.0;
  o repositório compila com Rust, Lean e pilhas abertas padrão, sem bloqueios proprietários.
- **Fundo de Inovação para Startups** — a entrega é um produto pronto para operação
  (SDK de identidade + serviço de segurança), não apenas um artigo de pesquisa.
- **Roteiros PQC** — países do BRICS estão conduzindo programas de transição para FIPS 203/204;
  o ARKHE entrega ML-KEM e ML-DSA hoje.
- **Soberania de dados e identidade** — `did:arkhe` auto-soberano e atestado ancorado em hardware
  mantêm o controle com o proprietário do agente, não com uma plataforma.

## 8. Equipe e governança

Arquitetura aberta: núcleo em licença dupla MIT/Apache-2.0, registro documentado de invariantes
(`arkhe-invariant-registry`) e registro de decisões ancorado em blocos (blocos 966–1010).
A memória arquitetural é descritiva, não restritiva (ver precedentes em `CLAUDE.md`). As revisões
operacionais seguem a convenção existente de selos.

## 9. Riscos e mitigações

| Risco | Mitigação |
|---|---|
| Maturidade das bibliotecas PQC (`ml-kem`/`ml-dsa` 0.x) | Implementação dupla (RustCrypto + libcrux), vetores KAT e auditoria independente em W1 |
| Portabilidade do TPM | Trait abstrata `TpmAnchor`; Windows/CNG agora, Linux/`tss-rs` em W2 |
| Expansão descontrolada do escopo formal | Lista fixa de núcleos por marco; novos núcleos apenas em commits com `lake build` limpo |
| Lacuna de toolchain (`rustc 1.95` pendente para `arkhe-ia-dtn`) | Isolamento de workspace já aplicado; atualização prevista após `rustc 1.95` estável |

---

> **Solicitações ao fundo:** investimento semente conforme a Seção 6, divulgação conjunta na
> zona de IA de código aberto e vaga de piloto em país membro do BRICS (W4). Primeira entrega:
> publicação no crates.io de `arkhe-pqc`, `arkhe-identity` e `arkhe-safe-core` em até 90 dias.
