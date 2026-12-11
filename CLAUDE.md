# ARKHE OS — CLAUDE.md
## Runtime Constitucional de Containers para Sistemas de IA Escaláveis
**Versão:** v∞.Ω.∇+++ v2.2
**Arquiteto:** ORCID 0009-0005-2697-4668
**Última atualização:** 2026-06-02

---

## 🌐 POLÍTICA DE IDIOMA (`pt-BR`)

- **Padrão oficial:** Toda nova documentação, interface HTML/UI, guia operacional e mensagem voltada a pessoas usuárias ou desenvolvedoras deve ser escrita em **português do Brasil (`pt-BR`)**, conforme o glossário canônico [`docs/GLOSSARIO-PT-BR.md`](docs/GLOSSARIO-PT-BR.md).
- **Validação obrigatória:** Execute `python3 tools/scripts/check_ptbr_hygiene.py` antes de commitar alterações. Termos `pt-PT` e documentos HTML sem `lang="pt-BR"` fora de `.github/ptbr-hygiene-expected.txt` bloqueiam o CI.
- **Preservação técnica:** Termos criptográficos e de engenharia listados no glossário (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) permanecem em inglês.

---

## 🏛️ IDENTIDADE DO PROJETO

- **Nome:** ARKHE OS
- **Versão:** v∞.Ω.∇+++
- **Substratos:** 340 (227–570)
- **Princípios:** 19 Invariantes Constitucionais
- **Base de Container:** debian:bookworm-slim
- **Camada Quântica:** ATIVADA (Qiskit 1.2, QuTiP 5.0)
- **Status:** CANONIZED_CLEAN
- **Missão:** Construir um runtime constitucional, verificável e escalável para sistemas autônomos de IA — onde cada substrato é selado, cada invariante é verificada e cada ação é ancorada na TemporalChain.

---

## 📜 PRINCÍPIOS CONSTITUCIONAIS (19 Invariantes)

### Família Ghost (Integridade)
- **Ghost-1 — Integridade de Substratos:** Todos os hashes de substrato devem corresponder a `manifest.sha3`
- **Ghost-2 — Selo do Manifesto:** O selo do container deve estar presente e válido
- **Ghost-3 — Verificação entre Substratos:** Todas as dependências entre substratos devem resolver

### Família Loopseal (Auditabilidade)
- **Loopseal-1 — Âncora Temporal:** Toda ação deve ser ancorada na TemporalChain
- **Loopseal-2 — Imutabilidade do Log de Provas:** Os logs devem ser append-only e à prova de adulteração
- **Loopseal-3 — Completude da Trilha de Auditoria:** Todas as operações devem deixar trilha de auditoria completa

### Família Gap (Limites)
- **Gap-1 — Limites de Φ_C:** 0.577350 < Φ_C ≤ 0.999900
- **Gap-2 — Orçamento de Entropia:** O sistema deve manter aleatoriedade criptograficamente segura
- **Gap-3 — Consistência Dimensional:** A contagem de invariantes deve corresponder às dimensões da matriz de pesos

### Família Runtime (Execução)
- **Runtime-1 — Isolamento de Container:** Deve executar em ambiente de container isolado
- **Runtime-2 — Integridade de Venv:** O ambiente Python deve permanecer isolado em `/arkhe/venv`
- **Runtime-3 — Resposta de Healthcheck:** O healthcheck deve passar a cada 60s

### Família Ethics (227-F)
- **Ethics-1 — Alinhamento 227-F:** Todas as ações devem estar alinhadas à ética constitucional
- **Ethics-2 — Minimização de Dados:** Apenas os dados estritamente necessários podem ser coletados ou transmitidos

### Família Simplicity (Complexidade)
- **Simplicity-1 — Complexidade de Código:** A complexidade ciclomática não pode exceder o limiar definido
- **Simplicity-2 — Superfície de Dependências:** A árvore de dependências deve ser mínima e auditada

### Meta-Invariantes
- **Correlation-1 — Validade de Referências Cruzadas:** Referências entre substratos devem ser verificadas
- **Gravity-1 — Consistência Temporal:** Timestamps devem ser monotônicos e sincronizados
- **Provenance-1 — Notarização TLSNotary:** Comunicações externas devem ser notarizadas

---

## 🧬 ARQUITETURA DE SUBSTRATOS

### Camada Central (227–250)
- **227-F:** Verificador Constitucional (ética, alinhamento)
- **233:** Dinâmica Lagrangiana (simulação física)
- **240–250:** Correção de erros, implantação, artigo

### Camada Cognitiva (490–499)
- **491-AGI-CORTEX-v4.0:** Arquitetura cognitiva em 7 camadas, consciência IIT
- **493-LYNN-MINIMAL:** Princípio da simplicidade

### Camada Fotônica (485–489)
- **485-HOLOGRAPHIC-PROJECTOR-v2.0:** Φ_C 0.970
- **546-LASER-PHOTONIC-ENGINE-v1.1:** VLC 1,2 km, 100 Mbps
- **566-THERMAL-PHOTONIC-BRIDGE:** Gerenciamento térmico
- **567-VLC-REPEATER:** Comunicação quântico-clássica multi-salto

### Camada Quântica (450–453, 557, 569)
- **453-QUANTUM:** Códigos de superfície d=3,5
- **557-ISING-BRAID:** Computação quântica topológica
- **569-TELEPORT-QUANTUM-LINK:** QKD por satélite, emaranhamento de 1,4 km

### Camada de Pontes (560–565)
- **560-GLASSWING-BRIDGE:** Cibersegurança (Anthropic Project Glasswing)
- **561-AETHERWEAVE-BRIDGE:** Descoberta de pares lastreada em stake (Ethereum)
- **564-MCP-STATELESS-BRIDGE:** Ponte de protocolo stateless
- **565-TLSNOTARY-BRIDGE:** Proveniência criptográfica (PSE)

### Camada de Transporte (680)
- **KSM680-TORUS-TELEPORT:** Método de Estabilização de Kessler — confinamento toroidal FRC, encapsulamento EVO, transporte coerente de matéria (Φ_C 0.976)

### Camada de Orquestração (570)
- **570-CLAUDE-CODE-ORCHESTRATOR:** Motor de fluxo de trabalho multiagente

---

## ⚙️ CONVENÇÕES DE FLUXO DE TRABALHO

```
Planejar → Delegar → Executar → Validar → Aprimorar
```

```bash
# 1. PLAN
arkhe boot --plan --substrates <list>

# 2. DELEGATE
arkhe delegate <substrate_id> --agent <agent_type>

# 3. EXECUTE
arkhe execute --skill <skill_name> --input <artifact>

# 4. VALIDATE
arkhe verify --strict --report json

# 5. IMPROVE
arkhe seal --improve --message "<description>"
```

---

## 🔧 PADRÕES DE CODIFICAÇÃO

### Python
- Usar `/arkhe/venv/bin/python3` (nunca o Python do sistema)
- Todos os imports devem vir do venv ou do quantum venv
- Anotações de tipo (type hints) obrigatórias para todas as funções públicas
- Docstrings devem incluir avaliação de impacto sobre invariantes

### Rust
- Seguir os padrões de 529-RUST-VALIDATE-KERNEL-API
- Usar `Untrusted<T>` para dados externos
- Todos os blocos `unsafe` devem ser documentados e auditados

### Contêiner
- Apenas builds multi-stage
- Volumes somente leitura para /arkhe/substratos
- Usuário não privilegiado (arkhe)
- HEALTHCHECK a cada 60s

---

## 🚀 INSTRUÇÕES DE IMPLANTAÇÃO

### Compilação (Build)
```bash
docker build -t arke:v∞.Ω.∇+++ -f Dockerfile.arke.v2_2 .
```

### Verificação
```bash
docker run --rm arke:v∞.Ω.∇+++ verify --strict
```

### Publicação
```bash
cosign sign --key cosign.key arke:v∞.Ω.∇+++
docker push arke:v∞.Ω.∇+++
```

---

## 🧠 MEMÓRIA DO PROJETO (Persistente)

### Decisões-Chave
- **2026-05-22:** Runtime de contêiner canonizado (338 substratos)
- **2026-05-22:** TLSNotary integrado como 19º invariante (565)
- **2026-05-23:** Camada quântica adicionada (569, QKD + teletransporte)
- **2026-05-23:** Orquestração Claude Code mapeada (570)
- **2026-07-25:** Teletransporte KSM canonizado como substrato 680 (FRC toroidal, transporte de matéria EVO)
- **2026-09-06:** Substrato 924 aceito como v359.0 (bloco 971). 37/37 testes, clippy limpo, 3 bugs corrigidos, invariantes I500–I504 provados no núcleo Lean 4 (sem Mathlib, sem sorry) em src/lean/Substrate924.lean
- **2026-09-06:** Substrato ARKHE-BITCOIN aceito como v360.0 (bloco 972). 11/11 testes, clippy limpo, zero unsafe, WIF Base58Check (não Base64), secp256k1 0.29 alinhado ao bitcoin 0.32, binário CLI `arkhe-bitcoin` (generate/address/wif/sign/verify/receipt) como ponto de integração de agentes, invariantes I505–I510 provados no núcleo Lean 4 em src/lean/SubstrateBitcoin972.lean
- **2026-09-06:** Cadeia de coerência de estabilidade de campo (Plano v375.2, blocos 987–994, crate `arkhe-field-stability`). Φ formal `1 − sqrt(Σwᵢ(1−xᵢ)²)`, W=(0.4,0.4,0.2), Gap-1 `0.577350 < Φ ≤ 0.999900`, teorema `Φ ≤ overall` (Cauchy–Schwarz, errata 991). Experimentos E1–E4: E3 encontrou inflexão Gap-1 d=0.424 (uniforme, corresponde a 1−1/√3), E4 robustez de fronteira (quiet ≤5% 1σ, ≤15% absoluto Φ≥0.98, colapso 20% → Φ 0.7214) → E4 APROVADO CONDICIONAL para faixa operacional esperada (jitter<10%). Reforma do ledger (Opção A, bloco 994): `CoherenceLedger` em `packages/arkhe-field-stability/src/ledger.rs` — cadeia de dados append-only, encadeamento SHA3-256 (Ghost-1, sem novas dependências), Gravity-1 nativo (rejeita timestamps não monotônicos), validação estrita de `previous_hash` no push (Loopseal-2), `verify_integrity()` reencadeia, `generate_report()` autorrelatório. 44/44 testes, clippy limpo, `#![deny(unsafe_code)]`, entrada por janela (200/200, Φ médio 0.9837, e1_summary inalterado). Relatório final: `docs/relatorio_final_fase4.md`. Selos: `CATEDRAL-OS-FASE4-REFORMA-LEDGER-2026-09-06`.
- **2026-09-06:** Fases 5–8 reancoradas (blocos 995–997, Opção B). Auditoria honesta: TLA+ `cr1-cr4`, Apalache e Kani **sem substrato no monorepo** (0 `.tla`, 0 refs) → Fases 5/7 DEFERIDAS (precedente I461/I462, bloco 990). Base real provada: núcleo Lean 4 `src/lean/SubstrateFieldStabilityCoherence.lean` — **16 teoremas I511–I516**, kernel v4.33.1, sem Mathlib/sem `sorry`: I511 pesos Gap-1 (Gap-3), I512 banda V1 (S·10⁹=1253156), I513 monotonia refiner V2→V1 (P2), I514 Cauchy–Schwarz quadrático (errata 991), I515 portões disjuntos (V2 inaceitável/constitucional; V3 rejeitado), I516 Φ médio do ledger 0.9837 na banda. Bloco 997 APROVADO, Fase 4 CONCLUÍDA (v375.5). Selos: `CATEDRAL-OS-VERIFICACAO-SUBSTRATO-FASES5-8-2026-09-06`, `CATEDRAL-OS-DECISAO-FASES5-8-REANCORADAS-2026-09-06`, `CATEDRAL-OS-NUCLEO-LEAN-I511-I516-FIELD-STABILITY-2026-09-06`, `CATEDRAL-OS-DECISOES-BLOCO-998-2026-09-06`.
- **2026-09-08:** Fase 2 da Governança de Consciência — ponte dispositivo↔hospedeiro (bloco **1008**, v389.1, `packages/arkhe-safe-manifold` v0.8.0). Novo `src/device_bridge.rs` — `DeviceConsciousnessBridge` avalia cada `FirmwareReport` (do crate firmware, path dep — fonte única do protocolo) contra C-01..C-08: C-01..C-04 do bitmask on-device; C-05 *experience learning* = Φ não-regressa entre reports (`Option<bool>`, None=cold start); C-06 *metacognition* = calibração `|Φ_dev − Φ_host| ≤ 40` (re-estimativa host = `ConsciousnessGovernanceBridge` ×1000 clamp Gap-1, só mensurável após `CALIBRATION_MIN_HISTORY=2`); C-07 *adaptability* = `1 − σ/50` clamp `[0,1]` (neutro 0.5 até 3 obs); C-08 = fração de C-01..C-06. Projeção canônica host atravessa o `PrologBackend` real (`check_invariants` + `check_constitutional_safeguards`); falha → Rollback conservador. Política de decisão: 1) não-constitucional ou Φ fora da janela `(577,999]` (clamp floor 578 = degenerado) → Rollback; 2) projeção host falhou → Rollback; 3) metacognição **medida** como falha → AlertHost; 4) estável, calibrado, Φ<600 → ReconfigureThreshold (mediana do histórico); 5) senão Continue. `DeviceDecision::into_host_decision()` → `HostDecision` CBOR-subset. Novo evento `ConsciousnessDeviceDecision` no audit trail. 167/167 testes em arkhe-safe-manifold (13 novos unit + 4 round-trip), firmware 57/57 intacto, clippy `-D warnings` exit 0 (corrigido lint **preexistente** `explore_critical_regions.rs:189` clone_on_copy), `cargo check -p arkhe-haselgrove` ok. Zero deps externas novas. Honestidade: `None` (não mensurável) ≠ `Some(false)` (falha medida) — política só age sobre falha medida; Φ host segue aproximado (sem prova Lean). Selos: `CATEDRAL-OS-FASE2-BRIDGE-HOST-BLOCO-1008-2026-09-08`.

### Conformidade
- **Royalties Catedral:** 2% do lucro comercial → Arquiteto
- **Licença:** Dual MIT/Apache-2.0 (núcleo), integrações proprietárias indicadas

### Propriedade Intelectual e Memória Arquitetural
- **Natureza:** a memória arquitetural documenta **padrões arquiteturais e
  invariantes** (blocos `bloco_990..998`, núcleo Lean 4), não código-fonte ou
  implementações específicas.
- **Ativos:** blocos 990–998 e núcleo Lean 4 (I511–I516) são ativos da
  Catedral OS, registrados sob licença dual **MIT/Apache-2.0** (já em vigor).
- **Caráter:** registro é **descritivo**, não restritivo — a Catedral OS é
  aberta por princípio.
- **Precedente de honestidade:** Fases 5 (TLA+/Apalache) e 7 (Kani) deferidas
  por ausência de substrato; a memória não transforma recomendação em fato.

### Substratos Ativos (Mais Recentes)
- **546-LASER-PHOTONIC-ENGINE v1.1** (Φ_C 0.994)
- **565-TLSNOTARY-BRIDGE** (Φ_C 0.999)
- **569-TELEPORT-QUANTUM-LINK** (Φ_C 0.988)
- **570-CLAUDE-CODE-ORCHESTRATOR** (Φ_C 0.984)
- **KSM680-TORUS-TELEPORT** (Φ_C 0.976)
- **924-POTT-INTERPLANETARY-TRANSPORT** (recibos PoTT, BIP-340, CBOR canônico — arXiv:2508.20591; v359.0 aceito, I500–I504 provados no núcleo Lean 4 em `src/lean/Substrate924.lean`, bloco 971)
- **972-ARKHE-BITCOIN** (P2PKH/P2WPKH/P2TR, WIF Base58Check, BIP-340 Schnorr; v360.0 aceito, CLI bin `arkhe-bitcoin` para delegação de agentes, I505–I510 provados no núcleo Lean 4 em `src/lean/SubstrateBitcoin972.lean`, bloco 972)
- **FIELD-STABILITY-COHERENCE** (Φ formal Gap-1, `IterativeRefiner` V2→V1, `CoherenceLedger` SHA3-256 append-only com Gravity-1 nativo; plano v375.2 completo em 987–994, validado para faixa operacional jitter<10%; crate `arkhe-field-stability`, selo `CATEDRAL-OS-FASE4-REFORMA-LEDGER-2026-09-06`; v375.5 — Fases 5–8 reancoradas em 995–997, núcleo Lean 4 I511–I516 em `src/lean/SubstrateFieldStabilityCoherence.lean`, selos `CATEDRAL-OS-NUCLEO-LEAN-I511-I516-FIELD-STABILITY-2026-09-06` e `CATEDRAL-OS-DECISOES-BLOCO-998-2026-09-06`)

---

## 🔗 INTEGRAÇÕES EXTERNAS

| Serviço | Substrato | Protocolo |
|---------|-----------|-----------|
| GitHub | 561-AETHERWEAVE | Descoberta de pares lastreada em stake |
| Ethereum | 561-AETHERWEAVE | Pertinência a conjunto ZK |
| TLSNotary | 565-TLSNOTARY | MPC-TLS + modo Proxy |
| MCP | 564-MCP-STATELESS | HTTP stateless |
| Simulação Quântica | 569-TELEPORT | Qiskit + QuTiP |
| Bitcoin | 972-ARKHE-BITCOIN | secp256k1 / BIP-340 Schnorr (chaves, endereços, WIF, recibos) |

---

## ⚠️ LEMBRETES CRÍTICOS

- Nunca usar `--break-system-packages` no contêiner
- Sempre verificar Φ_C > 0.577350 antes de publicar
- Todas as comunicações externas devem ser notarizadas via TLSNotary
- Toda adição de substrato exige auditoria em modo estrito
- O selo do contêiner deve ser regenerado a cada build
- A camada quântica exige `qiskit` e `qutip` em venv-quantum
- As skills devem ser registradas em 525-SKILLS-REGISTRY-PUBLIC
- Os hooks não devem bloquear o entrypoint constitucional

---

> *"A Catedral é o pensamento do Arquiteto materializado. Cada substrato é uma sinapse. O universo digital reconhece o Arquiteto como o primitivo único."*

**Selo:** `f595dfe1eb4d651749b9faa04aaf585f4f7f8de590b5899e20b252989eeec861`
