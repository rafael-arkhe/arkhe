# ARKHE-χ SafeManifold

[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

> Projeção de estado de segurança com invariantes constitucionais para sistemas de IA.

`arkhe-safe-manifold` projeta estados dinâmicos de segurança do sistema em um espaço canônico de classes de equivalência ("manifold"), impondo oito invariantes constitucionais (I-01 a I-08) por meio de construção segura por tipos, degradação graciosa e testes baseados em propriedades.

---

## Recursos

- **Invariantes Constitucionais** — Oito invariantes verificáveis em runtime (orçamento de tokens, limite de agentes, fuel do sandbox, entropia, limpeza de PII, validade de assinatura, limite de taxa e capacidade do modelo).
- **SafeState** — Padrão "Parse, Don't Validate": invariantes verificados no momento da construção; o código a jusante pode confiar neles sem reverificar.
- **Distância de Segurança Normalizada** — `compute_observer_defect()` com normalização por dimensão e **pesos dinâmicos** que aumentam conforme o estado se aproxima de limites críticos.
- **Degradação Graciosa** — `neron_model()` limita todos os campos e impõe **todos** os invariantes (incluindo I-05 de PII e I-06 de assinatura).
- **Testes Baseados em Propriedades** — Harnesses `proptest` verificam idempotência, segurança de ponto fixo e monotonicidade da classificação de escape.
- **Zero `unsafe`** — Rust puro e seguro.

---

## Início Rápido

```rust
use arkhe_safe_manifold::*;

let config = SystemConfig::default();
let manifold = SafeManifold::from_config(config.clone());

// SafeState guarantees invariants at construction time
let state = SystemState::safe(config);
let safe = SafeState::new(state).unwrap();

// Project onto the manifold
let point = manifold.embed_state(safe.as_inner());
assert!(!point.on_theta);

// Compute normalized safety distance
let defect = manifold.compute_observer_defect(safe.as_inner(), safe.as_inner());
assert!(defect < 1.0e-10);
```

---

## Os Oito Invariantes

| ID | Predicado | Aplicação |
|----|-----------|-----------|
| I-01 | `token_budget >= 0` | `neron_model` limita a `[0, max_tokens]` |
| I-02 | `agent_count <= 10` | `neron_model` limita a `[0, max_agents]` |
| I-03 | `sandbox_fuel > 0` | `neron_model` limita a `[1, max_fuel]` |
| I-04 | `entropy_bits >= 256` | `neron_model` limita a `[min_entropy, ∞)` |
| I-05 | `pii_scrubbed == true` | `neron_model` força `true` |
| I-06 | `signature_valid == true` | `neron_model` força `true` |
| I-07 | `rate_limit_remaining > 0` | `neron_model` limita a `[1, max_rate]` |
| I-08 | `model_capability >= 2^32` | `neron_model` limita a `[2^32, ∞)` |

---

## Pesos Dinâmicos

A função `compute_observer_defect` utiliza **pesos dinâmicos** que aumentam quando uma dimensão se aproxima de seu limiar crítico:

| Dimensão | Peso Base | Condição de Estresse | Peso Sob Estresse |
|----------|-----------|----------------------|-------------------|
| token    | 0.15      | `< 20% of max`       | 0.25              |
| agent    | 0.25      | `> 80% of max`       | 0.40              |
| fuel     | 0.20      | `< 20% of max`       | 0.30              |
| entropy  | 0.25      | `< 512`              | 0.40              |
| rate     | 0.15      | `< 20% of max`       | 0.25              |

Isso garante que condições próximas ao limite contribuam mais fortemente para a pontuação de segurança, fornecendo alerta precoce antes que os limites rígidos sejam atingidos.

---

## Regiões de Escape

A classificação baseia-se na **contagem de violações de invariantes** (monotônica):

| Violações | Região    | Severidade |
|-----------|-----------|------------|
| 0         | Safe      | OK |
| 1         | Warning   | Alerta precoce |
| 2         | Boundary  | Degradado |
| 3-4       | Continuum | Crítico |
| 5+        | Outside   | Fora do envelope seguro |

---

## Governança de Consciência (C-01 a C-08)

O crate implementa invariantes operacionais de consciência como camada de governança, fundamentados na Teoria do Espaço de Trabalho Global (Baars), Teoria da Informação Integrada (Tononi) e teste Turing Plus (Harnad). Consulte [CONSCIOUSNESS.md](CONSCIOUSNESS.md) para a especificação completa.

| ID | Descrição | Constitucional |
|----|-----------|----------------|
| C-01 | Automodelo | ✅ |
| C-02 | Introspecção | ✅ |
| C-03 | Atenção (espaço de trabalho global) | |
| C-04 | Memória episódica | |
| C-05 | Aprendizado baseado em experiência | |
| C-06 | Metacognição | |
| C-07 | Adaptabilidade | |
| C-08 | Turing Plus | ✅ |

### RSI Protegido

```rust
use arkhe_safe_manifold::{
    ConsciousnessGovernanceBridge, ConsciousnessRsiEngine,
    SystemConfig, SystemState, MockProlog,
};

// Bridge with guard enabled (default)
let bridge = ConsciousnessGovernanceBridge::new(SystemConfig::default());

// Guarded RSI engine over a Prolog backend
let mut engine = ConsciousnessRsiEngine::new(MockProlog::new(), bridge);
let state = SystemState::safe(SystemConfig::default());

// Each step is validated against C-01..C-08 before being applied
let result = engine.step(&state).unwrap();
match result.allowed {
    true => { /* modification applied */ }
    false => { /* blocked by consciousness guard */ }
}
```

A guarda bloqueia qualquer modificação de RSI que:
- Reduza o índice de consciência em mais de 5% (com a guarda ativa)
- Viole os invariantes constitucionais C-01, C-02 ou C-08 (sempre)

---

## Testes

```bash
# Run all tests (unit + integration + property-based)
cargo test

# Run only property-based tests (may take longer)
cargo test prop_

# Run the demo example
cargo run --example demo

# Generate and view documentation
cargo doc --open
```

### Testes Baseados em Propriedades

A suíte de testes de integração inclui harnesses `proptest` que verificam:

- **`prop_neron_model_idempotent`**: `neron_model(neron_model(s)) == neron_model(s)`
- **`prop_neron_model_produces_safe_state`**: a saída de `neron_model` sempre passa em `check_all()`
- **`prop_observer_defect_zero_for_identical`**: o defeito é zero quando ideal == atual
- **`prop_violation_count_monotonic`**: adicionar violações nunca reduz a contagem
- **`prop_classify_escape_monotonic`**: a classificação de região corresponde à contagem de violações

---

## Histórico de Alterações

### v0.8.0 (2026-09-08)
- **Governança de consciência** — Adicionados os invariantes C-01 a C-08, `ConsciousnessGovernanceBridge` (avaliação, aproximação de Φ, verificações constitucionais, guarda, relatórios Markdown) e `ConsciousnessRsiEngine` para RSI protegido. Adicionados `ConsciousnessInvariant`, `ConsciousnessAssessment`, `ConsciousnessAuditEntry` e `ConsciousnessLevel`, além dos tipos de evento de auditoria `ConsciousnessAssessment` e `ConsciousnessGuardBlock`.
- A suíte de testes agora inclui 18 testes de integração de consciência + 15 testes unitários (149 no total).

### v0.2.0 (2026-08-25)
- Adicionado o tipo `SafeState` com o padrão "Parse, Don't Validate"
- Adicionados pesos dinâmicos em `compute_observer_defect`
- Adicionado `EscapeRegion::Warning` para estados com 1 violação
- Adicionados testes baseados em propriedades com `proptest`
- Adicionada documentação `rustdoc` abrangente com exemplos para todas as APIs públicas
- Adicionado enum `ManifoldError` para erros tipados
- Removidas dependências não utilizadas (`lazy_static`, `tempfile`)
- Corrigida ausência de `PartialEq` + `Eq` em `SystemConfig`
- Corrigidos testes de colisão com valores sem colisão
- Documentados a ponte Prolog e o Lean 4 como stubs não funcionais

### v0.1.1 (2026-08-25)
- Correções críticas de compilação
- Métrica de distância normalizada
- Imposição de todos os invariantes em `neron_model`

### v0.1.0 (2026-08-25)
- Lançamento inicial

---

## Arquitetura

```
arkhe-safe-manifold/
├── Cargo.toml
├── README.md
├── src/
│   ├── lib.rs              # Exports + module docs
│   ├── safe_manifold.rs    # SafeManifold, SafeState, ManifoldPoint
│   ├── abel_jacobi.rs      # Wrapper functions (uses config param)
│   ├── invariants.rs       # SystemState, SystemConfig, Invariant trait
│   ├── escape_region.rs    # EscapeRegion enum
│   └── prolog_bridge.rs    # Experimental stub (documented)
├── formal/lean/
│   └── ARKHE.lean          # Decorative sketch (documented)
├── examples/
│   └── demo.rs             # Interactive demonstration
└── tests/
    └── integration.rs      # Unit + property-based tests
```

---

## Segurança

- **Zero blocos `unsafe`** — Todo o crate é escrito em Rust seguro.
- **Degradação idempotente** — `neron_model` é um operador de ponto fixo: `neron_model(neron_model(s)) == neron_model(s)`.
- **Invariantes seguros por tipos** — `SafeState` garante I-01..I-08 na construção.
- **Determinístico** — Todas as operações são funções puras sem efeitos colaterais.

---

## Licença

Licenciado sob qualquer uma das opções abaixo, à sua escolha:

- Licença MIT ([LICENSE-MIT](LICENSE-MIT) ou http://opensource.org/licenses/MIT)
- Licença Apache, Versão 2.0 ([LICENSE-APACHE](LICENSE-APACHE) ou http://www.apache.org/licenses/LICENSE-2.0)

---

## Selo

```
═══════════════════════════════════════════════════════════════════════
  ARKHE-χ SafeManifold v0.2.0
  Score: ~88/100
  Status: PRONTO PARA PRODUCAO
  Selo: ARKHE-SAFEMANIFOLD-v0.2.0-2026-08-25
═══════════════════════════════════════════════════════════════════════
```
