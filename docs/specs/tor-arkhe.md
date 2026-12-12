# Especificação Transporte Tor (`tor-arkhe.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-TOR-01..I-TOR-10`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o perfil de transporte resistente à censura e à correlação de metadados sobre a rede **Tor** (serviços onion v3) para sincronização de recibos, provas MMR e atestações no ecossistema Arkhe.

## 2. Catálogo de Invariantes (`I-TOR-01..I-TOR-10`)

| ID | Título provisório | Status |
|---|---|---|
| `I-TOR-01` | Isolamento de circuitos por contexto de identidade e sessão | `τ: PENDING` |
| `I-TOR-02` | Vedação de vazamento de DNS ou conexões em texto claro (fail-closed) | `τ: PENDING` |
| `I-TOR-03` | Autenticação mútua ponta a ponta independente da camada de transporte | `τ: PENDING` |
| `I-TOR-04` | Validação de endereços onion v3 e chaves de serviço fixadas | `τ: PENDING` |
| `I-TOR-05` | Limites explícitos de tamanho de mensagem e tempo de resposta | `τ: PENDING` |
| `I-TOR-06` | Proteção contra ataques de eclipse na descoberta de pares | `τ: PENDING` |
| `I-TOR-07` | Preenchimento e normalização básica contra análise de tráfego | `τ: PENDING` |
| `I-TOR-08` | Independência da verificação criptográfica em relação à disponibilidade da rede | `τ: PENDING` |
| `I-TOR-09` | Atestação de caminho de rede compatível com RFC-0003 | `τ: PENDING` |
| `I-TOR-10` | Interrupção segura sem fallback silencioso para transporte direto | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-network/`](../../safe-core-monorepo/crates/arkhe-network/) | Camada de transporte e políticas de rede do `safe-core-monorepo` |
| [`arkhe-monorepo/packages/arkhe-p2p/`](../../arkhe-monorepo/packages/arkhe-p2p/) | Camada P2P e sincronização de pares no monorepo |
