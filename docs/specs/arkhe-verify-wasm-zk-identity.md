# Especificação ZK Identity (`arkhe-verify-wasm-zk-identity.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-ZID-01..I-ZID-10`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define a verificação client-side em WebAssembly de provas de conhecimento zero (**ZK**) para identidade descentralizada (**DID** `did:arkhe:...` + **ML-DSA-65**), permitindo comprovação seletiva de atributos e vinculação de credenciais sem exposição de dados pessoais (zero PII).

## 2. Catálogo de Invariantes (`I-ZID-01..I-ZID-10`)

| ID | Título provisório | Status |
|---|---|---|
| `I-ZID-01` | Zero PII em recibos e provas públicas (apenas compromissos com salt) | `τ: PENDING` |
| `I-ZID-02` | Vínculo determinístico entre identificador `did:arkhe:...` e chave pública ML-DSA-65 | `τ: PENDING` |
| `I-ZID-03` | Verificação determinística de provas ZK dentro do sandbox WASM | `τ: PENDING` |
| `I-ZID-04` | Separação de domínio por contexto de apresentação (anti-correlação) | `τ: PENDING` |
| `I-ZID-05` | Proteção contra replay via nullifier ou desafio de sessão | `τ: PENDING` |
| `I-ZID-06` | Compatibilidade com registro de revogação verificável offline | `τ: PENDING` |
| `I-ZID-07` | Verificação de delegação de chaves (ex.: passkeys WebAuthn → ML-DSA-65) | `τ: PENDING` |
| `I-ZID-08` | Orçamento limitado de memória e tempo de verificação no navegador | `τ: PENDING` |
| `I-ZID-09` | Compatibilidade com wrappers regulatórios complementares (ex.: ICP-Brasil) | `τ: PENDING` |
| `I-ZID-10` | Recusa fail-closed para provas malformadas, expiradas ou sem raiz de confiança | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-identity/`](../../safe-core-monorepo/crates/arkhe-identity/) | Primitivas de identidade e gerenciamento de chaves |
| [`safe-core-monorepo/crates/arkhe-verify-wasm/`](../../safe-core-monorepo/crates/arkhe-verify-wasm/) | Verificador WebAssembly executado no navegador (`arkhe-ui`) |
| [`arkhe-monorepo/packages/arkhe-did/`](../../arkhe-monorepo/packages/arkhe-did/) | Estruturas DID no monorepo |
| [`arkhe-monorepo/packages/arkhe-stark/`](../../arkhe-monorepo/packages/arkhe-stark/) | Provas STARK e verificação criptográfica no monorepo |
