# Especificação Compartilhada de Contextos FIPS 204 (ML-DSA-65)

Este documento registra todos os contextos normativos **não vazios** de separação de domínio (`ctx`) utilizados nas assinaturas pós-quânticas **ML-DSA-65 (NIST FIPS 204)** em toda a pilha Arkhe, garantindo interoperabilidade entre `arkhe` (`safe-core-monorepo`), `arkhe-chain` e os manifestos federados de conformidade em `quadratic-agi/tests/vectors/`.

## 1. Contextos FIPS 204 Vigentes

Todo assinador e verificador ativo na pilha Arkhe **DEVE** usar exclusivamente um dos contextos registrados abaixo. O contexto legado vazio (`b""`) foi removido da verificação ativa e é rejeitado em modo fail-closed (`SignatureError::UnregisteredContext`).

Todo vetor de teste ML-DSA-65 nos manifestos federados (`afir_mldsa65_v1.json` e `rfc0002_conformance_v1.json`) declara explicitamente o campo `fips204_context_hex` não vazio em hexadecimal minúsculo para eliminar qualquer ambiguidade entre pilhas.

| Domínio / Subsistemas | Constante Rust | Valor ASCII / Bytes | `fips204_context_hex` | Origem no Código |
| :--- | :--- | :--- | :--- | :--- |
| PQC Híbrido, Verificador WASM e legado de transição | `FIPS204_CTX_LEGACY_EMPTY` (`ML_DSA_CONTEXT`) | `&[]` (vazio) | `""` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L38`, `safe-core-monorepo/crates/arkhe-crypto-pqc/src/signature.rs:L20` |
| Grafo Causal WormGraph | `FIPS204_CTX_WORMGRAPH_V1` | `b"arkhe-wormgraph-v1"` | `"61726b68652d776f726d67726170682d7631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L41`, `safe-core-monorepo/crates/arkhe-wormgraph/src/types.rs:L16` |
| Daemon Evidencial v2 (Checkpoints MMR) | `FIPS204_CTX_EVIDENTIAL_V2` | `b"arkhe-evidential-v2"` | `"61726b68652d65766964656e7469616c2d7632"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L44`, `safe-core-monorepo/crates/arkhe-evidence/src/daemon.rs:L33` |
| Cliente Evidencial v3 (Checkpoints MMR em TEE) | `FIPS204_CTX_EVIDENTIAL_V3` | `b"arkhe-evidential-v3"` | `"61726b68652d65766964656e7469616c2d7633"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L47`, `safe-core-monorepo/crates/arkhe-evidence-client/src/types.rs:L26` |
| Recibos AFiR v2 (perfis `0x01` e `0x03`) | `FIPS204_CTX_AFIR_V2` | `b"arkhe-afir-v2"` | `"61726b68652d616669722d7632"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L50` |
| Registros e Envelopes AKG-RFC-0002 | `FIPS204_CTX_RFC0002_V1` | `b"arkhe-rfc0002-v1"` | `"61726b68652d726663303030322d7631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L53` |
| Assinaturas de Claim C2PA | `FIPS204_CTX_C2PA_CLAIM_V1` | `b"arkhe-c2pa-claim-v1"` | `"61726b68652d633270612d636c61696d2d7631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L56`, `verification/arkhe-proof-release/verification/crates/arkhe-verify-core/src/c2pa/mldsa65.rs` |
| Evidências de Checkpoint RBB v3 | `FIPS204_CTX_RBB_EVIDENCE_V3` | `b"ARKHE_RBB_EVIDENCE_V3"` | `"41524b48455f5242425f45564944454e43455f5633"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L59` |
| Votos de Atestação de Testemunhas RBB v1 | `FIPS204_CTX_RBB_ATTEST_V1` | `b"ARKHE_RBB_ATTEST_V1"` | `"41524b48455f5242425f4154544553545f5631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L62` |
| Transações ML-DSA-65 do Kernel `arkhe-chain` | `FIPS204_CTX_CHAIN_MLDSA65_V1` | `b"AKG:CHAIN:MLDSA65:v1"` | `"414b473a434841494e3a4d4c44534136353a7631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L65` |
| Envelopes Versionados de Recibo Multi-Suíte | `FIPS204_CTX_RECEIPT_ENVELOPE_V1` | `b"arkhe-receipt-envelope-v1"` | `"61726b68652d726563656970742d656e76656c6f70652d7631"` | `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs:L68` |

## 2. Regras Normativas de Verificação

1. **Proibição de contexto vazio**: qualquer assinatura ou vetor que declare `ctx = &[]` (`fips204_context_hex = ""`) **DEVE** ser rejeitado fail-closed por todos os verificadores ativos.
2. **Separação estrita de contexto**: uma assinatura gerada sob um contexto `ctx_a` DEVE ser rejeitada quando verificada sob qualquer contexto `ctx_b != ctx_a`, mesmo que a chave pública e a mensagem sejam idênticas.
3. **Parâmetros ML-DSA-65 (FIPS 204)**:
   - Chave pública (`PK_LEN`): `1952` bytes (`3904` caracteres hex).
   - Assinatura (`SIG_LEN`): `3309` bytes (`6618` caracteres hex).
   - Comprimento de contexto FIPS 204: entre `1` e `255` bytes (somente contextos registrados em `Fips204Context::ALL`).
4. **Adaptadores por pilha**:
   - `arkhe-verify` e `arkhe-mcp` delegam para `arkhe-verify-wasm` (`verify_ml_dsa_65`, `verify_ml_dsa_65_with_context`, `verify_signature_for_suite`).
   - `arkhe-verify-primitives` mantém o registro canônico `Fips204Context` compartilhado por toda a pilha.

## 3. Referência Cruzada de Vetores Federados

- `quadratic-agi/tests/vectors/index.json`
- `quadratic-agi/tests/vectors/afir_mldsa65_v1.json`
- `quadratic-agi/tests/vectors/tee_collateral_v1.json`
- `quadratic-agi/tests/vectors/rfc0002_conformance_v1.json`
- `quadratic-agi/spec/fips-204-contexts-v1.md`
