# Especificação Compartilhada de Contextos FIPS 204 (ML-DSA-65)

Este documento registra todos os contextos de separação de domínio (`ctx`) da tabela canônica `Fips204Context::ALL` em `safe-core-monorepo/crates/arkhe-verify-primitives/src/signature.rs`, utilizados nas assinaturas pós-quânticas **ML-DSA-65 (NIST FIPS 204)** em toda a pilha Arkhe, garantindo interoperabilidade entre `arkhe`, `arkhe-chain` e os manifestos federados de conformidade em `quadratic-agi/tests/vectors/`.

## 1. Contextos FIPS 204 Registrados (`Fips204Context::ALL`)

Todo vetor de teste ML-DSA-65 nos manifestos federados (`afir_mldsa65_v1.json` e `rfc0002_conformance_v1.json`) declara explicitamente o campo `fips204_context_hex` em hexadecimal minúsculo para eliminar qualquer ambiguidade entre pilhas. A conformidade desta tabela com `Fips204Context::ALL` é validada automaticamente no CI (`fips204_docs_conformance`).

| Identificador | Constante Rust | Valor ASCII / Bytes | `fips204_context_hex` | Comprimento (bytes) |
| :--- | :--- | :--- | :--- | ---: |
| `legacy-empty` | `FIPS204_CTX_LEGACY_EMPTY` | `""` (vazio) | `""` | `0` |
| `arkhe-wormgraph-v1` | `FIPS204_CTX_WORMGRAPH_V1` | `"arkhe-wormgraph-v1"` | `"61726b68652d776f726d67726170682d7631"` | `18` |
| `arkhe-evidential-v2` | `FIPS204_CTX_EVIDENTIAL_V2` | `"arkhe-evidential-v2"` | `"61726b68652d65766964656e7469616c2d7632"` | `19` |
| `arkhe-evidential-v3` | `FIPS204_CTX_EVIDENTIAL_V3` | `"arkhe-evidential-v3"` | `"61726b68652d65766964656e7469616c2d7633"` | `19` |
| `arkhe-afir-v2` | `FIPS204_CTX_AFIR_V2` | `"arkhe-afir-v2"` | `"61726b68652d616669722d7632"` | `13` |
| `arkhe-rfc0002-v1` | `FIPS204_CTX_RFC0002_V1` | `"arkhe-rfc0002-v1"` | `"61726b68652d726663303030322d7631"` | `16` |
| `arkhe-c2pa-claim-v1` | `FIPS204_CTX_C2PA_CLAIM_V1` | `"arkhe-c2pa-claim-v1"` | `"61726b68652d633270612d636c61696d2d7631"` | `19` |
| `ARKHE_RBB_EVIDENCE_V3` | `FIPS204_CTX_RBB_EVIDENCE_V3` | `"ARKHE_RBB_EVIDENCE_V3"` | `"41524b48455f5242425f45564944454e43455f5633"` | `21` |
| `ARKHE_RBB_ATTEST_V1` | `FIPS204_CTX_RBB_ATTEST_V1` | `"ARKHE_RBB_ATTEST_V1"` | `"41524b48455f5242425f4154544553545f5631"` | `19` |
| `AKG:CHAIN:MLDSA65:v1` | `FIPS204_CTX_CHAIN_MLDSA65_V1` | `"AKG:CHAIN:MLDSA65:v1"` | `"414b473a434841494e3a4d4c44534136353a7631"` | `20` |
| `arkhe-receipt-envelope-v1` | `FIPS204_CTX_RECEIPT_ENVELOPE_V1` | `"arkhe-receipt-envelope-v1"` | `"61726b68652d726563656970742d656e76656c6f70652d7631"` | `25` |
| `arkhe-hybrid-pqc-v1` | `FIPS204_CTX_HYBRID_PQC_V1` | `"arkhe-hybrid-pqc-v1"` | `"61726b68652d6879627269642d7071632d7631"` | `19` |

## 2. Regras Normativas de Verificação

1. **Separação estrita de contexto**: uma assinatura gerada sob um contexto `ctx_a` DEVE ser rejeitada quando verificada sob qualquer contexto `ctx_b != ctx_a`, mesmo que a chave pública e a mensagem sejam idênticas. Verificadores nunca podem tentar novamente silenciosamente com `FIPS204_CTX_LEGACY_EMPTY`.
2. **Falha fechada para contextos não registrados**: qualquer contexto ausente de `Fips204Context::ALL` DEVE ser rejeitado com erro distinto (`SignatureError::UnregisteredContext` / `VerifyError::UnregisteredContext`).
3. **Parâmetros ML-DSA-65 (FIPS 204)**:
   - Chave pública (`PK_LEN`): `1952` bytes (`3904` caracteres hex).
   - Assinatura (`SIG_LEN`): `3309` bytes (`6618` caracteres hex).
   - Comprimento máximo de contexto FIPS 204: `255` bytes.
4. **Adaptadores por pilha**:
   - `arkhe-verify` e `arkhe-mcp` delegam para `arkhe-verify-wasm` (`verify_ml_dsa_65`, `verify_ml_dsa_65_with_context`, `verify_signature_for_suite`).
   - `arkhe-verify-primitives` fornece o registro canônico `Fips204Context` e a política `MmrProfilePolicy` compartilhados em todo o ecossistema.

## 3. Referência Cruzada de Vetores Federados

- `quadratic-agi/tests/vectors/index.json`
- `quadratic-agi/tests/vectors/afir_mldsa65_v1.json`
- `quadratic-agi/tests/vectors/tee_collateral_v1.json`
- `quadratic-agi/tests/vectors/rfc0002_conformance_v1.json`
- `quadratic-agi/spec/fips-204-contexts-v1.md`
