# Especificação Compartilhada de Contextos FIPS 204 (ML-DSA-65)

Este documento registra todos os contextos normativos **não vazios** de separação de domínio (`ctx`) utilizados nas assinaturas pós-quânticas **ML-DSA-65 (NIST FIPS 204)** em toda a pilha Arkhe, garantindo interoperabilidade entre `arkhe` (`safe-core-monorepo`), `arkhe-chain` e os manifestos federados de conformidade em `quadratic-agi/tests/vectors/`.

## 1. Contextos FIPS 204 Vigentes

Todo assinador e verificador ativo na pilha Arkhe **DEVE** usar exclusivamente um dos contextos registrados abaixo. O contexto legado vazio (`b""`) foi removido da verificação ativa e é rejeitado em modo fail-closed (`SignatureError::UnregisteredContext`).

Todo vetor de teste ML-DSA-65 nos manifestos federados (`afir_mldsa65_v1.json` e `rfc0002_conformance_v1.json`) declara explicitamente o campo `fips204_context_hex` não vazio em hexadecimal minúsculo para eliminar qualquer ambiguidade entre pilhas.

| Identificador | Constante Rust | Valor ASCII / Bytes | `fips204_context_hex` | Comprimento (bytes) |
| :--- | :--- | :--- | :--- | ---: |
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
| `arkhe-pqc-mldsa87-v1` | `FIPS204_CTX_PQC_MLDSA87_V1` | `"arkhe-pqc-mldsa87-v1"` | `"61726b68652d7071632d6d6c64736138372d7631"` | `20` |
| `arkhe-pqc-v1` | `FIPS204_CTX_ARKHE_PQC_V1` | `"arkhe-pqc-v1"` | `"61726b68652d7071632d7631"` | `12` |
| `arkhe-identity-v1` | `FIPS204_CTX_IDENTITY_V1` | `"arkhe-identity-v1"` | `"61726b68652d6964656e746974792d7631"` | `17` |
| `arkhe-pqc-mldsa87-v1` | `FIPS204_CTX_PQC_MLDSA87_V1` | `"arkhe-pqc-mldsa87-v1"` | `"61726b68652d7071632d6d6c64736138372d7631"` | `20` |

## 2. Regras Normativas de Verificação

1. **Proibição de contexto vazio**: qualquer assinatura ou vetor que declare `ctx = &[]` (`fips204_context_hex = ""`) **DEVE** ser rejeitado fail-closed por todos os verificadores ativos.
2. **Separação estrita de contexto**: uma assinatura gerada sob um contexto `ctx_a` DEVE ser rejeitada quando verificada sob qualquer contexto `ctx_b != ctx_a`, mesmo que a chave pública e a mensagem sejam idênticas.
3. **Parâmetros ML-DSA (FIPS 204)**:
   - ML-DSA-65: chave pública (`PK_LEN`) `1952` bytes (`3904` caracteres hex), assinatura (`SIG_LEN`) `3309` bytes (`6618` caracteres hex).
   - ML-DSA-87 (`arkhe-pqc`, contexto `arkhe-pqc-mldsa87-v1`): assinatura pós-quântica com separação de domínio obrigatória.
   - Comprimento de contexto FIPS 204: entre `1` e `255` bytes (somente contextos registrados em `Fips204Context::ALL`).
4. **Adaptadores por pilha**:
   - `arkhe-verify` e `arkhe-mcp` delegam para `arkhe-verify-wasm` (`verify_ml_dsa_65`, `verify_ml_dsa_65_with_context`, `verify_signature_for_suite`).
   - `arkhe-verify-primitives` mantém o registro canônico `Fips204Context` compartilhado por toda a pilha.

## 3. Janela de Descontinuação e Auditoria Legada (Migração Faseada)

Para auditoria de artefatos históricos assinados antes da migração canônica, os verificadores suportam a feature Cargo opt-in **`legacy-fips204-context-audit`** (desabilitada por padrão em todos os manifests de produção e alvos WASM) combinada com `ContextPolicy::LegacyAudit`:

- **Padrão obrigatório (`ContextPolicy::Strict`)**: builds padrão e bundles WASM nunca habilitam `legacy-fips204-context-audit` e rejeitam `b""` ou contextos divergentes em modo fail-closed.
- **Assinadores ativos**: nenhum assinador ativo expõe flag para gerar novas assinaturas com contexto vazio ou divergente.
- **Escopo de fallback auditável**:
  - Recibos AFiR em pacotes `.ovb` v1/pré-migração assinados sob `FIPS204_CTX_HYBRID_PQC_V1` em vez de `FIPS204_CTX_AFIR_V2` emitem o diagnóstico `OVB_LEGACY_CONTEXT_USED`.
  - Registros RFC-0002 pré-migração assinados sob `&[]` em vez de `FIPS204_CTX_RFC0002_V1` emitem o diagnóstico `RFC0002_LEGACY_EMPTY_CONTEXT_USED`.
  - Assinaturas ML-DSA-87 pré-migração em `arkhe-pqc` assinadas sob `&[]` em vez de `FIPS204_CTX_PQC_MLDSA87_V1` emitem o diagnóstico `PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED`.
- **Data de encerramento (*sunset*)**: `2027-06-30` (ticket de remoção: `ARKHE-FIPS204-LEGACY-SUNSET`). Após essa data, a feature `legacy-fips204-context-audit` e todos os caminhos de fallback deverão ser removidos.

## 4. Referência Cruzada de Vetores Federados

- `quadratic-agi/tests/vectors/index.json`
- `quadratic-agi/tests/vectors/afir_mldsa65_v1.json`
- `quadratic-agi/tests/vectors/tee_collateral_v1.json`
- `quadratic-agi/tests/vectors/rfc0002_conformance_v1.json`
- `quadratic-agi/spec/fips-204-contexts-v1.md`
