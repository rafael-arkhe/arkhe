# Especificação Compartilhada de Contextos FIPS 204 (ML-DSA-65)

Este documento registra os contextos de separação de domínio (`ctx`) utilizados nas assinaturas pós-quânticas **ML-DSA-65 (NIST FIPS 204)** em toda a pilha Arkhe, garantindo interoperabilidade entre `arkhe` (`safe-core-monorepo` e `verification/arkhe-proof-release`) e os manifestos federados de conformidade em `quadratic-agi/tests/vectors/`.

## 1. Contextos FIPS 204 Vigentes

Todo vetor de teste ML-DSA-65 nos manifestos federados (`afir_mldsa65_v1.json` e `rfc0002_conformance_v1.json`) declara explicitamente o campo `fips204_context_hex` em hexadecimal minúsculo para eliminar qualquer ambiguidade entre pilhas.

| Domínio / Subsistemas | Constante Rust | Valor ASCII / Bytes | `fips204_context_hex` | Origem no Código |
| :--- | :--- | :--- | :--- | :--- |
| PQC Híbrido, Verificador WASM, AFiR padrão e C2PA | `ML_DSA_CONTEXT` / `DEFAULT_FIPS204_CONTEXT` | `&[]` (vazio) | `""` | `safe-core-monorepo/crates/arkhe-crypto-pqc/src/signature.rs:L19`, `safe-core-monorepo/crates/arkhe-verify-wasm/src/signature.rs`, `verification/arkhe-proof-release/verification/crates/arkhe-verify-core/src/c2pa/mldsa65.rs` |
| Grafo Causal WormGraph | `ML_DSA_65_CTX` | `b"arkhe-wormgraph-v1"` | `"61726b68652d776f726d67726170682d7631"` | `safe-core-monorepo/crates/arkhe-wormgraph/src/types.rs:L16` |
| Daemon Evidencial (Checkpoints MMR) | `ML_DSA_65_CTX` | `b"arkhe-evidential-v2"` | `"61726b68652d65766964656e7469616c2d7632"` | `safe-core-monorepo/crates/arkhe-evidence/src/daemon.rs:L33` |

## 2. Regras Normativas de Verificação

1. **Separação estrita de contexto**: uma assinatura gerada sob um contexto `ctx_a` DEVE ser rejeitada quando verificada sob qualquer contexto `ctx_b != ctx_a`, mesmo que a chave pública e a mensagem sejam idênticas.
2. **Parâmetros ML-DSA-65 (FIPS 204)**:
   - Chave pública (`PK_LEN`): `1952` bytes (`3904` caracteres hex).
   - Assinatura (`SIG_LEN`): `3309` bytes (`6618` caracteres hex).
   - Comprimento máximo de contexto FIPS 204: `255` bytes.
3. **Adaptadores por pilha**:
   - `arkhe-verify` e `arkhe-mcp` delegam para `arkhe-verify-wasm` (`verify_ml_dsa_65`, `verify_ml_dsa_65_with_context`, `verify_signature_for_suite`).
   - `arkhe-verify-core` e `arkhe-policy-verify-wasm` utilizam adaptador ML-DSA-65 local (`c2pa::mldsa65`), preservando `arkhe-verify-primitives` exclusivamente para Ed25519 sem dependência de `fips204`.

## 3. Referência Cruzada de Vetores Federados

- `quadratic-agi/tests/vectors/index.json`
- `quadratic-agi/tests/vectors/afir_mldsa65_v1.json`
- `quadratic-agi/tests/vectors/tee_collateral_v1.json`
- `quadratic-agi/tests/vectors/rfc0002_conformance_v1.json`
- `quadratic-agi/spec/fips-204-contexts-v1.md`
