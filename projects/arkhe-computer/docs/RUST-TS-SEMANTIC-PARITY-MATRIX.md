# Matriz de Paridade Semântica Rust -> TypeScript (`RUST-TS-SEMANTIC-PARITY-MATRIX`)

Esta matriz formaliza a contabilização integral (`177/177`) dos testes Rust nos escopos `safe-core-monorepo/crates/arkhe-verify-wasm` (`149` testes) e `arkhe-ui/src-tauri` (`28` testes) em relação ao webapp `projects/arkhe-computer`, vinculada ao inventário executável [`RUST-TEST-INVENTORY.json`](./RUST-TEST-INVENTORY.json) e ao teste diferencial consumer-failing [`../tests/arkhe-verify.unit.test.mjs`](../tests/arkhe-verify.unit.test.mjs).

## 1. Resumo Quantitativo e Métrica de Paridade

| Métrica | Valor |
| :--- | :--- |
| Testes em `safe-core-monorepo/crates/arkhe-verify-wasm` | **149** |
| Testes em `arkhe-ui/src-tauri` | **28** |
| Total de testes Rust auditados | **177** |
| Total contabilizado em `RUST-TEST-INVENTORY.json` | **177** |
| `arkhe-webapp-rust-ts-parity-pct` | **100%** |
| `PORTED_WITH_EQUIVALENT_ASSERTIONS` (+ `COVERED_BY_SHARED_CONFORMANCE_TEST`) | **2** (`hash.rs` BLAKE3) |
| `COVERED_BY_SHARED_CONFORMANCE_TEST` | **9** (`hash.rs` SHA-256 + propriedades de digest) |
| `NOT_PORTED_WITH_JUSTIFICATION` | **44** (`c2pa.rs`, `mmr.rs`, `pqc.rs`, `ovb.rs`, `quorum.rs`, `signature.rs`) |
| `RUST_SPECIFIC_TEST_RETAINED` | **122** (demais módulos `arkhe-verify-wasm` + 28 de `arkhe-ui/src-tauri`) |

---

## 2. Paridade Executável `hash.rs` (`TSBehavior ≡ RustContract`)

Todos os **11 testes** de `safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs` são verificados pelo teste diferencial em `projects/arkhe-computer/tests/arkhe-verify.unit.test.mjs`, que lê `hash.rs` diretamente do disco e falha caso surja qualquer novo `#[test]` sem cobertura ou divergência de digest.

| ID | Teste Rust (`hash.rs`) | Disposição | Alvo TS/JS no Webapp | Contrato Semântico Verificado |
| :--- | :--- | :--- | :--- | :--- |
| `WASM-055` | `blake3_empty_known_answer` | `PORTED_WITH_EQUIVALENT_ASSERTIONS` + `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`blake3Hex`, `hashBytesBlake3`, `hashFileInChunksBlake3`) | `BLAKE3("") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"` |
| `WASM-056` | `blake3_verify_accepts_matching_and_rejects_mismatch` | `PORTED_WITH_EQUIVALENT_ASSERTIONS` + `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`blake3Hex`, `compareBlake3Digest`, `compareBlake3Digests`) | `BLAKE3("arkhe-ovb-v2") == "f49e4d1ae1853abd471e35b638b305bfd96f36ee00f12c0e7c54dc6fcf722226"` aceito (`MATCH`); `BLAKE3("arkhe-ovb-v3")` rejeitado (`MISMATCH`) em comparação em tempo constante. |
| `WASM-046` | `known_vector_abc` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `lib/backend.js` (`sha256Hex`) + `src/lib/blake3.ts` | Vetor NIST `SHA256("abc")` igual ao literal em `hash.rs` e vetor oficial `BLAKE3("abc")` validado em TS. |
| `WASM-047` | `known_vector_empty_string` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `lib/backend.js` (`sha256Hex`) + `src/lib/blake3.ts` | Vetor NIST `SHA256("")` igual ao literal em `hash.rs` e `BLAKE3("")` validado em TS. |
| `WASM-048` | `rejects_a_wrong_digest_for_the_same_payload` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`compareBlake3Digests`) + `lib/backend.js` | Comparação de payload `"abc"` contra digest de `""` retorna `MISMATCH` de forma determinística. |
| `WASM-049` | `rejects_one_bit_of_difference_in_the_payload` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`blake3Hex`, `compareBlake3Digests`) | Alteração de 1 bit em `"arkhe"` (`payload[0] ^= 0x01`) produz digest distinto e `MISMATCH`. |
| `WASM-050` | `accepts_uppercase_hex_and_0x_prefix` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`normalizeExpectedBlake3`, `compareBlake3Digests`) | Hex maiúsculo aceito (`MATCH`). **Diferença explícita e intencional**: `decode_fixed_hex` em Rust aceita prefixo `0x`, enquanto `normalizeExpectedBlake3` em TS rejeita `0x` de modo fail-closed (`INVALID_DIGEST_FORMAT`) para impor formato canônico de 64 caracteres hex no portal. |
| `WASM-051` | `rejects_a_malformed_declared_digest` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`normalizeExpectedBlake3`, `compareBlake3Digest`) | Entradas `"não é hex"` e `"abcd"` são rejeitadas fail-closed (`INVALID_DIGEST_FORMAT` / `INVALID_EXPECTED`). |
| `WASM-052` | `digest_is_32_bytes_and_payload_length_independent` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`blake3`) + `lib/backend.js` | Saída possui exatamente 32 bytes (64 hex chars) tanto para `""` quanto para `1024` bytes zerados. |
| `WASM-053` | `streaming_hasher_matches_known_vectors` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`hashFileInChunksBlake3`) | Hashing em chunks sobre `Blob([])` e `Blob(["a", "b", "c"])` coincide com vetores oficiais BLAKE3. |
| `WASM-054` | `streaming_hasher_matches_one_shot_across_chunk_sizes` | `COVERED_BY_SHARED_CONFORMANCE_TEST` | `src/lib/blake3.ts` (`hashFileInChunksBlake3`, `blake3Hex`) | Payload determinístico `(0..10_000).map(i => i % 251)` em chunks (`1024`, `4096`) produz digest idêntico ao one-shot. |

---

## 3. Contabilização por Módulo dos Demais Testes Rust (166/166)

Os demais **166 testes** (`138` em `arkhe-verify-wasm` e `28` em `arkhe-ui/src-tauri`) permanecem executados em Rust/WASM/Tauri (`cargo test`) e possuem disposição explícita no inventário `RUST-TEST-INVENTORY.json`, com estado de capacidade honesto (`UNAVAILABLE` ou `LOCAL_BUILD`) no portal serverless `arkhe.computer`.

| Crate | Arquivo / Módulo | Qtd. `#[test]` | Disposição | Estado no Portal Serverless | Justificativa |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `arkhe-verify-wasm` | `src/c2pa.rs` | 1 | `NOT_PORTED_WITH_JUSTIFICATION` | `UNAVAILABLE` | Validação C2PA/JUMBF exclusiva do kernel Rust/WASM local (`@arkhe/ui`); portal declara `c2pa_manifest: UNAVAILABLE`. |
| `arkhe-verify-wasm` | `src/mmr.rs` | 3 | `NOT_PORTED_WITH_JUSTIFICATION` | `UNAVAILABLE` | Provas MMR v2 exclusivas do kernel Rust/WASM local (`@arkhe/ui`); portal declara `mmr_inclusion_proof: UNAVAILABLE`. |
| `arkhe-verify-wasm` | `src/pqc.rs` | 4 | `NOT_PORTED_WITH_JUSTIFICATION` | `LOCAL_BUILD` | Primitivas pós-quânticas ML-DSA-65 / FIPS 204 compiladas em Rust/WASM no pacote `@arkhe/ui`. |
| `arkhe-verify-wasm` | `src/ovb.rs` | 15 | `NOT_PORTED_WITH_JUSTIFICATION` | `LOCAL_BUILD` | Verificação completa de envelopes OVB (ZIP, assinaturas e MMR) executada localmente no verificador `@arkhe/ui`. |
| `arkhe-verify-wasm` | `src/quorum.rs` | 12 | `NOT_PORTED_WITH_JUSTIFICATION` | `LOCAL_BUILD` | Quórum criptográfico de testemunhas e deduplicação mantidos no kernel Rust/WASM (`@arkhe/ui`). |
| `arkhe-verify-wasm` | `src/signature.rs` | 9 | `NOT_PORTED_WITH_JUSTIFICATION` | `LOCAL_BUILD` | Assinaturas Ed25519/ML-DSA-65 sobre trust root local pertencem ao kernel Rust/WASM; portal verifica apenas recibos Solana Devnet via `/api/verify`. |
| `arkhe-verify-wasm` | `src/agi_invariants.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Avaliador Rust de invariantes AGI alinhado a `lean-llm-agi/`. |
| `arkhe-verify-wasm` | `src/attestation.rs` | 27 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Pipeline de atestação de modelos e trust root do kernel WASM. |
| `arkhe-verify-wasm` | `src/cbor.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Decodificação determinística CBOR interna do crate Rust. |
| `arkhe-verify-wasm` | `src/encoding.rs` | 9 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Decodificadores hex/base64 const-generic específicos do crate Rust. |
| `arkhe-verify-wasm` | `src/gguf.rs` | 4 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Parser streaming de cabeçalhos/metadados GGUF para modelos locais em disco. |
| `arkhe-verify-wasm` | `src/l10n.rs` | 3 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Catálogo localizado de diagnósticos do kernel WASM. |
| `arkhe-verify-wasm` | `src/merkle.rs` | 20 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Árvore de Merkle binária e provas de inclusão do crate `arkhe-verify-wasm`. |
| `arkhe-verify-wasm` | `src/ovb_zip.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Leitor ZIP mínimo (`flate2`/`miniz_oxide`, verificação CRC e guarda contra zip-bomb) para envelopes OVB no kernel Rust/WASM. |
| `arkhe-verify-wasm` | `src/policy.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Avaliação de políticas de trust-store em Rust. |
| `arkhe-verify-wasm` | `src/set.rs` | 4 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Verificação de Rekor SET v1 clássico e v2 PQC no kernel Rust/WASM. |
| `arkhe-verify-wasm` | `src/wasm.rs` | 13 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Wrappers `wasm-bindgen` específicos do empacotamento WASM de `@arkhe/ui`. |
| `arkhe-verify-wasm` | `tests/agi_invariants_lean_vectors.rs` | 3 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | 64 vetores dourados de paridade Lean 4 <-> WASM executados via `cargo test`. |
| `arkhe-verify-wasm` | `tests/federated_conformance.rs` | 1 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Conformidade federada ML-DSA-65 + MMR v2 + OVB em `safe-core-monorepo`. |
| `arkhe-verify-wasm` | `tests/toolchain_repro_digest.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Digest reprodutível do toolchain formal Lean 4 em Rust/WASM. |
| `arkhe-ui-tauri` | `arkhe-ui/src-tauri/src/lib.rs` | 11 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Leitura streaming de disco local, aprovação de handles e rejeição fail-closed de modelos pickle no desktop Tauri. |
| `arkhe-ui-tauri` | `arkhe-ui/src-tauri/tests/ipc.rs` | 10 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Despacho IPC nativo entre frontend desktop e backend Rust Tauri. |
| `arkhe-ui-tauri` | `arkhe-ui/src-tauri/tests/packaging_config.rs` | 5 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Validação de empacotamento Windows/Linux/Android e capabilities Tauri. |
| `arkhe-ui-tauri` | `arkhe-ui/src-tauri/tests/updater_relays.rs` | 2 | `RUST_SPECIFIC_TEST_RETAINED` | `LOCAL_BUILD` | Resolução de relays do atualizador nativo desktop Tauri. |
| **Total** | **25 arquivos Rust** | **177** | **100% contabilizados** | **11 `AVAILABLE`, 4 `UNAVAILABLE`, 162 `LOCAL_BUILD`** | **Cobertura integral verificada automaticamente por `tests/arkhe-verify.unit.test.mjs`** |

---

## 4. Critérios de Falha Automática (Consumer-Failing)

O teste automatizado em `projects/arkhe-computer/tests/arkhe-verify.unit.test.mjs` falha imediatamente nas seguintes condições:

1. Inclusão de qualquer novo `#[test]` em `safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs` sem entrada correspondente em `RUST-TEST-INVENTORY.json` e em `RUST-TS-SEMANTIC-PARITY-MATRIX.md`.
2. Divergência de contagem ou de nomes entre os `#[test]` reais em disco (`arkhe-verify-wasm` e `arkhe-ui/src-tauri`) e `RUST-TEST-INVENTORY.json`.
3. Qualquer divergência de digest BLAKE3 (ou SHA-256) entre os vetores de `hash.rs` e a implementação TypeScript/JavaScript (`src/lib/blake3.ts` e `lib/backend.js`).
4. Queda da métrica `arkhe-webapp-rust-ts-parity-pct` abaixo de `100`.
