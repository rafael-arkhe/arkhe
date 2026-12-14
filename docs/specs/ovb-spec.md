# Especificação Offline Verification Bundle (`ovb-spec.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-OVB-01..I-OVB-14`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o formato de pacote **Offline Verification Bundle (`.ovb`)**, permitindo a verificação criptográfica totalmente offline (no terminal ou no navegador via WebAssembly) de recibos pós-quânticos **ML-DSA-65**, digests **BLAKE3**, serialização **CBOR** determinística e consistência **MMR** em 10 fases canônicas.

## 2. Catálogo de Invariantes (`I-OVB-01..I-OVB-14`)

| ID | Descrição / Escopo | Status |
|---|---|---|
| `I-OVB-01` | Estrutura de contêiner ZIP determinística e limites de descompressão | `τ: PENDING` |
| `I-OVB-02` | Versão de schema explícita e rejeição fail-closed de versões desconhecidas | `τ: PENDING` |
| `I-OVB-03` | Integridade byte a byte de todos os arquivos listados no manifesto | `τ: PENDING` |
| `I-OVB-04` | Verificação de assinaturas pós-quânticas ML-DSA-65 (FIPS 204) | `τ: PENDING` |
| `I-OVB-05` | Encadeamento de recibos AFiR e prova de inclusão MMR | `τ: PENDING` |
| `I-OVB-06` | Detecção determinística de adulteração de 1 byte (tamper detection) | `τ: PENDING` |
| `I-OVB-07` | Paridade de veredito entre CLI nativo (`arkhe`) e verificador WASM (`arkhe-ui`) | `τ: PENDING` |
| `I-OVB-08` | Manifesto é a raiz de confiança do pacote (não `bundle.cbor`) | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-09` | `bundleId` excluído do próprio digest (evita dependência circular) | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-10` | Atestações incluídas como bytes brutos verificáveis | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-11` | Digest do artefato WASM fixado externamente | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-12` | Política validada antes das verificações condicionais | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-13` | Journal incluído e verificado quando exigido pela política | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-14` | Ausência de veredito tratada como recusa (fail-closed) | `τ: PENDING` |

### I-OVB-01

- **Escopo:** estrutura de contêiner ZIP determinística, caminhos internos seguros e limites de descompressão (até 32 MiB).
- **Códigos de diagnóstico associados:** `OVB_INVALID_ZIP`, `OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS`, `OVB_ENTRY_COUNT_OUT_OF_BOUNDS`, `OVB_ZIP_ENTRY_READ_FAILED`, `OVB_UNSAFE_ARCHIVE_PATH`, `OVB_DUPLICATE_ARCHIVE_ENTRY`, `OVB_ENTRY_DECOMPRESS_FAILED`, `OVB_ENTRY_TOO_LARGE`, `OVB_TOTAL_UNCOMPRESSED_TOO_LARGE`, `OVB_ZIP_UNAVAILABLE`, `OVB_MISSING_REQUIRED_ENTRIES` (e categorias de interface `ovb-file-empty`, `ovb-file-too-large`, `ovb-invalid-archive`, `ovb-read-failed`).
- **Causas comuns:** arquivo vazio ou acima de 32 MiB, cabeçalho/diretório central ZIP corrompido, entradas duplicadas ou com travessia de caminho (`..`), taxa de descompressão acima do limite de segurança, permissões de leitura bloqueadas ou ausência de entradas obrigatórias (`manifest.cbor`, `manifest.sig`, política, módulo ou recibos).
- **Ações de recuperação:** confirme que o arquivo é um pacote `.ovb` completo gerado por `arkhe export-ovb`, verifique integridade da cópia e permissões de leitura, e gere novamente o pacote se houver entradas ausentes ou corrompidas.

### I-OVB-02

- **Escopo:** versão de schema explícita do manifesto (`manifest.cbor`), decodificação CBOR determinística (RFC 8949 §4.2) e rejeição *fail-closed* de versões desconhecidas.
- **Códigos de diagnóstico associados:** `OVB_MANIFEST_SIZE_INVALID`, `OVB_MANIFEST_CBOR_INVALID`, `OVB_MANIFEST_FIELD_MISSING`, `OVB_UNSUPPORTED_MANIFEST_VERSION`, `OVB_MANIFEST_FIELD_INVALID`, `OVB_MANIFEST_FILES_KEY_INVALID`, `OVB_MANIFEST_DECODE_UNAVAILABLE`.
- **Causas comuns:** `manifest.cbor` vazio ou acima do limite, codificação CBOR não determinística, campos obrigatórios ausentes ou malformados, chaves inválidas na tabela de arquivos ou versão de formato diferente da versão suportada (`v2`).
- **Ações de recuperação:** atualize o verificador se o pacote tiver sido emitido por uma versão mais nova compatível ou exporte novamente o pacote `.ovb` no formato v2 determinístico.

### I-OVB-03

- **Escopo:** integridade byte a byte (BLAKE3) de todos os arquivos listados no manifesto e proibição de arquivos não declarados no ZIP.
- **Códigos de diagnóstico associados:** `OVB_MANIFEST_FILE_DIGEST_INVALID`, `OVB_MANIFEST_FILES_MISSING_IN_ZIP`, `OVB_FILE_UNDECLARED_IN_MANIFEST`, `OVB_FILE_MISSING_IN_ZIP`, `OVB_DIGEST_MISMATCH`, `OVB_UNDECLARED_FILES`, `OVB_FILE_INTEGRITY_FAILED`, `OVB_RECEIPT_DIGEST_MISMATCH`.
- **Causas comuns:** alteração de bytes em recibos, política ou módulo após o selamento, arquivos extras adicionados ao ZIP sem constar no manifesto, arquivos declarados ausentes no contêiner ou digest BLAKE3 inválido no manifesto.
- **Ações de recuperação:** trate o pacote como potencialmente adulterado ou corrompido; obtenha uma cópia intacta junto ao emissor original e reverifique antes de confiar no conteúdo.

### I-OVB-04

- **Escopo:** verificação de assinaturas pós-quânticas ML-DSA-65 (FIPS 204) sobre o manifesto e autorização do signatário pela raiz de confiança.
- **Códigos de diagnóstico associados:** `OVB_ALGORITHM_NOT_MLDSA65`, `OVB_INVALID_PUBLIC_KEY`, `OVB_INVALID_SIGNATURE_LENGTH`, `OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE`, `OVB_MANIFEST_SIGNATURE_INVALID`, `OVB_UNTRUSTED_SIGNER`, `OVB_NO_TRUST_ROOT`, `OVB_RECEIPT_PUBKEY_UNAVAILABLE`.
- **Causas comuns:** algoritmo diferente de ML-DSA-65, chave pública fora de 1952 bytes, `manifest.sig` ausente ou diferente de 3309 bytes, assinatura criptográfica inválida ou chave pública do signatário não autorizada na raiz de confiança ativa.
- **Ações de recuperação:** para `OVB_UNTRUSTED_SIGNER` ou `OVB_NO_TRUST_ROOT`, configure ou selecione o perfil de raiz de confiança autorizado antes de reverificar; para falhas de assinatura ou chave malformada, rejeite o pacote e solicite uma nova emissão assinada.

### I-OVB-05

- **Escopo:** validade estrutural dos recibos AFiR e consistência das provas de inclusão e picos/raiz da MMR (BLAKE3).
- **Códigos de diagnóstico associados:** `OVB_MANIFEST_MMR_PEAK_INVALID`, `OVB_NO_VALID_RECEIPTS`, `OVB_NO_RECEIPTS_TO_VALIDATE`, `OVB_NO_AFIR_RECEIPTS`, `OVB_RECEIPT_FIELD_MISSING`, `OVB_RECEIPT_CBOR_INVALID`, `OVB_MMR_LEAF_COUNT_MISMATCH`, `OVB_MMR_NO_LEAVES`, `OVB_MMR_PEAKS_MISMATCH`, `OVB_MMR_ROOT_MISMATCH`.
- **Causas comuns:** pacote sem recibos AFiR, recibo com CBOR inválido ou campo obrigatório ausente, divergência entre a quantidade de folhas e o manifesto, ou picos/raiz MMR recalculados que não coincidem com os selados no manifesto.
- **Ações de recuperação:** inspecione a aba de recibos para identificar a entrada divergente, rejeite o pacote e obtenha uma nova exportação consistente a partir do registro original.

### I-OVB-06

- **Escopo:** detecção determinística de adulteração de 1 byte (*tamper detection*) em recibos e assinaturas do pacote.
- **Códigos de diagnóstico associados:** `OVB_RECEIPT_TAMPERED` (e categoria de interface `ovb-tamper-failed`).
- **Causas comuns:** assinatura ML-DSA-65 de um recibo AFiR inválida devido a modificação de conteúdo (incluindo simulação intencional de adulteração de 1 byte) ou falha ao aplicar a simulação em pacote sem recibos válidos.
- **Ações de recuperação:** se a falha ocorreu durante o Laboratório de Adulteração, clique em **Restaurar pacote original**; em pacotes de produção, considere o artefato adulterado e não o aceite.

### I-OVB-07

- **Escopo:** paridade de veredito e execução isolada entre o CLI nativo (`arkhe`) e o verificador WebAssembly (`arkhe-ui`).
- **Códigos de diagnóstico associados:** categorias de interface `ovb-worker-crash` e `ovb-worker-timeout`.
- **Causas comuns:** encerramento inesperado do Web Worker isolado (falta de memória ou falha de execução WASM) ou excedência do tempo limite de verificação em pacotes muito complexos.
- **Ações de recuperação:** reinicie o verificador ou tente verificar novamente; se o pacote for legítimo e persistir o estouro de tempo ou memória no navegador, valide-o localmente via CLI nativo (`arkhe verify-ovb`).

### I-OVB-08

- **Escopo:** `manifest.cbor` é a única raiz de confiança estrutural do pacote (substituindo formatos legados baseados em `bundle.cbor`).
- **Códigos de diagnóstico associados:** `OVB_MANIFEST_MISSING`, `OVB_MANIFEST_UNAVAILABLE`.
- **Causas comuns:** o contêiner ZIP não contém `manifest.cbor` na raiz esperada ou o manifesto não pôde ser carregado antes das fases seguintes.
- **Ações de recuperação:** confirme que o arquivo não é um pacote legado ou ZIP comum e reexporte o pacote `.ovb` v2 com `manifest.cbor` selado.

### I-OVB-09

- **Escopo:** cálculo determinístico de `bundleId` (BLAKE3) excluindo o próprio campo `bundleId` para evitar dependência circular.
- **Códigos de diagnóstico associados:** `OVB_BUNDLE_ID_UNAVAILABLE`, `OVB_BUNDLE_ID_MISMATCH`.
- **Causas comuns:** manifesto indisponível para recálculo ou `bundleId` declarado no manifesto divergente do digest BLAKE3 determinístico recalculado sobre os demais campos.
- **Ações de recuperação:** rejeite o pacote por inconsistência de metadados selados e obtenha uma nova exportação gerada por um emissor compatível.

### I-OVB-10

- **Escopo:** atestações incluídas no pacote como bytes brutos verificáveis sem reserialização implícita.
- **Causas comuns:** reserialização ou recodificação intermediária das atestações que altera os bytes originais assinados.
- **Ações de recuperação:** preserve os bytes brutos originais das atestações ao empacotar o `.ovb` e reexporte o pacote sem transformações de formatação.

### I-OVB-11

- **Escopo:** integridade e fixação externa do digest BLAKE3 do artefato WebAssembly incluído no pacote.
- **Códigos de diagnóstico associados:** `OVB_WASM_HEADER_INVALID`, `OVB_WASM_DIGEST_MISMATCH`.
- **Causas comuns:** módulo de verificação sem cabeçalho binário WASM válido (`\0asm`) ou resumo BLAKE3 divergente do digest fixado no manifesto.
- **Ações de recuperação:** rejeite o pacote, verifique se o artefato WASM empacotado corresponde à release oficial assinada e gere novamente o `.ovb` com o módulo íntegro.

### I-OVB-12

- **Escopo:** validação de `policy.cbor` (CBOR determinístico, regras obrigatórias e digest) antes das verificações condicionais.
- **Códigos de diagnóstico associados:** `OVB_POLICY_CBOR_INVALID`, `OVB_POLICY_MISSING`, `OVB_POLICY_RULES_MISSING`, `OVB_POLICY_DIGEST_MISMATCH`, `OVB_POLICY_VIOLATION`.
- **Causas comuns:** `policy.cbor` ausente, CBOR inválido, regras obrigatórias omitidas, resumo BLAKE3 divergente do manifesto ou pacote que descumpre uma restrição exigida pela política de execução.
- **Ações de recuperação:** inspecione as regras declaradas na fase de política de execução; corrija o pacote ou a conformidade da execução antes de gerar um novo `.ovb`.

### I-OVB-13

- **Escopo:** inclusão e verificação criptográfica do journal de execução sempre que exigido pela política ativa.
- **Causas comuns:** política declara exigência de journal, mas o artefato correspondente está ausente, incompleto ou divergente no pacote.
- **Ações de recuperação:** reexporte o pacote incluindo o journal completo exigido pela política de execução e execute nova verificação.

### I-OVB-14

- **Escopo:** decisão *fail-closed* — qualquer ausência de veredito, cancelamento ou falha em fases anteriores resulta em recusa do pacote.
- **Códigos de diagnóstico associados:** `OVB_PRIOR_PHASES_FAILED`, `OVB_BUNDLE_REJECTED` (e categorias de interface `ovb-cancelled`, `ovb-unknown`).
- **Causas comuns:** uma ou mais das fases 1–9 falharam, a verificação foi cancelada pelo usuário antes da conclusão ou ocorreu erro não classificado que impediu emitir veredito positivo.
- **Ações de recuperação:** corrija primeiro as falhas reportadas nas fases anteriores (1–9) e execute a verificação completa novamente; nunca trate uma verificação cancelada ou incompleta como aprovada.

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-verify-wasm/`](../../safe-core-monorepo/crates/arkhe-verify-wasm/) | Verificador client-side `.ovb` compilado para WebAssembly (`pkg-web/`) |
| [`safe-core-monorepo/crates/arkhe-verify/`](../../safe-core-monorepo/crates/arkhe-verify/) | Fachada nativa compartilhada com o mesmo núcleo de verificação |
| [`safe-core-monorepo/crates/arkhe-cli/`](../../safe-core-monorepo/crates/arkhe-cli/) | Binário `arkhe` com `export-ovb`, `inspect-ovb`, `verify-ovb` e `tamper-ovb` |
| [rafael-arkhe/arkhe-chain: verification/crates/arkhe-verify-core/](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) | Biblioteca de verificação de produção (`afir_bundle.rs`, consolidada em `rafael-arkhe/arkhe-chain`) |
| [`arkhe-ui/`](../../arkhe-ui/) | Interface web que consome `arkhe-verify-wasm` em Web Worker |
