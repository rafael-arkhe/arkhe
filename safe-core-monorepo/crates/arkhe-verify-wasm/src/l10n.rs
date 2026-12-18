//! Catálogo localizado enxuto (`ovb.*` e `verify_error.*`) para `wasm32`.
//!
//! Em alvos nativos (`not(target_arch = "wasm32")`), delega diretamente
//! para o crate canônico `arkhe-l10n` (fixado em `rafael-arkhe/arkhe-chain`).
//! Em `wasm32`, usa uma tabela ordenada com busca binária contendo apenas as
//! chaves `ovb.*` e `verify_error.*` usadas pelo verificador client-side,
//! permitindo que o LLVM LTO descarte as demais chaves de CLI/MCP/runtime e
//! mantenha o binário WASM abaixo de 500 kB.
//!
//! Os testes unitários nativos validam paridade exata de 100% entre esta
//! tabela e `arkhe_l10n` nos três idiomas (`pt-BR`, `pt-PT` e `en-US`).

use arkhe_l10n::Locale;

#[cfg(any(target_arch = "wasm32", test))]
const OVB_CATALOG: &[(&str, &str, &str, &str)] = &[
    ("ovb.check.10_1.earlier_failed", "uma ou mais fases de verificação falharam", "uma ou mais fases de verificação falharam", "one or more verification phases failed"),
    ("ovb.check.10_1.label", "Zero falhas nas fases 1–9 (fail-closed)", "Zero falhas nas fases 1–9 (fail-closed)", "Zero failures across phases 1–9 (fail-closed)"),
    ("ovb.check.10_2.label", "Veredito criptográfico selado", "Veredito criptográfico selado", "Sealed cryptographic verdict"),
    ("ovb.check.10_2.rejected", "pacote rejeitado por violação de integridade ou autenticação", "pacote rejeitado por violação de integridade ou autenticação", "bundle rejected: cryptographic integrity or authentication verification failed"),
    ("ovb.check.1_1.invalid_zip", "arquivo ZIP inválido: {detail}", "ficheiro ZIP inválido: {detail}", "invalid ZIP archive: {detail}"),
    ("ovb.check.1_1.label", "Estrutura ZIP e tamanho do arquivo", "Estrutura ZIP e tamanho do ficheiro", "ZIP structure and archive size"),
    ("ovb.check.1_1.size_out_of_bounds", "tamanho do arquivo fora dos limites ({actual} bytes, máx. {max} bytes)", "tamanho do ficheiro fora dos limites ({actual} bytes, máx. {max} bytes)", "archive size out of bounds ({actual} bytes, max {max} bytes)"),
    ("ovb.check.1_2.decompress_error", "falha ao descomprimir '{name}': {detail}", "falha ao descomprimir '{name}': {detail}", "failed to decompress '{name}': {detail}"),
    ("ovb.check.1_2.duplicate_entry", "entrada duplicada no arquivo ZIP: '{name}'", "entrada duplicada no ficheiro ZIP: '{name}'", "duplicate entry in ZIP archive: '{name}'"),
    ("ovb.check.1_2.entry_count_out_of_bounds", "número de entradas fora do limite ({count}, máx. {max})", "número de entradas fora do limite ({count}, máx. {max})", "entry count out of bounds ({count}, max {max})"),
    ("ovb.check.1_2.entry_too_large", "entrada '{name}' excede o limite de {max} bytes", "entrada '{name}' excede o limite de {max} bytes", "entry '{name}' exceeds the {max}-byte limit"),
    ("ovb.check.1_2.label", "Limites de entradas e segurança de caminhos", "Limites de entradas e segurança de caminhos", "Entry limits and path safety"),
    ("ovb.check.1_2.read_entry_error", "erro ao ler entrada ZIP #{index}: {detail}", "erro ao ler entrada ZIP #{index}: {detail}", "failed to read ZIP entry #{index}: {detail}"),
    ("ovb.check.1_2.total_uncompressed_too_large", "tamanho total descomprimido excede {max} bytes", "tamanho total descomprimido excede {max} bytes", "total uncompressed size exceeds {max} bytes"),
    ("ovb.check.1_2.unsafe_path", "caminho inseguro no arquivo ZIP: '{name}'", "caminho inseguro no ficheiro ZIP: '{name}'", "unsafe path in ZIP archive: '{name}'"),
    ("ovb.check.1_2.zip_not_opened", "arquivo ZIP não pôde ser aberto", "ficheiro ZIP não pôde ser aberto", "ZIP archive could not be opened"),
    ("ovb.check.1_3.label", "Entradas obrigatórias presentes no pacote", "Entradas obrigatórias presentes no pacote", "Required bundle entries present"),
    ("ovb.check.1_3.missing_required", "faltam entradas obrigatórias (manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm, receipts/*.cbor)", "faltam entradas obrigatórias (manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm, receipts/*.cbor)", "missing required entries (manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm, receipts/*.cbor)"),
    ("ovb.check.2_1.invalid_size", "manifest.cbor ausente, vazio ou acima do limite", "manifest.cbor ausente, vazio ou acima do limite", "manifest.cbor is missing, empty, or exceeds size limit"),
    ("ovb.check.2_1.label", "Tamanho do manifesto CBOR dentro do limite", "Tamanho do manifesto CBOR dentro do limite", "CBOR manifest size within limit"),
    ("ovb.check.2_2.label", "Decodificação CBOR determinística (RFC 8949 §4.2)", "Descodificação CBOR determinística (RFC 8949 §4.2)", "Deterministic CBOR decoding (RFC 8949 §4.2)"),
    ("ovb.check.2_2.missing_manifest", "manifest.cbor ausente", "manifest.cbor ausente", "manifest.cbor is missing"),
    ("ovb.check.2_3.label", "Esquema v2 e campos obrigatórios do manifesto", "Esquema v2 e campos obrigatórios do manifesto", "Manifest v2 schema and required fields"),
    ("ovb.check.2_3.manifest_undecoded", "manifesto CBOR não pôde ser decodificado", "manifesto CBOR não pôde ser descodificado", "CBOR manifest could not be decoded"),
    ("ovb.check.2_4.label", "Tabela de arquivos do manifesto corresponde ao ZIP", "Tabela de ficheiros do manifesto corresponde ao ZIP", "Manifest file table matches ZIP entries"),
    ("ovb.check.2_4.manifest_unavailable", "manifesto indisponível", "manifesto indisponível", "manifest unavailable"),
    ("ovb.check.2_4.missing_in_zip", "arquivos declarados ausentes no ZIP: {files}", "ficheiros declarados ausentes no ZIP: {files}", "declared files missing from ZIP: {files}"),
    ("ovb.check.3_1.label", "Algoritmo declarado ML-DSA-65 (FIPS 204)", "Algoritmo declarado ML-DSA-65 (FIPS 204)", "Declared algorithm ML-DSA-65 (FIPS 204)"),
    ("ovb.check.3_1.wrong_algorithm", "algoritmo do manifesto não é ML-DSA-65", "algoritmo do manifesto não é ML-DSA-65", "manifest algorithm is not ML-DSA-65"),
    ("ovb.check.3_2.invalid_pk", "chave pública ML-DSA-65 inválida (esperados {expected} bytes)", "chave pública ML-DSA-65 inválida (esperados {expected} bytes)", "invalid ML-DSA-65 public key (expected {expected} bytes)"),
    ("ovb.check.3_2.label", "Chave pública ML-DSA-65 válida (1952 bytes)", "Chave pública ML-DSA-65 válida (1952 bytes)", "Valid ML-DSA-65 public key (1952 bytes)"),
    ("ovb.check.3_3.invalid_sig_len", "tamanho inválido em manifest.sig (esperados {expected} bytes)", "tamanho inválido em manifest.sig (esperados {expected} bytes)", "invalid manifest.sig length (expected {expected} bytes)"),
    ("ovb.check.3_3.label", "Assinatura manifest.sig válida (3309 bytes)", "Assinatura manifest.sig válida (3309 bytes)", "Valid manifest.sig signature (3309 bytes)"),
    ("ovb.check.3_4.label", "Payload canônico de assinatura com separação de domínio", "Payload canónico de assinatura com separação de domínio", "Canonical domain-separated signing payload"),
    ("ovb.check.3_4.manifest_unavailable", "manifest.cbor indisponível para derivar payload de assinatura", "manifest.cbor indisponível para derivar payload de assinatura", "manifest.cbor unavailable to derive signing payload"),
    ("ovb.check.3_5.label", "Verificação criptográfica ML-DSA-65 (FIPS 204)", "Verificação criptográfica ML-DSA-65 (FIPS 204)", "ML-DSA-65 cryptographic signature verification (FIPS 204)"),
    ("ovb.check.3_5.sig_mismatch", "assinatura ML-DSA-65 do manifesto não confere", "assinatura ML-DSA-65 do manifesto não corresponde", "manifest ML-DSA-65 signature verification failed"),
    ("ovb.check.3_6.label", "Chave pública ML-DSA-65 autorizada no trust root", "Chave pública ML-DSA-65 autorizada no trust root", "ML-DSA-65 public key authorized in trust root"),
    ("ovb.check.3_6.no_trust_root", "signatário não confiável: nenhum trust root fornecido para autorizar a chave pública ML-DSA-65", "signatário não confiável: nenhum trust root fornecido para autorizar a chave pública ML-DSA-65", "untrusted signer: no trust root provided to authorize the ML-DSA-65 public key"),
    ("ovb.check.3_6.untrusted_key", "signatário não confiável: chave pública ML-DSA-65 ausente do trust root", "signatário não confiável: chave pública ML-DSA-65 ausente do trust root", "untrusted signer: ML-DSA-65 public key is not in the trust root"),
    ("ovb.check.4_1.label", "Cálculo canônico do Bundle ID (BLAKE3)", "Cálculo canónico do Bundle ID (BLAKE3)", "Canonical Bundle ID calculation (BLAKE3)"),
    ("ovb.check.4_1.manifest_unavailable", "manifesto indisponível para calcular Bundle ID", "manifesto indisponível para calcular Bundle ID", "manifest unavailable to compute Bundle ID"),
    ("ovb.check.4_2.label", "Bundle ID calculado confere com o manifesto", "Bundle ID calculado corresponde ao manifesto", "Computed Bundle ID matches manifest"),
    ("ovb.check.4_2.mismatch", "Bundle ID BLAKE3 não confere com o declarado no manifesto", "Bundle ID BLAKE3 não corresponde ao declarado no manifesto", "computed BLAKE3 Bundle ID does not match the digest declared in the manifest"),
    ("ovb.check.5_1.label", "Integridade BLAKE3 de policy.cbor", "Integridade BLAKE3 de policy.cbor", "BLAKE3 integrity of policy.cbor"),
    ("ovb.check.5_2.label", "Integridade BLAKE3 de wasm/verify.wasm", "Integridade BLAKE3 de wasm/verify.wasm", "BLAKE3 integrity of wasm/verify.wasm"),
    ("ovb.check.5_3.label", "Recibos presentes e não vazios", "Recibos presentes e não vazios", "Receipts present and non-empty"),
    ("ovb.check.5_3.no_valid_receipts", "nenhum recibo válido encontrado em receipts/", "nenhum recibo válido encontrado em receipts/", "no valid receipts found in receipts/"),
    ("ovb.check.5_4.label", "Digests BLAKE3 de todos os recibos conferem", "Digests BLAKE3 de todos os recibos correspondem", "BLAKE3 digests of all receipts match"),
    ("ovb.check.5_4.no_receipts", "nenhum recibo para validar", "nenhum recibo para validar", "no receipts to validate"),
    ("ovb.check.5_5.label", "Ausência de arquivos não declarados no pacote", "Ausência de ficheiros não declarados no pacote", "No undeclared files in bundle"),
    ("ovb.check.5_5.undeclared_files", "arquivos não declarados: {files}", "ficheiros não declarados: {files}", "undeclared files: {files}"),
    ("ovb.check.5_6.label", "Integridade global da tabela de arquivos", "Integridade global da tabela de ficheiros", "Overall file table integrity"),
    ("ovb.check.5_6.tampering_detected", "adulteração ou inconsistência detectada nos arquivos do pacote", "adulteração ou inconsistência detetada nos ficheiros do pacote", "tampering or inconsistency detected in bundle files"),
    ("ovb.check.5_file.digest_mismatch", "digest BLAKE3 divergente em {path}: esperado {expected}, calculado {actual}", "digest BLAKE3 divergente em {path}: esperado {expected}, calculado {actual}", "computed BLAKE3 digest for {path} does not match manifest.cbor: expected {expected}, computed {actual}"),
    ("ovb.check.5_file.manifest_unavailable", "manifesto indisponível", "manifesto indisponível", "manifest unavailable"),
    ("ovb.check.5_file.missing_in_zip", "'{path}' ausente no arquivo ZIP", "'{path}' ausente no ficheiro ZIP", "'{path}' is missing from the ZIP archive"),
    ("ovb.check.5_file.undeclared", "'{path}' não declarado na tabela de arquivos", "'{path}' não declarado na tabela de ficheiros", "'{path}' is not declared in the manifest file table"),
    ("ovb.check.6_1.invalid_header", "wasm/verify.wasm não contém cabeçalho WebAssembly válido", "wasm/verify.wasm não contém cabeçalho WebAssembly válido", "wasm/verify.wasm does not contain a valid WebAssembly header"),
    ("ovb.check.6_1.label", "Cabeçalho binário WebAssembly (\\0asm) válido", "Cabeçalho binário WebAssembly (\\0asm) válido", "Valid WebAssembly binary header (\\0asm)"),
    ("ovb.check.6_2.digest_mismatch", "digest BLAKE3 do artefato WASM não confere com manifest.wasm_digest", "digest BLAKE3 do artefato WASM não corresponde a manifest.wasm_digest", "WASM artifact BLAKE3 digest does not match manifest.wasm_digest"),
    ("ovb.check.6_2.label", "Digest BLAKE3 de wasm/verify.wasm confere com o digest fixado", "Digest BLAKE3 de wasm/verify.wasm corresponde ao digest fixado", "BLAKE3 digest of wasm/verify.wasm matches pinned digest"),
    ("ovb.check.7_1.label", "Decodificação CBOR determinística de policy.cbor", "Descodificação CBOR determinística de policy.cbor", "Deterministic CBOR decoding of policy.cbor"),
    ("ovb.check.7_1.missing_policy", "policy.cbor ausente", "policy.cbor ausente", "policy.cbor is missing"),
    ("ovb.check.7_2.label", "Regras obrigatórias de política presentes", "Regras obrigatórias de política presentes", "Required policy rules present"),
    ("ovb.check.7_2.missing_rules", "policy.cbor não declara todas as regras obrigatórias", "policy.cbor não declara todas as regras obrigatórias", "policy.cbor does not declare all required rules"),
    ("ovb.check.7_3.digest_mismatch", "digest BLAKE3 de policy.cbor não confere com o manifesto", "digest BLAKE3 de policy.cbor não corresponde ao manifesto", "policy.cbor BLAKE3 digest does not match the manifest"),
    ("ovb.check.7_3.label", "Digest BLAKE3 de policy.cbor confere com manifest.policy_digest", "Digest BLAKE3 de policy.cbor corresponde a manifest.policy_digest", "BLAKE3 digest of policy.cbor matches manifest.policy_digest"),
    ("ovb.check.7_4.label", "Pacote cumpre todas as restrições da política de execução", "Pacote cumpre todas as restrições da política de execução", "Bundle satisfies all execution policy constraints"),
    ("ovb.check.7_4.unsatisfied", "restrições da política de execução não satisfeitas", "restrições da política de execução não satisfeitas", "execution policy constraints are not satisfied"),
    ("ovb.check.8_1.label", "Recibos AFiR presentes no pacote", "Recibos AFiR presentes no pacote", "AFiR receipts present in bundle"),
    ("ovb.check.8_1.no_receipts", "nenhum recibo AFiR encontrado em receipts/", "nenhum recibo AFiR encontrado em receipts/", "no AFiR receipts found in receipts/"),
    ("ovb.check.9_1.count_mismatch", "contagem de folhas MMR não corresponde ao número de recibos", "contagem de folhas MMR não corresponde ao número de recibos", "MMR leaf count does not match receipt count"),
    ("ovb.check.9_1.label", "Contagem de folhas MMR corresponde aos recibos", "Contagem de folhas MMR corresponde aos recibos", "MMR leaf count matches receipts"),
    ("ovb.check.9_2.label", "Recálculo determinístico de picos e raiz MMR (BLAKE3)", "Recálculo determinístico de picos e raiz MMR (BLAKE3)", "Deterministic MMR peaks and root recomputation (BLAKE3)"),
    ("ovb.check.9_2.no_leaves", "sem folhas para recalcular MMR", "sem folhas para recalcular MMR", "no leaves available to recompute MMR"),
    ("ovb.check.9_3.label", "Picos MMR recalculados conferem com o histórico", "Picos MMR recalculados correspondem ao histórico", "Recomputed MMR peaks match sealed history"),
    ("ovb.check.9_3.peaks_mismatch", "picos MMR divergem do histórico selado no manifesto", "picos MMR divergem do histórico selado no manifesto", "MMR peaks diverge from the history sealed in the manifest"),
    ("ovb.check.9_4.label", "Raiz MMR recalculada confere com manifest.mmr_root", "Raiz MMR recalculada corresponde a manifest.mmr_root", "Recomputed MMR root matches manifest.mmr_root"),
    ("ovb.check.9_4.manifest_unavailable", "manifesto indisponível para verificar raiz MMR", "manifesto indisponível para verificar raiz MMR", "manifest unavailable to verify MMR root"),
    ("ovb.check.9_4.root_mismatch", "raiz MMR divergente: esperada {expected}, calculada {actual}", "raiz MMR divergente: esperada {expected}, calculada {actual}", "MMR root mismatch: expected {expected}, computed {actual}"),
    ("ovb.manifest.invalid_field", "{field} inválido: {detail}", "{field} inválido: {detail}", "invalid {field}: {detail}"),
    ("ovb.manifest.invalid_file_blake3", "digest BLAKE3 inválido para '{path}': {detail}", "digest BLAKE3 inválido para '{path}': {detail}", "invalid BLAKE3 digest for '{path}': {detail}"),
    ("ovb.manifest.invalid_file_digest_entry", "digest inválido para '{path}' em 'files'", "digest inválido para '{path}' em 'files'", "invalid digest for '{path}' in 'files'"),
    ("ovb.manifest.missing_field", "campo obrigatório '{field}' ausente", "campo obrigatório '{field}' ausente", "required field '{field}' is missing"),
    ("ovb.manifest.missing_version", "campo obrigatório 'version' ausente ou inválido", "campo obrigatório 'version' ausente ou inválido", "required field 'version' is missing or invalid"),
    ("ovb.manifest.mmr_peak_invalid", "mmr_peaks[{index}] inválido: {detail}", "mmr_peaks[{index}] inválido: {detail}", "invalid mmr_peaks[{index}]: {detail}"),
    ("ovb.manifest.mmr_peak_not_hex", "mmr_peaks[{index}] não é string hex", "mmr_peaks[{index}] não é string hex", "mmr_peaks[{index}] is not a hex string"),
    ("ovb.manifest.non_text_file_key", "chave de arquivo não textual em 'files'", "chave de ficheiro não textual em 'files'", "non-text file key in 'files'"),
    ("ovb.manifest.unsupported_version", "versão de manifesto não suportada: {version} (esperada {expected})", "versão de manifesto não suportada: {version} (esperada {expected})", "unsupported manifest version: {version} (expected {expected})"),
    ("ovb.phase.afir_receipts", "8. Recibos AFiR", "8. Recibos AFiR", "8. AFiR Receipts"),
    ("ovb.phase.bundle_id", "4. Identificador do pacote (BLAKE3)", "4. Identificador do pacote (BLAKE3)", "4. Bundle ID (BLAKE3)"),
    ("ovb.phase.execution_policy", "7. Política de execução", "7. Política de execução", "7. Execution policy"),
    ("ovb.phase.file_integrity", "5. Integridade de arquivos", "5. Integridade de ficheiros", "5. File integrity"),
    ("ovb.phase.final_verdict", "10. Veredito final", "10. Veredito final", "10. Final verdict"),
    ("ovb.phase.manifest_cbor", "2. Manifesto CBOR", "2. Manifesto CBOR", "2. CBOR manifest"),
    ("ovb.phase.mldsa65_signature", "3. Assinatura ML-DSA-65", "3. Assinatura ML-DSA-65", "3. ML-DSA-65 signature"),
    ("ovb.phase.mmr_consistency", "9. Prova de consistência MMR", "9. Prova de consistência MMR", "9. MMR consistency proof"),
    ("ovb.phase.wasm_digest", "6. Resumo fixado do verificador", "6. Resumo fixado do verificador", "6. Pinned runtime digest"),
    ("ovb.phase.zip_parse", "1. Leitura do arquivo ZIP", "1. Leitura do ficheiro ZIP", "1. ZIP archive parsing"),
    ("ovb.receipt.digest_mismatch", "digest BLAKE3 do recibo {id} diverge do manifesto", "digest BLAKE3 do recibo {id} diverge do manifesto", "BLAKE3 digest of receipt {id} does not match manifest"),
    ("ovb.receipt.fallback_id", "recibo #{index}", "recibo #{index}", "receipt #{index}"),
    ("ovb.receipt.invalid_cbor", "CBOR inválido em {path}: {detail}", "CBOR inválido em {path}: {detail}", "invalid CBOR in {path}: {detail}"),
    ("ovb.receipt.invalid_signature", "assinatura ML-DSA-65 inválida no recibo {id} ({path})", "assinatura ML-DSA-65 inválida no recibo {id} ({path})", "receipt {id} ({path}) failed ML-DSA-65 signature verification"),
    ("ovb.receipt.label", "Recibo {id} ({path})", "Recibo {id} ({path})", "Receipt {id} ({path})"),
    ("ovb.receipt.missing_field", "campo '{field}' ausente", "campo '{field}' ausente", "missing field '{field}'"),
    ("ovb.receipt.pk_unavailable", "chave pública do manifesto indisponível", "chave pública do manifesto indisponível", "manifest public key unavailable"),
    ("ovb.wasm.serialize_error", "falha ao serializar o relatório OVB: {detail}", "falha ao serializar o relatório OVB: {detail}", "failed to serialize OVB report: {detail}"),
    ("verify_error.digest_mismatch", "digest SHA-256 não confere com o declarado", "digest SHA-256 não corresponde ao declarado", "computed SHA-256 digest does not match declared digest"),
    ("verify_error.disallowed_mmr_profile", "perfil MMR não autorizado pela política: {detail}", "perfil MMR não autorizado pela política: {detail}", "MMR profile disallowed by policy: {detail}"),
    ("verify_error.invalid_base64", "base64 inválido: {detail}", "base64 inválido: {detail}", "invalid base64: {detail}"),
    ("verify_error.invalid_cbor", "CBOR determinístico inválido: {detail}", "CBOR determinístico inválido: {detail}", "invalid deterministic CBOR: {detail}"),
    ("verify_error.invalid_consistency_proof", "prova de consistência inválida: {detail}", "prova de consistência inválida: {detail}", "invalid consistency proof: {detail}"),
    ("verify_error.invalid_hex", "hex inválido: {detail}", "hex inválido: {detail}", "invalid hex: {detail}"),
    ("verify_error.invalid_inclusion_proof", "prova de inclusão Merkle inválida: {detail}", "prova de inclusão Merkle inválida: {detail}", "invalid Merkle inclusion proof: {detail}"),
    ("verify_error.invalid_json", "JSON inválido: {detail}", "JSON inválido: {detail}", "invalid JSON: {detail}"),
    ("verify_error.invalid_mmr", "consistência MMR inválida: {detail}", "consistência MMR inválida: {detail}", "invalid MMR consistency: {detail}"),
    ("verify_error.invalid_ovb", "pacote .ovb inválido: {detail}", "pacote .ovb inválido: {detail}", "invalid .ovb bundle: {detail}"),
    ("verify_error.invalid_public_key", "chave pública Ed25519 inválida", "chave pública Ed25519 inválida", "invalid Ed25519 public key"),
    ("verify_error.invalid_set", "signedEntryTimestamp (SET) inválido: {detail}", "signedEntryTimestamp (SET) inválido: {detail}", "invalid signedEntryTimestamp (SET): {detail}"),
    ("verify_error.invalid_signature", "assinatura Ed25519 inválida", "assinatura Ed25519 inválida", "invalid Ed25519 signature"),
    ("verify_error.invalid_trust_root", "trust root inválido: {detail}", "trust root inválido: {detail}", "invalid trust root: {detail}"),
    ("verify_error.quorum_below_minimum", "quórum pedido ({threshold}) abaixo do mínimo exigido ({minimum})", "quórum pedido ({threshold}) abaixo do mínimo exigido ({minimum})", "requested quorum ({threshold}) is below the required minimum ({minimum})"),
    ("verify_error.quorum_not_met", "quórum não atingido: {valid} witnesses válidos, {required} exigidos", "quórum não atingido: {valid} witnesses válidos, {required} exigidos", "quorum not met: {valid} valid witnesses, {required} required"),
    ("verify_error.unregistered_context", "contexto de domínio FIPS 204 não registrado", "contexto de domínio FIPS 204 não registrado", "unregistered FIPS 204 domain context"),
    ("verify_error.unsupported_suite", "suíte criptográfica não suportada: {detail}", "suíte criptográfica não suportada: {detail}", "unsupported cryptographic suite: {detail}"),
    ("verify_error.untrusted_key", "chave pública apresentada não está no trust root", "chave pública apresentada não está no trust root", "presented public key is not in the trust root"),
    ("verify_error.wrong_length", "esperava {expected} bytes, recebeu {actual}", "esperava {expected} bytes, recebeu {actual}", "expected {expected} bytes, got {actual}"),
];

#[cfg(any(target_arch = "wasm32", test))]
fn lookup_scoped(locale: Locale, key: &str) -> Option<&'static str> {
    let idx = OVB_CATALOG
        .binary_search_by_key(&key, |entry| entry.0)
        .ok()?;
    let entry = OVB_CATALOG[idx];
    Some(match locale {
        Locale::PtBr => entry.1,
        Locale::PtPt => entry.2,
        Locale::EnUs => entry.3,
    })
}

/// Resolve uma chave no idioma informado, com fallback garantido para `pt-BR`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn t_for(locale: Locale, key: &str) -> &str {
    arkhe_l10n::t_for(locale, key)
}

/// Resolve uma chave no idioma informado, com fallback garantido para `pt-BR`.
#[cfg(target_arch = "wasm32")]
pub(crate) fn t_for(locale: Locale, key: &str) -> &str {
    lookup_scoped(locale, key)
        .or_else(|| lookup_scoped(Locale::PtBr, key))
        .unwrap_or(key)
}

/// Resolve uma chave no idioma informado e substitui placeholders `{nome}`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    arkhe_l10n::t_fmt_for(locale, key, args)
}

/// Resolve uma chave no idioma informado e substitui placeholders `{nome}`.
#[cfg(target_arch = "wasm32")]
pub(crate) fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    format_scoped(locale, key, args)
}

#[cfg(any(target_arch = "wasm32", test))]
fn format_scoped(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = lookup_scoped(locale, key)
        .or_else(|| lookup_scoped(Locale::PtBr, key))
        .unwrap_or(key)
        .to_string();
    for (name, value) in args {
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, value);
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_catalog_is_strictly_sorted() {
        for pair in OVB_CATALOG.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "OVB_CATALOG fora de ordem: {} >= {}",
                pair[0].0,
                pair[1].0
            );
        }
    }

    #[test]
    fn scoped_catalog_matches_canonical_arkhe_l10n_exactly() {
        let canonical_scoped: Vec<&str> = arkhe_l10n::CATALOG_KEYS
            .iter()
            .copied()
            .filter(|k| k.starts_with("ovb.") || k.starts_with("verify_error."))
            .collect();

        assert_eq!(
            OVB_CATALOG.len(),
            canonical_scoped.len(),
            "OVB_CATALOG divergiu da contagem canônica de chaves ovb.*/verify_error.* em arkhe-l10n"
        );

        for key in canonical_scoped {
            for locale in [Locale::PtBr, Locale::PtPt, Locale::EnUs] {
                assert_eq!(
                    lookup_scoped(locale, key),
                    Some(arkhe_l10n::t_for(locale, key)),
                    "divergência de tradução em ({locale}, {key})"
                );
            }
        }

        assert!(lookup_scoped(Locale::PtBr, "cli.about").is_none());
    }

    #[test]
    fn scoped_format_matches_canonical_arkhe_l10n() {
        for locale in [Locale::PtBr, Locale::PtPt, Locale::EnUs] {
            assert_eq!(
                format_scoped(
                    locale,
                    "verify_error.wrong_length",
                    &[("expected", "32"), ("actual", "16")],
                ),
                arkhe_l10n::t_fmt_for(
                    locale,
                    "verify_error.wrong_length",
                    &[("expected", "32"), ("actual", "16")],
                )
            );
        }
    }
}
