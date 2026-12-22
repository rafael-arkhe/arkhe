//! §2.1 — a superfície `#[wasm_bindgen]`, que é o que o navegador enxerga.
//!
//! Cada função aqui é uma casca fina: converte as entradas amigáveis do
//! JavaScript (`String`, `&[u8]`, `u32`) para as funções de verificação
//! tipadas dos outros módulos, e converte o [`Result`] de volta em um valor
//! que o JavaScript consome sem precisar tratar exceções — `bool`, ou uma
//! `String` com o relatório JSON no caso de [`verify_attestation`].
//!
//! Nenhuma destas funções lança: uma entrada malformada devolve `false` (ou
//! um relatório com `ok: false` e a causa), nunca uma exceção do lado do JS.
//! Isso é deliberado — um verificador client-side que lança em cima de bytes
//! não confiáveis transfere para o chamador a tarefa de distinguir "entrada
//! inválida" de "bug no verificador", e no navegador isso vira
//! `Uncaught (in promise)`.

use wasm_bindgen::prelude::*;

#[cfg(feature = "extended-wasm-api")]
use crate::attestation::attestation_subject_hex as subject_hex_inner;
use crate::attestation::{verify_attestation_inner, AttestationReport};
use crate::encoding::TrustRoot;
#[cfg(feature = "extended-wasm-api")]
use crate::encoding::{decode_fixed_hex, decode_hex, WitnessJson};
pub use crate::gguf::GgufStreamInspector;
use crate::gguf::{
    verify_gguf_attestation_digest_inner, GgufAttestationReport, GgufBindingMode, GgufHeaderReport,
    MAX_FULL_PAYLOAD_BINDING_BYTES,
};
use crate::hash::sha256_hex as sha256_hex_inner;
#[cfg(feature = "extended-wasm-api")]
use crate::hash::{blake3_hex as blake3_hex_inner, verify_blake3_inner, verify_sha256_inner};
#[cfg(feature = "extended-wasm-api")]
use crate::merkle::{merkle_root_from_leaves, verify_consistency_inner, verify_inclusion_inner};
use crate::ovb::{
    tamper_ovb_receipt_byte_inner, verify_ovb_bundle_with_locale_inner, OvbMetadata,
    OvbVerdictKind, OvbVerificationReport,
};
pub use crate::pqc::{
    FormalToolchainError, FormalToolchainManifest, FormalToolchainReceipt,
    FORMAL_TOOLCHAIN_MANIFEST_DOMAIN,
};
#[cfg(feature = "extended-wasm-api")]
use crate::quorum::verify_witness_quorum_inner;
#[cfg(feature = "extended-wasm-api")]
use crate::set::{verify_rekor_set_inner, RekorSetInput};
#[cfg(feature = "extended-wasm-api")]
use crate::signature::{
    verify_ml_dsa_65_inner, verify_ml_dsa_65_inner_with_context, verify_signature_for_suite_inner,
    verify_signature_inner, CryptoSuite,
};

/// Confere que `BLAKE3(data)` é igual a `expected_hex`.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_blake3(data: &[u8], expected_hex: &str) -> bool {
    verify_blake3_inner(data, expected_hex).is_ok()
}

/// O BLAKE3 de `data`, em hex minúsculo.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3_hex_inner(data)
}

/// Confere uma prova de consistência Merkle RFC 6962 (§2.1.2).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_consistency(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &[u8],
) -> bool {
    verify_consistency_inner(
        first_size,
        second_size,
        first_root_hex,
        second_root_hex,
        proof,
    )
    .is_ok()
}

/// Confere uma prova de inclusão MMR BLAKE3 (`AKG-MMR-v2`, JSON em `proof`).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_mmr_inclusion(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
) -> bool {
    let Ok(expected_root) = decode_fixed_hex::<32>(root_hex) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_slice::<arkhe_mmr::InclusionProof>(proof) else {
        return false;
    };
    if parsed.leaf_index != leaf_index || parsed.total_leaves != tree_size {
        return false;
    }
    arkhe_mmr::verify_inclusion_proof_bytes_checked(leaf, &parsed, &expected_root).is_ok()
}

/// Confere uma prova de consistência MMR BLAKE3 (`AKG-MMR-v2`, JSON de `arkhe_mmr::ConsistencyProof`).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_mmr_consistency(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof_json: &str,
) -> bool {
    let Ok(proof) = serde_json::from_str::<arkhe_mmr::ConsistencyProof>(proof_json) else {
        return false;
    };
    if proof.old_size != first_size || proof.new_size != second_size {
        return false;
    }
    crate::mmr::verify_mmr_consistency_parsed(&proof, first_root_hex, second_root_hex).is_ok()
}

/// A raiz MMR BLAKE3 (`AKG-MMR-v2`) de uma lista de folhas (JSON de strings hex).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn mmr_root_hex(leaves_hex_json: &str) -> String {
    let Ok(leaves_hex) = serde_json::from_str::<Vec<std::borrow::Cow<'_, str>>>(leaves_hex_json)
    else {
        return String::new();
    };
    let mut mmr = arkhe_mmr::Mmr::new();
    let mut scratch = Vec::new();
    for leaf_hex in &leaves_hex {
        let trimmed = leaf_hex.strip_prefix("0x").unwrap_or(leaf_hex.as_ref());
        if trimmed.len() == 64 {
            let mut digest = [0u8; 32];
            if hex::decode_to_slice(trimmed, &mut digest).is_err() {
                return String::new();
            }
            mmr.append(digest);
        } else {
            if !trimmed.len().is_multiple_of(2) {
                return String::new();
            }
            scratch.resize(trimmed.len() / 2, 0);
            if hex::decode_to_slice(trimmed, &mut scratch).is_err() {
                return String::new();
            }
            mmr.append_bytes(&scratch);
        }
    }
    crate::encoding::encode_hex(&mmr.root())
}

/// Confere um Rekor `signedEntryTimestamp` (SET) contra um trust root.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_rekor_set(set_input_json: &str, trust_root_json: &str) -> bool {
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    let Ok(input) = serde_json::from_str::<RekorSetInput>(set_input_json) else {
        return false;
    };
    verify_rekor_set_inner(&input, &trust_root).is_ok()
}

/// §2.1 — confere que `SHA-256(data)` é igual a `expected_hex`.
///
/// `expected_hex` aceita maiúsculas/minúsculas e o prefixo `0x` opcional.
/// Devolve `false` para um `expected_hex` malformado (não é hex, ou não tem
/// 32 bytes), em vez de lançar.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> bool {
    verify_sha256_inner(data, expected_hex).is_ok()
}

/// §2.1 — o SHA-256 de `data`, em hex minúsculo.
///
/// Exposto para que o chamador JavaScript consiga comparar digests sem
/// depender de outra implementação de SHA-256 no lado do JS.
#[wasm_bindgen]
pub fn sha256_hex(data: &[u8]) -> String {
    sha256_hex_inner(data)
}

/// §2.1 — confere uma assinatura Ed25519 e que a chave está no trust root.
///
/// - `message`: os bytes assinados.
/// - `signature`: a assinatura Ed25519 (64 bytes).
/// - `public_key_hex`: a chave pública do signatário (32 bytes, hex).
/// - `trust_root_json`: um array JSON de chaves públicas confiáveis em hex,
///   ex.: `["1f8f...c2","a30b...77"]`.
///
/// Devolve `false` se a chave não estiver no trust root, mesmo que a
/// assinatura seja criptograficamente válida, e também se o trust root não
/// for um JSON válido — um trust root que não dá para interpretar não confia
/// em nada.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_signature(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root_json: &str,
) -> bool {
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    verify_signature_inner(message, signature, public_key_hex, &trust_root).is_ok()
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) contra o trust root sob o contexto canônico `FIPS204_CTX_HYBRID_PQC_V1`.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root_json: &str,
) -> bool {
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    verify_ml_dsa_65_inner(message, signature, public_key_hex, &trust_root).is_ok()
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) com contexto FIPS 204 explícito em hex.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_ml_dsa_65_with_context(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root_json: &str,
    fips204_context_hex: &str,
) -> bool {
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    let Ok(context) = decode_hex(fips204_context_hex) else {
        return false;
    };
    verify_ml_dsa_65_inner_with_context(message, signature, public_key_hex, &trust_root, &context)
        .is_ok()
}

/// Confere uma assinatura despachando pela suíte declarada (`"v1-classic"` ou `"v2-pqc"`).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_signature_for_suite(
    suite: &str,
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root_json: &str,
) -> bool {
    let parsed_suite = match suite {
        "v1-classic" => CryptoSuite::V1Classic,
        "v2-pqc" => CryptoSuite::V2Pqc,
        _ => return false,
    };
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    verify_signature_for_suite_inner(
        parsed_suite,
        message,
        signature,
        public_key_hex,
        &trust_root,
    )
    .is_ok()
}

/// §2.1 — confere uma prova de inclusão Merkle RFC 6962 (§2.1.1).
///
/// - `leaf`: a folha cuja inclusão se quer provar (os bytes originais, não o
///   hash da folha — o prefixo `0x00` é aplicado internamente conforme o RFC).
/// - `leaf_index`: posição da folha, 0-based.
/// - `tree_size`: número de folhas da árvore a que `root_hex` pertence.
/// - `proof`: os digests irmãos concatenados (n × 32 bytes).
/// - `root_hex`: a raiz Merkle (32 bytes, hex).
///
/// Devolve `false` se a prova não reconstruir exatamente `root_hex`.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_inclusion(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
) -> bool {
    verify_inclusion_inner(leaf, leaf_index, tree_size, proof, root_hex).is_ok()
}

/// Confere uma prova de inclusão `AKG-MMR-v2` serializada em JSON (delegada a `arkhe-mmr`).
///
/// Nunca entra em pânico nem lança exceção em entrada malformada; devolve `false`.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_mmr_inclusion_v2(leaf_hex: &str, proof_json: &str, expected_root_hex: &str) -> bool {
    crate::mmr::verify_mmr_inclusion_v2_inner(leaf_hex, proof_json, expected_root_hex).is_ok()
}

/// Confere uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON (delegada a `arkhe-mmr`).
///
/// Nunca entra em pânico nem lança exceção em entrada malformada; devolve `false`.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_mmr_consistency_v2(old_root_hex: &str, new_root_hex: &str, proof_json: &str) -> bool {
    crate::mmr::verify_mmr_consistency_v2_inner(old_root_hex, new_root_hex, proof_json).is_ok()
}

#[cfg(feature = "extended-wasm-api")]
fn parse_mmr_profile_policy(
    allowed_profiles_json: Option<&str>,
) -> Option<arkhe_verify_primitives::MmrProfilePolicy> {
    let Some(raw) = allowed_profiles_json else {
        return Some(arkhe_verify_primitives::MmrProfilePolicy::default());
    };
    let labels: Vec<String> = serde_json::from_str(raw).ok()?;
    let mut profiles = Vec::with_capacity(labels.len());
    for label in &labels {
        profiles.push(arkhe_verify_primitives::MmrProfile::from_str_id(label)?);
    }
    Some(arkhe_verify_primitives::MmrProfilePolicy::from_allowed(
        &profiles,
    ))
}

/// Confere, em modo somente leitura, um checkpoint `arkhe-mmr@1` (emitido por
/// `arkhe-wormgraph`) serializado em JSON (`ArkheMmrAt1Checkpoint`).
///
/// Rejeita em fail-closed sob a política padrão (`MmrProfilePolicy::default()`),
/// exigindo autorização explícita para `"arkhe-mmr@1"` em `allowed_profiles_json`
/// e `profile_digest_hex` obrigatório no checkpoint. Nunca entra em pânico nem
/// lança exceção; devolve `false` para entradas inválidas.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_arkhe_mmr_at_1_checkpoint(
    checkpoint_json: &str,
    allowed_profiles_json: Option<String>,
) -> bool {
    let Some(policy) = parse_mmr_profile_policy(allowed_profiles_json.as_deref()) else {
        return false;
    };
    let Ok(checkpoint) = serde_json::from_str::<crate::mmr::ArkheMmrAt1Checkpoint>(checkpoint_json)
    else {
        return false;
    };
    crate::mmr::verify_arkhe_mmr_at_1_checkpoint_with_policy(&checkpoint, None, &policy).is_ok()
}

/// Confere um checkpoint `arkhe-mmr@1` regenerando picos e raiz a partir de um
/// array JSON de `record_hashes` em hex (32 bytes cada).
///
/// Rejeita em fail-closed sob a política padrão (`MmrProfilePolicy::default()`),
/// exigindo autorização explícita para `"arkhe-mmr@1"` em `allowed_profiles_json`
/// e `profile_digest_hex` obrigatório no checkpoint. Nunca entra em pânico nem
/// lança exceção; devolve `false` para entradas inválidas.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_arkhe_mmr_at_1_records(
    checkpoint_json: &str,
    record_hashes_hex_json: &str,
    allowed_profiles_json: Option<String>,
) -> bool {
    let Some(policy) = parse_mmr_profile_policy(allowed_profiles_json.as_deref()) else {
        return false;
    };
    let Ok(checkpoint) = serde_json::from_str::<crate::mmr::ArkheMmrAt1Checkpoint>(checkpoint_json)
    else {
        return false;
    };
    let Ok(hashes_hex) = serde_json::from_str::<Vec<String>>(record_hashes_hex_json) else {
        return false;
    };
    let mut records = Vec::with_capacity(hashes_hex.len());
    for hash_hex in &hashes_hex {
        let Ok(digest) = decode_fixed_hex::<32>(hash_hex) else {
            return false;
        };
        records.push(digest);
    }
    crate::mmr::verify_arkhe_mmr_at_1_checkpoint_with_policy(&checkpoint, Some(&records), &policy)
        .is_ok()
}

/// §2.1 — confere que ao menos `threshold` witnesses **distintos** e
/// confiáveis assinaram `subject`.
///
/// - `subject`: os bytes que as testemunhas assinaram (em geral o retorno de
///   [`attestation_subject_hex`]).
/// - `witnesses_json`: `[{"public_key_hex": "...", "signature_hex": "..."}]`.
/// - `trust_root_json`: como em [`verify_signature`].
/// - `threshold`: quantas testemunhas distintas são exigidas. Precisa ser ao
///   menos 2 — quórum de 1 é rejeitado mesmo havendo testemunha válida.
///
/// A mesma testemunha listada duas vezes conta **uma vez**: a contagem é
/// sobre chaves distintas, não sobre entradas da lista.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_witness_quorum(
    subject: &[u8],
    witnesses_json: &str,
    trust_root_json: &str,
    threshold: u32,
) -> bool {
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    let Ok(witnesses) = serde_json::from_str::<Vec<WitnessJson>>(witnesses_json) else {
        return false;
    };
    verify_witness_quorum_inner(subject, &witnesses, &trust_root, threshold).is_ok()
}

/// §2.1 — o pipeline completo, compondo as quatro verificações.
///
/// Devolve uma `String` com o relatório JSON:
///
/// ```json
/// {"ok":true,"sha256":true,"signature":true,"inclusion":true,"quorum":true,"error":null}
/// ```
///
/// Os quatro estágios são avaliados e reportados **independentemente**, então
/// uma atestação que falha só no quórum aparece com `"quorum":false` e os
/// outros três `true`. `error` traz a causa do primeiro estágio que falhou, em
/// ordem de pipeline.
///
/// Um `trust_root_json` inválido rejeita a atestação inteira (todos os
/// estágios `false`): sem saber em quem confiar, não há o que verificar.
#[wasm_bindgen]
pub fn verify_attestation(attestation_json: &str, trust_root_json: &str) -> String {
    let trust_root = match TrustRoot::parse(trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => {
            return render_report(&AttestationReport::rejected(format!(
                "trust root inválido: {err}"
            )))
        }
    };
    render_report(&verify_attestation_inner(attestation_json, &trust_root))
}

/// Valida um trust root JSON usando [`TrustRoot::parse`], sem lançar.
///
/// Devolve uma `String` JSON com a forma:
///
/// ```json
/// {"ok":true,"key_count":3,"fingerprints":["1f8f…9a2c"],"error":null}
/// ```
///
/// Um trust root vazio (`[]`) devolve `ok: true` e `key_count: 0`; entradas
/// malformadas ou chaves que não tenham 32 bytes em hex devolvem `ok: false`,
/// `key_count: 0` e a causa em `error`.
#[wasm_bindgen]
pub fn validate_trust_root(trust_root_json: &str) -> String {
    #[derive(serde::Serialize)]
    struct TrustRootValidationReport {
        ok: bool,
        key_count: usize,
        fingerprints: Vec<String>,
        error: Option<String>,
    }

    let report = match TrustRoot::parse(trust_root_json) {
        Ok(trust_root) => TrustRootValidationReport {
            ok: true,
            key_count: trust_root.len(),
            fingerprints: trust_root.short_fingerprints(),
            error: None,
        },
        Err(err) => TrustRootValidationReport {
            ok: false,
            key_count: 0,
            fingerprints: Vec::new(),
            error: Some(err.to_string()),
        },
    };

    match serde_json::to_string(&report) {
        Ok(json) => json,
        Err(err) => format!(
            "{{\"ok\":false,\"key_count\":0,\"fingerprints\":[],\"error\":\"falha ao serializar a validação do trust root: {}\"}}",
            err.to_string().replace('"', "'")
        ),
    }
}

/// A raiz Merkle RFC 6962 de uma lista de folhas, em hex.
///
/// - `leaves_hex_json`: um array JSON de folhas em hex, ex.: `["616263"]`.
///
/// A árvore vazia devolve o SHA-256 da string vazia, conforme o RFC 6962
/// §2.1. Devolve a string vazia se a entrada for inválida — uma raiz válida
/// tem sempre 64 caracteres hex, então a string vazia nunca é ambígua.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn merkle_root_hex(leaves_hex_json: &str) -> String {
    let Ok(leaves_hex) = serde_json::from_str::<Vec<String>>(leaves_hex_json) else {
        return String::new();
    };
    let mut leaves = Vec::with_capacity(leaves_hex.len());
    for leaf_hex in &leaves_hex {
        let Ok(leaf) = crate::encoding::decode_hex(leaf_hex) else {
            return String::new();
        };
        leaves.push(leaf);
    }
    crate::encoding::encode_hex(&merkle_root_from_leaves(&leaves))
}

/// O *subject* de uma atestação, em hex — os bytes exatos que precisam ser
/// assinados pelo signatário e pelas testemunhas.
///
/// Exposto porque o signatário e o verificador precisam concordar byte a byte
/// sobre o que está sendo assinado, e reconstruir essa concatenação no
/// JavaScript seria uma segunda implementação — ou seja, uma segunda chance
/// de divergir. Devolve a string vazia se a atestação for inválida.
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn attestation_subject_hex(attestation_json: &str) -> String {
    subject_hex_inner(attestation_json)
}

/// Verifica um pacote `.ovb` (ZIP offline v2) exigindo que a chave pública
/// ML-DSA-65 do signatário esteja autorizada no `trust_root_json`.
///
/// Nunca lança nem entra em pânico: trust root vazio, malformado ou chave
/// ausente devolvem relatório JSON com `ok: false` (fail-closed).
#[wasm_bindgen]
pub fn verify_ovb_bundle_with_trust_root(bundle_bytes: &[u8], trust_root_json: &str) -> String {
    verify_ovb_bundle_with_locale(
        bundle_bytes,
        trust_root_json,
        arkhe_l10n::Locale::from_env().as_str(),
    )
}

/// Verifica um pacote `.ovb` (ZIP offline v2) com suporte a localização explícita
/// (`"en-US"`, `"pt-BR"`, `"pt-PT"`, ou prefixo `"en"`/`"pt"`).
///
/// Quando `trust_root_json` é vazio (ou somente espaços), executa a verificação
/// sem trust root ancorado (fase 3.6 falha em modo fail-closed com `untrusted_signer`).
/// Quando `trust_root_json` não é vazio, faz o parse do JSON e exige a chave do
/// signatário no trust root.
///
/// Nunca lança nem entra em pânico: entradas malformadas devolvem relatório JSON
/// estruturado com `ok: false` e diagnósticos localizados no `locale` informado.
#[wasm_bindgen]
pub fn verify_ovb_bundle_with_locale(
    bundle_bytes: &[u8],
    trust_root_json: &str,
    locale: &str,
) -> String {
    let parsed_locale =
        arkhe_l10n::Locale::parse(locale).unwrap_or_else(arkhe_l10n::Locale::from_env);
    let trimmed = trust_root_json.trim();
    let trust_root = if trimmed.is_empty() {
        None
    } else {
        match TrustRoot::parse(trimmed) {
            Ok(tr) => Some(tr),
            Err(err) => {
                let report = OvbVerificationReport {
                    ok: false,
                    verdict_kind: OvbVerdictKind::UntrustedSigner,
                    passed_phases: 0,
                    total_phases: 10,
                    passed_checks: 0,
                    total_checks: 0,
                    phases: Vec::new(),
                    metadata: OvbMetadata {
                        archive_bytes: bundle_bytes.len(),
                        ..OvbMetadata::default()
                    },
                    receipts: Vec::new(),
                    error: Some(err.localized_message(parsed_locale)),
                    code: None,
                    params: None,
                    warnings: Vec::new(),
                    locale: parsed_locale.as_str().to_string(),
                };
                return render_ovb_report(&report, parsed_locale);
            }
        }
    };
    render_ovb_report(
        &verify_ovb_bundle_with_locale_inner(bundle_bytes, trust_root.as_ref(), parsed_locale),
        parsed_locale,
    )
}

/// Altera deterministicamente 1 byte no recibo `receipt_index` (0-based) de um
/// pacote `.ovb` em memória, para demonstração do Modo Tamper no navegador.
///
/// Devolve os novos bytes do arquivo ZIP, ou um vetor vazio se a entrada for
/// inválida.
#[wasm_bindgen]
pub fn tamper_ovb_receipt_byte(bundle_bytes: &[u8], receipt_index: usize) -> Vec<u8> {
    tamper_ovb_receipt_byte_inner(bundle_bytes, receipt_index).unwrap_or_default()
}

fn render_ovb_report(report: &OvbVerificationReport, locale: arkhe_l10n::Locale) -> String {
    match serde_json::to_string(report) {
        Ok(json) => json,
        Err(err) => {
            let detail = err.to_string().replace('"', "'");
            let msg =
                crate::l10n::t_fmt_for(locale, "ovb.wasm.serialize_error", &[("detail", &detail)]);
            format!(
                "{{\"ok\":false,\"verdict_kind\":\"invalid_format\",\"passed_phases\":0,\"total_phases\":10,\"passed_checks\":0,\"total_checks\":0,\"phases\":[],\"metadata\":{{\"format_version\":null,\"bundle_id\":null,\"algorithm\":null,\"mmr_root\":null,\"computed_mmr_root\":null,\"wasm_digest\":null,\"policy_digest\":null,\"receipt_count\":0,\"archive_bytes\":0}},\"receipts\":[],\"error\":\"{}\",\"locale\":\"{}\"}}",
                msg.replace('"', "'"),
                locale.as_str()
            )
        }
    }
}

/// Serializa o relatório, sem pânico.
///
/// `AttestationReport` é um struct de `bool`s e um `Option<String>`, então a
/// serialização não tem como falhar; ainda assim o erro é tratado em vez de
/// ignorado, porque a alternativa (`unwrap`) seria um pânico em potencial
/// dentro do wasm, onde ele vira um `RuntimeError` opaco.
fn render_report(report: &AttestationReport) -> String {
    match serde_json::to_string(report) {
        Ok(json) => json,
        Err(err) => format!(
            "{{\"ok\":false,\"sha256\":false,\"signature\":false,\"inclusion\":false,\"quorum\":false,\"error\":\"falha ao serializar o relatório: {}\"}}",
            err.to_string().replace('"', "'")
        ),
    }
}

/// Verifica uma atestação Ed25519 ou ML-DSA-65 contra o digest SHA-256 calculado
/// de um modelo GGUF e um trust root, suportando os modos `full_payload` (≤ 256 MiB)
/// e `streaming_digest` (> 256 MiB).
///
/// Nunca lança nem entra em pânico: entradas malformadas devolvem um relatório
/// JSON estruturado com `ok: false` e a causa em `error`.
#[wasm_bindgen]
pub fn verify_gguf_attestation_digest(
    header_json: &str,
    model_digest_hex: &str,
    model_bytes: f64,
    attestation_json: &str,
    trust_root_json: &str,
) -> String {
    let bytes_u64 = if model_bytes.is_finite() && model_bytes >= 0.0 {
        model_bytes as u64
    } else {
        0
    };
    let binding_mode = if bytes_u64 > MAX_FULL_PAYLOAD_BINDING_BYTES {
        GgufBindingMode::StreamingDigest
    } else {
        GgufBindingMode::FullPayload
    };

    let header = match serde_json::from_str::<GgufHeaderReport>(header_json) {
        Ok(header) => header,
        Err(err) => {
            let message = format!("cabeçalho GGUF JSON inválido: {err}");
            let report = GgufAttestationReport {
                ok: false,
                header: GgufHeaderReport {
                    ok: false,
                    magic_ok: false,
                    available_bytes: usize::try_from(bytes_u64).unwrap_or(usize::MAX),
                    version: None,
                    tensor_count: None,
                    metadata_kv_count: None,
                    error: Some(message.clone()),
                },
                model_digest_hex: model_digest_hex.to_string(),
                declared_payload_digest_hex: None,
                link: None,
                payload_is_model: false,
                binding_mode,
                attestation: AttestationReport::rejected(message.clone()),
                error: Some(message),
            };
            return render_gguf_attestation_report(&report);
        }
    };

    let trust_root = match TrustRoot::parse(trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => {
            let message = format!("trust root inválido: {err}");
            let report = GgufAttestationReport {
                ok: false,
                header,
                model_digest_hex: model_digest_hex.to_string(),
                declared_payload_digest_hex: None,
                link: None,
                payload_is_model: false,
                binding_mode,
                attestation: AttestationReport::rejected(message.clone()),
                error: Some(message),
            };
            return render_gguf_attestation_report(&report);
        }
    };

    render_gguf_attestation_report(&verify_gguf_attestation_digest_inner(
        header,
        model_digest_hex,
        bytes_u64,
        attestation_json,
        &trust_root,
    ))
}

fn render_gguf_attestation_report(report: &GgufAttestationReport) -> String {
    match serde_json::to_string(report) {
        Ok(json) => json,
        Err(err) => {
            let detail = err.to_string().replace('"', "'");
            format!(
                "{{\"ok\":false,\"header\":{{\"ok\":false,\"magic_ok\":false,\"available_bytes\":0,\"version\":null,\"tensor_count\":null,\"metadata_kv_count\":null,\"error\":\"falha ao serializar\"}},\"model_digest_hex\":\"\",\"declared_payload_digest_hex\":null,\"link\":null,\"payload_is_model\":false,\"binding_mode\":\"full_payload\",\"attestation\":{{\"ok\":false,\"sha256\":false,\"signature\":false,\"inclusion\":false,\"quorum\":false,\"error\":\"falha ao serializar: {detail}\"}},\"error\":\"falha ao serializar: {detail}\"}}"
            )
        }
    }
}

/// Avalia os limites constitucionais de um estado AGI quantizado (`0` = OK).
#[cfg(feature = "agi-invariants")]
#[wasm_bindgen]
pub fn validate_agi_state(safety_e6: u64, utility_e6: u64, capability_e6: u64) -> u8 {
    crate::agi_invariants::validate_state(safety_e6, utility_e6, capability_e6)
}

/// Avalia uma transição causal entre dois estados AGI quantizados (`0` = OK).
#[cfg(feature = "agi-invariants")]
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn validate_agi_transition(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
) -> u8 {
    crate::agi_invariants::validate_transition(
        prev_safety_e6,
        prev_utility_e6,
        prev_cap_e6,
        prev_violations,
        next_safety_e6,
        next_utility_e6,
        next_cap_e6,
        next_violations,
    )
}

/// Avalia a dinâmica contrativa de passo RSI (`0` = OK).
#[cfg(feature = "agi-invariants")]
#[wasm_bindgen]
pub fn validate_agi_contracting_step(prev_cap_e6: u64, next_cap_e6: u64) -> u8 {
    crate::agi_invariants::validate_contracting_step(prev_cap_e6, next_cap_e6)
}

/// Verifica uma assinatura de declaração C2PA em modo fail-closed, retornando relatório JSON
/// estruturado sem lançar exceções JavaScript.
#[cfg(feature = "c2pa")]
#[wasm_bindgen]
pub fn verify_c2pa_claim_signature(envelope_json: &str, trust_roots_json: &str) -> String {
    let report = crate::c2pa::verify_c2pa_claim_signature_inner(envelope_json, trust_roots_json);
    serde_json::to_string(&report)
        .unwrap_or_else(|_| r#"{"ok":false,"status":"REJECTED","authority":false}"#.to_string())
}

/// Avalia uma requisição de política JSON contra o contexto confiável do host (`1` = permitido,
/// `0` = negado, `-1` = entrada malformada).
#[cfg(feature = "policy")]
#[wasm_bindgen]
pub fn verify_policy_request(request_json: &str, trusted_context_json: &str) -> i32 {
    crate::policy::evaluate_policy_bytes(request_json.as_bytes(), trusted_context_json.as_bytes())
}

/// Calcula o digest canônico determinístico (BLAKE3 em hex, 64 caracteres) de um
/// [`FormalToolchainManifest`] serializado em JSON.
///
/// Devolve a string vazia em caso de entrada malformada ou campos obrigatórios
/// ausentes/inválidos (fail-closed, sem lançar exceções).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn formal_toolchain_canonical_digest(manifest_json: &str) -> String {
    let Ok(manifest) = serde_json::from_str::<FormalToolchainManifest>(manifest_json) else {
        return String::new();
    };
    manifest.canonical_digest_hex().unwrap_or_default()
}

/// Valida em modo fail-closed um [`FormalToolchainManifest`] JSON contra o manifesto
/// esperado (`lean_toolchain`, `lean_toolchain_sha256`, `lake_manifest_sha256` e
/// `canonical_digest`).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_formal_toolchain_manifest(manifest_json: &str, expected_manifest_json: &str) -> bool {
    let Ok(manifest) = serde_json::from_str::<FormalToolchainManifest>(manifest_json) else {
        return false;
    };
    let Ok(expected) = serde_json::from_str::<FormalToolchainManifest>(expected_manifest_json)
    else {
        return false;
    };
    manifest.verify_against(&expected).is_ok()
}

/// Verifica em modo fail-closed um [`FormalToolchainReceipt`] JSON contra o manifesto
/// formal esperado e o `trust_root_json` autorizado (ML-DSA-65 / FIPS 204).
#[cfg(feature = "extended-wasm-api")]
#[wasm_bindgen]
pub fn verify_formal_toolchain_receipt(
    receipt_json: &str,
    expected_manifest_json: &str,
    trust_root_json: &str,
) -> bool {
    let Ok(receipt) = serde_json::from_str::<FormalToolchainReceipt>(receipt_json) else {
        return false;
    };
    let Ok(expected) = serde_json::from_str::<FormalToolchainManifest>(expected_manifest_json)
    else {
        return false;
    };
    let Ok(trust_root) = TrustRoot::parse(trust_root_json) else {
        return false;
    };
    crate::pqc::verify_mldsa65_formal_toolchain_receipt(&receipt, &expected, &trust_root).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::encode_hex;
    #[cfg(feature = "extended-wasm-api")]
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    #[test]
    fn sha256_hex_wrapper_is_exported_without_extended_feature() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn sha256_wrapper_matches_the_known_vector() {
        assert!(verify_sha256(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ));
        assert!(!verify_sha256(
            b"abcd",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ));
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn sha256_wrapper_rejects_malformed_expected_digests_without_panicking() {
        assert!(!verify_sha256(b"abc", "não é hex"));
        assert!(!verify_sha256(b"abc", ""));
        assert!(!verify_sha256(b"abc", &"ab".repeat(33)));
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn signature_wrapper_accepts_a_trusted_key_and_rejects_an_untrusted_one() {
        let message = b"wasm surface";
        let signature = signing_key(1).sign(message).to_bytes();
        let trust_root = format!("[\"{}\"]", public_hex(1));

        assert!(verify_signature(
            message,
            &signature,
            &public_hex(1),
            &trust_root
        ));
        assert!(!verify_signature(
            message,
            &signature,
            &public_hex(2),
            &trust_root
        ));
        // Trust root malformado não confia em nada, em vez de lançar.
        assert!(!verify_signature(
            message,
            &signature,
            &public_hex(1),
            "não é json"
        ));
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn quorum_wrapper_enforces_two_and_dedupes_repeated_witnesses() {
        let subject = b"quorum subject";
        let witnesses: Vec<WitnessJson> = [1u8, 2]
            .iter()
            .map(|&seed| WitnessJson {
                public_key_hex: public_hex(seed),
                signature_hex: encode_hex(&signing_key(seed).sign(subject).to_bytes()),
            })
            .collect();
        let witnesses_json = serde_json::to_string(&witnesses).expect("serializa");
        let trust_root = format!("[\"{}\",\"{}\"]", public_hex(1), public_hex(2));

        assert!(verify_witness_quorum(
            subject,
            &witnesses_json,
            &trust_root,
            2
        ));
        // Quórum de 1 é rejeitado mesmo com 2 witnesses válidos.
        assert!(!verify_witness_quorum(
            subject,
            &witnesses_json,
            &trust_root,
            1
        ));
        // Uma testemunha só não basta para 2.
        let one = serde_json::to_string(&witnesses[..1]).expect("serializa");
        assert!(!verify_witness_quorum(subject, &one, &trust_root, 2));
        // A mesma testemunha repetida não forja um quórum de 2.
        let repeated = vec![witnesses[0].clone(), witnesses[0].clone()];
        let repeated_json = serde_json::to_string(&repeated).expect("serializa");
        assert!(!verify_witness_quorum(
            subject,
            &repeated_json,
            &trust_root,
            2
        ));
        // JSON de witnesses inválido: false, não pânico.
        assert!(!verify_witness_quorum(
            subject,
            "{não é json}",
            &trust_root,
            2
        ));
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn merkle_root_wrapper_handles_empty_valid_and_invalid_input() {
        assert_eq!(
            merkle_root_hex("[]"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Uma folha "abc": SHA-256(0x00 ∥ "abc"), conferido em Python.
        assert_eq!(
            merkle_root_hex("[\"616263\"]"),
            "609f6e36d2405585188d5cfd761f407c7cc46a7d3f314c88270469dde315fcd1"
        );
        // Uma folha vazia: SHA-256(0x00), o primeiro vetor do RFC 6962.
        assert_eq!(
            merkle_root_hex("[\"\"]"),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
        assert_eq!(merkle_root_hex("não é json"), "");
        assert_eq!(merkle_root_hex("[\"zz\"]"), "");
    }

    #[test]
    fn the_wasm_attestation_entry_point_returns_a_parseable_report() {
        // Sem fixture completa: o que se verifica aqui é o contrato de
        // entrada/saída da casca wasm — sempre uma String JSON, nunca pânico.
        let report = verify_attestation("entrada inválida", "[]");
        let value: serde_json::Value = serde_json::from_str(&report).expect("JSON válido");
        assert_eq!(value["ok"], false);
        assert!(value["error"].is_string());
    }

    #[test]
    fn an_invalid_trust_root_rejects_the_whole_attestation() {
        let report = verify_attestation("{}", "não é json");
        let value: serde_json::Value = serde_json::from_str(&report).expect("JSON válido");
        assert_eq!(value["ok"], false);
        assert_eq!(value["sha256"], false);
        assert!(value["error"]
            .as_str()
            .expect("string")
            .contains("trust root inválido"));
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn the_subject_wrapper_is_empty_for_invalid_input() {
        assert_eq!(attestation_subject_hex("não é json"), "");
    }

    #[test]
    fn validate_trust_root_reports_key_count_fingerprints_and_errors() {
        let key1 = public_hex(1);
        let key2 = public_hex(2);
        let valid_json = format!("[\"{key1}\",\"{key2}\",\"{key1}\"]");
        let valid_report: serde_json::Value =
            serde_json::from_str(&validate_trust_root(&valid_json)).expect("JSON válido");
        assert_eq!(valid_report["ok"], true);
        assert_eq!(valid_report["key_count"], 2);
        assert_eq!(
            valid_report["fingerprints"]
                .as_array()
                .expect("array")
                .len(),
            2
        );
        assert!(valid_report["error"].is_null());

        let empty_report: serde_json::Value =
            serde_json::from_str(&validate_trust_root("[]")).expect("JSON válido");
        assert_eq!(empty_report["ok"], true);
        assert_eq!(empty_report["key_count"], 0);
        assert!(empty_report["fingerprints"]
            .as_array()
            .expect("array")
            .is_empty());
        assert!(empty_report["error"].is_null());

        let invalid_json: serde_json::Value =
            serde_json::from_str(&validate_trust_root("não é json")).expect("JSON válido");
        assert_eq!(invalid_json["ok"], false);
        assert_eq!(invalid_json["key_count"], 0);
        assert!(invalid_json["error"]
            .as_str()
            .expect("string")
            .contains("trust root inválido"));

        let wrong_len: serde_json::Value =
            serde_json::from_str(&validate_trust_root("[\"abcd\"]")).expect("JSON válido");
        assert_eq!(wrong_len["ok"], false);
        assert_eq!(wrong_len["key_count"], 0);
        assert!(wrong_len["error"]
            .as_str()
            .expect("string")
            .contains("esperava 32 bytes"));
    }

    #[test]
    fn ovb_wasm_wrapper_rejects_unanchored_and_accepts_trusted_root() {
        let bundle = crate::ovb::build_demo_ovb_bundle(2, 4242).expect("build demo bundle");
        let (pk, _) = crate::pqc::deterministic_mldsa65_keypair(4242);
        let trust_root_json = format!("[\"{}\"]", encode_hex(&pk));

        let trusted: serde_json::Value = serde_json::from_str(&verify_ovb_bundle_with_trust_root(
            &bundle,
            &trust_root_json,
        ))
        .expect("JSON válido");
        assert_eq!(trusted["ok"], true);
        assert_eq!(trusted["verdict_kind"], "verified");

        let malformed_tr: serde_json::Value =
            serde_json::from_str(&verify_ovb_bundle_with_trust_root(&bundle, "not-json"))
                .expect("JSON válido");
        assert_eq!(malformed_tr["ok"], false);
        assert_eq!(malformed_tr["verdict_kind"], "untrusted_signer");
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn wasm_verifies_evidential_v3_and_rejects_legacy_v1_mmr_payloads() {
        // 1. ML-DSA-65 sob contexto `arkhe-evidential-v3` via superfície WASM.
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x77u8; 32]);
        let pk_hex = encode_hex(&pk.to_bytes());
        let trust_root = format!("[\"{pk_hex}\"]");
        let payload = b"arkhe-evidential/checkpoint/v3-tee-pqc:wasm";
        let sig = sk
            .sign_deterministic(payload, b"arkhe-evidential-v3")
            .expect("sign");
        let ctx_v3_hex = "61726b68652d65766964656e7469616c2d7633";
        assert!(verify_ml_dsa_65_with_context(
            payload,
            &sig,
            &pk_hex,
            &trust_root,
            ctx_v3_hex
        ));
        // Contexto não registrado retorna false sem pânico.
        assert!(!verify_ml_dsa_65_with_context(
            payload,
            &sig,
            &pk_hex,
            &trust_root,
            "756e72656769737465726564"
        ));

        // 2. Checkpoint `arkhe-mmr@1` canônico de 7 folhas do `arkhe-wormgraph`.
        let checkpoint_json = serde_json::json!({
            "leaf_count": 7,
            "mmr_size": 11,
            "root_hex": "5b72738d4f0581752327a48be16dae227da624f7e0316b39f512f1f787fbdb64",
            "peaks_hex": [
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
                "3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543",
                "fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed"
            ],
            "profile_digest_hex": crate::mmr::ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX
        })
        .to_string();
        // Política padrão (None ou apenas AKG-MMR-v2) deve rejeitar em fail-closed.
        assert!(!verify_arkhe_mmr_at_1_checkpoint(&checkpoint_json, None));
        assert!(!verify_arkhe_mmr_at_1_checkpoint(
            &checkpoint_json,
            Some(r#"["AKG-MMR-v2"]"#.to_string())
        ));
        assert!(!verify_arkhe_mmr_at_1_checkpoint(
            &checkpoint_json,
            Some("not-json".to_string())
        ));

        let legacy_policy = Some(r#"["arkhe-mmr@1"]"#.to_string());
        assert!(verify_arkhe_mmr_at_1_checkpoint(
            &checkpoint_json,
            legacy_policy.clone()
        ));
        assert!(!verify_arkhe_mmr_at_1_checkpoint(
            "not-json",
            legacy_policy.clone()
        ));

        // Checkpoint sem `profile_digest_hex` deve ser rejeitado mesmo com política legada.
        let missing_digest_json = serde_json::json!({
            "leaf_count": 7,
            "mmr_size": 11,
            "root_hex": "5b72738d4f0581752327a48be16dae227da624f7e0316b39f512f1f787fbdb64",
            "peaks_hex": [
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
                "3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543",
                "fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed"
            ]
        })
        .to_string();
        assert!(!verify_arkhe_mmr_at_1_checkpoint(
            &missing_digest_json,
            legacy_policy.clone()
        ));

        let record_hashes: Vec<String> = (1..=7u8)
            .map(|v| {
                let mut b = [0u8; 32];
                b[31] = v;
                encode_hex(&b)
            })
            .collect();
        let records_json = serde_json::to_string(&record_hashes).expect("serializa");
        assert!(!verify_arkhe_mmr_at_1_records(
            &checkpoint_json,
            &records_json,
            None
        ));
        assert!(!verify_arkhe_mmr_at_1_records(
            &missing_digest_json,
            &records_json,
            legacy_policy.clone()
        ));
        assert!(verify_arkhe_mmr_at_1_records(
            &checkpoint_json,
            &records_json,
            legacy_policy.clone()
        ));

        let mut bad_records = record_hashes;
        bad_records[4] = "00".repeat(32);
        let bad_records_json = serde_json::to_string(&bad_records).expect("serializa");
        assert!(!verify_arkhe_mmr_at_1_records(
            &checkpoint_json,
            &bad_records_json,
            legacy_policy
        ));

        // 3. `verify_mmr_consistency` (parse único) e `mmr_root_hex` (buffer reutilizado).
        let raw_leaves: &[&[u8]] = &[b"alpha", b"", b"gamma", b"delta", b"epsilon"];
        let mut expected_mmr = arkhe_mmr::Mmr::new();
        let mut root_3_hex = String::new();
        for (idx, leaf) in raw_leaves.iter().enumerate() {
            expected_mmr.append_bytes(leaf);
            if idx == 2 {
                root_3_hex = encode_hex(&expected_mmr.root());
            }
        }
        let root_5_hex = encode_hex(&expected_mmr.root());
        let leaves_json = serde_json::json!([
            encode_hex(raw_leaves[0]),
            "",
            format!("0x{}", encode_hex(raw_leaves[2])),
            encode_hex(raw_leaves[3]).to_uppercase(),
            encode_hex(raw_leaves[4]),
        ])
        .to_string();
        assert_eq!(mmr_root_hex(&leaves_json), root_5_hex);
        assert_eq!(
            mmr_root_hex("[]"),
            encode_hex(&arkhe_mmr::Mmr::new().root())
        );
        assert_eq!(mmr_root_hex("não é json"), "");
        assert_eq!(mmr_root_hex("[\"abc\"]"), "");
        assert_eq!(mmr_root_hex("[\"zz\"]"), "");

        let consistency = expected_mmr
            .generate_consistency_proof(3)
            .expect("consistency proof");
        let consistency_json = serde_json::to_string(&consistency).expect("serializa");
        assert!(verify_mmr_consistency(
            3,
            5,
            &root_3_hex,
            &root_5_hex,
            &consistency_json
        ));
        assert!(!verify_mmr_consistency(
            2,
            5,
            &root_3_hex,
            &root_5_hex,
            &consistency_json
        ));
        assert!(!verify_mmr_consistency(
            3,
            5,
            &root_3_hex,
            &"00".repeat(32),
            &consistency_json
        ));
        assert!(!verify_mmr_consistency(
            3,
            5,
            &root_3_hex,
            &root_5_hex,
            "not-json"
        ));
    }

    #[cfg(feature = "extended-wasm-api")]
    #[test]
    fn wasm_mmr_consistency_and_root_hex_match_canonical_mmr() {
        // 1. Prova de consistência via caminho tipado único (sem segundo parse JSON).
        let mut mmr = arkhe_mmr::Mmr::new();
        let mut digests = Vec::with_capacity(16);
        let mut root_5 = [0u8; 32];
        for i in 1u8..=16 {
            let mut leaf = [0u8; 32];
            leaf[0] = i;
            leaf[31] = i.wrapping_mul(7);
            mmr.append(leaf);
            digests.push(leaf);
            if i == 5 {
                root_5 = mmr.root();
            }
        }
        let root_16 = mmr.root();
        let proof = mmr
            .generate_consistency_proof(5)
            .expect("gera prova de consistência");
        let proof_json = serde_json::to_string(&proof).expect("serializa prova");

        let root_5_hex = encode_hex(&root_5);
        let root_16_hex = encode_hex(&root_16);
        assert!(verify_mmr_consistency(
            5,
            16,
            &root_5_hex,
            &root_16_hex,
            &proof_json
        ));
        // Tamanhos divergentes, raiz adulterada ou JSON malformado falham fechado.
        assert!(!verify_mmr_consistency(
            4,
            16,
            &root_5_hex,
            &root_16_hex,
            &proof_json
        ));
        assert!(!verify_mmr_consistency(
            5,
            15,
            &root_5_hex,
            &root_16_hex,
            &proof_json
        ));
        assert!(!verify_mmr_consistency(
            5,
            16,
            &root_16_hex,
            &root_16_hex,
            &proof_json
        ));
        assert!(!verify_mmr_consistency(
            5,
            16,
            &root_5_hex,
            &root_16_hex,
            "{inválido"
        ));

        // 2. `mmr_root_hex` para árvore vazia, folhas de 32 bytes (com/sem `0x`) e folhas de tamanho arbitrário.
        assert_eq!(mmr_root_hex("[]"), encode_hex(&arkhe_mmr::empty_root()));

        let hex_leaves_32: Vec<String> = digests
            .iter()
            .enumerate()
            .map(|(idx, d)| {
                if idx % 2 == 0 {
                    encode_hex(d)
                } else {
                    format!("0x{}", encode_hex(d))
                }
            })
            .collect();
        let hex_leaves_32_json = serde_json::to_string(&hex_leaves_32).expect("serializa");
        assert_eq!(mmr_root_hex(&hex_leaves_32_json), root_16_hex);

        let raw_slices: &[&[u8]] = &[b"", b"abc", b"\xde\xad\xbe\xef"];
        let expected_raw_root = encode_hex(&arkhe_mmr::Mmr::from_raw_leaves(raw_slices).root());
        assert_eq!(
            mmr_root_hex(r#"["", "616263", "0xdeadbeef"]"#),
            expected_raw_root
        );

        // Entradas malformadas devolvem string vazia sem pânico.
        assert_eq!(mmr_root_hex("não é json"), "");
        assert_eq!(mmr_root_hex(r#"["abc"]"#), "");
        assert_eq!(mmr_root_hex(r#"["zz"]"#), "");
        assert_eq!(mmr_root_hex(&format!(r#"["{}"]"#, "g".repeat(64))), "");
    }
}
