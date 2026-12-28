//! §2.1 — `verify_attestation`: o pipeline completo.
//!
//! Compõe as quatro verificações anteriores numa só afirmação:
//!
//! 1. **`sha256`** — `SHA-256(payload)` confere com o digest declarado.
//! 2. **`signature`** — um signatário confiável assinou o *subject*.
//! 3. **`inclusion`** — o payload está na árvore Merkle RFC 6962 sob a raiz
//!    declarada, na posição declarada.
//! 4. **`quorum`** — ao menos `quorum_threshold` witnesses distintos e
//!    confiáveis assinaram o mesmo *subject*.
//!
//! # O subject
//!
//! O que é assinado não é o payload cru, e sim um *subject* que amarra os
//! quatro campos relevantes:
//!
//! ```text
//! "arkhe-attestation/v1" ∥ SHA-256(payload) ∥ raiz Merkle ∥ leaf_index ∥ tree_size
//! ```
//!
//! Cada um dos cinco campos é de tamanho fixo (domínio 19 bytes, digest 32,
//! raiz 32, índices 8 e 8), então a concatenação é livre de ambiguidade sem
//! precisar de prefixos de comprimento: nenhum rearranjo de bytes de campos
//! distintos produz a mesma sequência.
//!
//! Duas decisões deliberadas:
//!
//! - O subject usa o digest **calculado a partir do payload**, não o digest
//!   declarado no JSON. Se os dois divergirem, a etapa `sha256` já falha; usar
//!   o calculado garante que, quando a assinatura verifica, ela cobre os bytes
//!   reais e não um digest que o atacante escolheu.
//! - Assinar o *subject* e não o payload faz a assinatura cobrir também a
//!   **posição** e a **raiz**: de outro modo a mesma assinatura valeria para
//!   uma prova de inclusão diferente, e a atestação não diria onde o artifact
//!   está no log.
//!
//! # Formato do JSON
//!
//! ```json
//! {
//!   "payload_b64": "aGVsbG8=",
//!   "payload_sha256_hex": "2cf2...e0c",
//!   "merkle_leaf_index": 3,
//!   "merkle_tree_size": 8,
//!   "merkle_proof_hex": "aabb...",
//!   "merkle_root_hex": "ccdd...",
//!   "signer_public_key_hex": "1f8f...c2",
//!   "signature_hex": "9a1b...",
//!   "witnesses": [{ "public_key_hex": "...", "signature_hex": "..." }],
//!   "quorum_threshold": 2
//! }
//! ```
//!
//! `witnesses` é opcional na desserialização (default `[]`), o que só é útil
//! para que uma atestação sem quórum seja **avaliada** e reporte `quorum:
//! false` em vez de falhar na desserialização.

use serde::{Deserialize, Serialize};

use crate::encoding::{decode_base64, decode_fixed_hex, decode_hex, TrustRoot, WitnessJson};
use crate::error::VerifyError;
use crate::hash::{
    blake3_bytes, blake3_hex, sha256_bytes, sha256_hex, verify_blake3_digest, verify_sha256_digest,
    SHA256_LEN,
};
use crate::merkle::{verify_consistency_inner, verify_inclusion_inner};
use crate::quorum::{count_valid_witnesses_for_suite, verify_witness_quorum_for_suite_inner};
use crate::set::{verify_bound_rekor_set_inner, RekorSetInput};
use crate::signature::{verify_signature_for_suite_inner, CryptoSuite};
use arkhe_mmr::{ConsistencyProof as MmrConsistencyProof, InclusionProof as MmrInclusionProof};

/// Separador de domínio do subject da atestação (`v1-classic`).
pub const ATTESTATION_DOMAIN: &[u8] = b"arkhe-attestation/v1";

/// Separador de domínio do subject da atestação (`v2-pqc`).
pub const ATTESTATION_DOMAIN_V2_PQC: &[u8] = b"arkhe-attestation/v2-pqc";

/// Prova de consistência opcional anexada a uma atestação, ligando uma raiz
/// anterior ancorada (`previous_tree_size`, `previous_root_hex`) à raiz atual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationConsistencyProof {
    /// Tamanho da árvore no checkpoint anterior.
    pub previous_tree_size: u64,
    /// Raiz da árvore no checkpoint anterior, em hex.
    pub previous_root_hex: String,
    /// Prova de consistência RFC 6962 (hashes concatenados em hex) para `v1-classic`.
    #[serde(default)]
    pub proof_hex: Option<String>,
    /// Prova de consistência MMR para `v2-pqc`.
    #[serde(default)]
    pub mmr_proof: Option<MmrConsistencyProof>,
}

/// A atestação, como o JavaScript a envia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAttestation")]
pub struct Attestation {
    /// Discriminador de suíte criptográfica (`"v1-classic"` por padrão, ou `"v2-pqc"`).
    #[serde(default)]
    pub suite: CryptoSuite,
    /// O payload, em base64 standard.
    pub payload_b64: String,
    /// O digest SHA-256 (em `v1-classic`) ou fallback de digest que o atestador declara, em hex.
    pub payload_sha256_hex: String,
    /// O digest BLAKE3 (em `v2-pqc`) que o atestador declara para o payload, em hex.
    #[serde(default)]
    pub payload_blake3_hex: Option<String>,
    /// Posição do payload na árvore (0-based).
    pub merkle_leaf_index: u64,
    /// Número de folhas da árvore a que a raiz pertence.
    pub merkle_tree_size: u64,
    /// A prova de inclusão: digests irmãos concatenados, em hex (RFC 6962 ou MMR).
    pub merkle_proof_hex: String,
    /// A raiz Merkle RFC 6962 (`v1-classic`) ou raiz MMR BLAKE3 (`v2-pqc`), em hex.
    pub merkle_root_hex: String,
    /// A chave pública do signatário (Ed25519 ou ML-DSA-65), em hex.
    pub signer_public_key_hex: String,
    /// A assinatura do *subject* (Ed25519 ou ML-DSA-65), em hex.
    pub signature_hex: String,
    /// As testemunhas que atestam o mesmo *subject*.
    #[serde(default)]
    pub witnesses: Vec<WitnessJson>,
    /// Quantas testemunhas distintas são exigidas.
    pub quorum_threshold: u32,
    /// Prova de consistência opcional contra uma raiz anterior ancorada.
    #[serde(default)]
    pub consistency_proof: Option<AttestationConsistencyProof>,
    /// Rekor `signedEntryTimestamp` (SET) opcional da entrada no log.
    #[serde(default)]
    pub rekor_set: Option<RekorSetInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttestation {
    #[serde(default)]
    suite: CryptoSuite,
    payload_b64: String,
    #[serde(default)]
    payload_sha256_hex: Option<String>,
    #[serde(default)]
    payload_blake3_hex: Option<String>,
    merkle_leaf_index: u64,
    merkle_tree_size: u64,
    merkle_proof_hex: String,
    merkle_root_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
    #[serde(default)]
    witnesses: Vec<WitnessJson>,
    quorum_threshold: u32,
    #[serde(default)]
    consistency_proof: Option<AttestationConsistencyProof>,
    #[serde(default)]
    rekor_set: Option<RekorSetInput>,
}

impl TryFrom<RawAttestation> for Attestation {
    type Error = &'static str;

    fn try_from(raw: RawAttestation) -> Result<Self, Self::Error> {
        let payload_sha256_hex = match raw.suite {
            CryptoSuite::V1Classic => raw
                .payload_sha256_hex
                .ok_or("missing field `payload_sha256_hex`")?,
            CryptoSuite::V2Pqc => {
                if raw.payload_blake3_hex.is_none() && raw.payload_sha256_hex.is_none() {
                    return Err("missing field `payload_blake3_hex`");
                }
                raw.payload_sha256_hex.unwrap_or_default()
            }
        };

        Ok(Self {
            suite: raw.suite,
            payload_b64: raw.payload_b64,
            payload_sha256_hex,
            payload_blake3_hex: raw.payload_blake3_hex,
            merkle_leaf_index: raw.merkle_leaf_index,
            merkle_tree_size: raw.merkle_tree_size,
            merkle_proof_hex: raw.merkle_proof_hex,
            merkle_root_hex: raw.merkle_root_hex,
            signer_public_key_hex: raw.signer_public_key_hex,
            signature_hex: raw.signature_hex,
            witnesses: raw.witnesses,
            quorum_threshold: raw.quorum_threshold,
            consistency_proof: raw.consistency_proof,
            rekor_set: raw.rekor_set,
        })
    }
}

/// O resultado do pipeline, estágio por estágio.
///
/// Todos os estágios são avaliados de forma **independente** e reportados
/// separadamente, mesmo quando um anterior já falhou.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttestationReport {
    /// Suíte criptográfica avaliada (`"v1-classic"` ou `"v2-pqc"`).
    pub suite: CryptoSuite,
    /// `true` somente se **todos** os estágios aplicáveis passaram.
    pub ok: bool,
    /// Estágio 1: o digest declarado (SHA-256 ou BLAKE3) confere com o payload.
    pub sha256: bool,
    /// Estágio 2: a assinatura do signatário é válida e a chave é confiável.
    pub signature: bool,
    /// Estágio 3: a prova de inclusão (RFC 6962 ou MMR) reconstrói a raiz declarada.
    pub inclusion: bool,
    /// Estágio 4: há quórum de witnesses distintos e confiáveis.
    pub quorum: bool,
    /// Estágio 5 (opcional): status da prova de consistência, quando presente no bundle.
    pub consistency: Option<bool>,
    /// Estágio 6 (opcional): status da verificação do Rekor SET / âncora, quando presente.
    pub set: Option<bool>,
    /// O primeiro estágio que falhou, em ordem de pipeline — `None` se todos
    /// passaram. Para a entrada malformada, descreve o erro de interpretação.
    pub error: Option<String>,
}

impl AttestationReport {
    /// Um relatório em que tudo falhou, com a causa.
    pub fn rejected(error: impl Into<String>) -> Self {
        Self {
            suite: CryptoSuite::V1Classic,
            ok: false,
            sha256: false,
            signature: false,
            inclusion: false,
            quorum: false,
            consistency: None,
            set: None,
            error: Some(error.into()),
        }
    }
}

/// Constrói o *subject* assinado para `v1-classic`.
pub fn attestation_subject(
    payload_digest: &[u8; SHA256_LEN],
    merkle_root: &[u8; SHA256_LEN],
    leaf_index: u64,
    tree_size: u64,
) -> Vec<u8> {
    attestation_subject_for_suite(
        CryptoSuite::V1Classic,
        payload_digest,
        merkle_root,
        leaf_index,
        tree_size,
    )
}

/// Constrói o *subject* assinado para a [`CryptoSuite`] especificada.
pub fn attestation_subject_for_suite(
    suite: CryptoSuite,
    payload_digest: &[u8; SHA256_LEN],
    merkle_root: &[u8; SHA256_LEN],
    leaf_index: u64,
    tree_size: u64,
) -> Vec<u8> {
    let domain = match suite {
        CryptoSuite::V1Classic => ATTESTATION_DOMAIN,
        CryptoSuite::V2Pqc => ATTESTATION_DOMAIN_V2_PQC,
    };
    let mut buf = Vec::with_capacity(domain.len() + SHA256_LEN * 2 + 16);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(payload_digest);
    buf.extend_from_slice(merkle_root);
    buf.extend_from_slice(&leaf_index.to_be_bytes());
    buf.extend_from_slice(&tree_size.to_be_bytes());
    buf
}

/// O subject de uma atestação, em hex — para que um signatário JavaScript
/// consiga montar exatamente os bytes que precisam ser assinados.
///
/// Devolve `Err` se o payload não for base64 válido ou a raiz não for hex de
/// 32 bytes.
pub fn attestation_subject_of(
    attestation_json: &str,
) -> Result<(Vec<u8>, Attestation), VerifyError> {
    let attestation: Attestation = serde_json::from_str(attestation_json)
        .map_err(|err| VerifyError::InvalidJson(err.to_string()))?;
    let payload = decode_base64(&attestation.payload_b64)?;
    let root = decode_fixed_hex::<SHA256_LEN>(&attestation.merkle_root_hex)?;
    let digest = match attestation.suite {
        CryptoSuite::V1Classic => sha256_bytes(&payload),
        CryptoSuite::V2Pqc => blake3_bytes(&payload),
    };
    let subject = attestation_subject_for_suite(
        attestation.suite,
        &digest,
        &root,
        attestation.merkle_leaf_index,
        attestation.merkle_tree_size,
    );
    Ok((subject, attestation))
}

/// O subject de uma atestação, em hex (string vazia se a entrada for
/// inválida).
pub fn attestation_subject_hex(attestation_json: &str) -> String {
    match attestation_subject_of(attestation_json) {
        Ok((subject, _)) => crate::encoding::encode_hex(&subject),
        Err(_) => String::new(),
    }
}

/// Roda o pipeline completo sobre uma [`Attestation`] já interpretada e um
/// payload já decodificado, aceitando opcionalmente um digest pré-calculado.
pub fn verify_parsed_attestation_inner(
    attestation: &Attestation,
    payload: Result<&[u8], &VerifyError>,
    precomputed_digest: Option<[u8; SHA256_LEN]>,
    trust_root: &TrustRoot,
) -> AttestationReport {
    let suite = attestation.suite;

    // --- Estágio 1: digest (SHA-256 em v1-classic, BLAKE3 em v2-pqc) -------
    let computed_digest = match payload {
        Ok(payload) => Some(precomputed_digest.unwrap_or_else(|| match suite {
            CryptoSuite::V1Classic => sha256_bytes(payload),
            CryptoSuite::V2Pqc => blake3_bytes(payload),
        })),
        Err(_) => None,
    };

    let declared_digest_hex = match suite {
        CryptoSuite::V1Classic => attestation.payload_sha256_hex.as_str(),
        CryptoSuite::V2Pqc => attestation
            .payload_blake3_hex
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(attestation.payload_sha256_hex.as_str()),
    };

    let sha256_ok = computed_digest.is_some_and(|digest| match suite {
        CryptoSuite::V1Classic => verify_sha256_digest(&digest, declared_digest_hex).is_ok(),
        CryptoSuite::V2Pqc => verify_blake3_digest(&digest, declared_digest_hex).is_ok(),
    });

    let merkle_root = decode_fixed_hex::<SHA256_LEN>(&attestation.merkle_root_hex).ok();

    let subject = match (computed_digest, merkle_root) {
        (Some(digest), Some(root)) => Some(attestation_subject_for_suite(
            suite,
            &digest,
            &root,
            attestation.merkle_leaf_index,
            attestation.merkle_tree_size,
        )),
        _ => None,
    };

    // --- Estágio 2: assinatura do signatário ------------------------------
    let signature_ok = match (&subject, decode_hex(&attestation.signature_hex)) {
        (Some(subject), Ok(signature)) => verify_signature_for_suite_inner(
            suite,
            subject,
            &signature,
            &attestation.signer_public_key_hex,
            trust_root,
        )
        .is_ok(),
        _ => false,
    };

    // --- Estágio 3: inclusão (RFC 6962 em v1-classic, AKG-MMR-v2 em v2-pqc) -
    let inclusion_ok = match payload {
        Ok(payload) => match suite {
            CryptoSuite::V1Classic => {
                decode_hex(&attestation.merkle_proof_hex).is_ok_and(|proof| {
                    verify_inclusion_inner(
                        payload,
                        attestation.merkle_leaf_index,
                        attestation.merkle_tree_size,
                        &proof,
                        &attestation.merkle_root_hex,
                    )
                    .is_ok()
                })
            }
            CryptoSuite::V2Pqc => {
                let parsed_proof =
                    serde_json::from_str::<MmrInclusionProof>(&attestation.merkle_proof_hex)
                        .ok()
                        .or_else(|| {
                            decode_hex(&attestation.merkle_proof_hex)
                                .ok()
                                .and_then(|bytes| {
                                    std::str::from_utf8(&bytes).ok().and_then(|s| {
                                        serde_json::from_str::<MmrInclusionProof>(s).ok()
                                    })
                                })
                        });
                match (parsed_proof, merkle_root) {
                    (Some(proof), Some(root_bytes))
                        if proof.leaf_index == attestation.merkle_leaf_index
                            && proof.total_leaves == attestation.merkle_tree_size =>
                    {
                        arkhe_mmr::verify_inclusion_proof_bytes_checked(
                            payload,
                            &proof,
                            &root_bytes,
                        )
                        .is_ok()
                    }
                    _ => false,
                }
            }
        },
        Err(_) => false,
    };

    // --- Estágio 4: quórum de witnesses -----------------------------------
    let quorum_outcome = subject.as_deref().map(|subject| {
        verify_witness_quorum_for_suite_inner(
            suite,
            subject,
            &attestation.witnesses,
            trust_root,
            attestation.quorum_threshold,
        )
    });
    let quorum_ok = matches!(quorum_outcome, Some(Ok(())));

    // --- Estágio 5 (opcional): consistência -------------------------------
    let consistency_ok = attestation
        .consistency_proof
        .as_ref()
        .map(|cp| match suite {
            CryptoSuite::V1Classic => cp
                .proof_hex
                .as_deref()
                .and_then(|hex_str| decode_hex(hex_str).ok())
                .is_some_and(|proof_bytes| {
                    verify_consistency_inner(
                        cp.previous_tree_size,
                        attestation.merkle_tree_size,
                        &cp.previous_root_hex,
                        &attestation.merkle_root_hex,
                        &proof_bytes,
                    )
                    .is_ok()
                }),
            CryptoSuite::V2Pqc => match (
                cp.mmr_proof.as_ref(),
                decode_fixed_hex::<SHA256_LEN>(&cp.previous_root_hex).ok(),
                merkle_root,
            ) {
                (Some(mmr_proof), Some(old_root), Some(new_root))
                    if mmr_proof.old_size == cp.previous_tree_size
                        && mmr_proof.new_size == attestation.merkle_tree_size =>
                {
                    arkhe_mmr::verify_consistency_proof_checked(&old_root, &new_root, mmr_proof)
                        .is_ok()
                }
                _ => false,
            },
        });

    // --- Estágio 6 (opcional): Rekor SET ----------------------------------
    let set_outcome = attestation
        .rekor_set
        .as_ref()
        .map(|set_input| match payload {
            Ok(payload_bytes) => verify_bound_rekor_set_inner(
                set_input,
                payload_bytes,
                attestation.merkle_leaf_index,
                suite,
                trust_root,
            ),
            Err(_) => Err(VerifyError::InvalidSet(
                "payload da atestação inválido para vincular ao SET".to_string(),
            )),
        });
    let set_ok = set_outcome.as_ref().map(Result::is_ok);

    let ok = sha256_ok
        && signature_ok
        && inclusion_ok
        && quorum_ok
        && consistency_ok.unwrap_or(true)
        && set_ok.unwrap_or(true);

    // A causa reportada é a do primeiro estágio que falhou, na ordem do pipeline.
    let error = if ok {
        None
    } else if let Err(err) = payload {
        Some(format!("payload: base64 inválido: {err}"))
    } else if merkle_root.is_none() {
        Some(format!(
            "merkle_root_hex inválido: `{}`",
            attestation.merkle_root_hex
        ))
    } else if !sha256_ok {
        let alg = match suite {
            CryptoSuite::V1Classic => "sha256",
            CryptoSuite::V2Pqc => "blake3",
        };
        let computed_hex = computed_digest
            .map(|d| match suite {
                CryptoSuite::V1Classic => sha256_hex(&d),
                CryptoSuite::V2Pqc => blake3_hex(&d),
            })
            .unwrap_or_default();
        Some(format!(
            "{alg}: digest declarado `{declared_digest_hex}` não confere com o payload (calculado: {computed_hex})"
        ))
    } else if !signature_ok {
        Some("signature: assinatura do signatário inválida ou chave fora do trust root".to_string())
    } else if !inclusion_ok {
        Some("inclusion: a prova não reconstrói a raiz declarada".to_string())
    } else if !quorum_ok {
        let valid_witnesses = match quorum_outcome {
            Some(Err(VerifyError::QuorumNotMet { valid, .. })) => valid,
            _ => subject
                .as_deref()
                .map(|subject| {
                    count_valid_witnesses_for_suite(
                        suite,
                        subject,
                        &attestation.witnesses,
                        trust_root,
                    )
                })
                .unwrap_or(0),
        };
        Some(format!(
            "quorum: {} witnesses distintos e confiáveis, {} exigidos (mínimo {})",
            valid_witnesses,
            attestation.quorum_threshold,
            crate::quorum::QUORUM_MIN
        ))
    } else if consistency_ok == Some(false) {
        Some(
            "consistency: prova de consistência inválida entre a raiz anterior e a atual"
                .to_string(),
        )
    } else {
        match set_outcome {
            Some(Err(err)) => Some(format!(
                "set: verificação Rekor signedEntryTimestamp (SET) falhou ({err})"
            )),
            _ => Some(
                "set: assinatura Rekor signedEntryTimestamp (SET) inválida, chave do log fora do trust root ou vínculo incompatível com a atestação"
                    .to_string(),
            ),
        }
    };

    AttestationReport {
        suite,
        ok,
        sha256: sha256_ok,
        signature: signature_ok,
        inclusion: inclusion_ok,
        quorum: quorum_ok,
        consistency: consistency_ok,
        set: set_ok,
        error,
    }
}

/// Roda o pipeline completo e devolve o relatório.
///
/// Nunca falha de forma abrupta: uma entrada malformada produz um relatório
/// com `ok: false` e a causa em `error`.
pub fn verify_attestation_inner(
    attestation_json: &str,
    trust_root: &TrustRoot,
) -> AttestationReport {
    let attestation: Attestation = match serde_json::from_str(attestation_json) {
        Ok(attestation) => attestation,
        Err(err) => return AttestationReport::rejected(format!("entrada: JSON inválido: {err}")),
    };

    let payload = decode_base64(&attestation.payload_b64);
    verify_parsed_attestation_inner(&attestation, payload.as_deref(), None, trust_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::encode_hex;
    use crate::merkle::merkle_root_from_leaves;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    struct Fixture {
        json: String,
        trust_root: String,
    }

    /// Constrói uma atestação **válida** de ponta a ponta: 5 folhas, a folha 2
    /// atestada, assinada pelo seed 1, com 2 witnesses (seeds 2 e 3).
    fn valid_fixture() -> Fixture {
        let leaves: Vec<Vec<u8>> = (0..5)
            .map(|i| format!("artifact-{i}").into_bytes())
            .collect();
        let payload = leaves[2].clone();
        let leaf_index = 2u64;

        let tree_size = leaves.len() as u64;
        let root = merkle_root_from_leaves(&leaves);
        let proof: Vec<u8> =
            arkhe_verify_primitives::merkle::inclusion_proof(&leaves, leaf_index as usize)
                .expect("valid leaf index")
                .into_iter()
                .flatten()
                .collect();

        let digest = sha256_bytes(&payload);
        let subject = attestation_subject(&digest, &root, leaf_index, tree_size);

        let signature = signing_key(1).sign(&subject).to_bytes();
        let witnesses: Vec<WitnessJson> = [2u8, 3]
            .iter()
            .map(|&seed| WitnessJson {
                public_key_hex: public_hex(seed),
                signature_hex: encode_hex(&signing_key(seed).sign(&subject).to_bytes()),
            })
            .collect();

        let json = serde_json::json!({
            "payload_b64": base64_encode(&payload),
            "payload_sha256_hex": encode_hex(&digest),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "merkle_proof_hex": encode_hex(&proof),
            "merkle_root_hex": encode_hex(&root),
            "signer_public_key_hex": public_hex(1),
            "signature_hex": encode_hex(&signature),
            "witnesses": witnesses,
            "quorum_threshold": 2,
        })
        .to_string();

        let trust_root =
            serde_json::json!([public_hex(1), public_hex(2), public_hex(3)]).to_string();

        Fixture { json, trust_root }
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        STANDARD.encode(bytes)
    }

    fn trust_root_of(fixture: &Fixture) -> TrustRoot {
        TrustRoot::parse(&fixture.trust_root).expect("parse")
    }

    /// Reescreve um campo do JSON da atestação.
    fn with_field(json: &str, field: &str, value: serde_json::Value) -> String {
        let mut value_root: serde_json::Value = serde_json::from_str(json).expect("parse");
        value_root[field] = value;
        value_root.to_string()
    }

    // --- 1: caminho feliz --------------------------------------------------

    #[test]
    fn a_fully_valid_attestation_passes_every_stage() {
        let fixture = valid_fixture();
        let report = verify_attestation_inner(&fixture.json, &trust_root_of(&fixture));
        assert_eq!(
            report,
            AttestationReport {
                suite: CryptoSuite::V1Classic,
                ok: true,
                sha256: true,
                signature: true,
                inclusion: true,
                quorum: true,
                consistency: None,
                set: None,
                error: None,
            }
        );
    }

    #[test]
    fn v2_pqc_attestation_with_consistency_and_set_passes_and_detects_tampering() {
        use crate::set::canonical_rekor_set_payload;
        use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

        let leaves: Vec<Vec<u8>> = (0..6)
            .map(|i| format!("pqc-artifact-{i}").into_bytes())
            .collect();
        let payload = leaves[3].clone();
        let leaf_index = 3u64;
        let tree_size = leaves.len() as u64;

        let prev_mmr = arkhe_mmr::Mmr::from_raw_leaves(&leaves[..3]);
        let mmr = arkhe_mmr::Mmr::from_raw_leaves(&leaves);
        let prev_root = prev_mmr.root();
        let root = mmr.root();
        let inclusion_proof = mmr.generate_proof(leaf_index as usize).expect("proof");
        let inclusion_proof_json = serde_json::to_string(&inclusion_proof).expect("proof json");
        let consistency_proof = mmr.generate_consistency_proof(3).expect("consistency");

        let digest = blake3_bytes(&payload);
        let subject = attestation_subject_for_suite(
            CryptoSuite::V2Pqc,
            &digest,
            &root,
            leaf_index,
            tree_size,
        );

        let (pk1, sk1) = keygen_ml_dsa_65_from_seed(&[11u8; 32]);
        let (pk2, sk2) = keygen_ml_dsa_65_from_seed(&[12u8; 32]);
        let (pk3, sk3) = keygen_ml_dsa_65_from_seed(&[13u8; 32]);
        let (pk_log, sk_log) = keygen_ml_dsa_65_from_seed(&[14u8; 32]);

        let sig1 = sk1
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig1");
        let sig2 = sk2
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig2");
        let sig3 = sk3
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig3");

        let payload_b64 = base64_encode(&payload);
        let set_payload =
            canonical_rekor_set_payload(&payload_b64, 1_700_000_050, "pqc-log", leaf_index)
                .expect("set payload");
        let set_sig = sk_log
            .sign_deterministic(&set_payload, crate::pqc::ML_DSA_CONTEXT)
            .expect("set sig");

        let pk1_hex = encode_hex(&pk1.to_bytes());
        let pk2_hex = encode_hex(&pk2.to_bytes());
        let pk3_hex = encode_hex(&pk3.to_bytes());
        let pk_log_hex = encode_hex(&pk_log.to_bytes());

        let trust_root_json =
            serde_json::json!([pk1_hex, pk2_hex, pk3_hex, pk_log_hex,]).to_string();
        let trust_root = TrustRoot::parse(&trust_root_json).expect("trust root");

        let doc = serde_json::json!({
            "suite": "v2-pqc",
            "payload_b64": payload_b64,
            "payload_blake3_hex": encode_hex(&digest),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "merkle_proof_hex": inclusion_proof_json,
            "merkle_root_hex": encode_hex(&root),
            "signer_public_key_hex": pk1_hex,
            "signature_hex": encode_hex(&sig1),
            "witnesses": [
                { "public_key_hex": pk2_hex, "signature_hex": encode_hex(&sig2) },
                { "public_key_hex": pk3_hex, "signature_hex": encode_hex(&sig3) },
            ],
            "quorum_threshold": 2,
            "consistency_proof": {
                "previous_tree_size": 3,
                "previous_root_hex": encode_hex(&prev_root),
                "mmr_proof": consistency_proof,
            },
            "rekor_set": {
                "body": payload_b64,
                "integrated_time": 1_700_000_050u64,
                "log_id": "pqc-log",
                "log_index": leaf_index,
                "signed_entry_timestamp_b64": base64_encode(&set_sig),
                "log_public_key_hex": pk_log_hex,
                "suite": "v2-pqc",
            }
        });

        let report = verify_attestation_inner(&doc.to_string(), &trust_root);
        assert_eq!(
            report,
            AttestationReport {
                suite: CryptoSuite::V2Pqc,
                ok: true,
                sha256: true,
                signature: true,
                inclusion: true,
                quorum: true,
                consistency: Some(true),
                set: Some(true),
                error: None,
            }
        );

        // Tamper consistency previous root -> consistency fails closed
        let mut tampered_cons = doc.clone();
        tampered_cons["consistency_proof"]["previous_root_hex"] =
            serde_json::Value::String("00".repeat(32));
        let report_cons = verify_attestation_inner(&tampered_cons.to_string(), &trust_root);
        assert!(!report_cons.ok);
        assert_eq!(report_cons.consistency, Some(false));
        assert_eq!(report_cons.set, Some(true));

        // Tamper SET -> set fails closed
        let mut tampered_set = doc;
        tampered_set["rekor_set"]["integrated_time"] = serde_json::json!(999);
        let report_set = verify_attestation_inner(&tampered_set.to_string(), &trust_root);
        assert!(!report_set.ok);
        assert_eq!(report_set.consistency, Some(true));
        assert_eq!(report_set.set, Some(false));
    }

    #[test]
    fn the_report_serializes_to_the_documented_json_shape() {
        let fixture = valid_fixture();
        let report = verify_attestation_inner(&fixture.json, &trust_root_of(&fixture));
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serializa"))
                .expect("parse");
        assert_eq!(value["ok"], true);
        assert_eq!(value["sha256"], true);
        assert_eq!(value["signature"], true);
        assert_eq!(value["inclusion"], true);
        assert_eq!(value["quorum"], true);
        assert!(value["error"].is_null());
    }

    // --- 2: estágio sha256 -------------------------------------------------

    #[test]
    fn a_declared_digest_that_does_not_match_the_payload_fails_only_the_sha256_stage() {
        let fixture = valid_fixture();
        // Só o digest **declarado** é reescrito; o payload não muda, então o
        // digest calculado — e portanto o subject assinado — continuam os
        // mesmos. É a isolação exata do estágio 1.
        let json = with_field(
            &fixture.json,
            "payload_sha256_hex",
            serde_json::Value::String("00".repeat(32)),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (false, true, true, true)
        );
        assert!(report.error.expect("causa").contains("sha256"));
    }

    // --- 3: estágio signature ----------------------------------------------

    #[test]
    fn a_signature_from_an_untrusted_key_fails_only_the_signature_stage() {
        let fixture = valid_fixture();
        // Chave 9 assina corretamente, mas não está no trust root.
        let json = {
            let (subject, _) = attestation_subject_of(&fixture.json).expect("subject");
            let signature = signing_key(9).sign(&subject).to_bytes();
            let json = with_field(
                &fixture.json,
                "signer_public_key_hex",
                serde_json::Value::String(public_hex(9)),
            );
            with_field(
                &json,
                "signature_hex",
                serde_json::Value::String(encode_hex(&signature)),
            )
        };
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(report.sha256);
        assert!(!report.signature);
        assert!(report.inclusion);
        assert!(report.quorum, "o quórum não depende do signatário");
    }

    #[test]
    fn a_tampered_signature_fails_only_the_signature_stage() {
        let fixture = valid_fixture();
        let json = with_field(
            &fixture.json,
            "signature_hex",
            serde_json::Value::String(encode_hex(&[0u8; 64])),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.signature);
        assert!(report.sha256 && report.inclusion && report.quorum);
    }

    // --- 4: estágio inclusion ---------------------------------------------

    #[test]
    fn a_tampered_proof_fails_only_the_inclusion_stage() {
        let fixture = valid_fixture();
        // A prova não entra no subject, então mexer nela isola o estágio 3.
        let mut proof = crate::encoding::decode_hex(
            serde_json::from_str::<serde_json::Value>(&fixture.json).expect("parse")
                ["merkle_proof_hex"]
                .as_str()
                .expect("string"),
        )
        .expect("hex");
        assert!(!proof.is_empty(), "a prova de 5 folhas não é vazia");
        proof[0] ^= 0x01;

        let json = with_field(
            &fixture.json,
            "merkle_proof_hex",
            serde_json::Value::String(encode_hex(&proof)),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (true, true, false, true)
        );
        assert!(report.error.expect("causa").contains("inclusion"));
    }

    #[test]
    fn a_wrong_leaf_index_invalidates_the_proof_and_everything_that_signs_it() {
        let fixture = valid_fixture();
        // O índice entra no subject e na verificação da prova, então mexer
        // nele derruba inclusão, assinatura e quórum — e deixa `sha256`
        // intacto, que é o único estágio que não depende do índice.
        let json = with_field(&fixture.json, "merkle_leaf_index", serde_json::json!(4));
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (true, false, false, false)
        );
    }

    #[test]
    fn a_payload_outside_the_tree_fails_the_inclusion_stage() {
        let fixture = valid_fixture();
        let json = with_field(
            &fixture.json,
            "payload_b64",
            serde_json::Value::String(base64_encode(b"artifact-forjado")),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(
            !report.sha256,
            "o digest declarado não bate com o novo payload"
        );
        assert!(!report.inclusion);
    }

    #[test]
    fn a_proof_against_the_wrong_root_fails_the_inclusion_stage() {
        let fixture = valid_fixture();
        let other = encode_hex(&merkle_root_from_leaves(&[
            b"outra".to_vec(),
            b"arvore".to_vec(),
            b"inteira".to_vec(),
        ]));
        let json = with_field(
            &fixture.json,
            "merkle_root_hex",
            serde_json::Value::String(other),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.inclusion);
    }

    // --- 5: estágio quorum -------------------------------------------------

    #[test]
    fn a_single_witness_fails_only_the_quorum_stage() {
        let fixture = valid_fixture();
        let json = {
            let mut root: serde_json::Value = serde_json::from_str(&fixture.json).expect("parse");
            let witnesses = root["witnesses"].as_array().expect("array");
            root["witnesses"] = serde_json::Value::Array(vec![witnesses[0].clone()]);
            root["quorum_threshold"] = serde_json::json!(2);
            root.to_string()
        };
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(report.sha256 && report.signature && report.inclusion);
        assert!(!report.quorum);
    }

    #[test]
    fn a_threshold_above_the_number_of_witnesses_fails_the_quorum_stage() {
        let fixture = valid_fixture();
        let json = with_field(&fixture.json, "quorum_threshold", serde_json::json!(3));
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.quorum, "só há 2 witnesses");
    }

    #[test]
    fn a_threshold_below_the_minimum_fails_the_quorum_stage() {
        let fixture = valid_fixture();
        let json = with_field(&fixture.json, "quorum_threshold", serde_json::json!(1));
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.quorum);
        assert!(report.signature && report.inclusion && report.sha256);
    }

    // --- 6: entradas malformadas ------------------------------------------

    #[test]
    fn malformed_json_is_reported_rather_than_panicking() {
        let report = verify_attestation_inner("isto não é json", &TrustRoot::default());
        assert!(!report.ok);
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (false, false, false, false)
        );
        assert!(report.error.expect("causa").contains("JSON inválido"));
    }

    #[test]
    fn a_missing_field_is_reported_as_invalid_json() {
        let fixture = valid_fixture();
        let mut root: serde_json::Value = serde_json::from_str(&fixture.json).expect("parse");
        root.as_object_mut()
            .expect("objeto")
            .remove("merkle_root_hex");
        let report = verify_attestation_inner(&root.to_string(), &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(report.error.expect("causa").contains("JSON inválido"));
    }

    #[test]
    fn an_invalid_payload_base64_is_reported() {
        let fixture = valid_fixture();
        let json = with_field(
            &fixture.json,
            "payload_b64",
            serde_json::Value::String("!!!".to_string()),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.sha256 && !report.signature && !report.inclusion && !report.quorum);
        assert!(report.error.expect("causa").contains("base64"));
    }

    #[test]
    fn an_invalid_merkle_root_hex_is_reported() {
        let fixture = valid_fixture();
        let json = with_field(
            &fixture.json,
            "merkle_root_hex",
            serde_json::Value::String("não é hex".to_string()),
        );
        let report = verify_attestation_inner(&json, &trust_root_of(&fixture));
        assert!(!report.ok);
        assert!(!report.inclusion && !report.signature);
        assert!(report.error.expect("causa").contains("merkle_root_hex"));
    }

    #[test]
    fn an_empty_trust_root_rejects_signature_and_quorum_but_still_checks_the_log() {
        let fixture = valid_fixture();
        let report = verify_attestation_inner(&fixture.json, &TrustRoot::default());
        assert!(!report.ok);
        // Nada é confiável, mas a matemática do log continua conferível.
        assert!(report.sha256);
        assert!(report.inclusion);
        assert!(!report.signature);
        assert!(!report.quorum);
    }

    // --- 7: subject ---------------------------------------------------------

    #[test]
    fn the_subject_binds_payload_position_and_root() {
        let digest = [0xAAu8; 32];
        let root = [0xBBu8; 32];
        let base = attestation_subject(&digest, &root, 1, 8);

        assert!(base.starts_with(ATTESTATION_DOMAIN));
        assert_ne!(base, attestation_subject(&[0x01u8; 32], &root, 1, 8));
        assert_ne!(base, attestation_subject(&digest, &[0x01u8; 32], 1, 8));
        assert_ne!(base, attestation_subject(&digest, &root, 2, 8));
        assert_ne!(base, attestation_subject(&digest, &root, 1, 9));
        assert_eq!(base.len(), ATTESTATION_DOMAIN.len() + 32 + 32 + 8 + 8);
    }

    #[test]
    fn attestation_subject_hex_matches_the_bytes_that_were_signed() {
        let fixture = valid_fixture();
        let hex = attestation_subject_hex(&fixture.json);
        let (subject, _) = attestation_subject_of(&fixture.json).expect("subject");
        assert_eq!(hex, encode_hex(&subject));

        // E é de fato sobre esses bytes que a assinatura do fixture vale.
        let signature = decode_hex(&{
            let root: serde_json::Value = serde_json::from_str(&fixture.json).expect("parse");
            root["signature_hex"].as_str().expect("string").to_string()
        })
        .expect("hex");
        assert!(crate::signature::verify_with_key(
            &subject,
            &signature,
            &signing_key(1).verifying_key().to_bytes()
        )
        .is_ok());
    }

    #[test]
    fn attestation_subject_hex_is_empty_for_invalid_input() {
        assert_eq!(attestation_subject_hex("não é json"), "");
    }

    // --- 8: independência dos estágios ------------------------------------

    #[test]
    fn every_stage_can_fail_independently_without_masking_the_others() {
        let fixture = valid_fixture();
        let root = trust_root_of(&fixture);

        // Só o quórum quebrado — nem o subject nem a prova mudam.
        let json = with_field(&fixture.json, "quorum_threshold", serde_json::json!(3));
        let report = verify_attestation_inner(&json, &root);
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (true, true, true, false)
        );

        // Só a assinatura quebrada.
        let json = with_field(
            &fixture.json,
            "signature_hex",
            serde_json::Value::String(encode_hex(&[0u8; 64])),
        );
        let report = verify_attestation_inner(&json, &root);
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (true, false, true, true)
        );

        // Só a inclusão quebrada (prova adulterada, subject intacto).
        let mut proof = crate::encoding::decode_hex(
            serde_json::from_str::<serde_json::Value>(&fixture.json).expect("parse")
                ["merkle_proof_hex"]
                .as_str()
                .expect("string"),
        )
        .expect("hex");
        proof[0] ^= 0xFF;
        let json = with_field(
            &fixture.json,
            "merkle_proof_hex",
            serde_json::Value::String(encode_hex(&proof)),
        );
        let report = verify_attestation_inner(&json, &root);
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (true, true, false, true)
        );

        // Só o sha256 quebrado (digest declarado).
        let json = with_field(
            &fixture.json,
            "payload_sha256_hex",
            serde_json::Value::String("11".repeat(32)),
        );
        let report = verify_attestation_inner(&json, &root);
        assert_eq!(
            (
                report.sha256,
                report.signature,
                report.inclusion,
                report.quorum
            ),
            (false, true, true, true)
        );
    }

    #[test]
    fn the_payload_length_does_not_change_the_subject_length() {
        let root = [0x11u8; 32];
        for len in [0usize, 1, 1024] {
            let payload = vec![0x42u8; len];
            let subject = attestation_subject(&sha256_bytes(&payload), &root, 0, 1);
            assert_eq!(subject.len(), ATTESTATION_DOMAIN.len() + 80);
        }
    }

    #[test]
    fn verify_parsed_attestation_inner_matches_verify_attestation_inner_across_cases() {
        let fixture = valid_fixture();
        let root = trust_root_of(&fixture);

        let digest_mismatch = with_field(
            &fixture.json,
            "payload_sha256_hex",
            serde_json::Value::String("00".repeat(32)),
        );
        let payload_mismatch = with_field(
            &fixture.json,
            "payload_b64",
            serde_json::Value::String(base64_encode(b"payload-diferente")),
        );
        let invalid_b64 = with_field(
            &fixture.json,
            "payload_b64",
            serde_json::Value::String("!!!".to_string()),
        );
        let quorum_not_met = with_field(&fixture.json, "quorum_threshold", serde_json::json!(3));
        let quorum_below_min = with_field(&fixture.json, "quorum_threshold", serde_json::json!(1));

        for (label, json) in [
            ("valid", fixture.json.as_str()),
            ("digest_mismatch", digest_mismatch.as_str()),
            ("payload_mismatch", payload_mismatch.as_str()),
            ("invalid_b64", invalid_b64.as_str()),
            ("quorum_not_met", quorum_not_met.as_str()),
            ("quorum_below_min", quorum_below_min.as_str()),
        ] {
            let expected = verify_attestation_inner(json, &root);
            let parsed: Attestation = serde_json::from_str(json).expect("valid json");
            let payload = decode_base64(&parsed.payload_b64);

            let without_digest =
                verify_parsed_attestation_inner(&parsed, payload.as_deref(), None, &root);
            assert_eq!(
                without_digest, expected,
                "caso {label} sem precomputed_digest"
            );

            let precomputed = payload.as_ref().ok().map(|bytes| sha256_bytes(bytes));
            let with_digest =
                verify_parsed_attestation_inner(&parsed, payload.as_deref(), precomputed, &root);
            assert_eq!(with_digest, expected, "caso {label} com precomputed_digest");
        }

        // Verifica que o erro de quórum reporta a contagem exata de witnesses válidos
        // tanto em QuorumNotMet quanto em QuorumBelowMinimum.
        let not_met_report = verify_attestation_inner(&quorum_not_met, &root);
        assert_eq!(
            not_met_report.error.as_deref(),
            Some("quorum: 2 witnesses distintos e confiáveis, 3 exigidos (mínimo 2)")
        );
        let below_min_report = verify_attestation_inner(&quorum_below_min, &root);
        assert_eq!(
            below_min_report.error.as_deref(),
            Some("quorum: 2 witnesses distintos e confiáveis, 1 exigidos (mínimo 2)")
        );
    }

    // --- 9: vínculo criptográfico do estágio 6 (Rekor SET) ----------------

    #[test]
    fn stage6_rekor_set_requires_matching_payload_and_log_index() {
        use crate::set::canonical_rekor_set_payload;

        let fixture = valid_fixture();
        // `valid_fixture()` atesta `"artifact-2"` em `merkle_leaf_index: 2`.
        let log_sk = signing_key(4);
        let log_pk_hex = public_hex(4);
        let trust_root = TrustRoot::parse(
            &serde_json::json!([public_hex(1), public_hex(2), public_hex(3), log_pk_hex])
                .to_string(),
        )
        .expect("trust root");

        let build_signed_set = |body_b64: &str, log_index: u64| -> serde_json::Value {
            let set_payload =
                canonical_rekor_set_payload(body_b64, 1_700_000_100, "rekor-log", log_index)
                    .expect("canonical set payload");
            let set_sig = log_sk.sign(&set_payload).to_bytes();
            serde_json::json!({
                "body": body_b64,
                "integrated_time": 1_700_000_100u64,
                "log_id": "rekor-log",
                "log_index": log_index,
                "signed_entry_timestamp_b64": base64_encode(&set_sig),
                "log_public_key_hex": log_pk_hex,
                "suite": "v1-classic",
            })
        };

        // Caso válido: body == "artifact-2" e log_index == 2.
        let matching_body = base64_encode(b"artifact-2");
        let valid_json = with_field(
            &fixture.json,
            "rekor_set",
            build_signed_set(&matching_body, 2),
        );
        let valid_report = verify_attestation_inner(&valid_json, &trust_root);
        assert!(valid_report.ok);
        assert_eq!(valid_report.set, Some(true));
        assert!(valid_report.error.is_none());

        // (a) SET validamente assinado para outro payload ("completely-unrelated-entry") no índice 2.
        let unrelated_body = base64_encode(b"completely-unrelated-entry");
        let wrong_body_json = with_field(
            &fixture.json,
            "rekor_set",
            build_signed_set(&unrelated_body, 2),
        );
        let wrong_body_report = verify_attestation_inner(&wrong_body_json, &trust_root);
        assert!(!wrong_body_report.ok);
        assert!(
            wrong_body_report.sha256
                && wrong_body_report.signature
                && wrong_body_report.inclusion
                && wrong_body_report.quorum
        );
        assert_eq!(wrong_body_report.set, Some(false));
        let err = wrong_body_report.error.expect("causa de body mismatch");
        assert!(err.starts_with("set:"));
        assert!(err.contains("body do SET"));

        // (b) SET validamente assinado para o mesmo payload mas com log_index == 999.
        let wrong_index_json = with_field(
            &fixture.json,
            "rekor_set",
            build_signed_set(&matching_body, 999),
        );
        let wrong_index_report = verify_attestation_inner(&wrong_index_json, &trust_root);
        assert!(!wrong_index_report.ok);
        assert!(
            wrong_index_report.sha256
                && wrong_index_report.signature
                && wrong_index_report.inclusion
                && wrong_index_report.quorum
        );
        assert_eq!(wrong_index_report.set, Some(false));
        let err = wrong_index_report
            .error
            .expect("causa de log_index mismatch");
        assert!(err.starts_with("set:"));
        assert!(err.contains("log_index"));

        // (c) SET validamente assinado com body que não é base64 válido.
        let bad_b64_json = with_field(&fixture.json, "rekor_set", build_signed_set("!!!", 2));
        let bad_b64_report = verify_attestation_inner(&bad_b64_json, &trust_root);
        assert!(!bad_b64_report.ok);
        assert_eq!(bad_b64_report.set, Some(false));
        let err = bad_b64_report.error.expect("causa de base64 inválido");
        assert!(err.starts_with("set:"));
        assert!(err.contains("base64"));
    }

    #[test]
    fn stage6_rekor_set_rejects_v1_classic_downgrade_on_v2_pqc_attestation() {
        use crate::set::canonical_rekor_set_payload;
        use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

        let leaves: Vec<Vec<u8>> = (0..5)
            .map(|i| format!("artifact-{i}").into_bytes())
            .collect();
        let payload = leaves[2].clone();
        let leaf_index = 2u64;
        let tree_size = leaves.len() as u64;

        let mmr = arkhe_mmr::Mmr::from_raw_leaves(&leaves);
        let root = mmr.root();
        let inclusion_proof = mmr.generate_proof(leaf_index as usize).expect("proof");
        let inclusion_proof_json = serde_json::to_string(&inclusion_proof).expect("proof json");
        let digest = blake3_bytes(&payload);
        let subject = attestation_subject_for_suite(
            CryptoSuite::V2Pqc,
            &digest,
            &root,
            leaf_index,
            tree_size,
        );

        let (pk1, sk1) = keygen_ml_dsa_65_from_seed(&[21u8; 32]);
        let (pk2, sk2) = keygen_ml_dsa_65_from_seed(&[22u8; 32]);
        let (pk3, sk3) = keygen_ml_dsa_65_from_seed(&[23u8; 32]);

        let sig1 = sk1
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig1");
        let sig2 = sk2
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig2");
        let sig3 = sk3
            .sign_deterministic(&subject, crate::pqc::ML_DSA_CONTEXT)
            .expect("sig3");

        // Chave Ed25519 confiável assinando um SET `v1-classic` para o mesmo payload e índice.
        let classic_log_sk = signing_key(5);
        let classic_log_pk_hex = public_hex(5);
        let payload_b64 = base64_encode(&payload);
        let set_payload =
            canonical_rekor_set_payload(&payload_b64, 1_700_000_200, "classic-log", leaf_index)
                .expect("set payload");
        let classic_set_sig = classic_log_sk.sign(&set_payload).to_bytes();

        let pk1_hex = encode_hex(&pk1.to_bytes());
        let pk2_hex = encode_hex(&pk2.to_bytes());
        let pk3_hex = encode_hex(&pk3.to_bytes());

        let trust_root = TrustRoot::parse(
            &serde_json::json!([pk1_hex, pk2_hex, pk3_hex, classic_log_pk_hex]).to_string(),
        )
        .expect("trust root");

        let doc = serde_json::json!({
            "suite": "v2-pqc",
            "payload_b64": payload_b64,
            "payload_blake3_hex": encode_hex(&digest),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "merkle_proof_hex": inclusion_proof_json,
            "merkle_root_hex": encode_hex(&root),
            "signer_public_key_hex": pk1_hex,
            "signature_hex": encode_hex(&sig1),
            "witnesses": [
                { "public_key_hex": pk2_hex, "signature_hex": encode_hex(&sig2) },
                { "public_key_hex": pk3_hex, "signature_hex": encode_hex(&sig3) },
            ],
            "quorum_threshold": 2,
            "rekor_set": {
                "body": payload_b64,
                "integrated_time": 1_700_000_200u64,
                "log_id": "classic-log",
                "log_index": leaf_index,
                "signed_entry_timestamp_b64": base64_encode(&classic_set_sig),
                "log_public_key_hex": classic_log_pk_hex,
                "suite": "v1-classic",
            }
        });

        let report = verify_attestation_inner(&doc.to_string(), &trust_root);
        assert!(!report.ok);
        assert!(report.sha256 && report.signature && report.inclusion && report.quorum);
        assert_eq!(report.set, Some(false));
        let err = report.error.expect("causa de downgrade de suíte");
        assert!(err.starts_with("set:"));
        assert!(err.contains("v2-pqc"));
    }

    #[test]
    fn attestation_rejects_unknown_fields_fail_closed() {
        let fixture = valid_fixture();
        let trust_root = trust_root_of(&fixture);

        // 1. Campo desconhecido na raiz (`RawAttestation`).
        let top_level_extra =
            with_field(&fixture.json, "unexpected_field", serde_json::json!(true));
        let report = verify_attestation_inner(&top_level_extra, &trust_root);
        assert!(!report.ok);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unknown field")));
        assert!(matches!(
            attestation_subject_of(&top_level_extra),
            Err(VerifyError::InvalidJson(_))
        ));

        // 2. Campo desconhecido em `WitnessJson`.
        let mut witness_extra: serde_json::Value =
            serde_json::from_str(&fixture.json).expect("parse");
        witness_extra["witnesses"][0]["unexpected_field"] = serde_json::json!(true);
        let report = verify_attestation_inner(&witness_extra.to_string(), &trust_root);
        assert!(!report.ok);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unknown field")));

        // 3. Campo desconhecido em `AttestationConsistencyProof`.
        let consistency_extra = with_field(
            &fixture.json,
            "consistency_proof",
            serde_json::json!({
                "previous_tree_size": 1,
                "previous_root_hex": "00".repeat(32),
                "proof_hex": "",
                "unexpected_field": true
            }),
        );
        let report = verify_attestation_inner(&consistency_extra, &trust_root);
        assert!(!report.ok);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unknown field")));

        // 4. Campo desconhecido em `RekorSetInput`.
        let rekor_set_extra = with_field(
            &fixture.json,
            "rekor_set",
            serde_json::json!({
                "body": "aGVsbG8=",
                "integrated_time": 1_700_000_000u64,
                "log_id": "abcd",
                "log_index": 2,
                "signed_entry_timestamp_b64": "AAAA",
                "log_public_key_hex": public_hex(1),
                "unexpected_field": true
            }),
        );
        let report = verify_attestation_inner(&rekor_set_extra, &trust_root);
        assert!(!report.ok);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unknown field")));
    }
}
