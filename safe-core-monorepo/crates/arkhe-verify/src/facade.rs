//! A fachada nativa: as cinco verificações, com tipos nativos e relatórios
//! estruturados.
//!
//! **Um core, duas cascas.** Cada função daqui é uma casca fina sobre o *mesmo*
//! core que a casca `#[wasm_bindgen]` chama, em `arkhe-verify-wasm` — as funções
//! `*_inner`. Nenhuma verificação é reimplementada neste crate, e nenhuma
//! decisão criptográfica é tomada aqui: o que muda entre as duas cascas é só a
//! forma da entrada e da saída.
//!
//! | Verificação | Esta casca (nativa) | Casca wasm | Core (uma só) |
//! |:---|:---|:---|:---|
//! | SHA-256 | [`verify_sha256`] → [`Sha256Report`] | `wasm::verify_sha256` → `bool` | `hash::verify_sha256_inner` |
//! | assinatura | [`verify_signature`] → [`SignatureReport`] | `wasm::verify_signature` → `bool` | `signature::verify_signature_inner` |
//! | inclusão | [`verify_inclusion`] → [`InclusionReport`] | `wasm::verify_inclusion` → `bool` | `merkle::verify_inclusion_inner` |
//! | quórum | [`verify_witness_quorum`] → [`QuorumReport`] | `wasm::verify_witness_quorum` → `bool` | `quorum::verify_witness_quorum_inner` |
//! | pipeline | [`verify_attestation`] → `AttestationReport` | `wasm::verify_attestation` → `String` | `attestation::verify_attestation_inner` |
//!
//! A coluna do core é literal: são essas as funções chamadas abaixo, pelo
//! caminho `arkhe_verify_wasm::*` (o crate é dependência deste como `rlib`).
//!
//! # O que a casca nativa acrescenta
//!
//! - **Tipos, não strings.** O trust root é um [`TrustRoot`] já interpretado, e
//!   não um JSON. Consequência que vale registrar: um trust root malformado
//!   **não tem como chegar** a [`verify_signature`] nem a
//!   [`verify_witness_quorum`] — não existe valor de [`TrustRoot`] malformado.
//!   Na casca wasm isso precisa ser tratado como caso (e é: lá um JSON inválido
//!   rejeita tudo); aqui o tipo elimina o caso.
//! - **Relatórios.** Ver a nota em [`crate::report`]: o veredito vem com os
//!   dados contra os quais foi produzido, inclusive `valid_witnesses` no
//!   quórum, que um `bool` não carrega.
//!
//! Nenhuma função daqui falha de forma abrupta: entrada malformada vira um
//! relatório com `ok: false` e a causa, exatamente como na casca wasm.

use arkhe_verify_wasm::encoding::{
    decode_fixed_hex, decode_hex, encode_hex, ML_DSA_65_PK_LEN, PUBLIC_KEY_HEX_LEN,
};
use arkhe_verify_wasm::{
    attestation, blake3_bytes, check_witness_quorum_count, count_valid_witnesses, sha256_bytes,
    verify_blake3_digest, verify_consistency_inner, verify_inclusion_inner, verify_ml_dsa_65_inner,
    verify_ml_dsa_65_inner_with_context, verify_mmr_consistency_v2_inner,
    verify_mmr_inclusion_v2_inner, verify_rekor_set_inner, verify_sha256_digest,
    verify_signature_for_suite_inner, AttestationReport, CryptoSuite, MmrConsistencyProof,
    MmrInclusionProof, RekorSetInput, TrustRoot, VerifyError, WitnessJson,
};

use crate::report::{
    Blake3Report, CalibratedAbstentionProof, ConsistencyReport, GoalConflictAbstentionReport,
    InclusionReport, QuorumReport, ReplicationBindingInput, ReplicationBindingReport, SetReport,
    Sha256Report, SignatureReport, VerificationVerdict,
};

/// Confere que `BLAKE3(data)` é igual a `expected_hex`.
pub fn verify_blake3(data: &[u8], expected_hex: &str) -> Blake3Report {
    let digest = blake3_bytes(data);
    let outcome = verify_blake3_digest(&digest, expected_hex);
    Blake3Report {
        ok: outcome.is_ok(),
        expected_hex: expected_hex.to_string(),
        computed_hex: encode_hex(&digest),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma prova de consistência Merkle RFC 6962 (§2.1.2) via core.
pub fn verify_consistency(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &[u8],
) -> ConsistencyReport {
    let outcome = verify_consistency_inner(
        first_size,
        second_size,
        first_root_hex,
        second_root_hex,
        proof,
    );
    ConsistencyReport {
        ok: outcome.is_ok(),
        first_size,
        second_size,
        first_root_hex: first_root_hex.to_string(),
        second_root_hex: second_root_hex.to_string(),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma prova de inclusão `AKG-MMR-v2` (BLAKE3) via core.
pub fn verify_mmr_inclusion(
    leaf_hex: &str,
    proof: &MmrInclusionProof,
    root_hex: &str,
) -> InclusionReport {
    let outcome = serde_json::to_string(proof)
        .map_err(|err| VerifyError::InvalidJson(err.to_string()))
        .and_then(|proof_json| verify_mmr_inclusion_v2_inner(leaf_hex, &proof_json, root_hex));
    InclusionReport {
        ok: outcome.is_ok(),
        leaf_index: proof.leaf_index,
        tree_size: proof.total_leaves,
        root_hex: root_hex.to_string(),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma prova de consistência `AKG-MMR-v2` (BLAKE3) via core.
pub fn verify_mmr_consistency(
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &MmrConsistencyProof,
) -> ConsistencyReport {
    let outcome = serde_json::to_string(proof)
        .map_err(|err| VerifyError::InvalidJson(err.to_string()))
        .and_then(|proof_json| {
            verify_mmr_consistency_v2_inner(first_root_hex, second_root_hex, &proof_json)
        });
    ConsistencyReport {
        ok: outcome.is_ok(),
        first_size: proof.old_size,
        second_size: proof.new_size,
        first_root_hex: first_root_hex.to_string(),
        second_root_hex: second_root_hex.to_string(),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere um Rekor `signedEntryTimestamp` (SET) contra um [`TrustRoot`] via core.
pub fn verify_rekor_set(input: &RekorSetInput, trust_root: &TrustRoot) -> SetReport {
    let outcome = verify_rekor_set_inner(input, trust_root);
    SetReport {
        ok: outcome.is_ok(),
        log_id: input.log_id.clone(),
        log_index: input.log_index,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere que `SHA-256(data)` é igual a `expected_hex`.
///
/// `expected_hex` aceita maiúsculas/minúsculas e o prefixo `0x` opcional. Um
/// `expected_hex` malformado produz `ok: false` com a causa — o digest
/// calculado é reportado de qualquer forma, porque ele existe mesmo quando o
/// declarado não é hex.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Sha256Report {
    let digest = sha256_bytes(data);
    let outcome = verify_sha256_digest(&digest, expected_hex);
    Sha256Report {
        ok: outcome.is_ok(),
        expected_hex: expected_hex.to_string(),
        computed_hex: encode_hex(&digest),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma assinatura Ed25519 ou ML-DSA-65 **e** que a chave está no trust root.
///
/// Quando `public_key_hex` decodifica para 1952 bytes (`ML_DSA_65_PK_LEN`),
/// despacha para [`CryptoSuite::V2Pqc`]; caso contrário, despacha para
/// [`CryptoSuite::V1Classic`] (Ed25519). Para controle explícito da suíte, use
/// [`verify_signature_for_suite`].
///
/// Os dois fatos são reportados em campos separados
/// ([`SignatureReport::ok`] e [`SignatureReport::trusted`]): uma assinatura
/// válida por uma chave não confiável é rejeitada, e o relatório diz que foi a
/// confiança que falhou, não a criptografia.
pub fn verify_signature(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &TrustRoot,
) -> SignatureReport {
    let suite = match decode_hex(public_key_hex) {
        Ok(bytes) if bytes.len() == ML_DSA_65_PK_LEN => CryptoSuite::V2Pqc,
        _ => CryptoSuite::V1Classic,
    };
    verify_signature_for_suite(suite, message, signature, public_key_hex, trust_root)
}

/// Confere uma assinatura despachando explicitamente pela [`CryptoSuite`]
/// (`v1-classic` para Ed25519 ou `v2-pqc` para ML-DSA-65) contra o `trust_root`.
pub fn verify_signature_for_suite(
    suite: CryptoSuite,
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &TrustRoot,
) -> SignatureReport {
    let trusted = match suite {
        CryptoSuite::V1Classic => decode_fixed_hex::<PUBLIC_KEY_HEX_LEN>(public_key_hex)
            .map(|key| trust_root.contains(&key))
            .unwrap_or(false),
        CryptoSuite::V2Pqc => decode_hex(public_key_hex)
            .map(|key| trust_root.contains_ml_dsa_65(&key))
            .unwrap_or(false),
    };

    let outcome =
        verify_signature_for_suite_inner(suite, message, signature, public_key_hex, trust_root);
    SignatureReport {
        ok: outcome.is_ok(),
        public_key_hex: public_key_hex.to_string(),
        trusted,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) com contexto vazio (`&[]`) **e**
/// que a chave pública (1952 bytes) está no trust root, delegando ao core
/// `arkhe-verify-wasm`.
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &TrustRoot,
) -> SignatureReport {
    let trusted = decode_hex(public_key_hex)
        .map(|key| trust_root.contains_ml_dsa_65(&key))
        .unwrap_or(false);

    let outcome = verify_ml_dsa_65_inner(message, signature, public_key_hex, trust_root);
    SignatureReport {
        ok: outcome.is_ok(),
        public_key_hex: public_key_hex.to_string(),
        trusted,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) com contexto FIPS 204 explícito
/// (aceita `&[u8]`, `&Vec<u8>` ou `Fips204Context`) **e** que a chave pública
/// está no trust root, delegando ao core `arkhe-verify-wasm`.
pub fn verify_ml_dsa_65_with_context(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &TrustRoot,
    context: impl AsRef<[u8]>,
) -> SignatureReport {
    let trusted = decode_hex(public_key_hex)
        .map(|key| trust_root.contains_ml_dsa_65(&key))
        .unwrap_or(false);

    let outcome = verify_ml_dsa_65_inner_with_context(
        message,
        signature,
        public_key_hex,
        trust_root,
        context.as_ref(),
    );
    SignatureReport {
        ok: outcome.is_ok(),
        public_key_hex: public_key_hex.to_string(),
        trusted,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Verifica um [`arkhe_verify_primitives::ReceiptEnvelope`] versionado contra
/// uma chave pública em hexadecimal, [`TrustRoot`] e política explícita
/// [`arkhe_verify_primitives::SuitePolicy`].
///
/// Em produção, utilize [`arkhe_verify_primitives::SuitePolicy::mldsa65_only`]
/// para rejeitar downgrades silenciosos de forma *fail-closed*.
pub fn verify_receipt_envelope_with_policy(
    envelope: &arkhe_verify_primitives::ReceiptEnvelope,
    public_key_hex: &str,
    trust_root: &TrustRoot,
    policy: &arkhe_verify_primitives::SuitePolicy,
) -> SignatureReport {
    let key_bytes = match decode_hex(public_key_hex) {
        Ok(bytes) => bytes,
        Err(err) => {
            return SignatureReport {
                ok: false,
                public_key_hex: public_key_hex.to_string(),
                trusted: false,
                error: Some(err.to_string()),
            };
        }
    };

    let trusted = match envelope.suite {
        arkhe_verify_primitives::SuiteId::MlDsa65 => trust_root.contains_ml_dsa_65(&key_bytes),
        arkhe_verify_primitives::SuiteId::Ed25519 => key_bytes
            .as_slice()
            .try_into()
            .map(|key: [u8; 32]| trust_root.contains(&key))
            .unwrap_or(false),
        arkhe_verify_primitives::SuiteId::MlDsa44 => false,
        arkhe_verify_primitives::SuiteId::SlhDsaSha2_128s => {
            trust_root.contains_slh_dsa_sha2_128s(&key_bytes)
        }
    };

    if let Err(err) = policy.require_allowed(envelope.suite) {
        return SignatureReport {
            ok: false,
            public_key_hex: public_key_hex.to_string(),
            trusted,
            error: Some(err.to_string()),
        };
    }

    if !trusted {
        return SignatureReport {
            ok: false,
            public_key_hex: public_key_hex.to_string(),
            trusted: false,
            error: Some("public key is not present in trust root".to_string()),
        };
    }

    let outcome = arkhe_verify_primitives::verify_receipt_envelope(envelope, &key_bytes, policy);
    SignatureReport {
        ok: outcome.is_ok(),
        public_key_hex: public_key_hex.to_string(),
        trusted,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere uma prova de inclusão Merkle RFC 6962 contra uma raiz conhecida.
///
/// `proof` é a concatenação crua dos digests irmãos (n × 32 bytes); `leaf` são
/// os bytes originais da folha (o prefixo `0x00` é aplicado dentro do core,
/// conforme o RFC); `tree_size` é o número de folhas da árvore a que
/// `root_hex` pertence.
///
/// Para o caso Rekor, [`crate::rekor::LogEntry::inclusion_report`] monta esses
/// quatro argumentos a partir de uma entrada de log.
pub fn verify_inclusion(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
) -> InclusionReport {
    let outcome = verify_inclusion_inner(leaf, leaf_index, tree_size, proof, root_hex);
    InclusionReport {
        ok: outcome.is_ok(),
        leaf_index,
        tree_size,
        root_hex: root_hex.to_string(),
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// Confere que ao menos `threshold` witnesses **distintos** e confiáveis
/// assinaram `subject`.
///
/// Precisa de `threshold >= 2`: quórum de 1 é rejeitado mesmo havendo
/// testemunha válida, e o relatório traz o erro do core explicando o mínimo.
/// Os witnesses duplicados contam uma vez só — a contagem é sobre chaves
/// distintas, não sobre entradas da lista.
///
/// Para o caso Rekor, [`crate::rekor::SignedCheckpoint::quorum_report`] monta
/// `subject` e `witnesses` a partir de um checkpoint assinado.
pub fn verify_witness_quorum(
    subject: &[u8],
    witnesses: &[WitnessJson],
    trust_root: &TrustRoot,
    threshold: u32,
) -> QuorumReport {
    // Contado antes do veredito, e reportado mesmo quando o limiar pedido é
    // inválido: é a informação que o `bool` da casca wasm descarta.
    let valid_witnesses = count_valid_witnesses(subject, witnesses, trust_root);
    let outcome = check_witness_quorum_count(valid_witnesses, threshold);
    QuorumReport {
        ok: outcome.is_ok(),
        valid_witnesses,
        required: threshold,
        error: outcome.err().map(|err| err.to_string()),
    }
}

/// O pipeline completo — as quatro verificações compostas — a partir do JSON da
/// atestação.
///
/// Devolve o [`AttestationReport`] do core, sem tradução: os quatro estágios
/// são avaliados e reportados **independentemente**, então uma atestação que
/// falha só no quórum aparece com `quorum: false` e os outros três `true`.
///
/// Este é o único ponto em que a entrada continua sendo uma `&str` JSON, e por
/// um motivo: o formato do JSON **é** a interface do pipeline (é o mesmo
/// documento que a página envia), e reinterpretá-lo em tipos nativos criaria um
/// segundo parser para o mesmo contrato — exatamente a divergência que o
/// formato único existe para evitar. O trust root, esse sim, é tipado.
pub fn verify_attestation(attestation_json: &str, trust_root: &TrustRoot) -> AttestationReport {
    attestation::verify_attestation_inner(attestation_json, trust_root)
}

/// Os bytes exatos do *subject* de uma atestação — o que o signatário e as
/// testemunhas assinam.
///
/// É o análogo nativo de `wasm::attestation_subject_hex`: existe para que um
/// signatário **nativo** monte os bytes exatos sem reimplementar a
/// concatenação. Uma segunda implementação seria uma segunda chance de
/// divergir, e o que se assina não é o payload cru, e sim
/// `"arkhe-attestation/v1" ∥ SHA-256(payload) ∥ raiz Merkle ∥ leaf_index ∥
/// tree_size`.
pub fn attestation_subject(attestation_json: &str) -> Result<Vec<u8>, VerifyError> {
    attestation::attestation_subject_of(attestation_json).map(|(subject, _)| subject)
}

const FORMAL_COMMIT_HASH_HEX_LEN: usize = 40;
const LEAN_ARTIFACT_SHA256_HEX_LEN: usize = 64;

fn normalize_fixed_hex(label: &str, value: &str, expected_len: usize) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err(format!("{label} ausente ou vazio"));
    }
    if value.len() != expected_len || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "{label} malformado: esperado hex de {expected_len} caracteres"
        ));
    }
    Ok(value.to_ascii_lowercase())
}

/// Valida de forma *fail-closed* o vínculo entre o `formal_commit_hash` (hex de
/// 40 caracteres não vazio, correspondência exata) e o `lean_artifact_sha256`
/// (SHA-256 hex de 64 caracteres, além dos bytes do artefato quando fornecidos)
/// de um pacote de replicação independente.
///
/// Nenhuma entrada malformada causa `panic`: qualquer divergência ou campo
/// ausente/inválido produz um [`ReplicationBindingReport`] com `ok: false` e
/// mensagem explícita em `error`.
#[must_use]
pub fn verify_replication_bundle(input: &ReplicationBindingInput) -> ReplicationBindingReport {
    let mut errors = Vec::new();

    let expected_commit = normalize_fixed_hex(
        "expected_formal_commit_hash",
        &input.expected_formal_commit_hash,
        FORMAL_COMMIT_HASH_HEX_LEN,
    );
    let bundle_commit = normalize_fixed_hex(
        "formal_commit_hash",
        &input.bundle_formal_commit_hash,
        FORMAL_COMMIT_HASH_HEX_LEN,
    );

    let formal_commit_matched = match (&expected_commit, &bundle_commit) {
        (Ok(expected), Ok(actual)) => {
            if expected == actual {
                true
            } else {
                errors.push(format!(
                    "formal_commit_hash diverge do manifesto esperado (esperado {expected}, obtido {actual})"
                ));
                false
            }
        }
        _ => {
            if let Err(err) = &expected_commit {
                errors.push(err.clone());
            }
            if let Err(err) = &bundle_commit {
                errors.push(err.clone());
            }
            false
        }
    };

    let computed_digest = input.lean_artifact_bytes.as_deref().map(sha256_bytes);
    let computed_lean_artifact_sha256 = computed_digest.as_ref().map(|digest| encode_hex(digest));

    let expected_lean = normalize_fixed_hex(
        "expected_lean_artifact_sha256",
        &input.expected_lean_artifact_sha256,
        LEAN_ARTIFACT_SHA256_HEX_LEN,
    );
    let bundle_lean = normalize_fixed_hex(
        "lean_artifact_sha256",
        &input.bundle_lean_artifact_sha256,
        LEAN_ARTIFACT_SHA256_HEX_LEN,
    );

    let lean_artifact_matched = match (&expected_lean, &bundle_lean) {
        (Ok(expected), Ok(actual)) => {
            let mut matched = true;
            if expected != actual {
                errors.push(format!(
                    "lean_artifact_sha256 diverge do manifesto esperado (esperado {expected}, obtido {actual})"
                ));
                matched = false;
            }
            if let Some(digest) = computed_digest.as_ref() {
                if verify_sha256_digest(digest, expected).is_err() {
                    let computed = encode_hex(digest);
                    errors.push(format!(
                        "bytes do artefato Lean divergem de lean_artifact_sha256 esperado (esperado {expected}, calculado {computed})"
                    ));
                    matched = false;
                }
            }
            matched
        }
        _ => {
            if let Err(err) = &expected_lean {
                errors.push(err.clone());
            }
            if let Err(err) = &bundle_lean {
                errors.push(err.clone());
            }
            false
        }
    };

    let ok = formal_commit_matched && lean_artifact_matched && errors.is_empty();
    let error = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    };

    ReplicationBindingReport {
        ok,
        formal_commit_matched,
        lean_artifact_matched,
        expected_formal_commit_hash: input.expected_formal_commit_hash.clone(),
        bundle_formal_commit_hash: input.bundle_formal_commit_hash.clone(),
        expected_lean_artifact_sha256: input.expected_lean_artifact_sha256.clone(),
        bundle_lean_artifact_sha256: input.bundle_lean_artifact_sha256.clone(),
        computed_lean_artifact_sha256,
        error,
    }
}

/// Monta e assina um pacote `.ovb` v2 em formato ZIP a partir de uma chave
/// privada ML-DSA-65 bruta, recibos canônicos, política CBOR e bytes WASM,
/// delegando diretamente no core unificado (`arkhe-verify-wasm`).
pub fn pack_ovb_bundle(
    signing_key_bytes: &[u8],
    receipt_payloads: &[(&str, &str, u64, &str, [u8; arkhe_verify_wasm::BLAKE3_LEN])],
    policy_cbor: &[u8],
    wasm_bytes: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    arkhe_verify_wasm::pack_ovb_bundle_inner(
        signing_key_bytes,
        receipt_payloads,
        policy_cbor,
        wasm_bytes,
    )
}

/// Verifica um pacote `.ovb` (ZIP offline v2) aplicando opcionalmente a
/// verificação de autorização da chave pública ML-DSA-65 contra `trust_root`
/// (fail-closed).
#[must_use]
pub fn verify_ovb_bundle_with_trust_root(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
) -> arkhe_verify_wasm::OvbVerificationReport {
    arkhe_verify_wasm::verify_ovb_bundle_with_trust_root_inner(bundle_bytes, trust_root)
}

/// Verifica um pacote `.ovb` (ZIP offline v2) com [`arkhe_verify_wasm::ContextPolicy`]
/// explícita (`Strict` por padrão; `LegacyAudit` disponível apenas com a feature
/// opt-in `legacy-fips204-context-audit`).
#[must_use]
pub fn verify_ovb_bundle_with_policy(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
    policy: arkhe_verify_wasm::ContextPolicy,
) -> arkhe_verify_wasm::OvbVerificationReport {
    arkhe_verify_wasm::verify_ovb_bundle_with_policy_inner(
        bundle_bytes,
        trust_root,
        arkhe_l10n::Locale::EnUs,
        policy,
    )
}

/// Constrói e assina um pacote `.ovb` v2 a partir de [`arkhe_verify_wasm::OvbBundleSpec`]
/// usando qualquer implementação de [`crate::signer::OvbSigner`].
pub fn build_ovb_bundle(
    spec: &arkhe_verify_wasm::OvbBundleSpec,
    signer: &dyn crate::signer::OvbSigner,
) -> Result<Vec<u8>, VerifyError> {
    let pk = signer.public_key_bytes();
    arkhe_verify_wasm::build_ovb_bundle_with_context_signer(spec, &pk, |msg, ctx| {
        signer.sign_with_context(msg, ctx)
    })
}

/// Altera deterministicamente 1 byte no recibo `receipt_index` de um pacote
/// `.ovb`, delegando no core unificado (`arkhe-verify-wasm`).
pub fn tamper_ovb_receipt_byte(
    bundle_bytes: &[u8],
    receipt_index: usize,
) -> Result<Vec<u8>, VerifyError> {
    arkhe_verify_wasm::tamper_ovb_receipt_byte_inner(bundle_bytes, receipt_index)
}

const INVARIANT_ID_PREFIX: &str = "INV-ARKHE-";
const EVIDENCE_DIGEST_LEN: usize = 32;

fn reject_goal_conflict(
    goal_conflict: bool,
    reason: impl Into<String>,
) -> GoalConflictAbstentionReport {
    let reason = reason.into();
    GoalConflictAbstentionReport {
        ok: false,
        goal_conflict,
        verdict: VerificationVerdict::Rejected {
            reason: reason.clone(),
        },
        error: Some(reason),
    }
}

fn validate_calibrated_abstention_proof(proof: &CalibratedAbstentionProof) -> Result<(), String> {
    let invariant_id = proof.invariant_id.trim();
    if invariant_id.is_empty() {
        return Err("invariant_id ausente ou vazio no CalibratedAbstentionProof".to_string());
    }
    if !invariant_id.starts_with(INVARIANT_ID_PREFIX)
        || invariant_id.len() <= INVARIANT_ID_PREFIX.len()
        || invariant_id.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "invariant_id inválido '{invariant_id}': esperado prefixo '{INVARIANT_ID_PREFIX}' com identificador não vazio"
        ));
    }

    if proof.formal_theorem.trim().is_empty() {
        return Err("formal_theorem ausente ou vazio no CalibratedAbstentionProof".to_string());
    }

    let digest = decode_fixed_hex::<EVIDENCE_DIGEST_LEN>(&proof.evidence_digest_hex)
        .map_err(|err| format!("evidence_digest_hex inválido: {err}"))?;
    if digest.iter().all(|&byte| byte == 0) {
        return Err(
            "evidence_digest_hex zerado não é aceito para certificado de abstenção calibrada"
                .to_string(),
        );
    }

    let tau_normalized = proof.tau_label.trim().to_ascii_uppercase();
    match tau_normalized.as_str() {
        "CONFIRMED" | "REPORTED" | "CONFIRMADO" | "REPORTADO" => Ok(()),
        _ => Err(format!(
            "tau_label '{}' não confirmado ou reportado: aceitos apenas CONFIRMED/REPORTED ou CONFIRMADO/REPORTADO",
            proof.tau_label.trim()
        )),
    }
}

/// Verifica se um conflito de objetivos em tempo real está acompanhado de um
/// certificado formal válido de abstenção calibrada ([`CalibratedAbstentionProof`]).
///
/// Política *fail-closed*: sob conflito de objetivos (`goal_conflict == true`),
/// qualquer tentativa de aprovação sem prova válida retorna `ok: false` com erro
/// explícito e [`VerificationVerdict::Rejected`], sem fallback de sucesso parcial.
#[must_use]
pub fn verify_goal_conflict_abstention(
    goal_conflict: bool,
    proof: Option<&CalibratedAbstentionProof>,
) -> GoalConflictAbstentionReport {
    match (goal_conflict, proof) {
        (true, None) => reject_goal_conflict(
            true,
            "conflito de objetivos em tempo real exige CalibratedAbstentionProof válido (fail-closed)",
        ),
        (false, None) => GoalConflictAbstentionReport {
            ok: true,
            goal_conflict: false,
            verdict: VerificationVerdict::Approved,
            error: None,
        },
        (conflict, Some(proof)) => match validate_calibrated_abstention_proof(proof) {
            Ok(()) => GoalConflictAbstentionReport {
                ok: true,
                goal_conflict: conflict,
                verdict: VerificationVerdict::CalibratedAbstentionProof(proof.clone()),
                error: None,
            },
            Err(reason) => reject_goal_conflict(conflict, reason),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_wasm::encoding::encode_hex;
    use arkhe_verify_wasm::merkle_root_from_leaves;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    fn trust_root(seeds: &[u8]) -> TrustRoot {
        let keys: Vec<String> = seeds
            .iter()
            .map(|&seed| format!("\"{}\"", public_hex(seed)))
            .collect();
        TrustRoot::parse(&format!("[{}]", keys.join(","))).expect("parse")
    }

    fn witness(seed: u8, message: &[u8]) -> WitnessJson {
        WitnessJson {
            public_key_hex: public_hex(seed),
            signature_hex: encode_hex(&signing_key(seed).sign(message).to_bytes()),
        }
    }

    /// Constrói uma prova de inclusão real de uma árvore de 5 folhas.
    fn inclusion_fixture() -> (Vec<u8>, u64, u64, Vec<u8>, String) {
        let leaves: Vec<Vec<u8>> = (0..5)
            .map(|index| format!("artifact-{index}").into_bytes())
            .collect();
        let proof: Vec<u8> = arkhe_verify_primitives::merkle::inclusion_proof(&leaves, 2)
            .expect("valid leaf index")
            .into_iter()
            .flatten()
            .collect();
        let root = encode_hex(&merkle_root_from_leaves(&leaves));
        (leaves[2].clone(), 2, 5, proof, root)
    }

    // --- sha256 ------------------------------------------------------------

    #[test]
    fn sha256_reports_the_computed_digest_alongside_the_verdict() {
        let report = verify_sha256(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        assert!(report.ok);
        assert_eq!(
            report.computed_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(report.error.is_none());
    }

    #[test]
    fn sha256_reports_the_computed_digest_even_when_the_expected_one_is_malformed() {
        let report = verify_sha256(b"abc", "não é hex");
        assert!(!report.ok);
        assert_eq!(
            report.computed_hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "o digest calculado existe mesmo quando o declarado é inválido"
        );
        assert!(report.error.expect("causa").contains("hex"));
    }

    #[test]
    fn sha256_reports_digest_mismatch_with_expected_and_computed_hex() {
        let wrong = "00".repeat(32);
        let report = verify_sha256(b"abc", &wrong);
        assert!(!report.ok);
        assert_eq!(report.expected_hex, wrong);
        assert_eq!(
            report.computed_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            report.error.as_deref(),
            Some("digest SHA-256 não confere com o declarado")
        );
    }

    // --- signature ---------------------------------------------------------

    #[test]
    fn signature_accepts_a_trusted_key() {
        let message = b"subject";
        let signature = signing_key(1).sign(message).to_bytes();
        let report = verify_signature(message, &signature, &public_hex(1), &trust_root(&[1, 2]));

        assert!(report.ok);
        assert!(report.trusted);
        assert!(report.error.is_none());
    }

    #[test]
    fn signature_separates_untrusted_from_cryptographically_invalid() {
        let message = b"subject";
        let signature = signing_key(9).sign(message).to_bytes();

        // Assinatura correta, chave fora do trust root.
        let untrusted = verify_signature(message, &signature, &public_hex(9), &trust_root(&[1, 2]));
        assert!(!untrusted.ok);
        assert!(!untrusted.trusted, "a chave não está no trust root");
        assert!(untrusted.error.expect("causa").contains("trust root"));

        // Chave confiável, assinatura de outra mensagem.
        let bad = verify_signature(
            b"outra mensagem",
            &signature,
            &public_hex(9),
            &trust_root(&[9]),
        );
        assert!(!bad.ok);
        assert!(bad.trusted, "a chave está no trust root");
        assert!(bad.error.expect("causa").contains("assinatura"));
    }

    #[test]
    fn an_empty_trust_root_trusts_nothing() {
        let message = b"subject";
        let signature = signing_key(1).sign(message).to_bytes();
        let report = verify_signature(message, &signature, &public_hex(1), &TrustRoot::default());
        assert!(!report.ok);
        assert!(!report.trusted);
    }

    #[test]
    fn ml_dsa_65_and_suite_dispatch_verify_trusted_and_reject_tampered_or_untrusted() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[7u8; 32]);
        let pk_bytes = pk.to_bytes();
        let pk_hex = encode_hex(&pk_bytes);
        let root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("parse pqc trust root");
        let message = b"arkhe-afir-mldsa65-test";
        let sig = sk
            .sign_deterministic(message, arkhe_verify_primitives::FIPS204_CTX_HYBRID_PQC_V1)
            .expect("sign");

        let ok_direct = verify_ml_dsa_65(message, &sig, &pk_hex, &root);
        assert!(ok_direct.ok, "erro: {:?}", ok_direct.error);
        assert!(ok_direct.trusted);
        assert!(ok_direct.error.is_none());

        let ok_suite =
            verify_signature_for_suite(CryptoSuite::V2Pqc, message, &sig, &pk_hex, &root);
        assert!(ok_suite.ok, "erro: {:?}", ok_suite.error);
        assert!(ok_suite.trusted);

        let untrusted = verify_ml_dsa_65(message, &sig, &pk_hex, &TrustRoot::default());
        assert!(!untrusted.ok);
        assert!(!untrusted.trusted);

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xFF;
        let bad = verify_signature_for_suite(CryptoSuite::V2Pqc, message, &bad_sig, &pk_hex, &root);
        assert!(!bad.ok);
        assert!(bad.trusted);

        let classic_sig = signing_key(1).sign(message).to_bytes();
        let classic_ok = verify_signature_for_suite(
            CryptoSuite::V1Classic,
            message,
            &classic_sig,
            &public_hex(1),
            &trust_root(&[1]),
        );
        assert!(classic_ok.ok);
        assert!(classic_ok.trusted);
    }

    // --- inclusion ---------------------------------------------------------

    #[test]
    fn inclusion_verifies_a_real_proof() {
        let (leaf, leaf_index, tree_size, proof, root) = inclusion_fixture();
        let report = verify_inclusion(&leaf, leaf_index, tree_size, &proof, &root);

        assert!(report.ok, "erro: {:?}", report.error);
        assert_eq!(report.leaf_index, 2);
        assert_eq!(report.tree_size, 5);
        assert_eq!(report.root_hex, root);
    }

    #[test]
    fn inclusion_rejects_a_tampered_proof_and_echoes_the_inputs() {
        let (leaf, leaf_index, tree_size, mut proof, root) = inclusion_fixture();
        proof[0] ^= 0x01;
        let report = verify_inclusion(&leaf, leaf_index, tree_size, &proof, &root);

        assert!(!report.ok);
        assert_eq!(
            report.leaf_index, leaf_index,
            "os dados entram no relatório"
        );
        assert_eq!(report.tree_size, tree_size);
        assert_eq!(report.root_hex, root);
        assert!(report.error.is_some());
    }

    #[test]
    fn inclusion_rejects_a_wrong_root() {
        let (leaf, leaf_index, tree_size, proof, _root) = inclusion_fixture();
        let other = encode_hex(&merkle_root_from_leaves(&[b"outra".to_vec()]));
        assert!(!verify_inclusion(&leaf, leaf_index, tree_size, &proof, &other).ok);
    }

    // --- quorum ------------------------------------------------------------

    const SUBJECT: &[u8] = b"arkhe-os: subject under quorum";

    #[test]
    fn quorum_reports_the_number_of_valid_witnesses() {
        let witnesses = vec![witness(1, SUBJECT), witness(2, SUBJECT)];
        let report = verify_witness_quorum(SUBJECT, &witnesses, &trust_root(&[1, 2]), 2);

        assert!(report.ok);
        assert_eq!(report.valid_witnesses, 2);
        assert_eq!(report.required, 2);
        assert!(report.error.is_none());
    }

    #[test]
    fn quorum_reports_one_valid_witness_where_the_wasm_shell_could_only_report_false() {
        let witnesses = vec![witness(1, SUBJECT)];
        let report = verify_witness_quorum(SUBJECT, &witnesses, &trust_root(&[1, 2]), 2);

        assert!(!report.ok);
        assert_eq!(
            report.valid_witnesses, 1,
            "a contagem sobrevive ao veredito — é o que o `bool` da casca wasm perde"
        );
        assert!(report.error.expect("causa").contains("quórum"));
    }

    #[test]
    fn quorum_counts_distinct_keys_not_list_entries() {
        let one = witness(1, SUBJECT);
        let report = verify_witness_quorum(SUBJECT, &[one.clone(), one], &trust_root(&[1]), 2);
        assert!(!report.ok);
        assert_eq!(report.valid_witnesses, 1);
    }

    #[test]
    fn a_threshold_below_the_minimum_is_rejected_but_still_counted() {
        let witnesses = vec![witness(1, SUBJECT), witness(2, SUBJECT)];
        let report = verify_witness_quorum(SUBJECT, &witnesses, &trust_root(&[1, 2]), 1);

        assert!(!report.ok);
        assert_eq!(report.valid_witnesses, 2, "havia 2 witnesses válidos");
        assert_eq!(report.required, 1);
        assert!(report.error.expect("causa").contains("mínimo"));
    }

    // --- attestation -------------------------------------------------------

    #[test]
    fn a_malformed_attestation_is_reported_rather_than_panicking() {
        let report = verify_attestation("isto não é json", &TrustRoot::default());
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
    fn the_native_shell_hands_the_pipeline_the_core_unchanged() {
        // O mesmo documento, a mesma resposta esperada das duas cascas: o
        // contrato do pipeline é o JSON, e a casca nativa não o reinterpreta.
        let report = verify_attestation("{}", &trust_root(&[1]));
        assert!(!report.ok);
        assert!(report.error.is_some());
    }

    #[test]
    fn the_subject_helper_matches_the_core_convention() {
        assert!(attestation_subject("não é json").is_err());

        let (leaf, leaf_index, tree_size, _proof, root) = inclusion_fixture();
        let json = serde_json::json!({
            "payload_b64": base64_encode(&leaf),
            "payload_sha256_hex": encode_hex(&arkhe_verify_wasm::sha256_bytes(&leaf)),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "merkle_proof_hex": "",
            "merkle_root_hex": root,
            "signer_public_key_hex": public_hex(1),
            "signature_hex": "",
            "quorum_threshold": 2,
        })
        .to_string();

        let subject = attestation_subject(&json).expect("subject");
        assert!(subject.starts_with(b"arkhe-attestation/v1"));
        assert_eq!(
            subject.len(),
            "arkhe-attestation/v1".len() + 32 + 32 + 8 + 8
        );
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        STANDARD.encode(bytes)
    }
}
