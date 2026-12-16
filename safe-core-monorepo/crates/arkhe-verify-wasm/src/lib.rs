//! `arkhe-verify-wasm` — §2.1–2.3 do plano Arkhe OS: **verificação
//! client-side que carrega no navegador**.
//!
//! Este crate compila para `wasm32-unknown-unknown` e expõe, via
//! `wasm-bindgen`, a API que o navegador usa para conferir uma atestação
//! **sem confiar no servidor que a produziu**:
//!
//! | Função | O que confere |
//! |:---|:---|
//! | [`wasm::verify_sha256`] | o digest SHA-256 de um payload |
//! | [`wasm::verify_signature`] | uma assinatura Ed25519 contra um trust root |
//! | [`wasm::verify_inclusion`] | uma prova de inclusão Merkle RFC 6962 |
//! | [`wasm::verify_witness_quorum`] | quórum de testemunhas (mínimo 2) |
//! | [`wasm::verify_attestation`] | o pipeline completo, compondo as quatro |
//!
//! Mais três auxiliares que a página precisa para integrar: [`wasm::sha256_hex`],
//! [`wasm::merkle_root_hex`] e [`wasm::attestation_subject_hex`].
//!
//! # Duas superfícies
//!
//! A lógica vive nos módulos [`hash`], [`signature`], [`merkle`], [`quorum`] e
//! [`attestation`], que são Rust normal e **testável no host**. O módulo
//! [`wasm`] é uma casca fina: traduz `String`/`&[u8]`/`u32` para essas
//! funções e devolve `bool` ou uma `String` JSON. Essa separação é o motivo
//! pelo qual o crate declara `crate-type = ["cdylib", "rlib"]` — o `cdylib` é
//! o artefato do navegador, e o `rlib` permite que os testes rodem nativos.
//!
//! # Tratamento de erro
//!
//! Nenhuma função exposta ao JavaScript lança. Entrada malformada devolve
//! `false`, ou um relatório JSON com `ok: false` e a causa. Os caminhos de
//! biblioteca não usam `panic!`, `unwrap()` nem `expect()` — as falhas
//! previsíveis são valores de [`VerifyError`].
//!
//! # Sobre `std`
//!
//! O crate usa `std`. Isto é necessário, não incidental: `wasm-bindgen` exige
//! `std`, e o alvo `wasm32-unknown-unknown` o fornece. O alvo **não**
//! suportado é `wasm32-wasi` — ver o README para o porquê e para a rota
//! opcional do `sigstore`.
//!
//! # Fronteira arquitetural (`arkhe` vs `arkhe-chain`)
//!
//! Este crate (`rafael-arkhe/arkhe`, `safe-core-monorepo/crates/arkhe-verify-wasm`)
//! provê exclusivamente a superfície **browser-side** (SHA-256, Ed25519, inclusão
//! Merkle RFC 6962 e quórum de testemunhas) sem acoplamento ao protocolo on-chain.
//! O crate homônimo em `rafael-arkhe/arkhe-chain` (`verification/crates/arkhe-verify-wasm`)
//! encapsula `arkhe-verify-core` para verificação completa de envelopes AFiR/RBB/AKG-MMR-v2.
//! Ambos permanecem intencionalmente separados e sincronizados sobre o mesmo pin
//! canônico de `arkhe-verify-primitives`.
//!
//! # `unsafe`
//!
//! `#![deny(unsafe_code)]` está ativo. Nenhum `unsafe` é escrito à mão neste
//! crate.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "agi-invariants")]
pub mod agi_invariants;
pub mod attestation;
#[cfg(feature = "c2pa")]
pub mod c2pa;
pub mod cbor;
pub mod encoding;
pub mod error;
pub mod hash;
pub mod merkle;
pub mod mmr;
pub mod ovb;
#[cfg(feature = "policy")]
pub mod policy;
pub mod pqc;
pub mod quorum;
pub mod set;
pub mod signature;
pub mod wasm;

#[cfg(feature = "agi-invariants")]
pub use agi_invariants::{
    fixed_point_scale, kill_switch_allows_actuation, kill_switch_decide_reserve,
    validate_contracting_step, validate_perturbed_state, validate_rsi_step_delta, validate_state,
    validate_transition, verdict_label,
};
pub use arkhe_mmr::{ConsistencyProof as MmrConsistencyProof, InclusionProof as MmrInclusionProof};
pub use arkhe_verify_primitives::{MmrProfile, MmrProfilePolicy};
pub use attestation::{
    attestation_subject, attestation_subject_for_suite, verify_parsed_attestation_inner,
    Attestation, AttestationConsistencyProof, AttestationReport, ATTESTATION_DOMAIN,
    ATTESTATION_DOMAIN_V2_PQC,
};
#[cfg(feature = "c2pa")]
pub use c2pa::{
    build_c2pa_signing_payload, canonicalize_c2pa_claim, verify_c2pa_claim_signature_inner,
    C2paEnvelope, C2paSigner, C2paTrustRootEntry, C2paTrustRoots, C2paVerificationReport,
    C2PA_DOMAIN, C2PA_PROFILE,
};
pub use encoding::{TrustRoot, WitnessJson};
pub use error::VerifyError;
pub use hash::{
    blake3_bytes, blake3_domain, blake3_hex, ct_eq_digest, sha256_bytes, sha256_hex,
    verify_blake3_digest, verify_blake3_inner, verify_sha256_digest, verify_sha256_inner,
    Sha256Hasher, BLAKE3_LEN, SHA256_LEN,
};
pub use merkle::{merkle_root_from_leaves, verify_consistency_inner, verify_inclusion_inner};
pub use mmr::{
    arkhe_mmr_at_1_size, bag_arkhe_mmr_at_1_peaks, compute_arkhe_mmr_at_1_peaks,
    compute_arkhe_mmr_at_1_root, compute_mmr_peaks, compute_mmr_root,
    verify_arkhe_mmr_at_1_checkpoint_inner, verify_arkhe_mmr_at_1_checkpoint_with_policy,
    verify_arkhe_mmr_at_1_peaks_inner, verify_mmr_consistency, verify_mmr_consistency_v2_inner,
    verify_mmr_consistency_v2_with_policy, verify_mmr_inclusion_v2_inner,
    verify_mmr_inclusion_v2_with_policy, verify_ovb_mmr_consistency_with_policy,
    ArkheMmrAt1Checkpoint, ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX, ARKHE_MMR_AT_1_PROFILE_ID,
    ARKHE_MMR_AT_1_PROFILE_VERSION,
};
pub use ovb::{
    build_custom_ovb_bundle, build_demo_ovb_bundle, build_ovb_bundle_with_context_signer,
    build_ovb_bundle_with_signer, pack_ovb_bundle_inner, tamper_ovb_receipt_byte_inner,
    verify_ovb_bundle_inner, verify_ovb_bundle_with_locale_inner,
    verify_ovb_bundle_with_policy_inner, verify_ovb_bundle_with_trust_root_inner, OvbArtifactInput,
    OvbArtifactSpec, OvbBundleSpec, OvbCheckReport, OvbCustomBundleSpec, OvbMetadata,
    OvbPhaseReport, OvbPolicySpec, OvbReceiptSpec, OvbReceiptSummary, OvbVerdictKind,
    OvbVerificationReport, OvbWarning, OVB_LEGACY_CONTEXT_USED,
};
#[cfg(feature = "policy")]
pub use policy::{evaluate_policy_bytes, PolicyRequest, TrustedPolicyContext};
#[cfg(not(target_arch = "wasm32"))]
pub use pqc::generate_mldsa65_keypair;
pub use pqc::{
    verify_mldsa65_inner, verify_mldsa65_inner_with_context, ContextPolicy, ML_DSA_65_SIG_LEN,
    ML_DSA_65_SK_LEN,
};
pub use quorum::{
    check_witness_quorum_count, count_valid_witnesses, count_valid_witnesses_for_suite,
    verify_witness_quorum_for_suite_inner, verify_witness_quorum_inner, QUORUM_MIN,
};
pub use set::{
    canonical_rekor_set_payload, verify_bound_rekor_set_inner, verify_rekor_set_inner,
    RekorSetInput,
};
pub use signature::{
    verify_ml_dsa_65_inner, verify_ml_dsa_65_inner_with_context, verify_ml_dsa_65_with_context,
    verify_ml_dsa_65_with_key, verify_signature_for_suite_inner, verify_signature_inner,
    verify_with_key, CryptoSuite, ML_DSA_65_SIGNATURE_LEN,
};
