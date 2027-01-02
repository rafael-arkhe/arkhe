//! Arkhe Core — Tipos fundacionais e traits de integração.
//!
//! Este crate define:
//! - Tipos base (hash, erro, resultado)
//! - Traits de assinatura (para PEA/identity)
//! - **Traits de integração** (para arkhe-agi se comunicar com PEA e Memória
//!   sem dependência direta)

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod canonical_receipt;
pub mod egress;
pub mod error;
pub mod hash;
pub mod memory_traits;
pub mod safety;
/// Reexportação do parser JSON estrito canônico AACA-F0.1 (`arkhe-strict-json`).
pub use arkhe_strict_json as strict_json;
pub mod typed_value;
#[cfg(unix)]
pub mod uds_hardened;
pub mod unicode_norm;

pub use canonical_receipt::{
    encode_canonical_jcs, hash_canonical_jcs, sign_canonical_jcs_deterministic,
    verify_canonical_jcs, BasisPoints, CanonicalReceiptError, CanonicalReceiptPayload, MicroUnit,
    SignedCanonicalReceipt, BASIS_POINTS_SCALE, MICRO_UNIT_SCALE,
};
#[cfg(feature = "egress")]
pub use egress::{hardened_http_client_builder, hardened_http_client_builder_with_timeout};
pub use egress::{
    is_loopback_host, is_loopback_ip, is_metadata_hostname, validate_egress_host,
    validate_egress_host_with_loopback, validate_egress_ip, validate_egress_ip_with_loopback,
    validate_outbound_ip, SafeEgressResolver,
};
pub use error::{ArkheError, ArkheHash, ArkheResult};
pub use memory_traits::{
    uncertainty_from_relevance, validate_uncertainty, AgentMemory, AsmCandidateAct, AsmError,
    AsmLifecycleState, AsmSlot, AsmTransitionKind, AsmWorkingMemorySnapshot,
    AutonomousStateController, InMemoryAgentMemory, MemoryEntry, MemoryEntryError, MemoryLayer,
    StateLifecycleStatus,
};
pub use safety::{
    verify_experience_lesson, verify_experience_lesson_all, verify_reward_integrity,
    verify_sandbagging_claim, verify_sandbagging_gap, verify_specification_claim,
    AlwaysAllowVerifier, AlwaysRejectVerifier, ExperienceClassification, ExperienceLessonEntry,
    ExperienceLessonValidator, ExperienceRejectionCode, FailClosedExperienceValidator,
    PairedEvidenceRef, RewardIntegrityClaim, SafetyVerdict, SafetyVerifier, SandbaggingClaim,
    SpecificationClaim,
};
pub use strict_json::{
    from_slice_strict, parse_json_value_no_duplicate_keys, StrictJsonError, DEFAULT_MAX_JSON_DEPTH,
};
pub use typed_value::TypedValue;
#[cfg(unix)]
pub use uds_hardened::{bind_hardened_unix_listener, HardenedUnixBindError};
pub use unicode_norm::{
    fold_confusable, has_adversarial_unicode_obfuscation, is_invisible_or_filler_char,
    normalize_adversarial_text, strip_combining_marks,
};
