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
pub mod error;
pub mod hash;
pub mod memory_traits;
pub mod safety;
pub mod typed_value;
pub mod unicode_norm;

pub use canonical_receipt::{
    encode_canonical_jcs, hash_canonical_jcs, sign_canonical_jcs_deterministic,
    verify_canonical_jcs, BasisPoints, CanonicalReceiptError, CanonicalReceiptPayload, MicroUnit,
    SignedCanonicalReceipt, BASIS_POINTS_SCALE, MICRO_UNIT_SCALE,
};
pub use error::{ArkheError, ArkheHash, ArkheResult};
pub use memory_traits::{
    uncertainty_from_relevance, validate_uncertainty, AgentMemory, AsmActionGate, AsmCandidateAct,
    AsmError, AsmGateCandidateAct, AsmGateError, AsmGateReceipt, AsmGateVerdict, AsmLifecycleState,
    AsmSlot, AsmTransitionKind, AsmTransitionOp, AsmWorkingMemorySnapshot,
    AutonomousStateController, FailClosedDenyAsmGate, InMemoryAgentMemory, LocalAsmActionGate,
    MemoryEntry, MemoryEntryError, MemoryLayer, StateLifecycleStatus, ASM_ACTION_SCOPE,
};
pub use safety::{
    verify_experience_lesson, verify_experience_lesson_all, verify_reward_integrity,
    verify_sandbagging_claim, verify_sandbagging_gap, verify_specification_claim,
    AlwaysAllowVerifier, AlwaysRejectVerifier, ExperienceClassification, ExperienceLessonEntry,
    ExperienceLessonValidator, ExperienceRejectionCode, FailClosedExperienceValidator,
    PairedEvidenceRef, RewardIntegrityClaim, SafetyVerdict, SafetyVerifier, SandbaggingClaim,
    SpecificationClaim,
};
pub use typed_value::TypedValue;
pub use unicode_norm::{fold_confusable, is_invisible_or_filler_char, normalize_adversarial_text};
