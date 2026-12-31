//! `arkhe-agi-daemon` — Daemon orquestrador canônico da AGI em `safe-core-monorepo`.
//!
//! Expõe um plano de controle gRPC sobre TCP autenticado e Unix domain socket,
//! conectando as cinco camadas canônicas em modo estritamente fail-closed:
//! 1. **Cognição e atestação empírica**: `arkhe-agi` (`AgiCoordinator`) +
//!    `AttestedDryRunVerifier` (assinatura Ed25519 ou dry-run isolado em `arkhe-agent-vm`)
//!    + `arkhe-rsi` (`Registry`)
//! 2. **Contenção determinística**: `arkhe-kernel` (`TemporalHashChain`, `watchdog`)
//!    + `arkhe-governance` (`ConstitutionStore`, `CapabilityToken`, validação de schema)
//! 3. **Verificação formal**: `arkhe-agi-lean-bridge` (`AgiKernelValidator`, `AgiVerdictCode::Ok`)
//!    com limites constitucionais de RSI fixados no daemon
//! 4. **Proveniência TEE**: `arkhe-evidence-client` (`MtlsEvidentialClient`, `FailClosedClient`)
//!    comunicando com `arkhe-evidence-service` em processo separado
//! 5. **Execução**: `arkhe-agent-vm` (`AAVMManager`) ou adaptador de saída para `arkhe-chain`
//!    com verificação criptográfica de correspondência de digests.
//!
//! # Isolamento de enclave e segurança de memória
//!
//! - `#![deny(unsafe_code)]` em toda a orquestração (FFI isolada em `arkhe-agi-lean-bridge`).
//! - Nunca importa `arkhe-evidence-service` nem habilita `local-dev-simulator`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

/// Contratos gRPC gerados a partir de `proto/agi_daemon.proto`.
#[allow(missing_docs, clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("arkhe.agi.daemon.v1");
}

pub mod attestation;
pub mod cognition;
mod cognition_verifiers;
pub mod containment;
pub mod error;
pub mod execution;
pub mod formal;
pub mod grpc;
pub mod pipeline;
pub mod provenance;

pub use attestation::{
    compute_canonical_payload_digest, compute_intent_hash, compute_tool_arguments_hash,
    AttestationSource, AttestationVerifier, AttestationVerifierConfig,
    CanonicalMetricAttestationPayload, CanonicalPayloadDigest, MeasuredRsiDelta,
    PinnedEvaluatorKey, SignedMetricAttestation, VerifiedAttestation,
};
pub use cognition::{
    default_rsi_registry_path, load_model_registry_from_manifest, AttestedDryRunVerifier,
    CognitiveProposal, CognitiveStage, DaemonInferenceEngine, InferenceEngineConfig,
    MeasuredMetrics, PromptSafetyVerifier, ProposedToolCall, RsiProposalInput,
    DEFAULT_SAFETY_BATCH_CONCURRENCY, DEFAULT_SAFETY_CACHE_MAX_ENTRIES, DEFAULT_SAFETY_CACHE_TTL,
};
pub use containment::{
    canonical_intent_hash_hex, canonical_tool_arguments_hash_hex, parse_json_no_duplicate_keys,
    CapabilityToken, ContainmentDecision, DeterministicContainment, ToolArgumentDigest,
    MAX_TOOL_ARGUMENTS_BYTES,
};
pub use error::DaemonError;
pub use execution::{
    ArkheChainAdapter, ExecutionStage, ExecutionTarget, ExternalChainDispatch,
    HttpArkheChainAdapter, ToolExecutionOutcome, UnconfiguredArkheChainAdapter,
    DEFAULT_CHAIN_DISPATCH_TIMEOUT, DEFAULT_MAX_CHAIN_RESPONSE_BYTES,
};
pub use formal::{
    ExtendedAlignmentMetrics, ExtendedFormalEvidence, FormalGate, FormalTransitionValidator,
    FormalVerificationReceipt, LeanBridgeValidator, RsiPolicyBounds,
};
pub use grpc::{
    current_effective_uid, default_unix_socket_path, spawn_tcp_server, spawn_unix_server,
    AgiControlPlaneService, AuthPolicy, ServerHandle,
};
pub use pipeline::{
    IntentOutcome, IntentRequest, OrchestrationPipeline, PipelineHealth, SharedPipeline,
};
pub use provenance::{
    allowed_interface_for_target, compute_open_weight_bundle_hash, compute_tee_quote_digest,
    AttestedToolEvidence, CanonicalIntentEvidence, EvidenceStage, ZERO_TRUST_POLICY_V1,
};
