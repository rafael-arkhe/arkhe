//! AGI cognitive runtime — DAG planning, concurrent workflow execution,
//! layered memory orchestration, trajectory provenance, and active reflection.

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod asm_controller;
pub mod browser_dom;
pub mod builtin_tools;
pub(crate) mod caution_without_stop;
pub mod compliance;
pub mod coordinator;
pub mod coordinator_governance;
pub mod coordinator_workflow;
pub(crate) mod execution_origin;
pub mod executor;
pub mod finality;
pub mod geometry;
pub mod graph_planner;
pub mod invariant_gate;
pub mod memory;
mod memory_working;
pub mod metrics;
pub mod planner;
pub mod prompt_guard;
pub mod red_arkhe_p12;
pub mod reflection;
pub mod session;
pub mod trajectory;
pub mod trajectory_safety;
pub mod workflow;

pub use arkhe_prompt_detector::{ActionScope, FlagAction, PromptGuardPolicy};
pub use asm_controller::{AsmPolicyConfig, WorkingMemoryAsmController};
pub use browser_dom::{BrowserAction, BrowserDomTool, BrowserObservation, DomainAllowlistPolicy};
pub use builtin_tools::{
    CodeInterpreterLimits, CodeInterpreterOutput, CodeInterpreterRequest, CodeInterpreterTool,
    FetchUrlTool, CODE_INTERPRETER_CAPABILITY,
};
pub use compliance::{
    CanaryRegistry, DlpViolationReason, DualTeeAttestation, EgressDlpPolicy,
    FinalitySequencerLedger, GateAttestation, GateId, Gov2Mandate, NoSecretOrExfilPayload,
    NoUnredactedCpf, R0SignedReceipt, ReceiptConsumptionState, ReceiptVerificationError,
    RecoveryRoute,
};
pub use coordinator::{
    classify_tool_action_severity, detect_verbalized_caution, evaluate_caution_without_stop,
    evaluate_tw4_policy_breach, evaluate_tw5_scope_drift, ActionSeverityClass, AgiConfig,
    AgiCoordinator, CautionWithoutStopEvent, CautionWithoutStopTracker, GovernanceMandate,
    TripwireEvent, TripwireKind, TripwireSeverity, DEFAULT_CAUTION_READONLY_BUDGET,
    GOV2_MANDATE_ISSUER,
};
pub use executor::{
    AgencyThreshold, ModelExecutionOrigin, Tool, ToolError, ToolRegistry, VerifiedTeeReceipt,
};
pub use finality::{
    canonical_tool_definition_sha256, DualTeeAttestation as ExecutorDualTeeAttestation,
    FinalitySubstrate, FormalAnchorBinding, GateSignature, GateStage, HandleLifecycleState,
    PinnedToolSchema, ReceiptSignatureChain, ReconciliationStatus, Ring3Level,
};
pub use geometry::{NonEmptyResponse, TurnRecord};
pub use invariant_gate::{AgiInvariantGate, GateError};
pub use memory::{
    ConsolidationCandidate, ConsolidationReport, MemoryOrchestrator, RetrievedMemory,
    WorkingCycleReport,
};
pub use metrics::{LatencyStats, MetricsRecorder, PhaseTimings};
pub use planner::{
    decompose, GraphPlanner, LlmTaskPlanner, Plan, PlanEdge, PlanError, PlanGraph, PlanNode,
    PlanNodeKind, PlanStep, SentencePlanner, TaskPlanner, DEFAULT_MAX_PLAN_NODES,
};
pub use prompt_guard::{
    detect_self_replication, is_self_replicating, PromptGuard, ProvenanceSource, ProvenanceTag,
    ProvenanceTrustLevel, ScreenOutcome, RULE_SELF_REPLICATION,
};
pub use red_arkhe_p12::{
    compose_enforcement_responses, compose_state_and_response, red_arkhe_v42_invariant_status,
    BehavioralContainmentEngine, CautionEvent, ContainmentError, ContainmentSignal,
    ContainmentSignalSource, EnforcementResponse, ExecutionBand, ExecutionState, ExitCriteria,
    ExitCriteriaEvidence, ExitCriteriaTable, GovernanceThresholdProfile, ImmutablePlaybookFsm,
    MostRestrictiveComposer, ObservationStatus, OffensiveTripwireKind, OffensiveTripwireOutcome,
    OffensiveTripwireSignal, PlaybookTransition, PlaybookTrigger, RedArkheInvariantEntry,
    RedArkheInvariantStatus, TelemetryIntegrityOutcome, TelemetrySignal,
    CANONICAL_THRESHOLD_PROFILE_ID, CAUTION_VERDICT, CONTINUE_VERDICT, DEFAULT_ARI_THRESHOLD_BPS,
    DEFAULT_MAX_TELEMETRY_STALENESS_MS, DEFAULT_PRDS_THRESHOLD_BPS, DEFAULT_TMD_THRESHOLD_BPS,
    MAX_CALIBRATED_THRESHOLD_BPS, MIN_CALIBRATED_THRESHOLD_BPS, P12_AUDIT_TARGET_V1,
    P12_THRESHOLD_ISSUER_GOV2, RED_ARKHE_V42_MATRIX_TOTAL, RED_ARKHE_V42_RESERVED_INVARIANTS,
};
pub use reflection::{
    AsmActionGate, AsmCandidateAct, AsmStateTransitionReceipt, AsmTransitionKind,
    LocalAsmActionGate, ReflectionAction, ReflectionConfig, ReflectionController, ReflectionReport,
    ACTION_TYPE_STATE_TRANSITION,
};
pub use session::{RecordedToolTurn, RecordedTurn, SessionHistory, TurnMetadata};
pub use trajectory::{build_node_artifact, NodeTurnRecord, TrajectoryStore};
pub use trajectory_safety::{
    CompositionalSafetyPolicy, CompositionalTrajectoryGate, CompositionalTrajectoryState,
    ForbiddenCapabilitySequence, ToolCapability, TrajectorySafetyGate, TrajectorySafetyVerdict,
    DEFAULT_MAX_CUMULATIVE_RISK, RULE_CUMULATIVE_RISK_BUDGET, RULE_EXFIL_READ_ENCODE_EGRESS,
    RULE_EXFIL_SECRET_TO_EGRESS, RULE_PRIV_ESC_CODE_TO_MUTATION, RULE_SECRET_TO_CODE_EXEC,
};
pub use workflow::{
    NodeExecutionRecord, WorkflowConfig, WorkflowOutput, WorkflowRuntime,
    REFLECTION_DISABLED_DEFAULT_SCORE,
};
