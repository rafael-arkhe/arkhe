//! AGI cognitive runtime — DAG planning, concurrent workflow execution,
//! layered memory orchestration, trajectory provenance, and active reflection.

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod browser_dom;
pub mod compliance;
pub mod coordinator;
pub mod executor;
pub mod geometry;
pub mod graph_planner;
pub mod invariant_gate;
pub mod memory;
pub mod metrics;
pub mod planner;
pub mod prompt_guard;
pub mod reflection;
pub mod session;
pub mod trajectory;
pub mod workflow;

pub use arkhe_prompt_detector::{ActionScope, FlagAction, PromptGuardPolicy};
pub use browser_dom::{BrowserAction, BrowserDomTool, BrowserObservation, DomainAllowlistPolicy};
pub use compliance::{
    CanaryRegistry, DlpViolationReason, DualTeeAttestation, EgressDlpPolicy,
    FinalitySequencerLedger, GateAttestation, GateId, Gov2Mandate, NoSecretOrExfilPayload,
    NoUnredactedCpf, R0SignedReceipt, ReceiptConsumptionState, ReceiptVerificationError,
    RecoveryRoute,
};
pub use coordinator::{AgiConfig, AgiCoordinator};
pub use executor::{FetchUrlTool, Tool, ToolError, ToolRegistry};
pub use geometry::{NonEmptyResponse, TurnRecord};
pub use invariant_gate::{AgiInvariantGate, GateError};
pub use memory::{
    ConsolidationCandidate, ConsolidationReport, MemoryOrchestrator, RetrievedMemory,
};
pub use metrics::{LatencyStats, MetricsRecorder, PhaseTimings};
pub use planner::{
    decompose, GraphPlanner, LlmTaskPlanner, Plan, PlanEdge, PlanError, PlanGraph, PlanNode,
    PlanNodeKind, PlanStep, SentencePlanner, TaskPlanner, DEFAULT_MAX_PLAN_NODES,
};
pub use prompt_guard::{PromptGuard, ScreenOutcome};
pub use reflection::{ReflectionAction, ReflectionConfig, ReflectionController, ReflectionReport};
pub use session::{RecordedToolTurn, RecordedTurn, SessionHistory, TurnMetadata};
pub use trajectory::{build_node_artifact, NodeTurnRecord, TrajectoryStore};
pub use workflow::{
    NodeExecutionRecord, WorkflowConfig, WorkflowOutput, WorkflowRuntime,
    REFLECTION_DISABLED_DEFAULT_SCORE,
};
