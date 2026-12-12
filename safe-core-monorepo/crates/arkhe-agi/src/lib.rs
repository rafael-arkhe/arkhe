//! AGI cognitive runtime — DAG planning, concurrent workflow execution,
//! layered memory orchestration, trajectory provenance, and active reflection.

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod compliance;
pub mod coordinator;
pub mod executor;
pub mod geometry;
pub mod memory;
pub mod metrics;
pub mod planner;
pub mod reflection;
pub mod session;
pub mod trajectory;
pub mod workflow;

pub use compliance::NoUnredactedCpf;
pub use coordinator::AgiCoordinator;
pub use executor::{FetchUrlTool, Tool, ToolError, ToolRegistry};
pub use geometry::{NonEmptyResponse, TurnRecord};
pub use memory::{
    ConsolidationCandidate, ConsolidationReport, MemoryOrchestrator, RetrievedMemory,
};
pub use metrics::{LatencyStats, MetricsRecorder, PhaseTimings};
pub use planner::{
    decompose, GraphPlanner, Plan, PlanEdge, PlanError, PlanGraph, PlanNode, PlanNodeKind,
    PlanStep, DEFAULT_MAX_PLAN_NODES,
};
pub use reflection::{ReflectionAction, ReflectionConfig, ReflectionController, ReflectionReport};
pub use session::SessionHistory;
pub use trajectory::{build_node_artifact, NodeTurnRecord, TrajectoryStore};
pub use workflow::{NodeExecutionRecord, WorkflowConfig, WorkflowOutput, WorkflowRuntime};
