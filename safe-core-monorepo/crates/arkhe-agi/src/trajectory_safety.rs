//! Contrato de segurança composicional de trajetória (`TrajectorySafetyGate`).
//!
//! Define a interface canônica utilizada pelo loop ReAct do
//! [`crate::coordinator::AgiCoordinator`] e pelo [`arkhe_session_evaluator::SessionEvaluator`]
//! para inspecionar risco cumulativo e sequências proibidas de capacidades entre
//! turnos antes do despacho de ferramentas.

pub use arkhe_session_evaluator::{TrajectorySafetyGate, TrajectorySafetyVerdict};
