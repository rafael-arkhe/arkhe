//! Domínio de governança, tripwires determinísticos (`TW1–TW5`), contenção RING 3,
//! substrato de finalidade `FS` e atestação ORCID do [`crate::coordinator::AgiCoordinator`].
//!
//! Este módulo congela o contrato público de governança reexportado por
//! [`crate::coordinator`] e pela raiz do crate [`crate`].

pub use crate::coordinator::{
    evaluate_tw4_policy_breach, evaluate_tw5_scope_drift, GovernanceMandate, TripwireEvent,
    TripwireKind, TripwireSeverity, GOV2_MANDATE_ISSUER,
};
