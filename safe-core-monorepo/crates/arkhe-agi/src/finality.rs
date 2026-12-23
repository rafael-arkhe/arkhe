//! Domínio de finalidade, assinatura de recibos `R0` e esquemas fixados de ferramentas.
//!
//! Este módulo consolida os contratos de finalidade (`H5 <-> FS`), verificação de
//! cadeia `G1–G6` com assinatura independente de `G3 SafetyPlane`, atestação
//! dual-TEE `MTACE -> {H4, FS}`, ancoragem formal `V0 -> H5` (`GOV4`) e pinagem
//! criptográfica SHA-256 canônica de [`arkhe_inference::ToolDefinition`].

pub use crate::executor::{
    canonical_tool_definition_sha256, DualTeeAttestation, FinalitySubstrate, FormalAnchorBinding,
    GateSignature, GateStage, HandleLifecycleState, PinnedToolSchema, ReceiptSignatureChain,
    ReconciliationStatus, Ring3Level,
};
