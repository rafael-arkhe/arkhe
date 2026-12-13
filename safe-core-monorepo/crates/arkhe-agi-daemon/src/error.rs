//! Erros estruturados do `arkhe-agi-daemon` com mapeamento determinístico para `tonic::Status`.

use arkhe_agi_lean_bridge::AgiVerdictCode;
use thiserror::Error;
use tonic::Status;

/// Erro canônico do pipeline de orquestração em 5 camadas do `arkhe-agi-daemon`.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Requisição inválida ou parâmetros fora do domínio aceito.
    #[error("requisição inválida: {0}")]
    InvalidRequest(String),

    /// Atestação empírica ausente, expirada, reutilizada (replay), adulterada ou com assinatura inválida.
    #[error("atestação empírica inválida: {0}")]
    InvalidAttestation(String),

    /// Falha na camada cognitiva (`arkhe-agi` / `arkhe-rsi`).
    #[error("falha na camada cognitiva: {0}")]
    Cognition(String),

    /// Rejeição de segurança na camada cognitiva (ex.: prompt injection detectado).
    #[error("rejeitado pela verificação de segurança cognitiva: {0}")]
    SafetyRejected(String),

    /// Bloqueio determinístico na camada de contenção (`arkhe-kernel` / `arkhe-governance`).
    #[error("bloqueado pela contenção determinística: {0}")]
    ContainmentDenied(String),

    /// Rejeição formal pelo núcleo Lean 4 (`arkhe-agi-lean-bridge`).
    #[error("verificação formal Lean 4 rejeitou a transição ({verdict}): {detail}")]
    FormalVerificationRejected {
        /// Código determinístico retornado pelo kernel Lean 4.
        verdict: AgiVerdictCode,
        /// Contexto adicional da rejeição.
        detail: String,
    },

    /// Falha de infraestrutura ou carregamento na ponte Lean 4.
    #[error("falha na ponte formal Lean 4: {0}")]
    FormalBridgeUnavailable(String),

    /// Falha fechada (fail-closed) ao persistir recibo assinado no enclave TEE.
    #[error("serviço evidencial TEE indisponível (fail-closed): {0}")]
    EvidenceFailedClosed(String),

    /// Falha ao executar ferramenta em `arkhe-agent-vm` ou encaminhar para `arkhe-chain`.
    #[error("falha na camada de execução: {0}")]
    Execution(String),

    /// Falha de autenticação ou configuração do servidor gRPC.
    #[error("acesso negado no plano de controle: {0}")]
    Unauthorized(String),
}

impl From<DaemonError> for Status {
    fn from(err: DaemonError) -> Self {
        match err {
            DaemonError::InvalidRequest(msg) => Status::invalid_argument(msg),
            DaemonError::InvalidAttestation(msg) => Status::permission_denied(msg),
            DaemonError::Cognition(msg) => Status::internal(msg),
            DaemonError::SafetyRejected(msg) => Status::permission_denied(msg),
            DaemonError::ContainmentDenied(msg) => Status::permission_denied(msg),
            DaemonError::FormalVerificationRejected { verdict, detail } => {
                Status::failed_precondition(format!("veredito Lean 4 {verdict}: {detail}"))
            }
            DaemonError::FormalBridgeUnavailable(msg) => Status::unavailable(msg),
            DaemonError::EvidenceFailedClosed(msg) => Status::unavailable(msg),
            DaemonError::Execution(msg) => Status::internal(msg),
            DaemonError::Unauthorized(msg) => Status::unauthenticated(msg),
        }
    }
}
