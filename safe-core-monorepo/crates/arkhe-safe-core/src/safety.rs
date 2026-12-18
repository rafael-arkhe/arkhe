//! Traits de verificação de segurança.
//!
//! arkhe-agi usa estas traits em vez de depender de arkhe-pea diretamente.

use async_trait::async_trait;

/// Resultado de uma verificação de segurança.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    /// Ação permitida.
    Allowed,
    /// Ação rejeitada com motivo.
    Rejected(String),
}

/// Trait para verificação de segurança de intenções.
///
/// Implementado por `SafetyEnforcer` do arkhe-pea,
/// mas arkhe-agi só conhece esta interface.
#[async_trait]
pub trait SafetyVerifier: Send + Sync {
    /// Verifica se uma ação é segura.
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict;

    /// Verifica um lote de pares `(action, context)` preservando a ordem de entrada.
    ///
    /// A implementação padrão delega sequencialmente para [`SafetyVerifier::verify`],
    /// mantendo compatibilidade com todas as implementações existentes.
    async fn verify_batch(&self, items: &[(&str, &str)]) -> Vec<SafetyVerdict> {
        let mut verdicts = Vec::with_capacity(items.len());
        for &(action, context) in items {
            verdicts.push(self.verify(action, context).await);
        }
        verdicts
    }
}

/// Verificador que sempre aprova — útil para testes e modo dev.
pub struct AlwaysAllowVerifier;

#[async_trait]
impl SafetyVerifier for AlwaysAllowVerifier {
    async fn verify(&self, _action: &str, _context: &str) -> SafetyVerdict {
        SafetyVerdict::Allowed
    }
}

/// Verificador que sempre rejeita — útil para testes.
pub struct AlwaysRejectVerifier {
    /// Motivo devolvido em **todas** as [`SafetyVerdict::Rejected`] que este
    /// verificador produz. É fixo — definido na construção e clonado a cada
    /// `verify` — porque o objetivo é uma recusa incondicional para testes, não
    /// uma política. O campo é público e inicializa-se por literal de struct
    /// (`AlwaysRejectVerifier { reason: "blocked".into() }`), pelo que não há
    /// construtor.
    pub reason: String,
}

#[async_trait]
impl SafetyVerifier for AlwaysRejectVerifier {
    async fn verify(&self, _action: &str, _context: &str) -> SafetyVerdict {
        SafetyVerdict::Rejected(self.reason.clone())
    }
}
