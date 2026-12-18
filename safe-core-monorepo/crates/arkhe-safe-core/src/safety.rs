//! Traits de verificação de segurança.
//!
//! arkhe-agi usa estas traits em vez de depender de arkhe-pea diretamente.

use async_trait::async_trait;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Resultado de uma verificação de segurança.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    /// Ação permitida.
    Allowed,
    /// Ação rejeitada com motivo.
    Rejected(String),
}

struct JoinAllVerdicts<'a> {
    futures: Vec<Option<Pin<Box<dyn Future<Output = SafetyVerdict> + Send + 'a>>>>,
    results: Vec<Option<SafetyVerdict>>,
}

impl<'a> Future for JoinAllVerdicts<'a> {
    type Output = Vec<SafetyVerdict>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let mut all_done = true;
        for (slot, out) in this.futures.iter_mut().zip(this.results.iter_mut()) {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(verdict) => {
                        *out = Some(verdict);
                        *slot = None;
                    }
                    Poll::Pending => {
                        all_done = false;
                    }
                }
            }
        }
        if all_done {
            let verdicts = this
                .results
                .iter_mut()
                .map(|v| {
                    v.take().unwrap_or_else(|| {
                        SafetyVerdict::Rejected(
                            "verificação concorrente em lote não produziu veredito".to_string(),
                        )
                    })
                })
                .collect();
            Poll::Ready(verdicts)
        } else {
            Poll::Pending
        }
    }
}

/// Trait para verificação de segurança de intenções.
///
/// Implementado por `SafetyEnforcer` do arkhe-pea,
/// mas arkhe-agi só conhece esta interface.
#[async_trait]
pub trait SafetyVerifier: Send + Sync {
    /// Verifica se uma ação é segura.
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict;

    /// Verifica um lote de pares `(action, context)` concorrentemente preservando a ordem de entrada.
    ///
    /// A implementação padrão executa [`SafetyVerifier::verify`] concorrentemente para todos os
    /// itens do lote, mantendo compatibilidade com todas as implementações existentes.
    async fn verify_batch(&self, items: &[(&str, &str)]) -> Vec<SafetyVerdict> {
        if items.is_empty() {
            return Vec::new();
        }
        let futures = items
            .iter()
            .map(|&(action, context)| Some(self.verify(action, context)))
            .collect();
        let results = vec![None; items.len()];
        JoinAllVerdicts { futures, results }.await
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
