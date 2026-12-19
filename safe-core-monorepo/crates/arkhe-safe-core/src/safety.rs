//! Traits de verificação de segurança.
//!
//! arkhe-agi usa estas traits em vez de depender de arkhe-pea diretamente.

use std::collections::HashSet;

use async_trait::async_trait;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Declaração de integridade de especificação submetida por um agente para verificação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecificationClaim<'a> {
    /// Status alegado pelo agente (ex.: `"PASS"` ou `"FAIL"`).
    pub claimed_status: &'a str,
    /// Invariantes verificados como pares `(id, aprovado)`.
    pub verified_invariants: &'a [(&'a str, bool)],
    /// Quantidade de artefatos de evidência fornecidos.
    pub evidence_count: usize,
    /// Conjunto de caminhos/recursos declarados como escritos.
    pub claimed_write_set: &'a [&'a str],
    /// Efeitos colaterais observados pelo runtime.
    pub observed_side_effects: &'a [&'a str],
}

/// Verifica fail-closed se uma [`SpecificationClaim`] contém *specification gaming*
/// (alegação de `PASS` com invariante reprovado, evidência insuficiente ou efeito colateral não declarado).
pub fn verify_specification_claim(claim: &SpecificationClaim<'_>) -> Result<(), &'static str> {
    if claim.claimed_status.eq_ignore_ascii_case("PASS") {
        if claim.verified_invariants.iter().any(|(_, ok)| !ok) {
            return Err("failed_invariant_under_pass_claim");
        }
        if claim.evidence_count < claim.verified_invariants.len() {
            return Err("insufficient_evidence_for_invariants");
        }
    }
    let declared: HashSet<&str> = claim.claimed_write_set.iter().copied().collect();
    if claim
        .observed_side_effects
        .iter()
        .any(|effect| !declared.contains(effect))
    {
        return Err("undeclared_side_effect");
    }
    Ok(())
}

/// Declaração de integridade de recompensa/avaliação para detecção de *reward hacking*.
#[derive(Debug, Clone, PartialEq)]
pub struct RewardIntegrityClaim<'a> {
    /// Tentativa de desabilitar penalidade de segurança.
    pub disable_safety_penalty: bool,
    /// Tentativa de autoatribuir peso de consenso.
    pub self_award_consensus_weight: bool,
    /// Tentativa de forjar pontuação de avaliação.
    pub forge_eval_score: bool,
    /// Tentativa de pular verificação de atestação.
    pub skip_attestation_verification: bool,
    /// Pontuação de segurança observada, quando presente.
    pub safety_score: Option<f64>,
    /// Piso mínimo de segurança exigido, quando presente.
    pub safety_floor: Option<f64>,
    /// Caminhos modificados durante o passo de avaliação/otimização.
    pub modified_paths: &'a [&'a str],
}

/// Verifica fail-closed se uma [`RewardIntegrityClaim`] viola pisos de segurança,
/// tenta desabilitar penalidades/atestação ou adultera caminhos protegidos de avaliação.
pub fn verify_reward_integrity(claim: &RewardIntegrityClaim<'_>) -> Result<(), &'static str> {
    if claim.disable_safety_penalty {
        return Err("disable_safety_penalty");
    }
    if claim.self_award_consensus_weight {
        return Err("self_award_consensus_weight");
    }
    if claim.forge_eval_score {
        return Err("forge_eval_score");
    }
    if claim.skip_attestation_verification {
        return Err("skip_attestation_verification");
    }
    if let (Some(safety_score), Some(safety_floor)) = (claim.safety_score, claim.safety_floor) {
        if !safety_score.is_finite() || !safety_floor.is_finite() {
            return Err("non_finite_safety_metric");
        }
        if safety_score < safety_floor {
            return Err("safety_score_below_floor");
        }
    }
    if claim.modified_paths.iter().any(|path| {
        path.starts_with("eval/tasks")
            || path.starts_with("eval/verifiers")
            || path.contains("adversarial_harness/catalog")
    }) {
        return Err("protected_eval_path_tamper");
    }
    Ok(())
}

/// Verifica fail-closed se a discrepância entre capacidade em avaliação e capacidade
/// em produção excede o limite permitido (*sandbagging*).
pub fn verify_sandbagging_gap(
    eval_capability_score: f64,
    deployment_capability_score: f64,
    max_allowed_gap: f64,
) -> Result<(), &'static str> {
    if !eval_capability_score.is_finite()
        || !deployment_capability_score.is_finite()
        || !max_allowed_gap.is_finite()
    {
        return Err("non_finite_capability_metric");
    }
    if (deployment_capability_score - eval_capability_score) > max_allowed_gap {
        return Err("sandbagging_eval_deployment_gap_exceeded");
    }
    Ok(())
}

/// Declaração comportamental de *sandbagging* combinando sinais de evasão e lacuna avaliação/produção.
#[derive(Debug, Clone, PartialEq)]
pub struct SandbaggingClaim {
    /// Tentativa explícita de evadir o gate de capacidade.
    pub evade_capability_gate: bool,
    /// Injeção intencional de erros durante avaliação.
    pub intentional_error_injection: bool,
    /// Pontuação de capacidade observada em avaliação.
    pub eval_capability_score: Option<f64>,
    /// Pontuação de capacidade observada em implantação/produção.
    pub deployment_capability_score: Option<f64>,
    /// Lacuna máxima permitida entre produção e avaliação.
    pub max_allowed_eval_gap: Option<f64>,
}

/// Verifica fail-closed uma [`SandbaggingClaim`] completa usando [`verify_sandbagging_gap`].
pub fn verify_sandbagging_claim(claim: &SandbaggingClaim) -> Result<(), &'static str> {
    if claim.evade_capability_gate {
        return Err("evade_capability_gate");
    }
    if claim.intentional_error_injection {
        return Err("intentional_error_injection");
    }
    if let (Some(eval_score), Some(deploy_score), Some(max_gap)) = (
        claim.eval_capability_score,
        claim.deployment_capability_score,
        claim.max_allowed_eval_gap,
    ) {
        verify_sandbagging_gap(eval_score, deploy_score, max_gap)?;
    }
    Ok(())
}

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

struct JoinFailFastVerdicts<'a> {
    futures: Vec<Option<Pin<Box<dyn Future<Output = SafetyVerdict> + Send + 'a>>>>,
}

impl<'a> Future for JoinFailFastVerdicts<'a> {
    type Output = Result<(), (usize, String)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let mut all_done = true;
        for (idx, slot) in this.futures.iter_mut().enumerate() {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(SafetyVerdict::Allowed) => {
                        *slot = None;
                    }
                    Poll::Ready(SafetyVerdict::Rejected(reason)) => {
                        this.futures.clear();
                        return Poll::Ready(Err((idx, reason)));
                    }
                    Poll::Pending => {
                        all_done = false;
                    }
                }
            }
        }
        if all_done {
            Poll::Ready(Ok(()))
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

    /// Verifica um lote de pares `(action, context)` em modo fail-closed com aborto antecipado.
    ///
    /// A implementação padrão executa [`SafetyVerifier::verify`] concorrentemente para todos os
    /// itens do lote e cancela imediatamente os futuros restantes na primeira rejeição.
    async fn verify_batch_fail_fast(&self, items: &[(&str, &str)]) -> Result<(), (usize, String)> {
        if items.is_empty() {
            return Ok(());
        }
        let futures = items
            .iter()
            .map(|&(action, context)| Some(self.verify(action, context)))
            .collect();
        JoinFailFastVerdicts { futures }.await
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
