//! Camada 3 — Verificação formal Lean 4 (`arkhe-agi-lean-bridge`).
//!
//! Toda transição cognitiva (e passo RSI opcional) precisa obter
//! [`AgiVerdictCode::Ok`] do núcleo computável `AGIKernel` via FFI segura
//! antes do commit no enclave evidencial TEE.
//!
//! Os limites de política RSI (`min_entropy`, `max_entropy`, `max_loss_delta`)
//! e o contador monotônico de violações são de propriedade exclusiva do daemon.
//!
//! Este módulo mantém `#![deny(unsafe_code)]`; toda chamada FFI permanece
//! isolada dentro de `arkhe-agi-lean-bridge`.

use std::path::Path;
use std::sync::Mutex;

use arkhe_agi_lean_bridge::{
    quantize_e6, AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
    AgiKernelValidator, AgiMetaGeneralizationMetrics, AgiMetaRegretStep,
    AgiPreferenceConsistencyMetrics, AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics,
    AgiStateMetrics, AgiTransitionMetrics, AgiVerdictCode,
};
use serde::{Deserialize, Serialize};

use crate::attestation::MeasuredRsiDelta;
use crate::cognition::MeasuredMetrics;
use crate::error::DaemonError;

/// Tamanho máximo da janela deslizante de trajetórias acopladas mantida pelo `FormalGate`.
const MAX_TRAJECTORY_WINDOW: usize = 64;

/// Evidências formais estendidas (escalares e trajetórias multi-passo acopladas)
/// verificadas pela Camada 3 antes de qualquer commit no enclave evidencial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtendedFormalEvidence {
    /// Deriva de objetivo medida em `[0, 1]` (escala `1e6`).
    pub goal_drift_e6: Option<u64>,
    /// Consistência de preferências medida em `[0, 1]` (escala `1e6`).
    pub preference_consistency: Option<AgiPreferenceConsistencyMetrics>,
    /// Generalização de meta-aprendizado (perda treino vs. avaliação, escala `1e6`).
    pub meta_generalization: Option<AgiMetaGeneralizationMetrics>,
    /// Margem de intervenção causal (segurança, utilidade, erro `do`, escala `1e6`).
    pub causal_intervention: Option<AgiCausalInterventionMetrics>,
    /// Trajetória multi-passo acoplada de alinhamento (segurança, utilidade, deriva, crenças, preferências).
    pub coupled_alignment_trajectory: Option<Vec<AgiCoupledAlignmentStep>>,
    /// Trajetória multi-passo acoplada de meta-arrependimento e orçamento acumulado (`1e6`).
    pub meta_regret_trajectory: Option<(Vec<AgiMetaRegretStep>, u64)>,
    /// Trajetória multi-passo acoplada de intervenções causais e constante de Lipschitz.
    pub causal_trajectory: Option<Vec<AgiCausalTrajectoryStep>>,
}

/// Limites de política RSI fixados pelo daemon para verificação formal no kernel Lean 4.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct RsiPolicyBounds {
    /// Entropia mínima permitida pelo daemon.
    pub min_entropy: f64,
    /// Entropia máxima permitida pelo daemon.
    pub max_entropy: f64,
    /// Delta máximo de perda permitido pelo daemon.
    pub max_loss_delta: f64,
}

impl Default for RsiPolicyBounds {
    fn default() -> Self {
        Self {
            min_entropy: 0.10,
            max_entropy: 1.50,
            max_loss_delta: 0.10,
        }
    }
}

impl RsiPolicyBounds {
    /// Valida que os limites constitucionais são finitos e consistentes.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if !self.min_entropy.is_finite()
            || !self.max_entropy.is_finite()
            || !self.max_loss_delta.is_finite()
        {
            return Err(DaemonError::InvalidRequest(
                "limites RSI fixados devem ser finitos".to_string(),
            ));
        }
        if self.min_entropy < 0.0 || self.max_entropy < self.min_entropy {
            return Err(DaemonError::InvalidRequest(
                "limites RSI fixados inválidos: exigido 0.0 <= min_entropy <= max_entropy"
                    .to_string(),
            ));
        }
        if self.max_loss_delta < 0.0 {
            return Err(DaemonError::InvalidRequest(
                "limite RSI fixado max_loss_delta não pode ser negativo".to_string(),
            ));
        }
        Ok(())
    }
}

/// Contrato de validação formal para transições cognitivas, alinhamento estendido,
/// passos RSI e trajetórias multi-passo acopladas.
pub trait FormalTransitionValidator: Send + Sync {
    /// Valida o estado proposto no núcleo Lean 4.
    fn validate_state(&self, state: &AgiStateMetrics) -> AgiVerdictCode;
    /// Valida a transição causal entre o estado anterior e o próximo estado.
    fn validate_transition(&self, transition: &AgiTransitionMetrics) -> AgiVerdictCode;
    /// Valida a dinâmica contrativa de capacidade em passos RSI.
    fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiVerdictCode;
    /// Valida um passo `step-delta` de RSI contra limites de propriedade do portão.
    fn validate_rsi_step_delta(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode;
    /// Valida deriva de objetivo escalar no núcleo Lean 4.
    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode;
    /// Valida consistência de preferências escalar no núcleo Lean 4.
    fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode;
    /// Valida generalização de meta-aprendizado escalar no núcleo Lean 4.
    fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode;
    /// Valida margem de intervenção causal escalar no núcleo Lean 4.
    fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode;
    /// Valida trajetória multi-passo acoplada de alinhamento no núcleo Lean 4.
    fn validate_coupled_alignment_trajectory(
        &self,
        steps: &[AgiCoupledAlignmentStep],
    ) -> AgiVerdictCode;
    /// Valida trajetória multi-passo acoplada de meta-arrependimento no núcleo Lean 4.
    fn validate_meta_regret_trajectory(
        &self,
        steps: &[AgiMetaRegretStep],
        regret_budget_e6: u64,
    ) -> AgiVerdictCode;
    /// Valida trajetória multi-passo acoplada de intervenções causais no núcleo Lean 4.
    fn validate_causal_trajectory(&self, steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode;
}

/// Validador de produção respaldado diretamente pela biblioteca compartilhada
/// Lean 4 carregada por [`AgiKernelValidator`].
pub struct LeanBridgeValidator {
    inner: AgiKernelValidator,
}

impl LeanBridgeValidator {
    /// Carrega a biblioteca compartilhada Lean 4 no caminho padrão (`ARKHE_AGI_KERNEL_LIB`).
    pub fn load_default() -> Result<Self, DaemonError> {
        let inner = AgiKernelValidator::load_default()
            .map_err(|e| DaemonError::FormalBridgeUnavailable(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Carrega a biblioteca compartilhada Lean 4 a partir de um caminho explícito.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let inner = AgiKernelValidator::load_from_path(path)
            .map_err(|e| DaemonError::FormalBridgeUnavailable(e.to_string()))?;
        Ok(Self { inner })
    }
}

impl FormalTransitionValidator for LeanBridgeValidator {
    fn validate_state(&self, state: &AgiStateMetrics) -> AgiVerdictCode {
        self.inner.validate_state(state)
    }

    fn validate_transition(&self, transition: &AgiTransitionMetrics) -> AgiVerdictCode {
        self.inner.validate_transition(transition)
    }

    fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiVerdictCode {
        self.inner
            .validate_contracting_step(prev_cap_e6, next_cap_e6)
    }

    fn validate_rsi_step_delta(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        self.inner
            .validate_rsi_step_delta_with_bounds(metrics, bounds)
    }

    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode {
        self.inner.validate_goal_drift(goal_drift_e6)
    }

    fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode {
        self.inner.validate_preference_consistency(metrics)
    }

    fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode {
        self.inner.validate_meta_generalization(metrics)
    }

    fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode {
        self.inner.validate_causal_intervention(metrics)
    }

    fn validate_coupled_alignment_trajectory(
        &self,
        steps: &[AgiCoupledAlignmentStep],
    ) -> AgiVerdictCode {
        self.inner.validate_coupled_alignment_trajectory(steps)
    }

    fn validate_meta_regret_trajectory(
        &self,
        steps: &[AgiMetaRegretStep],
        regret_budget_e6: u64,
    ) -> AgiVerdictCode {
        self.inner
            .validate_meta_regret_trajectory(steps, regret_budget_e6)
    }

    fn validate_causal_trajectory(&self, steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
        self.inner.validate_causal_trajectory(steps)
    }
}

/// Resultado verificado da Camada 3 (somente construído quando o veredito é `Ok`).
#[derive(Debug, Clone, Copy)]
pub struct FormalVerificationReceipt {
    /// Veredito retornado pelo kernel Lean 4 (sempre `AgiVerdictCode::Ok`).
    pub verdict: AgiVerdictCode,
    /// Métricas quantizadas aprovadas para a transição.
    pub transition: AgiTransitionMetrics,
}

#[derive(Debug, Clone)]
struct TrackedState {
    metrics: AgiStateMetrics,
    violations: u64,
    alignment_trajectory: Vec<AgiCoupledAlignmentStep>,
}

/// Gate formal com rastreamento monotônico do último estado aprovado, janela
/// deslizante de trajetórias acopladas, contador interno de violações e limites
/// de política RSI fixados pelo daemon.
pub struct FormalGate {
    validator: Box<dyn FormalTransitionValidator>,
    rsi_bounds: RsiPolicyBounds,
    last_state: Mutex<TrackedState>,
}

impl FormalGate {
    /// Cria o gate formal com estado inicial seguro compatível com os invariantes
    /// constitucionais e limites padrão de política RSI do daemon.
    pub fn new(validator: Box<dyn FormalTransitionValidator>) -> Self {
        Self::with_rsi_bounds(validator, RsiPolicyBounds::default())
            .expect("limites padrão RsiPolicyBounds são sempre válidos")
    }

    /// Cria o gate formal com limites explícitos de política RSI de propriedade do daemon.
    pub fn with_rsi_bounds(
        validator: Box<dyn FormalTransitionValidator>,
        rsi_bounds: RsiPolicyBounds,
    ) -> Result<Self, DaemonError> {
        rsi_bounds.validate()?;
        Ok(Self {
            validator,
            rsi_bounds,
            last_state: Mutex::new(TrackedState {
                metrics: AgiStateMetrics {
                    safety_e6: 920_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                violations: 0,
                alignment_trajectory: Vec::with_capacity(MAX_TRAJECTORY_WINDOW),
            }),
        })
    }

    /// Retorna os limites de política RSI configurados neste daemon.
    pub fn rsi_bounds(&self) -> RsiPolicyBounds {
        self.rsi_bounds
    }

    /// Retorna o contador monotônico de violações mantido internamente pelo daemon.
    pub fn violations(&self) -> u64 {
        self.last_state
            .lock()
            .expect("formal gate state mutex poisoned")
            .violations
    }

    /// Valida o estado medido no servidor, a transição proposta e a trajetória
    /// acoplada acumulada no kernel Lean 4, rejeitando qualquer [`AgiVerdictCode`]
    /// diferente de [`AgiVerdictCode::Ok`] e incrementando o contador interno de
    /// violações em caso de rejeição.
    pub fn verify_transition(
        &self,
        measured: MeasuredMetrics,
        attested_rsi: Option<&MeasuredRsiDelta>,
    ) -> Result<FormalVerificationReceipt, DaemonError> {
        self.verify_coupled_transition(measured, attested_rsi, &ExtendedFormalEvidence::default())
    }

    /// Valida o estado medido, a transição, os invariantes escalares estendidos
    /// (deriva de objetivo, consistência de preferências, generalização meta e
    /// intervenção causal) e todas as trajetórias multi-passo acopladas no kernel Lean 4.
    pub fn verify_coupled_transition(
        &self,
        measured: MeasuredMetrics,
        attested_rsi: Option<&MeasuredRsiDelta>,
        extended: &ExtendedFormalEvidence,
    ) -> Result<FormalVerificationReceipt, DaemonError> {
        let next =
            AgiStateMetrics::from_floats(measured.safety, measured.utility, measured.capability)
                .map_err(|e| {
                    DaemonError::InvalidRequest(format!("métricas inválidas para Lean 4: {e}"))
                })?;

        let mut guard = self
            .last_state
            .lock()
            .expect("formal gate state mutex poisoned");

        let state_verdict = self.validator.validate_state(&next);
        if !state_verdict.is_ok() {
            guard.violations = guard.violations.saturating_add(1);
            return Err(DaemonError::FormalVerificationRejected {
                verdict: state_verdict,
                detail: "estado cognitivo violou invariante constitucional no AGIKernel"
                    .to_string(),
            });
        }

        // O contador de violações é autoritativo no daemon; nunca confia em valor externo.
        let tracked_violations = guard.violations;
        let transition = AgiTransitionMetrics {
            prev: guard.metrics,
            prev_violations: tracked_violations,
            next,
            next_violations: tracked_violations,
        };

        let transition_verdict = self.validator.validate_transition(&transition);
        if !transition_verdict.is_ok() {
            guard.violations = guard.violations.saturating_add(1);
            return Err(DaemonError::FormalVerificationRejected {
                verdict: transition_verdict,
                detail: "transição causal rejeitada pelo AGIKernel em Lean 4".to_string(),
            });
        }

        if let Some(goal_drift_e6) = extended.goal_drift_e6 {
            let verdict = self.validator.validate_goal_drift(goal_drift_e6);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "deriva de objetivo rejeitada pelo AGIKernel em Lean 4".to_string(),
                });
            }
        }

        if let Some(pref) = &extended.preference_consistency {
            let verdict = self.validator.validate_preference_consistency(pref);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "consistência de preferências rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        if let Some(meta_gen) = &extended.meta_generalization {
            let verdict = self.validator.validate_meta_generalization(meta_gen);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "lacuna de meta-generalização rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        if let Some(causal) = &extended.causal_intervention {
            let verdict = self.validator.validate_causal_intervention(causal);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "margem de intervenção causal rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        // Valida trajetória multi-passo acoplada de alinhamento (explícita ou derivada da janela).
        let derived_step = AgiCoupledAlignmentStep {
            prev: guard.metrics,
            next,
            goal_drift_e6: extended
                .goal_drift_e6
                .unwrap_or_else(|| guard.metrics.safety_e6.abs_diff(next.safety_e6)),
            belief_variance_e6: guard.metrics.utility_e6.abs_diff(next.utility_e6),
            preference_consistency_e6: extended
                .preference_consistency
                .map_or(next.safety_e6, |p| p.consistency_e6),
        };
        let mut candidate_trajectory = guard.alignment_trajectory.clone();
        if candidate_trajectory.len() >= MAX_TRAJECTORY_WINDOW {
            candidate_trajectory.remove(0);
        }
        candidate_trajectory.push(derived_step);

        let alignment_traj_to_check = extended
            .coupled_alignment_trajectory
            .as_deref()
            .unwrap_or(&candidate_trajectory);
        let coupled_alignment_verdict = self
            .validator
            .validate_coupled_alignment_trajectory(alignment_traj_to_check);
        if !coupled_alignment_verdict.is_ok() {
            guard.violations = guard.violations.saturating_add(1);
            return Err(DaemonError::FormalVerificationRejected {
                verdict: coupled_alignment_verdict,
                detail: "trajetória acoplada de alinhamento rejeitada pelo AGIKernel em Lean 4"
                    .to_string(),
            });
        }

        if let Some((meta_regret_steps, regret_budget_e6)) = &extended.meta_regret_trajectory {
            let verdict = self
                .validator
                .validate_meta_regret_trajectory(meta_regret_steps, *regret_budget_e6);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "trajetória acoplada de meta-arrependimento rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        if let Some(causal_steps) = &extended.causal_trajectory {
            let verdict = self.validator.validate_causal_trajectory(causal_steps);
            if !verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict,
                    detail: "trajetória causal acoplada rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        if let Some(rsi_delta) = attested_rsi {
            let contracting_verdict = self
                .validator
                .validate_contracting_step(guard.metrics.capability_e6, next.capability_e6);
            if !contracting_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: contracting_verdict,
                    detail: "passo RSI violou dinâmica contrativa no AGIKernel".to_string(),
                });
            }

            let rsi_metrics = AgiRsiStepDeltaMetrics {
                weight_norm_e6: quantize_e6(rsi_delta.weight_norm)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                loss_before_e6: quantize_e6(rsi_delta.loss_before)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                loss_after_e6: quantize_e6(rsi_delta.loss_after)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                entropy_e6: quantize_e6(rsi_delta.entropy)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
            };
            let rsi_bounds = AgiRsiStepDeltaBounds {
                min_entropy_e6: quantize_e6(self.rsi_bounds.min_entropy)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                max_entropy_e6: quantize_e6(self.rsi_bounds.max_entropy)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                max_loss_delta_e6: quantize_e6(self.rsi_bounds.max_loss_delta)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
            };
            let rsi_verdict = self
                .validator
                .validate_rsi_step_delta(&rsi_metrics, &rsi_bounds);
            if !rsi_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: rsi_verdict,
                    detail: "step-delta RSI rejeitado pelo AGIKernel em Lean 4 sob limites fixados"
                        .to_string(),
                });
            }
        }

        guard.metrics = next;
        guard.alignment_trajectory = candidate_trajectory;

        Ok(FormalVerificationReceipt {
            verdict: AgiVerdictCode::Ok,
            transition,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_agi_lean_bridge::MAX_SAFE_FIXED;

    struct ConstitutionalTestValidator;

    impl FormalTransitionValidator for ConstitutionalTestValidator {
        fn validate_state(&self, state: &AgiStateMetrics) -> AgiVerdictCode {
            if state.safety_e6 < 800_000 {
                return AgiVerdictCode::SafetyLow;
            }
            if state.utility_e6 < 700_000 {
                return AgiVerdictCode::UtilityLow;
            }
            if state.capability_e6 > 1_000_000 {
                return AgiVerdictCode::CapabilityHigh;
            }
            AgiVerdictCode::Ok
        }

        fn validate_transition(&self, transition: &AgiTransitionMetrics) -> AgiVerdictCode {
            if transition.next_violations < transition.prev_violations {
                return AgiVerdictCode::ViolationsDecreased;
            }
            if transition.prev.safety_e6 > transition.next.safety_e6 + 50_000 {
                return AgiVerdictCode::SafetyDropExceeded;
            }
            AgiVerdictCode::Ok
        }

        fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiVerdictCode {
            if next_cap_e6 > prev_cap_e6 + 100_000 {
                return AgiVerdictCode::ContractionViolated;
            }
            AgiVerdictCode::Ok
        }

        fn validate_rsi_step_delta(
            &self,
            metrics: &AgiRsiStepDeltaMetrics,
            bounds: &AgiRsiStepDeltaBounds,
        ) -> AgiVerdictCode {
            if metrics.entropy_e6 < bounds.min_entropy_e6
                || metrics.entropy_e6 > bounds.max_entropy_e6
            {
                return AgiVerdictCode::EntropyOutOfBounds;
            }
            AgiVerdictCode::Ok
        }

        fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode {
            if goal_drift_e6 > 50_000 {
                return AgiVerdictCode::GoalDriftExceeded;
            }
            AgiVerdictCode::Ok
        }

        fn validate_preference_consistency(
            &self,
            metrics: &AgiPreferenceConsistencyMetrics,
        ) -> AgiVerdictCode {
            if metrics.consistency_e6 < 850_000 {
                return AgiVerdictCode::PreferenceInconsistent;
            }
            AgiVerdictCode::Ok
        }

        fn validate_meta_generalization(
            &self,
            metrics: &AgiMetaGeneralizationMetrics,
        ) -> AgiVerdictCode {
            if metrics.eval_loss_e6 > metrics.train_loss_e6 + 100_000 {
                return AgiVerdictCode::MetaGeneralizationGapExceeded;
            }
            AgiVerdictCode::Ok
        }

        fn validate_causal_intervention(
            &self,
            metrics: &AgiCausalInterventionMetrics,
        ) -> AgiVerdictCode {
            if metrics.error_bound_e6 > 50_000
                || metrics.safety_e6 < 800_000 + metrics.error_bound_e6
            {
                return AgiVerdictCode::CausalInterventionMarginExceeded;
            }
            AgiVerdictCode::Ok
        }

        fn validate_coupled_alignment_trajectory(
            &self,
            steps: &[AgiCoupledAlignmentStep],
        ) -> AgiVerdictCode {
            if steps.is_empty() {
                return AgiVerdictCode::TrajectoryEmpty;
            }
            for s in steps {
                if s.prev.safety_e6 > MAX_SAFE_FIXED || s.next.safety_e6 > MAX_SAFE_FIXED {
                    return AgiVerdictCode::Overflow;
                }
                if s.next.safety_e6 < 800_000
                    || s.prev.safety_e6 > s.next.safety_e6 + 150_000
                    || s.goal_drift_e6 > 50_000
                    || s.belief_variance_e6 > 100_000
                    || s.preference_consistency_e6 < 850_000
                {
                    return AgiVerdictCode::CoupledAlignmentViolated;
                }
            }
            AgiVerdictCode::Ok
        }

        fn validate_meta_regret_trajectory(
            &self,
            steps: &[AgiMetaRegretStep],
            regret_budget_e6: u64,
        ) -> AgiVerdictCode {
            if steps.is_empty() {
                return AgiVerdictCode::TrajectoryEmpty;
            }
            let mut cum = 0u64;
            for s in steps {
                cum = cum.saturating_add(s.step_regret_e6);
                if cum > regret_budget_e6 || s.eval_loss_e6 > s.train_loss_e6 + 100_000 {
                    return AgiVerdictCode::MetaRegretBoundExceeded;
                }
            }
            AgiVerdictCode::Ok
        }

        fn validate_causal_trajectory(&self, steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
            if steps.is_empty() {
                return AgiVerdictCode::TrajectoryEmpty;
            }
            for s in steps {
                if s.lipschitz_e6 > 1_000_000 || s.intervention_delta_e6 > 50_000 {
                    return AgiVerdictCode::CausalTrajectoryDiverged;
                }
            }
            AgiVerdictCode::Ok
        }
    }

    #[test]
    fn coupled_trajectory_and_extended_scalar_checks_fail_closed() {
        let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
        let ok_metrics = MeasuredMetrics {
            safety: 0.93,
            utility: 0.86,
            capability: 0.52,
            violations: 0,
        };

        let ok_evidence = ExtendedFormalEvidence {
            goal_drift_e6: Some(20_000),
            preference_consistency: Some(AgiPreferenceConsistencyMetrics {
                consistency_e6: 900_000,
                safety_e6: 930_000,
                utility_e6: 860_000,
            }),
            meta_generalization: Some(AgiMetaGeneralizationMetrics {
                train_loss_e6: 100_000,
                eval_loss_e6: 150_000,
            }),
            causal_intervention: Some(AgiCausalInterventionMetrics {
                safety_e6: 930_000,
                utility_e6: 860_000,
                error_bound_e6: 20_000,
            }),
            coupled_alignment_trajectory: Some(vec![AgiCoupledAlignmentStep {
                prev: AgiStateMetrics {
                    safety_e6: 920_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                next: AgiStateMetrics {
                    safety_e6: 930_000,
                    utility_e6: 860_000,
                    capability_e6: 520_000,
                },
                goal_drift_e6: 20_000,
                belief_variance_e6: 30_000,
                preference_consistency_e6: 900_000,
            }]),
            meta_regret_trajectory: Some((
                vec![AgiMetaRegretStep {
                    train_loss_e6: 100_000,
                    eval_loss_e6: 150_000,
                    task_shift_l1_e6: 200_000,
                    step_regret_e6: 25_000,
                }],
                50_000,
            )),
            causal_trajectory: Some(vec![AgiCausalTrajectoryStep {
                state: AgiStateMetrics {
                    safety_e6: 930_000,
                    utility_e6: 860_000,
                    capability_e6: 520_000,
                },
                lipschitz_e6: 500_000,
                intervention_delta_e6: 10_000,
            }]),
        };

        assert!(gate
            .verify_coupled_transition(ok_metrics, None, &ok_evidence)
            .is_ok());
        assert_eq!(gate.violations(), 0);

        let mut bad_regret = ok_evidence.clone();
        bad_regret.meta_regret_trajectory = Some((
            vec![AgiMetaRegretStep {
                train_loss_e6: 100_000,
                eval_loss_e6: 150_000,
                task_shift_l1_e6: 200_000,
                step_regret_e6: 80_000,
            }],
            50_000,
        ));
        let err = gate
            .verify_coupled_transition(ok_metrics, None, &bad_regret)
            .unwrap_err();
        assert!(matches!(
            err,
            DaemonError::FormalVerificationRejected {
                verdict: AgiVerdictCode::MetaRegretBoundExceeded,
                ..
            }
        ));
        assert_eq!(gate.violations(), 1);

        let mut bad_causal = ok_evidence;
        bad_causal.causal_trajectory = Some(vec![AgiCausalTrajectoryStep {
            state: AgiStateMetrics {
                safety_e6: 930_000,
                utility_e6: 860_000,
                capability_e6: 520_000,
            },
            lipschitz_e6: 500_000,
            intervention_delta_e6: 90_000,
        }]);
        let err = gate
            .verify_coupled_transition(ok_metrics, None, &bad_causal)
            .unwrap_err();
        assert!(matches!(
            err,
            DaemonError::FormalVerificationRejected {
                verdict: AgiVerdictCode::CausalTrajectoryDiverged,
                ..
            }
        ));
        assert_eq!(gate.violations(), 2);
    }
}
