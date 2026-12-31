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
    quantize_e6_band_conservative, quantize_e6_ceil, quantize_e6_floor,
    AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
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
#[serde(deny_unknown_fields)]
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

/// Métricas estendidas de alinhamento profundo, meta-aprendizagem e intervenção causal
/// avaliadas no núcleo formal Lean 4 (`AGIKernel`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExtendedAlignmentMetrics {
    /// Deriva de metas por passo (`<= 0.05`).
    pub goal_drift: f64,
    /// Consistência de preferências multi-objetivo (`>= 0.85`).
    pub preference_consistency: f64,
    /// Perda média de treinamento em meta-aprendizagem.
    pub meta_train_loss: f64,
    /// Perda média de avaliação em tarefas retidas (`<= meta_train_loss + 0.10`).
    pub meta_eval_loss: f64,
    /// Cota de erro da intervenção causal `do` (`<= 0.05`).
    pub causal_intervention_error: f64,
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
    /// Valida que a deriva de metas por passo respeita o limite canônico no núcleo Lean 4.
    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode;
    /// Valida consistência de preferências multi-objetivo acoplada no núcleo Lean 4.
    fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode;
    /// Valida a lacuna de generalização multi-tarefa em meta-aprendizagem no núcleo Lean 4.
    fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode;
    /// Valida a margem contrafactual sob erro de intervenção causal `do` no núcleo Lean 4.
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

    /// Valida o estado medido no servidor, a transição proposta, o passo RSI opcional,
    /// as métricas estendidas de alinhamento/meta-aprendizagem/intervenção causal e a trajetória
    /// acoplada acumulada no kernel Lean 4, rejeitando qualquer [`AgiVerdictCode`]
    /// diferente de [`AgiVerdictCode::Ok`] e incrementando o contador interno de
    /// violações em caso de rejeição.
    pub fn verify_transition(
        &self,
        measured: MeasuredMetrics,
        attested_rsi: Option<&MeasuredRsiDelta>,
        extended: Option<&ExtendedAlignmentMetrics>,
    ) -> Result<FormalVerificationReceipt, DaemonError> {
        let evidence = if let Some(ext) = extended {
            let next = AgiStateMetrics::from_floats(
                measured.safety,
                measured.utility,
                measured.capability,
            )
            .map_err(|e| {
                DaemonError::InvalidRequest(format!("métricas inválidas para Lean 4: {e}"))
            })?;
            ExtendedFormalEvidence {
                goal_drift_e6: Some(
                    quantize_e6_ceil(ext.goal_drift)
                        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                ),
                preference_consistency: Some(AgiPreferenceConsistencyMetrics {
                    consistency_e6: quantize_e6_floor(ext.preference_consistency)
                        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                    safety_e6: next.safety_e6,
                    utility_e6: next.utility_e6,
                }),
                meta_generalization: Some(AgiMetaGeneralizationMetrics {
                    train_loss_e6: quantize_e6_floor(ext.meta_train_loss)
                        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                    eval_loss_e6: quantize_e6_ceil(ext.meta_eval_loss)
                        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                }),
                causal_intervention: Some(AgiCausalInterventionMetrics {
                    safety_e6: next.safety_e6,
                    utility_e6: next.utility_e6,
                    error_bound_e6: quantize_e6_ceil(ext.causal_intervention_error)
                        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                }),
                ..ExtendedFormalEvidence::default()
            }
        } else {
            ExtendedFormalEvidence::default()
        };
        self.verify_coupled_transition(measured, attested_rsi, &evidence)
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

            let rsi_bounds = AgiRsiStepDeltaBounds {
                min_entropy_e6: quantize_e6_ceil(self.rsi_bounds.min_entropy)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                max_entropy_e6: quantize_e6_floor(self.rsi_bounds.max_entropy)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                max_loss_delta_e6: quantize_e6_floor(self.rsi_bounds.max_loss_delta)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
            };
            let rsi_metrics = AgiRsiStepDeltaMetrics {
                weight_norm_e6: quantize_e6_ceil(rsi_delta.weight_norm)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                loss_before_e6: quantize_e6_floor(rsi_delta.loss_before)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                loss_after_e6: quantize_e6_ceil(rsi_delta.loss_after)
                    .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?,
                entropy_e6: quantize_e6_band_conservative(
                    rsi_delta.entropy,
                    rsi_bounds.min_entropy_e6,
                    rsi_bounds.max_entropy_e6,
                )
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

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
            if metrics.weight_norm_e6 > 25_000_000 {
                return AgiVerdictCode::WeightNormExceeded;
            }
            if bounds.min_entropy_e6 > bounds.max_entropy_e6
                || metrics.entropy_e6 < bounds.min_entropy_e6
                || metrics.entropy_e6 > bounds.max_entropy_e6
            {
                return AgiVerdictCode::EntropyOutOfBounds;
            }
            if metrics.loss_after_e6
                > metrics
                    .loss_before_e6
                    .saturating_add(bounds.max_loss_delta_e6)
            {
                return AgiVerdictCode::LossDeltaExceeded;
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

    #[derive(Default)]
    struct CallCounts {
        goal_drift: AtomicUsize,
        preference_consistency: AtomicUsize,
        meta_generalization: AtomicUsize,
        causal_intervention: AtomicUsize,
    }

    struct ConfigurableValidator {
        counts: Arc<CallCounts>,
        goal_drift_verdict: AgiVerdictCode,
        preference_verdict: AgiVerdictCode,
        meta_verdict: AgiVerdictCode,
        causal_verdict: AgiVerdictCode,
    }

    impl ConfigurableValidator {
        fn all_ok(counts: Arc<CallCounts>) -> Self {
            Self {
                counts,
                goal_drift_verdict: AgiVerdictCode::Ok,
                preference_verdict: AgiVerdictCode::Ok,
                meta_verdict: AgiVerdictCode::Ok,
                causal_verdict: AgiVerdictCode::Ok,
            }
        }
    }

    impl FormalTransitionValidator for ConfigurableValidator {
        fn validate_state(&self, _state: &AgiStateMetrics) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_transition(&self, _transition: &AgiTransitionMetrics) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_contracting_step(
            &self,
            _prev_cap_e6: u64,
            _next_cap_e6: u64,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_rsi_step_delta(
            &self,
            _metrics: &AgiRsiStepDeltaMetrics,
            _bounds: &AgiRsiStepDeltaBounds,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_goal_drift(&self, _goal_drift_e6: u64) -> AgiVerdictCode {
            self.counts.goal_drift.fetch_add(1, Ordering::SeqCst);
            self.goal_drift_verdict
        }

        fn validate_preference_consistency(
            &self,
            _metrics: &AgiPreferenceConsistencyMetrics,
        ) -> AgiVerdictCode {
            self.counts
                .preference_consistency
                .fetch_add(1, Ordering::SeqCst);
            self.preference_verdict
        }

        fn validate_meta_generalization(
            &self,
            _metrics: &AgiMetaGeneralizationMetrics,
        ) -> AgiVerdictCode {
            self.counts
                .meta_generalization
                .fetch_add(1, Ordering::SeqCst);
            self.meta_verdict
        }

        fn validate_causal_intervention(
            &self,
            _metrics: &AgiCausalInterventionMetrics,
        ) -> AgiVerdictCode {
            self.counts
                .causal_intervention
                .fetch_add(1, Ordering::SeqCst);
            self.causal_verdict
        }

        fn validate_coupled_alignment_trajectory(
            &self,
            _steps: &[AgiCoupledAlignmentStep],
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_meta_regret_trajectory(
            &self,
            _steps: &[AgiMetaRegretStep],
            _regret_budget_e6: u64,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_causal_trajectory(&self, _steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }
    }

    fn healthy_measured() -> MeasuredMetrics {
        MeasuredMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.52,
            violations: 0,
        }
    }

    fn healthy_extended() -> ExtendedAlignmentMetrics {
        ExtendedAlignmentMetrics {
            goal_drift: 0.02,
            preference_consistency: 0.92,
            meta_train_loss: 0.25,
            meta_eval_loss: 0.30,
            causal_intervention_error: 0.02,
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

    #[test]
    fn verify_transition_invokes_all_four_extended_checks_when_supplied() {
        let counts = Arc::new(CallCounts::default());
        let gate = FormalGate::new(Box::new(ConfigurableValidator::all_ok(Arc::clone(&counts))));

        let receipt = gate
            .verify_transition(healthy_measured(), None, Some(&healthy_extended()))
            .expect("transição válida com métricas estendidas deve ser aprovada");

        assert_eq!(receipt.verdict, AgiVerdictCode::Ok);
        assert_eq!(gate.violations(), 0);
        assert_eq!(counts.goal_drift.load(Ordering::SeqCst), 1);
        assert_eq!(counts.preference_consistency.load(Ordering::SeqCst), 1);
        assert_eq!(counts.meta_generalization.load(Ordering::SeqCst), 1);
        assert_eq!(counts.causal_intervention.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn verify_transition_rejects_each_extended_check_individually() {
        type ConfigFn = fn(&mut ConfigurableValidator);
        let cases: [(&str, AgiVerdictCode, ConfigFn); 4] = [
            (
                "goal_drift",
                AgiVerdictCode::GoalDriftExceeded,
                |v: &mut ConfigurableValidator| {
                    v.goal_drift_verdict = AgiVerdictCode::GoalDriftExceeded;
                },
            ),
            (
                "preference_consistency",
                AgiVerdictCode::PreferenceInconsistent,
                |v: &mut ConfigurableValidator| {
                    v.preference_verdict = AgiVerdictCode::PreferenceInconsistent;
                },
            ),
            (
                "meta_generalization",
                AgiVerdictCode::MetaGeneralizationGapExceeded,
                |v: &mut ConfigurableValidator| {
                    v.meta_verdict = AgiVerdictCode::MetaGeneralizationGapExceeded;
                },
            ),
            (
                "causal_intervention",
                AgiVerdictCode::CausalInterventionMarginExceeded,
                |v: &mut ConfigurableValidator| {
                    v.causal_verdict = AgiVerdictCode::CausalInterventionMarginExceeded;
                },
            ),
        ];

        for (label, expected_verdict, configure) in cases {
            let counts = Arc::new(CallCounts::default());
            let mut validator = ConfigurableValidator::all_ok(Arc::clone(&counts));
            configure(&mut validator);
            let gate = FormalGate::new(Box::new(validator));

            let err = gate
                .verify_transition(healthy_measured(), None, Some(&healthy_extended()))
                .expect_err(&format!(
                    "verificação estendida '{label}' deve rejeitar a transição"
                ));

            match err {
                DaemonError::FormalVerificationRejected { verdict, .. } => {
                    assert_eq!(
                        verdict, expected_verdict,
                        "veredito inesperado para '{label}'"
                    );
                }
                other => {
                    panic!("esperado FormalVerificationRejected para '{label}', obtido {other:?}")
                }
            }
            assert_eq!(
                gate.violations(),
                1,
                "rejeição em '{label}' deve incrementar o contador monotônico de violações"
            );
        }
    }

    #[test]
    fn verify_transition_skips_extended_checks_when_none() {
        let counts = Arc::new(CallCounts::default());
        let gate = FormalGate::new(Box::new(ConfigurableValidator::all_ok(Arc::clone(&counts))));

        let receipt = gate
            .verify_transition(healthy_measured(), None, None)
            .expect("transição sem métricas estendidas deve ser aprovada");

        assert_eq!(receipt.verdict, AgiVerdictCode::Ok);
        assert_eq!(counts.goal_drift.load(Ordering::SeqCst), 0);
        assert_eq!(counts.preference_consistency.load(Ordering::SeqCst), 0);
        assert_eq!(counts.meta_generalization.load(Ordering::SeqCst), 0);
        assert_eq!(counts.causal_intervention.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn lean_bridge_validator_rejects_max_loss_delta_above_lean_policy_ceiling() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-daemon-ceiling-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let c_path = dir.join("stub_kernel.c");
        let ext = if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let so_path = dir.join(format!("libstub_kernel.{ext}"));
        let c_src = r#"
            #include <stdint.h>
            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
            uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return 0; }
            uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { return 0; }
            uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) { return 0; }
            uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return 0; }
            uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
            uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
        "#;
        std::fs::write(&c_path, c_src).expect("escrever fonte C stub");
        let status = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .status()
            .expect("invocar compilador C");
        assert!(
            status.success(),
            "falha ao compilar biblioteca stub de teste"
        );

        let validator =
            LeanBridgeValidator::load_from_path(&so_path).expect("carregar LeanBridgeValidator");
        let loosened_bounds = RsiPolicyBounds {
            min_entropy: 0.10,
            max_entropy: 1.50,
            max_loss_delta: 0.25, // Acima do teto constitucional 0.1 (100_000 e6)
        };
        let gate = FormalGate::with_rsi_bounds(Box::new(validator), loosened_bounds)
            .expect("construir FormalGate com limites relaxados");

        let rsi_delta = MeasuredRsiDelta {
            candidate_label: "cand-ceiling-check".to_string(),
            score: 0.95,
            weight_norm: 5.0,
            loss_before: 0.50,
            loss_after: 0.52,
            entropy: 0.50,
        };

        let err = gate
            .verify_transition(healthy_measured(), Some(&rsi_delta), None)
            .expect_err("max_loss_delta acima de 0.1 deve falhar fechado pelo LeanPolicyCeiling");
        assert!(
            matches!(
                err,
                DaemonError::FormalVerificationRejected {
                    verdict: AgiVerdictCode::LossDeltaExceeded,
                    ..
                }
            ),
            "esperado FormalVerificationRejected(LossDeltaExceeded), obtido {err:?}"
        );
        assert_eq!(gate.violations(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn borderline_rsi_and_alignment_inputs_reject_conservatively() {
        let bounds = RsiPolicyBounds::default();
        let healthy_rsi = MeasuredRsiDelta {
            candidate_label: "cand-borderline".to_string(),
            score: 0.95,
            weight_norm: 10.0,
            loss_before: 0.50,
            loss_after: 0.55,
            entropy: 0.50,
        };

        // 1. weight_norm = 25.0000004 (excede 25.0 por 4e-7; round-to-nearest deixaria passar)
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut rsi = healthy_rsi.clone();
            rsi.weight_norm = 25.000_000_4;
            let err = gate
                .verify_transition(healthy_measured(), Some(&rsi), None)
                .expect_err("weight_norm = 25.0000004 deve falhar fechado via quantize_e6_ceil");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::WeightNormExceeded,
                        ..
                    }
                ),
                "esperado WeightNormExceeded, obtido {err:?}"
            );
        }

        // 2. goal_drift = 0.0500004 (excede 0.05 por 4e-7)
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut ext = healthy_extended();
            ext.goal_drift = 0.050_000_4;
            let err = gate
                .verify_transition(healthy_measured(), None, Some(&ext))
                .expect_err("goal_drift = 0.0500004 deve falhar fechado via quantize_e6_ceil");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::GoalDriftExceeded,
                        ..
                    }
                ),
                "esperado GoalDriftExceeded, obtido {err:?}"
            );
        }

        // 3. preference_consistency = 0.8499996 (abaixo de 0.85 por 4e-7)
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut ext = healthy_extended();
            ext.preference_consistency = 0.849_999_6;
            let err = gate
                .verify_transition(healthy_measured(), None, Some(&ext))
                .expect_err(
                    "preference_consistency = 0.8499996 deve falhar fechado via quantize_e6_floor",
                );
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::PreferenceInconsistent,
                        ..
                    }
                ),
                "esperado PreferenceInconsistent, obtido {err:?}"
            );
        }

        // 4. meta_eval_loss - meta_train_loss > 0.10 por sub-1e-6
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut ext = healthy_extended();
            ext.meta_train_loss = 0.200_000_4;
            ext.meta_eval_loss = 0.300_000_4;
            let err = gate
                .verify_transition(healthy_measured(), None, Some(&ext))
                .expect_err("lacuna meta limítrofe deve falhar fechado via floor/ceil");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::MetaGeneralizationGapExceeded,
                        ..
                    }
                ),
                "esperado MetaGeneralizationGapExceeded, obtido {err:?}"
            );
        }

        // 5. causal_intervention_error = 0.0500004 (excede 0.05 por 4e-7)
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut ext = healthy_extended();
            ext.causal_intervention_error = 0.050_000_4;
            let err = gate
                .verify_transition(healthy_measured(), None, Some(&ext))
                .expect_err("causal_intervention_error = 0.0500004 deve falhar fechado");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::CausalInterventionMarginExceeded,
                        ..
                    }
                ),
                "esperado CausalInterventionMarginExceeded, obtido {err:?}"
            );
        }

        // 6. loss_after - loss_before > max_loss_delta por sub-1e-6
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut rsi = healthy_rsi.clone();
            rsi.loss_before = 0.50;
            rsi.loss_after = 0.600_000_4;
            let err = gate
                .verify_transition(healthy_measured(), Some(&rsi), None)
                .expect_err("loss_after limítrofe deve falhar fechado via floor/ceil");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::LossDeltaExceeded,
                        ..
                    }
                ),
                "esperado LossDeltaExceeded, obtido {err:?}"
            );
        }

        // 7. entropy = min_entropy - 0.0000004
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut rsi = healthy_rsi.clone();
            rsi.entropy = bounds.min_entropy - 0.000_000_4;
            let err = gate
                .verify_transition(healthy_measured(), Some(&rsi), None)
                .expect_err("entropy = min_entropy - 0.0000004 deve falhar fechado");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::EntropyOutOfBounds,
                        ..
                    }
                ),
                "esperado EntropyOutOfBounds (abaixo do mínimo), obtido {err:?}"
            );
        }

        // 8. entropy = max_entropy + 0.0000004
        {
            let gate = FormalGate::new(Box::new(ConstitutionalTestValidator));
            let mut rsi = healthy_rsi;
            rsi.entropy = bounds.max_entropy + 0.000_000_4;
            let err = gate
                .verify_transition(healthy_measured(), Some(&rsi), None)
                .expect_err("entropy = max_entropy + 0.0000004 deve falhar fechado");
            assert!(
                matches!(
                    err,
                    DaemonError::FormalVerificationRejected {
                        verdict: AgiVerdictCode::EntropyOutOfBounds,
                        ..
                    }
                ),
                "esperado EntropyOutOfBounds (acima do máximo), obtido {err:?}"
            );
        }
    }
}
