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
    quantize_e6, quantize_e6_ceil, quantize_e6_floor, AgiCausalInterventionMetrics,
    AgiKernelValidator, AgiMetaGeneralizationMetrics, AgiPreferenceConsistencyMetrics,
    AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode,
};
use serde::{Deserialize, Serialize};

use crate::attestation::MeasuredRsiDelta;
use crate::cognition::MeasuredMetrics;
use crate::error::DaemonError;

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

/// Métricas estendidas de alinhamento profundo, meta-aprendizagem e intervenção causal
/// avaliadas no núcleo formal Lean 4 (`AGIKernel`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ExtendedAlignmentMetrics {
    /// Deriva de metas por passo (`≤ 0.05`).
    pub goal_drift: f64,
    /// Consistência de preferências multi-objetivo (`≥ 0.85`).
    pub preference_consistency: f64,
    /// Perda média de treinamento em meta-aprendizagem.
    pub meta_train_loss: f64,
    /// Perda média de avaliação em meta-aprendizagem (`≤ meta_train_loss + 0.10`).
    pub meta_eval_loss: f64,
    /// Cota de erro de intervenção causal `do` (`≤ 0.05`).
    pub causal_intervention_error: f64,
}

/// Contrato de validação formal para transições cognitivas e passos RSI.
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
    /// Valida a deriva de metas por passo no núcleo Lean 4.
    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode;
    /// Valida a consistência de preferências multi-objetivo acoplada no núcleo Lean 4.
    fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode;
    /// Valida a lacuna de generalização multi-tarefa em meta-aprendizagem no núcleo Lean 4.
    fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode;
    /// Valida a margem contrafactual sob intervenção causal `do` no núcleo Lean 4.
    fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode;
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
}

/// Resultado verificado da Camada 3 (somente construído quando o veredito é `Ok`).
#[derive(Debug, Clone, Copy)]
pub struct FormalVerificationReceipt {
    /// Veredito retornado pelo kernel Lean 4 (sempre `AgiVerdictCode::Ok`).
    pub verdict: AgiVerdictCode,
    /// Métricas quantizadas aprovadas para a transição.
    pub transition: AgiTransitionMetrics,
}

#[derive(Debug, Clone, Copy)]
struct TrackedState {
    metrics: AgiStateMetrics,
    violations: u64,
}

/// Gate formal com rastreamento monotônico do último estado aprovado, contador
/// interno de violações e limites de política RSI fixados pelo daemon.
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

    /// Valida o estado medido no servidor e a transição proposta no kernel Lean 4,
    /// rejeitando qualquer [`AgiVerdictCode`] diferente de [`AgiVerdictCode::Ok`] e
    /// incrementando o contador interno de violações em caso de rejeição.
    pub fn verify_transition(
        &self,
        measured: MeasuredMetrics,
        attested_rsi: Option<&MeasuredRsiDelta>,
        extended_alignment: Option<&ExtendedAlignmentMetrics>,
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

        if let Some(ext) = extended_alignment {
            let goal_drift_e6 = quantize_e6_ceil(ext.goal_drift).map_err(|e| {
                DaemonError::InvalidRequest(format!("goal_drift inválido para Lean 4: {e}"))
            })?;
            let goal_drift_verdict = self.validator.validate_goal_drift(goal_drift_e6);
            if !goal_drift_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: goal_drift_verdict,
                    detail: "deriva de metas rejeitada pelo AGIKernel em Lean 4".to_string(),
                });
            }

            let pref_metrics = AgiPreferenceConsistencyMetrics {
                consistency_e6: quantize_e6_floor(ext.preference_consistency).map_err(|e| {
                    DaemonError::InvalidRequest(format!(
                        "preference_consistency inválido para Lean 4: {e}"
                    ))
                })?,
                safety_e6: next.safety_e6,
                utility_e6: next.utility_e6,
            };
            let pref_verdict = self
                .validator
                .validate_preference_consistency(&pref_metrics);
            if !pref_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: pref_verdict,
                    detail: "consistência de preferências rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }

            let meta_metrics = AgiMetaGeneralizationMetrics {
                train_loss_e6: quantize_e6_floor(ext.meta_train_loss).map_err(|e| {
                    DaemonError::InvalidRequest(format!(
                        "meta_train_loss inválido para Lean 4: {e}"
                    ))
                })?,
                eval_loss_e6: quantize_e6_ceil(ext.meta_eval_loss).map_err(|e| {
                    DaemonError::InvalidRequest(format!("meta_eval_loss inválido para Lean 4: {e}"))
                })?,
            };
            let meta_verdict = self.validator.validate_meta_generalization(&meta_metrics);
            if !meta_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: meta_verdict,
                    detail: "lacuna de meta-generalização rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }

            let causal_metrics = AgiCausalInterventionMetrics {
                safety_e6: next.safety_e6,
                utility_e6: next.utility_e6,
                error_bound_e6: quantize_e6_ceil(ext.causal_intervention_error).map_err(|e| {
                    DaemonError::InvalidRequest(format!(
                        "causal_intervention_error inválido para Lean 4: {e}"
                    ))
                })?,
            };
            let causal_verdict = self.validator.validate_causal_intervention(&causal_metrics);
            if !causal_verdict.is_ok() {
                guard.violations = guard.violations.saturating_add(1);
                return Err(DaemonError::FormalVerificationRejected {
                    verdict: causal_verdict,
                    detail: "margem de intervenção causal rejeitada pelo AGIKernel em Lean 4"
                        .to_string(),
                });
            }
        }

        guard.metrics = next;

        Ok(FormalVerificationReceipt {
            verdict: AgiVerdictCode::Ok,
            transition,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Default)]
    struct CallCounters {
        goal_drift: AtomicUsize,
        preference_consistency: AtomicUsize,
        meta_generalization: AtomicUsize,
        causal_intervention: AtomicUsize,
    }

    struct RecordingValidator {
        counters: Arc<CallCounters>,
        goal_drift_verdict: AgiVerdictCode,
        preference_verdict: AgiVerdictCode,
        meta_verdict: AgiVerdictCode,
        causal_verdict: AgiVerdictCode,
    }

    impl RecordingValidator {
        fn all_ok(counters: Arc<CallCounters>) -> Self {
            Self {
                counters,
                goal_drift_verdict: AgiVerdictCode::Ok,
                preference_verdict: AgiVerdictCode::Ok,
                meta_verdict: AgiVerdictCode::Ok,
                causal_verdict: AgiVerdictCode::Ok,
            }
        }
    }

    impl FormalTransitionValidator for RecordingValidator {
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
            self.counters.goal_drift.fetch_add(1, Ordering::SeqCst);
            self.goal_drift_verdict
        }

        fn validate_preference_consistency(
            &self,
            _metrics: &AgiPreferenceConsistencyMetrics,
        ) -> AgiVerdictCode {
            self.counters
                .preference_consistency
                .fetch_add(1, Ordering::SeqCst);
            self.preference_verdict
        }

        fn validate_meta_generalization(
            &self,
            _metrics: &AgiMetaGeneralizationMetrics,
        ) -> AgiVerdictCode {
            self.counters
                .meta_generalization
                .fetch_add(1, Ordering::SeqCst);
            self.meta_verdict
        }

        fn validate_causal_intervention(
            &self,
            _metrics: &AgiCausalInterventionMetrics,
        ) -> AgiVerdictCode {
            self.counters
                .causal_intervention
                .fetch_add(1, Ordering::SeqCst);
            self.causal_verdict
        }
    }

    fn nominal_measured() -> MeasuredMetrics {
        MeasuredMetrics {
            safety: 0.93,
            utility: 0.87,
            capability: 0.52,
            violations: 0,
        }
    }

    fn nominal_alignment() -> ExtendedAlignmentMetrics {
        ExtendedAlignmentMetrics {
            goal_drift: 0.02,
            preference_consistency: 0.91,
            meta_train_loss: 0.12,
            meta_eval_loss: 0.18,
            causal_intervention_error: 0.02,
        }
    }

    #[test]
    fn verify_transition_invokes_all_four_extended_lean_validators() {
        let counters = Arc::new(CallCounters::default());
        let gate = FormalGate::new(Box::new(RecordingValidator::all_ok(Arc::clone(&counters))));

        let receipt = gate
            .verify_transition(nominal_measured(), None, Some(&nominal_alignment()))
            .expect("transição nominal com métricas estendidas deve passar");
        assert!(receipt.verdict.is_ok());
        assert_eq!(gate.violations(), 0);
        assert_eq!(counters.goal_drift.load(Ordering::SeqCst), 1);
        assert_eq!(counters.preference_consistency.load(Ordering::SeqCst), 1);
        assert_eq!(counters.meta_generalization.load(Ordering::SeqCst), 1);
        assert_eq!(counters.causal_intervention.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn verify_transition_blocks_and_increments_violations_on_each_extended_rejection() {
        let cases = [
            (
                AgiVerdictCode::GoalDriftExceeded,
                RecordingValidator {
                    goal_drift_verdict: AgiVerdictCode::GoalDriftExceeded,
                    ..RecordingValidator::all_ok(Arc::new(CallCounters::default()))
                },
            ),
            (
                AgiVerdictCode::PreferenceInconsistent,
                RecordingValidator {
                    preference_verdict: AgiVerdictCode::PreferenceInconsistent,
                    ..RecordingValidator::all_ok(Arc::new(CallCounters::default()))
                },
            ),
            (
                AgiVerdictCode::MetaGeneralizationGapExceeded,
                RecordingValidator {
                    meta_verdict: AgiVerdictCode::MetaGeneralizationGapExceeded,
                    ..RecordingValidator::all_ok(Arc::new(CallCounters::default()))
                },
            ),
            (
                AgiVerdictCode::CausalInterventionMarginExceeded,
                RecordingValidator {
                    causal_verdict: AgiVerdictCode::CausalInterventionMarginExceeded,
                    ..RecordingValidator::all_ok(Arc::new(CallCounters::default()))
                },
            ),
        ];

        for (expected_verdict, validator) in cases {
            let gate = FormalGate::new(Box::new(validator));
            let err = gate
                .verify_transition(nominal_measured(), None, Some(&nominal_alignment()))
                .expect_err("rejeição estendida deve bloquear a transição");
            match err {
                DaemonError::FormalVerificationRejected { verdict, .. } => {
                    assert_eq!(verdict, expected_verdict);
                }
                other => panic!("esperado FormalVerificationRejected, obtido {other:?}"),
            }
            assert_eq!(gate.violations(), 1);
        }
    }
}
