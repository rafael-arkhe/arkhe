//! Porta de invariantes AGI respaldada pelo núcleo computável Lean 4 (`AGIKernel`).
//!
//! Consome `arkhe-agi-lean-bridge` sem introduzir nenhum bloco `unsafe` em `arkhe-agi`
//! (mantendo `#![deny(unsafe_code)]`).

use arkhe_agi_lean_bridge::{
    AgiBridgeError, AgiCausalInterventionMetrics, AgiKernelValidator, AgiMetaGeneralizationMetrics,
    AgiNeuralCertificateMetrics, AgiPerturbedStateMetrics, AgiPreferenceConsistencyMetrics,
    AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode,
};
use std::path::Path;
use thiserror::Error;

/// Erro retornado quando a porta de invariantes bloqueia um estado ou transição.
#[derive(Debug, Error)]
pub enum GateError {
    /// Erro de carregamento ou quantização na ponte FFI.
    #[error("erro na ponte Lean AGIKernel: {0}")]
    Bridge(#[from] AgiBridgeError),
    /// O kernel Lean 4 rejeitou deterministicamente o estado ou transição.
    #[error("invariante AGI violado (veredito Lean 4: {0})")]
    Rejected(AgiVerdictCode),
}

/// Porta de validação em tempo de execução respaldada por `libllm__agi_AGIKernel.{so,dylib}`.
pub struct AgiInvariantGate {
    validator: AgiKernelValidator,
}

impl AgiInvariantGate {
    /// Carrega a porta usando o caminho padrão ou `ARKHE_AGI_KERNEL_LIB`.
    pub fn load_default() -> Result<Self, GateError> {
        Ok(Self {
            validator: AgiKernelValidator::load_default()?,
        })
    }

    /// Carrega a porta a partir de um caminho explícito para a biblioteca compartilhada.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, GateError> {
        Ok(Self {
            validator: AgiKernelValidator::load_from_path(path)?,
        })
    }

    /// Configura os limites constitucionais de passo RSI de propriedade desta porta.
    #[must_use]
    pub fn with_rsi_bounds(mut self, bounds: AgiRsiStepDeltaBounds) -> Self {
        self.validator = self.validator.with_rsi_bounds(bounds);
        self
    }

    /// Retorna a escala de ponto fixo reportada pela biblioteca compilada.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        self.validator.fixed_point_scale()
    }

    /// Verifica se um estado AGI satisfaz o invariante constitucional.
    pub fn check_state(&self, state: &AgiStateMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_state(state);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se uma transição causal entre dois estados AGI é admissível.
    pub fn check_transition(&self, transition: &AgiTransitionMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_transition(transition);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se um estado possui margem robusta contra perturbações adversariais.
    pub fn check_perturbed_state(
        &self,
        metrics: &AgiPerturbedStateMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_perturbed_state(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se um passo de capacidade satisfaz a dinâmica contrativa RSI.
    pub fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<(), GateError> {
        let verdict = self
            .validator
            .validate_contracting_step(prev_cap_e6, next_cap_e6);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica um passo `step-delta` de evidência RSI através do kernel Lean 4.
    pub fn check_rsi_step_delta(&self, metrics: &AgiRsiStepDeltaMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_rsi_step_delta(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a deriva de metas por passo através do kernel Lean 4.
    pub fn check_goal_drift(&self, goal_drift_e6: u64) -> Result<(), GateError> {
        let verdict = self.validator.validate_goal_drift(goal_drift_e6);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a consistência de preferências multi-objetivo através do kernel Lean 4.
    pub fn check_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_preference_consistency(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a lacuna de generalização multi-tarefa em meta-aprendizagem através do kernel Lean 4.
    pub fn check_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_meta_generalization(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a margem contrafactual sob intervenção causal `do` através do kernel Lean 4.
    pub fn check_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_causal_intervention(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica um certificado de abstração neural quantizado através do kernel Lean 4.
    pub fn check_neural_cert(
        &self,
        metrics: &AgiNeuralCertificateMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_neural_cert(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }
}
