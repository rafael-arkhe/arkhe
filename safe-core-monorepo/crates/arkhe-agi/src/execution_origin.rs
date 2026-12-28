//! Contratos e verificação de origem de execução e atestação TEE para o [`crate::executor::ToolRegistry`].
//!
//! Define a fronteira de agência ([`AgencyThreshold`]), o recibo de atestação TEE selado
//! ([`VerifiedTeeReceipt`]) e a origem de execução do modelo ([`ModelExecutionOrigin`]).

use crate::executor::ToolError;
use arkhe_inference::{AllowedInterface, AttestedEvidentiaryAnchoring, OpenWeightBundleSpec};
use serde::{Deserialize, Serialize};

/// Fronteira de agência tipada para ferramentas registradas no [`crate::executor::ToolRegistry`].
///
/// Separa chamadas puramente consultivas/epistêmicas ([`Self::EpistemicAdvisory`])
/// de ferramentas com capacidade executável/infraestrutural
/// ([`Self::InfrastructuralExecutable`], padrão fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgencyThreshold {
    /// Ferramenta puramente epistêmica/consultiva, sem efeito colateral infraestrutural.
    EpistemicAdvisory,
    /// Ferramenta executável com impacto infraestrutural (exige atestação TEE para modelos open-weight).
    InfrastructuralExecutable,
}

/// Recibo de atestação TEE selado e verificado para a fronteira
/// [`AgencyThreshold::InfrastructuralExecutable`].
///
/// Todos os campos são privados e o tipo não deriva `Deserialize`, impedindo a
/// construção arbitrária via struct literal (ex.: `dual_tee_verified: true`) ou
/// desserialização não verificada. Instâncias só podem ser obtidas pelo
/// construtor verificador [`Self::verify_anchoring`]:
///
/// ```compile_fail
/// use arkhe_agi::executor::VerifiedTeeReceipt;
///
/// let _forged = VerifiedTeeReceipt {
///     tee_quote: "TDX:1111111111111111".to_string(),
///     h4_enclave_measurement: "h4".to_string(),
///     fs_enclave_measurement: "fs".to_string(),
///     weights_integrity_hash: "22".repeat(32),
///     evidence_digest: "33".repeat(32),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedTeeReceipt {
    tee_quote: String,
    h4_enclave_measurement: String,
    fs_enclave_measurement: String,
    weights_integrity_hash: String,
    evidence_digest: String,
}

impl VerifiedTeeReceipt {
    /// Construtor verificador exclusivo: valida `anchoring` contra o `bundle`
    /// (`AllowedInterface::ExecutableWithTee`, cotação TEE, integridade dos pesos
    /// e digest evidencial) e exige medições não vazias dos enclaves `H4` e `FS`.
    pub fn verify_anchoring(
        anchoring: &AttestedEvidentiaryAnchoring,
        bundle: &OpenWeightBundleSpec,
        h4_enclave_measurement: &str,
        fs_enclave_measurement: &str,
    ) -> Result<Self, ToolError> {
        if bundle.allowed_interface != AllowedInterface::ExecutableWithTee {
            return Err(ToolError::AgencyThresholdDenied {
                tool: "tee-receipt".to_string(),
                threshold: AgencyThreshold::InfrastructuralExecutable,
                reason: format!(
                    "bundle open-weight não autoriza ExecutableWithTee (allowed_interface={:?})",
                    bundle.allowed_interface
                ),
            });
        }
        anchoring
            .validate_for_bundle(bundle)
            .map_err(|err| ToolError::AgencyThresholdDenied {
                tool: "tee-receipt".to_string(),
                threshold: AgencyThreshold::InfrastructuralExecutable,
                reason: format!("ancoragem TEE rejeitada: {err}"),
            })?;
        let h4 = h4_enclave_measurement.trim();
        let fs = fs_enclave_measurement.trim();
        if h4.is_empty() || fs.is_empty() {
            return Err(ToolError::AgencyThresholdDenied {
                tool: "tee-receipt".to_string(),
                threshold: AgencyThreshold::InfrastructuralExecutable,
                reason: "medições de enclave H4/FS ausentes na atestação TEE".to_string(),
            });
        }
        Ok(Self {
            tee_quote: anchoring.tee_quote.clone(),
            h4_enclave_measurement: h4.to_string(),
            fs_enclave_measurement: fs.to_string(),
            weights_integrity_hash: anchoring.weights_integrity_hash.clone(),
            evidence_digest: anchoring.evidence_digest.clone(),
        })
    }

    /// Cotação TEE validada (`SGX:`, `TDX:`, `WAVS:` ou hex >= 32 bytes).
    pub fn tee_quote(&self) -> &str {
        &self.tee_quote
    }

    /// Medição verificada do enclave `H4`.
    pub fn h4_enclave_measurement(&self) -> &str {
        &self.h4_enclave_measurement
    }

    /// Medição verificada do enclave `FS`.
    pub fn fs_enclave_measurement(&self) -> &str {
        &self.fs_enclave_measurement
    }

    /// Digest de integridade dos pesos vinculado à ancoragem TEE.
    pub fn weights_integrity_hash(&self) -> &str {
        &self.weights_integrity_hash
    }

    /// Digest da evidência/recibo ancorado no enclave TEE.
    pub fn evidence_digest(&self) -> &str {
        &self.evidence_digest
    }
}

/// Origem de execução do modelo associada a uma invocação no [`crate::executor::ToolRegistry`].
///
/// Os campos são privados e o tipo não deriva `Deserialize`, garantindo que
/// `tee_receipt` só contenha recibos selados por [`VerifiedTeeReceipt::verify_anchoring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelExecutionOrigin {
    /// Identificador do modelo que originou o `ToolCall`.
    model_id: String,
    /// Indica se a inferência originou-se de um modelo open-weight.
    is_open_weight: bool,
    /// Recibo de atestação TEE selado e verificado (`MTACE -> {H4, FS}`), quando disponível.
    tee_receipt: Option<VerifiedTeeReceipt>,
}

impl ModelExecutionOrigin {
    /// Cria origem de modelo open-weight sem atestação TEE verificada.
    pub fn open_weight_unattested(model_id: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
            is_open_weight: true,
            tee_receipt: None,
        }
    }

    /// Cria origem de modelo open-weight acompanhada de recibo TEE selado e verificado.
    pub fn open_weight_with_tee(
        model_id: impl Into<String>,
        tee_receipt: VerifiedTeeReceipt,
    ) -> Self {
        Self {
            model_id: model_id.into(),
            is_open_weight: true,
            tee_receipt: Some(tee_receipt),
        }
    }

    /// Cria origem de modelo fechado/atestado fora do perfil open-weight.
    pub fn attested_proprietary(model_id: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
            is_open_weight: false,
            tee_receipt: None,
        }
    }

    /// Identificador do modelo que originou a invocação.
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Indica se a origem corresponde a um modelo open-weight.
    pub const fn is_open_weight(&self) -> bool {
        self.is_open_weight
    }

    /// Retorna o recibo TEE selado e verificado, quando presente.
    pub fn tee_receipt(&self) -> Option<&VerifiedTeeReceipt> {
        self.tee_receipt.as_ref()
    }

    /// Indica se a origem possui recibo TEE selado e criptograficamente verificado.
    pub const fn has_verified_tee(&self) -> bool {
        self.tee_receipt.is_some()
    }
}
