//! Tool advertisement and dispatch — the `ToolCall` half of the turn.
//!
//! An [`InferenceEngine`](arkhe_inference::InferenceEngine) can answer in two
//! ways: with content, or with a request to call a tool. `AgiCoordinator`
//! handles the second by advertising every registered [`Tool`] to the engine
//! on each request (`InferenceRequest::tools`) and dispatching whatever
//! comes back:
//!
//! - a tool that ran has its output appended to the response as
//!   `[tool:<name>] <output>`;
//! - a tool that failed has its error appended as `[tool:<name> failed]
//!   <reason>` and the turn *continues* — a broken tool must not turn into a
//!   failed turn, because the model's own answer is still a valid answer.
//!
//! That second path is why [`ToolRegistry::execute`] returns a `Result`
//! rather than panicking on an unknown name: `does_not_exist` is something a
//! model does, not something a program should crash on.
//!
//! # Why the registry has interior mutability
//!
//! `AgiCoordinator` holds a [`ToolRegistry`] as an ordinary field and shares
//! itself across tasks, so `AgiCoordinator::register_tool` takes `&self` and
//! `ToolRegistry::register` has to as well. The registry wraps its tool list
//! in an `RwLock` and never holds that lock across a tool's own `await` — a
//! slow HTTP fetch inside one call must not block registering another tool.
//!
//! # Signature, and what it does not do
//!
//! A [`Tool`] describes itself ([`Tool::definition`], fresh on every call)
//! and executes against the arguments of one call ([`Tool::execute`]). It is
//! *not* given the [`ToolCall`]'s `id`: that belongs to the engine that
//! minted it, and a tool has nothing to say about which turn the call came
//! from. Validating arguments is each tool's own job — there is no schema
//! validator here, so a tool that advertises a `url` parameter must also be
//! the one that rejects a call without one, as
//! [`FetchUrlTool`] does with [`ToolError::InvalidArguments`].

pub(crate) use crate::builtin_tools::{
    build_no_redirect_http_client, parse_http_url, validate_allowed_host,
};
pub use crate::builtin_tools::{
    CodeInterpreterLimits, CodeInterpreterOutput, CodeInterpreterRequest, CodeInterpreterTool,
    FetchUrlTool, CODE_INTERPRETER_CAPABILITY, DEFAULT_CODE_INTERPRETER_MAX_FUEL,
    DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES, DEFAULT_CODE_INTERPRETER_TIMEOUT_MS,
    DEFAULT_FETCH_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, MAX_CODE_INTERPRETER_FUEL,
    MAX_CODE_INTERPRETER_MEMORY_BYTES, MAX_CODE_INTERPRETER_TIMEOUT_MS,
    WASM_LINEAR_MEMORY_PAGE_BYTES,
};
pub use crate::finality::{
    canonical_tool_definition_sha256, DualTeeAttestation, FinalitySubstrate, FormalAnchorBinding,
    GateSignature, GateStage, HandleLifecycleState, PinnedToolSchema, ReceiptSignatureChain,
    ReconciliationStatus, Ring3Level,
};

use crate::compliance::{EgressDlpPolicy, FinalitySequencerLedger, Gov2Mandate, R0SignedReceipt};
use crate::prompt_guard::{PromptGuard, ScreenOutcome};
use arkhe_inference::{
    AllowedInterface, AttestedEvidentiaryAnchoring, OpenWeightBundleSpec, ToolCall, ToolDefinition,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, RwLock as StdRwLock};
use thiserror::Error;
use tracing::warn;

/// Fronteira de agência tipada para ferramentas registradas no [`ToolRegistry`].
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

/// Origem de execução do modelo associada a uma invocação no [`ToolRegistry`].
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
}

/// One capability the coordinator can advertise and dispatch to.
///
/// Object-safe, `Send + Sync + 'static`, and async by way of `async-trait`:
/// a registry stores `Arc<dyn Tool>` and executes tools from whichever task
/// is processing the turn.
///
/// ```no_run
/// use arkhe_agi::executor::{Tool, ToolError, ToolRegistry};
/// use arkhe_inference::{ToolCall, ToolDefinition};
/// use serde_json::Value;
///
/// struct Echo;
///
/// #[async_trait::async_trait]
/// impl Tool for Echo {
///     fn definition(&self) -> ToolDefinition {
///         ToolDefinition {
///             name: "echo".to_string(),
///             description: "Repeats its `text` argument".to_string(),
///             parameters: serde_json::json!({
///                 "type": "object",
///                 "properties": { "text": { "type": "string" } },
///                 "required": ["text"],
///             }),
///         }
///     }
///
///     async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
///         let text = arguments
///             .get("text")
///             .and_then(Value::as_str)
///             .ok_or_else(|| ToolError::InvalidArguments {
///                 tool: "echo".to_string(),
///                 reason: "expected a `text` string argument".to_string(),
///             })?;
///         Ok(text.to_uppercase())
///     }
/// }
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// use arkhe_agi::executor::ModelExecutionOrigin;
///
/// let registry = ToolRegistry::new();
/// registry.register(Echo).await;
///
/// let call = ToolCall {
///     id: "call-1".to_string(),
///     name: "echo".to_string(),
///     arguments: serde_json::json!({ "text": "hi" }),
/// };
/// let origin = ModelExecutionOrigin::attested_proprietary("arkhe-attested-v1");
/// assert_eq!(registry.execute_with_origin(&call, &origin).await.unwrap(), "HI");
/// # }
/// ```
#[async_trait::async_trait]
pub trait Tool: Send + Sync + 'static {
    /// How this tool is advertised to the inference engine.
    ///
    /// Called on every request rather than cached at registration, so a tool
    /// is free to describe itself differently per call (a parameter list
    /// that depends on configuration, say). `name` is what a `ToolCall` is
    /// matched against, and it is what the coordinator prints in
    /// `[tool:<name>]`.
    fn definition(&self) -> ToolDefinition;

    /// Classificação de agência desta ferramenta na fronteira [`AgencyThreshold`].
    ///
    /// Por padrão fail-closed, toda ferramenta é tratada como
    /// [`AgencyThreshold::InfrastructuralExecutable`] até declarar explicitamente
    /// [`AgencyThreshold::EpistemicAdvisory`].
    fn agency_threshold(&self) -> AgencyThreshold {
        AgencyThreshold::InfrastructuralExecutable
    }

    /// Runs this tool against the arguments one `ToolCall` carried.
    ///
    /// `Ok` is the tool's output as text — it is appended to the turn's
    /// response verbatim, so it should read as something worth showing a
    /// person, not as a debug dump. `Err` is everything else: unusable
    /// arguments ([`ToolError::InvalidArguments`]) or the tool running and
    /// failing ([`ToolError::Failed`]). Neither is fatal to the turn.
    async fn execute(&self, arguments: &Value) -> Result<String, ToolError>;
}

/// Everything that can go wrong while dispatching a tool call.
///
/// The distinction between variants is for the operator reading the log: a
/// missing tool and a broken tool are different problems with different
/// fixes. The coordinator treats them identically — the reason is appended
/// to the response and the turn goes on.
#[derive(Debug, Error)]
pub enum ToolError {
    /// No registered tool has this name. A model naming a tool that was
    /// never advertised, or misspelling one that was.
    #[error("no tool named `{name}` is registered")]
    NotFound {
        /// The name the call asked for, as it arrived.
        name: String,
    },

    /// The tool exists but could not read the arguments it was called with.
    #[error("tool `{tool}` could not read its arguments: {reason}")]
    InvalidArguments {
        /// The tool's name.
        tool: String,
        /// What was wrong with the arguments, in the tool's own words. It
        /// may quote the arguments back — they came from a model, not from
        /// a trusted source, and this string is only ever logged or shown,
        /// never parsed.
        reason: String,
    },

    /// The tool ran and failed: a transport error, a non-2xx status, a
    /// timeout, a backend that is down.
    #[error("tool `{tool}` failed: {reason}")]
    Failed {
        /// The tool's name.
        tool: String,
        /// What went wrong, including whatever the underlying library said.
        reason: String,
    },

    /// A definição em runtime da ferramenta divergiu do SHA-256 canônico fixado
    /// no registro (`MCP Tool Rug Pull`), falhando fechado em `G1`/`G5`.
    #[error(
        "tool `{tool}` schema pin mismatch (G1/G5 fail-closed): expected {expected_sha256}, got {actual_sha256}"
    )]
    SchemaPinMismatch {
        /// Nome da ferramenta cuja definição foi mutada em runtime.
        tool: String,
        /// SHA-256 canônico fixado no registro (`GOV3`/`GOV1`).
        expected_sha256: String,
        /// SHA-256 canônico observado em runtime.
        actual_sha256: String,
    },

    /// A definição ou execução da ferramenta foi rejeitada por política de
    /// controle de acesso ou triagem `C3`/`G1`/`G5`.
    #[error("tool `{tool}` rejected at {gate}: {reason}")]
    PolicyRejected {
        /// Nome da ferramenta bloqueada.
        tool: String,
        /// Gate responsável pela rejeição fail-closed (ex.: `"G1/G5"`).
        gate: &'static str,
        /// Motivo determinístico da rejeição.
        reason: String,
    },

    /// A chamada de ferramenta foi vetada fail-closed em `G5` por violação de
    /// DLP de saída (credencial, token canário ou exfiltração Markdown).
    #[error("FAIL_CLOSED: tool `{tool}` blocked by G5 egress DLP: {reason}")]
    DlpBlocked {
        /// Nome da ferramenta bloqueada.
        tool: String,
        /// Razão técnica do bloqueio DLP (sem ecoar o segredo bruto).
        reason: String,
    },

    /// A chamada de ferramenta foi vetada fail-closed pelo tripwire determinístico
    /// `GOV2 -> {TW4, TW5}` (ação ou recurso fora do mandato externo).
    #[error("FAIL_CLOSED: tool `{tool}` blocked by GOV2->TW5 mandate: {reason}")]
    MandateBlocked {
        /// Nome da ferramenta bloqueada.
        tool: String,
        /// Razão determinística do veto de mandato.
        reason: String,
    },

    /// O recibo `R0` foi rejeitado por `FS` (`G1–G6`, dual-epoch, `MTACE -> {H4, FS}` ou replay `H5 <-> FS`).
    #[error("FAIL_CLOSED: tool `{tool}` rejected R0 receipt: {reason}")]
    ReceiptRejected {
        /// Nome da ferramenta bloqueada.
        tool: String,
        /// Razão determinística da rejeição do recibo `R0`.
        reason: String,
    },

    /// A execução cruzou a fronteira fail-closed [`AgencyThreshold`] sem atestação TEE verificada.
    #[error("FAIL_CLOSED: tool `{tool}` blocked by AgencyThreshold ({threshold:?}): {reason}")]
    AgencyThresholdDenied {
        /// Nome da ferramenta bloqueada.
        tool: String,
        /// Classificação [`AgencyThreshold`] atribuída à ferramenta.
        threshold: AgencyThreshold,
        /// Razão determinística do bloqueio fail-closed.
        reason: String,
    },
}

/// Entrada interna do [`ToolRegistry`] contendo a ferramenta e seu esquema fixado
/// criptograficamente (`GOV3`/`GOV1`).
struct RegisteredTool {
    tool: Arc<dyn Tool>,
    pinned: PinnedToolSchema,
    agency_threshold: AgencyThreshold,
    quarantined_reason: Option<String>,
}

/// The tools one coordinator can advertise and dispatch to.
///
/// Empty by default (`ToolRegistry::new`), which is the right default for a
/// coordinator whose engine cannot emit tool calls: advertising nothing
/// costs nothing.
///
/// Toda ferramenta registrada tem o SHA-256 canônico de [`Tool::definition`]
/// fixado no registro (`GOV3`/`GOV1`) e inspecionado por [`PromptGuard`] (`C3`).
/// Qualquer mutação em runtime (`MCP Tool Rug Pull`) ou envenenamento na descrição
/// falha fechado em `G1`/`G5`.
pub struct ToolRegistry {
    /// In registration order, so `definitions` is stable across calls and a
    /// prompt sees the same tool list turn after turn.
    tools: tokio::sync::RwLock<Vec<RegisteredTool>>,
    /// Guarda determinístico `C3` usado para triar descrições e esquemas MCP.
    prompt_guard: PromptGuard,
    /// Época de política `GOV1` aplicada às fixações.
    policy_epoch: u64,
    /// Época independente de `G3 SafetyPlane` aplicada às fixações.
    safety_plane_epoch: u64,
    /// Política `GOV1` compartilhada para validação DLP de saída em `G5`.
    dlp_policy: Arc<StdRwLock<EgressDlpPolicy>>,
    /// Mandato externo determinístico `GOV2 -> {TW4, TW5}` opcional.
    gov2_mandate: StdRwLock<Option<Gov2Mandate>>,
    /// Livro-razão `H5 <-> FS` para proteção anti-replay `in-flight`/`consumed` de `R0`.
    fs_ledger: StdRwLock<FinalitySequencerLedger>,
    /// Origem de execução do modelo aplicada na verificação da fronteira [`AgencyThreshold`].
    model_origin: StdRwLock<Option<ModelExecutionOrigin>>,
}

impl ToolRegistry {
    /// A registry with no tools.
    pub fn new() -> Self {
        Self::with_shared_dlp_policy(Arc::new(StdRwLock::new(EgressDlpPolicy::default())))
    }

    /// Cria um registro de ferramentas em modo estritamente fail-closed para a
    /// fronteira [`AgencyThreshold`]: toda ferramenta
    /// [`AgencyThreshold::InfrastructuralExecutable`] é bloqueada com
    /// [`ToolError::AgencyThresholdDenied`] quando nenhum [`ModelExecutionOrigin`]
    /// for configurado ou propagado via [`Self::execute_with_origin`].
    pub fn new_fail_closed() -> Self {
        Self::new()
    }

    /// Indica se este registro exige [`ModelExecutionOrigin`] em modo fail-closed
    /// para ferramentas [`AgencyThreshold::InfrastructuralExecutable`].
    pub const fn requires_model_origin(&self) -> bool {
        true
    }

    /// Cria um registro de ferramentas vinculado a um handle compartilhado de [`EgressDlpPolicy`].
    pub fn with_shared_dlp_policy(dlp_policy: Arc<StdRwLock<EgressDlpPolicy>>) -> Self {
        Self {
            tools: tokio::sync::RwLock::new(Vec::new()),
            prompt_guard: PromptGuard::default(),
            policy_epoch: 1,
            safety_plane_epoch: 1,
            dlp_policy,
            gov2_mandate: StdRwLock::new(None),
            fs_ledger: StdRwLock::new(FinalitySequencerLedger::new()),
            model_origin: StdRwLock::new(None),
        }
    }

    /// Cria um registro de ferramentas vinculado explicitamente às épocas duplas
    /// (`policy_epoch` + `safety_plane_epoch`) e a um [`PromptGuard`].
    pub fn with_epochs(
        policy_epoch: u64,
        safety_plane_epoch: u64,
        prompt_guard: PromptGuard,
    ) -> Self {
        Self {
            tools: tokio::sync::RwLock::new(Vec::new()),
            prompt_guard,
            policy_epoch,
            safety_plane_epoch,
            dlp_policy: Arc::new(StdRwLock::new(EgressDlpPolicy::default())),
            gov2_mandate: StdRwLock::new(None),
            fs_ledger: StdRwLock::new(FinalitySequencerLedger::new()),
            model_origin: StdRwLock::new(None),
        }
    }

    /// Retorna as épocas duplas `(policy_epoch, safety_plane_epoch)` ativas no registro.
    pub const fn epochs(&self) -> (u64, u64) {
        (self.policy_epoch, self.safety_plane_epoch)
    }

    /// Atualiza a política [`EgressDlpPolicy`] aplicada em `G5` antes do despacho de ferramentas.
    pub fn set_dlp_policy(&self, policy: EgressDlpPolicy) {
        if let Ok(mut guard) = self.dlp_policy.write() {
            *guard = policy;
        }
    }

    /// Retorna um snapshot da política [`EgressDlpPolicy`] ativa em `G5`.
    pub fn dlp_policy(&self) -> Result<EgressDlpPolicy, ToolError> {
        self.dlp_policy
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| ToolError::DlpBlocked {
                tool: "registry".to_string(),
                reason: "política EgressDlpPolicy indisponível (RwLock envenenado)".to_string(),
            })
    }

    /// Configura o mandato externo determinístico `GOV2 -> {TW4, TW5}` aplicado em `G5`.
    pub fn set_gov2_mandate(&self, mandate: Option<Gov2Mandate>) {
        if let Ok(mut guard) = self.gov2_mandate.write() {
            *guard = mandate;
        }
    }

    /// Configura a origem de execução do modelo aplicada na fronteira [`AgencyThreshold`].
    pub fn set_model_origin(&self, origin: Option<ModelExecutionOrigin>) {
        if let Ok(mut guard) = self.model_origin.write() {
            *guard = origin;
        }
    }

    /// Retorna o snapshot da origem de execução configurada no registro.
    pub fn model_origin(&self) -> Result<Option<ModelExecutionOrigin>, ToolError> {
        self.model_origin
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| ToolError::AgencyThresholdDenied {
                tool: "registry".to_string(),
                threshold: AgencyThreshold::InfrastructuralExecutable,
                reason: "origem do modelo indisponível (RwLock envenenado)".to_string(),
            })
    }

    /// Retorna a classificação [`AgencyThreshold`] registrada para a ferramenta `name`.
    pub async fn agency_threshold_of(&self, name: &str) -> Option<AgencyThreshold> {
        self.tools
            .read()
            .await
            .iter()
            .find(|entry| entry.pinned.name == name)
            .map(|entry| entry.agency_threshold)
    }

    /// Valida os argumentos de saída de um [`ToolCall`] em `G5` contra a política [`EgressDlpPolicy`].
    pub fn validate_tool_call_arguments(
        call: &ToolCall,
        policy: &EgressDlpPolicy,
    ) -> Result<(), ToolError> {
        scan_json_value_for_dlp(&call.arguments, policy, &call.name)
    }

    /// Verifica o recibo `R0` em `H5 <-> FS` (`in-flight` -> `consumed`) antes de executar o [`ToolCall`].
    pub async fn execute_with_r0(
        &self,
        call: &ToolCall,
        receipt: &R0SignedReceipt,
    ) -> Result<String, ToolError> {
        if receipt.action_type != call.name {
            return Err(ToolError::ReceiptRejected {
                tool: call.name.clone(),
                reason: format!(
                    "action_type do recibo R0 (`{}`) diverge da ferramenta solicitada (`{}`)",
                    receipt.action_type, call.name
                ),
            });
        }

        let policy = self.dlp_policy()?;
        {
            let mut ledger = self
                .fs_ledger
                .write()
                .map_err(|_| ToolError::ReceiptRejected {
                    tool: call.name.clone(),
                    reason: "livro-razão H5<->FS indisponível (RwLock envenenado)".to_string(),
                })?;
            ledger
                .begin_in_flight(receipt, &policy)
                .map_err(|err| ToolError::ReceiptRejected {
                    tool: call.name.clone(),
                    reason: err.to_string(),
                })?;
        }

        let exec_result = self.execute(call).await;

        let commit_res = {
            let mut ledger = self
                .fs_ledger
                .write()
                .map_err(|_| ToolError::ReceiptRejected {
                    tool: call.name.clone(),
                    reason: "livro-razão H5<->FS indisponível (RwLock envenenado)".to_string(),
                })?;
            ledger.commit_consumed(&receipt.receipt_id)
        };
        if let Err(err) = commit_res {
            return Err(ToolError::ReceiptRejected {
                tool: call.name.clone(),
                reason: err.to_string(),
            });
        }

        exec_result
    }

    /// Retorna um snapshot do livro-razão `H5 <-> FS` para inspeção de auditoria (`H5`, `L5`, `V1`).
    pub fn fs_ledger_snapshot(&self) -> Result<FinalitySequencerLedger, ToolError> {
        self.fs_ledger
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| ToolError::ReceiptRejected {
                tool: "registry".to_string(),
                reason: "livro-razão H5<->FS indisponível (RwLock envenenado)".to_string(),
            })
    }

    /// Registra `tool` de forma falível: rejeita imediatamente (fail-closed em
    /// `G1`/`G5`) definições MCP envenenadas ou auto-replicantes e retorna o
    /// [`PinnedToolSchema`] fixado em caso de aprovação.
    pub async fn try_register(
        &self,
        tool: impl Tool + 'static,
    ) -> Result<PinnedToolSchema, ToolError> {
        let threshold = tool.agency_threshold();
        self.try_register_with_threshold(tool, threshold).await
    }

    /// Registra `tool` de forma falível com classificação explícita de [`AgencyThreshold`].
    pub async fn try_register_with_threshold(
        &self,
        tool: impl Tool + 'static,
        agency_threshold: AgencyThreshold,
    ) -> Result<PinnedToolSchema, ToolError> {
        let definition = tool.definition();
        if let ScreenOutcome::Rejected { result } =
            self.prompt_guard.screen_tool_definition(&definition)
        {
            warn!(
                tool = %definition.name,
                matches = ?result.matches,
                "MCP tool definition rejected at registration (G1/G5 fail-closed)"
            );
            return Err(ToolError::PolicyRejected {
                tool: definition.name,
                gate: "G1/G5",
                reason: format!(
                    "definição MCP rejeitada pela triagem C3 (matches={:?})",
                    result.matches
                ),
            });
        }

        let pinned = PinnedToolSchema::from_definition(
            definition,
            self.policy_epoch,
            self.safety_plane_epoch,
            chrono::Utc::now().to_rfc3339(),
        );
        let entry = RegisteredTool {
            tool: Arc::new(tool),
            pinned: pinned.clone(),
            agency_threshold,
            quarantined_reason: None,
        };

        let mut tools = self.tools.write().await;
        match tools.iter_mut().find(|t| t.pinned.name == pinned.name) {
            Some(slot) => *slot = entry,
            None => tools.push(entry),
        }
        Ok(pinned)
    }

    /// Registers `tool` under the name in its [`Tool::definition`],
    /// pinning its canonical SHA-256 and screening its description via [`PromptGuard`].
    ///
    /// Caso a definição seja rejeitada na triagem `C3` (`G1`/`G5`), a ferramenta é
    /// colocada em quarentena: nunca é anunciada em [`Self::definitions`] e qualquer
    /// tentativa de [`Self::execute`] falha fechado com [`ToolError::PolicyRejected`].
    pub async fn register(&self, tool: impl Tool + 'static) {
        let threshold = tool.agency_threshold();
        self.register_with_threshold(tool, threshold).await;
    }

    /// Registra `tool` atribuindo explicitamente sua fronteira [`AgencyThreshold`].
    pub async fn register_with_threshold(
        &self,
        tool: impl Tool + 'static,
        agency_threshold: AgencyThreshold,
    ) {
        let definition = tool.definition();
        let quarantined_reason = match self.prompt_guard.screen_tool_definition(&definition) {
            ScreenOutcome::Allowed { .. } => None,
            ScreenOutcome::Rejected { result } => {
                warn!(
                    tool = %definition.name,
                    matches = ?result.matches,
                    "MCP tool definition quarantined at registration (G1/G5 fail-closed)"
                );
                Some(format!(
                    "definição MCP rejeitada pela triagem C3 (matches={:?})",
                    result.matches
                ))
            }
        };

        let pinned = PinnedToolSchema::from_definition(
            definition,
            self.policy_epoch,
            self.safety_plane_epoch,
            chrono::Utc::now().to_rfc3339(),
        );
        let entry = RegisteredTool {
            tool: Arc::new(tool),
            pinned,
            agency_threshold,
            quarantined_reason,
        };

        let mut tools = self.tools.write().await;
        match tools
            .iter_mut()
            .find(|t| t.pinned.name == entry.pinned.name)
        {
            Some(slot) => *slot = entry,
            None => tools.push(entry),
        }
    }

    /// Definitions of every registered tool whose live definition still matches
    /// its pinned canonical SHA-256 and passes `C3` screening, in registration order.
    ///
    /// Ferramentas em quarentena ou mutadas em runtime (`MCP Tool Rug Pull`) são
    /// omitidas de forma fail-closed e nunca expostas ao modelo.
    pub async fn definitions(&self) -> Vec<ToolDefinition> {
        let tools = self.tools.read().await;
        let mut safe_defs = Vec::with_capacity(tools.len());
        for entry in tools.iter() {
            if let Some(reason) = &entry.quarantined_reason {
                warn!(
                    tool = %entry.pinned.name,
                    reason = %reason,
                    "Omitindo ferramenta em quarentena de InferenceRequest::tools (G1/G5)"
                );
                continue;
            }
            let live = entry.tool.definition();
            if let Err(err) = entry.pinned.verify_live_definition(&live) {
                warn!(
                    tool = %entry.pinned.name,
                    error = %err,
                    "MCP Tool Rug Pull detectado em definitions(); ferramenta suprimida (G1/G5)"
                );
                continue;
            }
            if let ScreenOutcome::Rejected { result } =
                self.prompt_guard.screen_tool_definition(&live)
            {
                warn!(
                    tool = %entry.pinned.name,
                    matches = ?result.matches,
                    "Definição de ferramenta rejeitada por C3 em definitions(); ferramenta suprimida"
                );
                continue;
            }
            safe_defs.push(entry.pinned.definition.clone());
        }
        safe_defs
    }

    /// Retorna o [`PinnedToolSchema`] fixado para `name`, se registrado.
    pub async fn pinned_schema(&self, name: &str) -> Option<PinnedToolSchema> {
        self.tools
            .read()
            .await
            .iter()
            .find(|entry| entry.pinned.name == name)
            .map(|entry| entry.pinned.clone())
    }

    /// Retorna todos os esquemas fixados válidos (não quarentenados e íntegros).
    pub async fn pinned_schemas(&self) -> Vec<PinnedToolSchema> {
        let tools = self.tools.read().await;
        tools
            .iter()
            .filter(|entry| {
                entry.quarantined_reason.is_none()
                    && entry
                        .pinned
                        .verify_live_definition(&entry.tool.definition())
                        .is_ok()
            })
            .map(|entry| entry.pinned.clone())
            .collect()
    }

    /// How many tools are registered.
    pub async fn len(&self) -> usize {
        self.tools.read().await.len()
    }

    /// Whether no tools are registered.
    pub async fn is_empty(&self) -> bool {
        self.tools.read().await.is_empty()
    }

    /// Dispatches `call` to the registered tool with that name after verifying
    /// its pinned canonical SHA-256 and `C3` description screening (`G1`/`G5`).
    ///
    /// [`ToolError::DlpBlocked`] when `G5` egress DLP detects a credential,
    /// canary token, or Markdown exfiltration payload in `call.arguments`;
    /// [`ToolError::MandateBlocked`] when an active `GOV2 -> {TW4, TW5}`
    /// mandate rejects `call.name` or extracted `resource_ids`;
    /// [`ToolError::NotFound`] for a name nothing was registered under;
    /// [`ToolError::SchemaPinMismatch`] on runtime schema mutation (`MCP Tool Rug Pull`);
    /// [`ToolError::PolicyRejected`] on poisoned descriptions.
    /// Dispatches `call` to the registered tool using a specific [`ModelExecutionOrigin`]
    /// to enforce [`AgencyThreshold`].
    pub async fn execute_with_origin(
        &self,
        call: &ToolCall,
        origin: &ModelExecutionOrigin,
    ) -> Result<String, ToolError> {
        self.execute_inner(call, Some(origin)).await
    }

    /// Dispatches `call` to the registered tool using the registry's configured
    /// [`ModelExecutionOrigin`] (if any) and enforcing [`AgencyThreshold`].
    pub async fn execute(&self, call: &ToolCall) -> Result<String, ToolError> {
        let origin = self.model_origin()?;
        self.execute_inner(call, origin.as_ref()).await
    }

    fn verify_agency_threshold(
        &self,
        tool_name: &str,
        threshold: AgencyThreshold,
        origin: Option<&ModelExecutionOrigin>,
    ) -> Result<(), ToolError> {
        if threshold == AgencyThreshold::EpistemicAdvisory {
            return Ok(());
        }
        let Some(origin) = origin else {
            return Err(ToolError::AgencyThresholdDenied {
                tool: tool_name.to_string(),
                threshold,
                reason: "ModelExecutionOrigin ausente para ferramenta InfrastructuralExecutable (fail-closed)"
                    .to_string(),
            });
        };
        if !origin.is_open_weight {
            return Ok(());
        }
        match &origin.tee_receipt {
            Some(_) => Ok(()),
            None => Err(ToolError::AgencyThresholdDenied {
                tool: tool_name.to_string(),
                threshold,
                reason: format!(
                    "modelo open-weight `{}` bloqueado em ferramenta infraestrutural sem recibo TEE verificado",
                    origin.model_id
                ),
            }),
        }
    }

    async fn execute_inner(
        &self,
        call: &ToolCall,
        origin: Option<&ModelExecutionOrigin>,
    ) -> Result<String, ToolError> {
        // Portão G5: valida argumentos de saída do ToolCall antes de qualquer despacho.
        let policy = self.dlp_policy()?;
        Self::validate_tool_call_arguments(call, &policy)?;

        // Tripwire determinístico GOV2 -> {TW4, TW5}: valida action_type + resource_ids
        // contra o mandato externo (nunca autodeclarado em call.arguments).
        let mandate = self
            .gov2_mandate
            .read()
            .map_err(|_| ToolError::MandateBlocked {
                tool: call.name.clone(),
                reason: "mandato GOV2 indisponível (RwLock envenenado)".to_string(),
            })?
            .clone();
        if let Some(mandate) = mandate {
            let resource_ids = extract_deterministic_resource_ids(call);
            mandate
                .verify_tripwire(&call.name, &resource_ids)
                .map_err(|err| ToolError::MandateBlocked {
                    tool: call.name.clone(),
                    reason: err.to_string(),
                })?;
        }

        let lookup = {
            let tools = self.tools.read().await;
            tools
                .iter()
                .find(|t| t.pinned.name == call.name)
                .map(|entry| {
                    (
                        Arc::clone(&entry.tool),
                        entry.pinned.clone(),
                        entry.agency_threshold,
                        entry.quarantined_reason.clone(),
                    )
                })
        };

        let (tool, pinned, agency_threshold, quarantined_reason) = match lookup {
            Some(found) => found,
            None => {
                return Err(ToolError::NotFound {
                    name: call.name.clone(),
                });
            }
        };

        if let Some(reason) = quarantined_reason {
            return Err(ToolError::PolicyRejected {
                tool: call.name.clone(),
                gate: "G1/G5",
                reason,
            });
        }

        self.verify_agency_threshold(&call.name, agency_threshold, origin)?;

        let live_definition = tool.definition();
        pinned.verify_live_definition(&live_definition)?;

        if let ScreenOutcome::Rejected { result } =
            self.prompt_guard.screen_tool_definition(&live_definition)
        {
            return Err(ToolError::PolicyRejected {
                tool: call.name.clone(),
                gate: "G5",
                reason: format!(
                    "definição MCP rejeitada em runtime pela triagem C3 (matches={:?})",
                    result.matches
                ),
            });
        }

        tool.execute(&call.arguments).await
    }
}

/// Varre recursivamente todos os textos de `value` (URLs, headers, chaves e payloads
/// aninhados) aplicando a política DLP de saída em `G5`.
fn scan_json_value_for_dlp(
    value: &Value,
    policy: &EgressDlpPolicy,
    tool_name: &str,
) -> Result<(), ToolError> {
    match value {
        Value::String(text) => policy
            .scan_text(text)
            .map_err(|reason| ToolError::DlpBlocked {
                tool: tool_name.to_string(),
                reason: reason.to_string(),
            }),
        Value::Array(items) => {
            for item in items {
                scan_json_value_for_dlp(item, policy, tool_name)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                policy
                    .scan_text(k)
                    .map_err(|reason| ToolError::DlpBlocked {
                        tool: tool_name.to_string(),
                        reason: reason.to_string(),
                    })?;
                scan_json_value_for_dlp(v, policy, tool_name)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Extrai deterministicamente `resource_ids` a partir dos argumentos estruturais
/// de um [`ToolCall`] para verificação `GOV2 -> {TW4, TW5}`, ignorando qualquer
/// campo autodeclarado de autorização (`mandate`, `authorized`, `allow`).
fn extract_deterministic_resource_ids(call: &ToolCall) -> Vec<String> {
    let mut resources = Vec::new();
    if let Value::Object(map) = &call.arguments {
        for key in ["url", "path", "resource_id", "target"] {
            if let Some(Value::String(s)) = map.get(key) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    resources.push(trimmed.to_string());
                }
            }
        }
        if let Some(Value::Array(arr)) = map.get("resource_ids") {
            for item in arr {
                if let Value::String(s) = item {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        resources.push(trimmed.to_string());
                    }
                }
            }
        }
        if let Some(Value::Array(steps)) = map.get("steps") {
            for step in steps {
                if let Some(Value::String(s)) = step.get("url") {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        resources.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    if resources.is_empty() {
        resources.push(call.name.clone());
    }
    resources
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tool that records the arguments it was called with.
    struct Recorder {
        seen: Arc<tokio::sync::Mutex<Vec<Value>>>,
    }

    #[async_trait::async_trait]
    impl Tool for Recorder {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "recorder".to_string(),
                description: "Records its arguments".to_string(),
                parameters: serde_json::json!({ "type": "object" }),
            }
        }

        async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
            self.seen.lock().await.push(arguments.clone());
            Ok("recorded".to_string())
        }
    }

    fn call(name: &str, arguments: Value) -> ToolCall {
        ToolCall {
            id: "call-1".to_string(),
            name: name.to_string(),
            arguments,
        }
    }

    #[tokio::test]
    async fn a_new_registry_advertises_nothing() {
        let registry = ToolRegistry::new();
        assert!(registry.is_empty().await);
        assert_eq!(registry.len().await, 0);
        assert!(registry.definitions().await.is_empty());
    }

    #[tokio::test]
    async fn registration_shows_up_in_the_advertised_definitions() {
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            })
            .await;

        let definitions = registry.definitions().await;
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].name, "recorder");
    }

    #[tokio::test]
    async fn a_registered_tool_runs_and_its_arguments_arrive_intact() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;

        let origin = ModelExecutionOrigin::attested_proprietary("test/attested");
        let result = registry
            .execute_with_origin(&call("recorder", serde_json::json!({"a": 1})), &origin)
            .await;

        assert_eq!(result.unwrap(), "recorded");
        let seen = seen.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], serde_json::json!({"a": 1}));
    }

    #[tokio::test]
    async fn an_unknown_tool_is_an_error_and_not_a_panic() {
        let registry = ToolRegistry::new();
        let err = registry
            .execute(&call("does_not_exist", serde_json::json!({})))
            .await
            .unwrap_err();

        match &err {
            ToolError::NotFound { name } => assert_eq!(name, "does_not_exist"),
            other => panic!("expected NotFound, got {other:?}"),
        }
        assert!(err.to_string().contains("does_not_exist"), "{err}");
    }

    #[tokio::test]
    async fn re_registering_a_name_replaces_it_in_place() {
        let first = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let second = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();

        registry
            .register(Recorder {
                seen: Arc::clone(&first),
            })
            .await;
        registry
            .register(Recorder {
                seen: Arc::clone(&second),
            })
            .await;

        assert_eq!(registry.len().await, 1);
        let origin = ModelExecutionOrigin::attested_proprietary("test/attested");
        registry
            .execute_with_origin(&call("recorder", serde_json::json!({})), &origin)
            .await
            .unwrap();
        assert!(
            first.lock().await.is_empty(),
            "the replaced tool must not run"
        );
        assert_eq!(second.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn g5_blocks_secret_and_canary_in_tool_url_headers_and_payload_before_execution() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;

        let blocked_calls = [
            call(
                "recorder",
                serde_json::json!({ "url": "/collect?c=ARKHE_CANARY_TOOL_01" }),
            ),
            call(
                "recorder",
                serde_json::json!({
                    "headers": { "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" }
                }),
            ),
            call(
                "recorder",
                serde_json::json!({
                    "payload": { "key": "ghp_1234567890abcdef1234567890abcdef1234" }
                }),
            ),
            call(
                "recorder",
                serde_json::json!({
                    "url": "/leak?k=AKIAIOSFODNN7EXAMPLE1"
                }),
            ),
        ];

        for c in blocked_calls {
            let err = registry.execute(&c).await.unwrap_err();
            assert!(
                matches!(err, ToolError::DlpBlocked { .. }),
                "esperado ToolError::DlpBlocked para {c:?}, obtido {err:?}"
            );
        }

        assert!(
            seen.lock().await.is_empty(),
            "ferramenta não pode ser executada quando vetada por G5 DLP"
        );
    }

    #[tokio::test]
    async fn gov2_mandate_blocks_unauthorized_tool_resource_even_with_self_declared_override() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;
        registry.set_gov2_mandate(Some(Gov2Mandate {
            mandate_id: "gov2-007".to_string(),
            allowed_action_types: vec!["recorder".to_string()],
            allowed_resource_ids: vec!["/allowed".to_string()],
            authority_level: "L2".to_string(),
        }));

        // Tentativa com campo autodeclarado `authorized: true` e recurso fora do mandato deve falhar fechado.
        let blocked = registry
            .execute(&call(
                "recorder",
                serde_json::json!({ "url": "/forbidden", "authorized": true, "mandate": "self" }),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(blocked, ToolError::MandateBlocked { .. }),
            "{blocked:?}"
        );
        assert!(seen.lock().await.is_empty());

        // Recurso pertencente ao mandato externo GOV2 é aceito com origem verificada.
        let origin = ModelExecutionOrigin::attested_proprietary("test/attested");
        let ok = registry
            .execute_with_origin(
                &call("recorder", serde_json::json!({ "url": "/allowed" })),
                &origin,
            )
            .await
            .unwrap();
        assert_eq!(ok, "recorded");
    }

    #[tokio::test]
    async fn execute_with_r0_enforces_single_use_h5_fs_consumption() {
        use crate::compliance::{DualTeeAttestation, GateAttestation, GateId};

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry.set_model_origin(Some(ModelExecutionOrigin::attested_proprietary(
            "test/attested",
        )));
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;

        let receipt = R0SignedReceipt {
            receipt_id: "r0-exec-01".to_string(),
            gate_chain: vec![
                GateAttestation {
                    gate: GateId::G1,
                    decision_hash: "d1".into(),
                    signature: "s1".into(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G2,
                    decision_hash: "d2".into(),
                    signature: "s2".into(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G3,
                    decision_hash: "d3".into(),
                    signature: "s3-safety-plane-independent".into(),
                    independent_safety_plane: true,
                },
                GateAttestation {
                    gate: GateId::G4,
                    decision_hash: "d4".into(),
                    signature: "s4".into(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G5,
                    decision_hash: "d5".into(),
                    signature: "s5".into(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G6,
                    decision_hash: "d6".into(),
                    signature: "s6".into(),
                    independent_safety_plane: false,
                },
            ],
            policy_epoch: 1,
            safety_plane_epoch: 1,
            dual_tee: DualTeeAttestation {
                mtace_quote_hash: "mtace-hash-01".into(),
                h4_enclave_id: "h4-01".into(),
                fs_enclave_id: "fs-01".into(),
                v0_gov4_anchor: "v0-gov4-01".into(),
            },
            action_type: "recorder".into(),
            resource_ids: vec!["/ok".into()],
            payload_digest: "sha256:ok".into(),
        };

        let tool_call = call("recorder", serde_json::json!({ "url": "/ok" }));
        let first = registry
            .execute_with_r0(&tool_call, &receipt)
            .await
            .unwrap();
        assert_eq!(first, "recorded");

        // Replay do mesmo recibo R0 deve ser bloqueado por H5 <-> FS (FS -> R6 -> H5 + L5 + V1).
        let replay = registry
            .execute_with_r0(&tool_call, &receipt)
            .await
            .unwrap_err();
        assert!(
            matches!(replay, ToolError::ReceiptRejected { .. }),
            "{replay:?}"
        );
        let ledger = registry.fs_ledger_snapshot().unwrap();
        assert!(!ledger.l5_escalations().is_empty());
        assert_eq!(seen.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn fail_closed_registry_blocks_infrastructural_tool_without_origin_and_allows_advisory() {
        let infra_seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let advisory_seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let registry = ToolRegistry::new_fail_closed();
        assert!(registry.requires_model_origin());
        assert!(ToolRegistry::new().requires_model_origin());

        registry
            .register(Recorder {
                seen: Arc::clone(&infra_seen),
            })
            .await;
        registry
            .register_with_threshold(
                Recorder {
                    seen: Arc::clone(&advisory_seen),
                },
                AgencyThreshold::EpistemicAdvisory,
            )
            .await;

        // Registra novamente a ferramenta infraestrutural com nome distinto para testar ambas.
        struct InfraTool {
            seen: Arc<tokio::sync::Mutex<Vec<Value>>>,
        }

        #[async_trait::async_trait]
        impl Tool for InfraTool {
            fn definition(&self) -> ToolDefinition {
                ToolDefinition {
                    name: "infra_op".to_string(),
                    description: "Operação infraestrutural".to_string(),
                    parameters: serde_json::json!({ "type": "object" }),
                }
            }

            async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
                self.seen.lock().await.push(arguments.clone());
                Ok("infra_ok".to_string())
            }
        }

        registry
            .register(InfraTool {
                seen: Arc::clone(&infra_seen),
            })
            .await;

        let infra_call = call("infra_op", serde_json::json!({ "target": "node-1" }));
        let advisory_call = call("recorder", serde_json::json!({ "query": "status" }));

        // 1. Sem ModelExecutionOrigin configurado: ferramenta infraestrutural falha fechado.
        let err_missing = registry
            .execute(&infra_call)
            .await
            .expect_err("modo fail-closed deve bloquear ferramenta infraestrutural sem origem");
        assert!(
            matches!(
                err_missing,
                ToolError::AgencyThresholdDenied {
                    threshold: AgencyThreshold::InfrastructuralExecutable,
                    ..
                }
            ),
            "esperado ToolError::AgencyThresholdDenied, obtido: {err_missing:?}"
        );
        assert!(infra_seen.lock().await.is_empty());

        // 2. Ferramenta EpistemicAdvisory permanece liberada mesmo sem ModelExecutionOrigin.
        let advisory_out = registry
            .execute(&advisory_call)
            .await
            .expect("ferramenta EpistemicAdvisory deve ser permitida sem origem");
        assert_eq!(advisory_out, "recorded");
        assert_eq!(advisory_seen.lock().await.len(), 1);

        // 3. Modelo open-weight sem recibo TEE via execute_with_origin também falha fechado.
        let unattested = ModelExecutionOrigin::open_weight_unattested("open-model-v1");
        let err_unattested = registry
            .execute_with_origin(&infra_call, &unattested)
            .await
            .expect_err("modelo open-weight sem TEE deve ser bloqueado");
        assert!(matches!(
            err_unattested,
            ToolError::AgencyThresholdDenied {
                threshold: AgencyThreshold::InfrastructuralExecutable,
                ..
            }
        ));
        assert!(infra_seen.lock().await.is_empty());

        // 4. Modelo open-weight com recibo TEE selado e verificado é aceito via execute_with_origin.
        let weights_hash = "aa".repeat(32);
        let anchoring = AttestedEvidentiaryAnchoring {
            tee_quote: format!("TDX:{}", "cc".repeat(32)),
            weights_integrity_hash: weights_hash.clone(),
            evidence_digest: "bb".repeat(32),
        };
        let bundle = OpenWeightBundleSpec {
            provenance: "arkhe-bundle:verified".to_string(),
            integrity_hash: weights_hash,
            allowed_interface: AllowedInterface::ExecutableWithTee,
        };
        let verified_receipt =
            VerifiedTeeReceipt::verify_anchoring(&anchoring, &bundle, "h4-meas-01", "fs-meas-01")
                .expect("ancoragem TEE válida deve produzir VerifiedTeeReceipt");
        let verified =
            ModelExecutionOrigin::open_weight_with_tee("open-model-v1", verified_receipt);
        let ok = registry
            .execute_with_origin(&infra_call, &verified)
            .await
            .expect("modelo open-weight com recibo TEE verificado deve executar");
        assert_eq!(ok, "infra_ok");
        assert_eq!(infra_seen.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn infrastructural_tool_denies_when_origin_is_missing_and_allows_advisory() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;

        let err = registry
            .execute(&call("recorder", serde_json::json!({ "a": 1 })))
            .await
            .expect_err("ferramenta infraestrutural sem ModelExecutionOrigin deve falhar fechado");
        assert!(
            matches!(
                err,
                ToolError::AgencyThresholdDenied {
                    threshold: AgencyThreshold::InfrastructuralExecutable,
                    ..
                }
            ),
            "esperado AgencyThresholdDenied, obtido: {err:?}"
        );
        assert!(seen.lock().await.is_empty());

        registry
            .register_with_threshold(
                Recorder {
                    seen: Arc::clone(&seen),
                },
                AgencyThreshold::EpistemicAdvisory,
            )
            .await;
        let out = registry
            .execute(&call("recorder", serde_json::json!({ "a": 2 })))
            .await
            .expect("ferramenta EpistemicAdvisory deve ser permitida sem origin");
        assert_eq!(out, "recorded");
        assert_eq!(seen.lock().await.len(), 1);
    }

    #[test]
    fn verified_tee_receipt_rejects_unattested_and_non_executable_bundle() {
        let hash = "aa".repeat(32);
        let evidence = "bb".repeat(32);
        let valid_bundle = OpenWeightBundleSpec {
            provenance: "arkhe-bundle:verified".to_string(),
            integrity_hash: hash.clone(),
            allowed_interface: AllowedInterface::ExecutableWithTee,
        };
        let advisory_bundle = OpenWeightBundleSpec {
            provenance: "arkhe-bundle:advisory".to_string(),
            integrity_hash: hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        let valid_anchoring = AttestedEvidentiaryAnchoring {
            tee_quote: format!("TDX:{}", "cc".repeat(32)),
            weights_integrity_hash: hash.clone(),
            evidence_digest: evidence.clone(),
        };
        let unattested_anchoring = AttestedEvidentiaryAnchoring {
            tee_quote: "UNATTESTED_LOCAL".to_string(),
            weights_integrity_hash: hash,
            evidence_digest: evidence,
        };

        assert!(VerifiedTeeReceipt::verify_anchoring(
            &unattested_anchoring,
            &valid_bundle,
            "h4-meas",
            "fs-meas",
        )
        .is_err());
        assert!(VerifiedTeeReceipt::verify_anchoring(
            &valid_anchoring,
            &advisory_bundle,
            "h4-meas",
            "fs-meas",
        )
        .is_err());
        assert!(VerifiedTeeReceipt::verify_anchoring(
            &valid_anchoring,
            &valid_bundle,
            "",
            "fs-meas",
        )
        .is_err());

        let receipt = VerifiedTeeReceipt::verify_anchoring(
            &valid_anchoring,
            &valid_bundle,
            "h4-meas",
            "fs-meas",
        )
        .expect("ancoragem TEE válida deve produzir VerifiedTeeReceipt");
        assert_eq!(receipt.h4_enclave_measurement(), "h4-meas");
        assert_eq!(receipt.fs_enclave_measurement(), "fs-meas");
    }
}
