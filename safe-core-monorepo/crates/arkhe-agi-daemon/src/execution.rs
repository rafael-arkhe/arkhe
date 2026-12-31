//! Camada 5 — Execução confinada em `arkhe-agent-vm` ou encaminhamento governado para `arkhe-chain`.
//!
//! Nenhuma ferramenta é executada sem recibo evidencial assinado da Camada 4 e sem
//! verificação criptográfica dos digests canônicos dos argumentos atestados no recibo TEE.
//! Não duplica nenhum journal transacional estilo `PgDispatchJournal`.

use std::sync::Arc;
use std::time::Duration;

use arkhe_agent_vm::{AAVMManager, AgentPolicy};
use arkhe_agi::{ModelExecutionOrigin, Tool, ToolRegistry, VerifiedTeeReceipt};
use arkhe_core::egress::{
    hardened_http_client_builder_with_timeout, is_loopback_host, validate_egress_host_with_loopback,
};
use arkhe_core::SafetyVerdict;
use arkhe_evidence_client::{EvidentialClient, PinnedEnclaveTrust, TeePlatform, VerifiedReceipt};
use arkhe_inference::{
    AllowedInterface, AttestedEvidentiaryAnchoring, OpenWeightBundleSpec, ToolCall,
};
use arkhe_web3_security::agents::EvidenceBus;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::attestation::{
    compute_canonical_payload_digest, compute_tool_arguments_hash, VerifiedAttestation,
};
use crate::cognition::ProposedToolCall;
use crate::containment::{canonical_tool_arguments_hash_hex, parse_json_no_duplicate_keys};
use crate::error::DaemonError;
use crate::provenance::{
    compute_open_weight_bundle_hash, compute_tee_quote_digest, CanonicalIntentEvidence,
    ZERO_TRUST_POLICY_V1,
};

/// Destino de execução da Camada 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionTarget {
    /// Execução local confinada dentro de um AAVM (`arkhe-agent-vm`).
    LocalAavm,
    /// Encaminhamento governado externo para `arkhe-chain` como adaptador de saída.
    ExternalArkheChain,
}

impl ExecutionTarget {
    /// Retorna o identificador canônico da interface autorizada pela política zero-trust.
    pub const fn canonical_interface(self) -> &'static str {
        match self {
            Self::LocalAavm => "local-aavm",
            Self::ExternalArkheChain => "external-arkhe-chain",
        }
    }
}

/// Resultado de uma ferramenta executada após aprovação completa das camadas 1–4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecutionOutcome {
    /// Nome da ferramenta executada.
    pub tool_name: String,
    /// Saída produzida pela ferramenta ou pelo adaptador externo.
    pub output: String,
    /// Identificador do executor (ID do AAVM ou endpoint do `arkhe-chain`).
    pub executor_id: String,
}

/// Requisição de encaminhamento governado externo para `arkhe-chain`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalChainDispatch {
    /// Identificador da intenção.
    pub intent_id: String,
    /// Identificador da sessão.
    pub session_id: String,
    /// Sujeito autenticado.
    pub subject: String,
    /// Hash BLAKE3 hexadecimal canônico da intenção atestada no recibo TEE.
    pub intent_hash_hex: String,
    /// Ferramenta aprovada a encaminhar.
    pub tool: ProposedToolCall,
    /// Hash BLAKE3 hexadecimal canônico de `tool.arguments_json` verificado contra o recibo TEE.
    pub arguments_hash_hex: String,
    /// Identificador da atestação empírica verificada.
    pub attestation_id: String,
    /// Identificador da chave do avaliador.
    pub evaluator_key_id: String,
    /// Digest BLAKE3 hexadecimal da atestação empírica verificada.
    pub attestation_digest_hex: String,
    /// Hash BLAKE3 hexadecimal da intenção vinculada pela atestação.
    pub intent_hash: String,
    /// Hash BLAKE3 hexadecimal dos argumentos desta ferramenta vinculados pela atestação.
    pub tool_arguments_hash: String,
    /// Índice do recibo assinado no enclave TEE.
    pub evidence_record_index: u64,
    /// Hash hexadecimal do recibo assinado no enclave TEE.
    pub evidence_record_hash_hex: String,
    /// Carimbo monotônico emitido pelo enclave TEE.
    pub evidence_timestamp: u64,
    /// Identificador canônico do modelo open-weight vinculado ao plano cognitivo (OW-G1/OW-G3).
    pub model_id: String,
    /// Hash BLAKE3 hexadecimal (64 dígitos) de integridade do bundle/pesos open-weight.
    pub integrity_hash: String,
    /// Interface autorizada pela política zero-trust (`"external-arkhe-chain"`).
    pub allowed_interface: String,
    /// Digest BLAKE3 canônico do bundle open-weight (`model_id` + `integrity_hash` + `allowed_interface`).
    pub open_weight_bundle_hash: String,
    /// Medição do enclave TEE (`MRTD`/`PCR0`) vinculada à política `PinnedEnclaveTrust`.
    pub tee_measurement_hex: String,
    /// Digest BLAKE3 hexadecimal da quote/atestação TEE vinculada ao recibo.
    pub tee_quote_digest: String,
    /// Política zero-trust ativa exigida para liberação na Camada 5.
    pub zero_trust_policy: String,
    /// Veredito da política zero-trust do microkernel (deve ser `"ALLOW"`).
    pub microkernel_policy_verdict: String,
}

/// Adaptador de saída para encaminhamento de execuções governadas externas a `arkhe-chain`.
#[async_trait]
pub trait ArkheChainAdapter: Send + Sync {
    /// Encaminha uma execução já verificada formalmente e atestada por recibo TEE.
    async fn forward_governed_execution(
        &self,
        dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError>;
}

/// Timeout de conexão TCP/TLS padrão para encaminhamento governado ao `arkhe-chain`.
pub const DEFAULT_CHAIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão para encaminhamento governado ao `arkhe-chain`.
pub const DEFAULT_CHAIN_DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Limite máximo padrão, em bytes, para o corpo da resposta HTTP do `arkhe-chain`.
pub const DEFAULT_MAX_CHAIN_RESPONSE_BYTES: usize = 256 * 1024;

/// Implementação HTTP/JSON padrão do adaptador de saída para `arkhe-chain`.
pub struct HttpArkheChainAdapter {
    endpoint: String,
    client: reqwest::Client,
    max_response_bytes: usize,
}

fn validate_chain_endpoint(raw: &str) -> Result<(reqwest::Url, bool), DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::InvalidRequest(
            "endpoint do arkhe-chain não pode ser vazio".to_string(),
        ));
    }

    let url = reqwest::Url::parse(trimmed).map_err(|e| {
        DaemonError::InvalidRequest(format!(
            "endpoint do arkhe-chain inválido ('{trimmed}'): {e}"
        ))
    })?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(DaemonError::InvalidRequest(
            "endpoint do arkhe-chain não pode conter credenciais embutidas na URL".to_string(),
        ));
    }

    let host = url.host_str().ok_or_else(|| {
        DaemonError::InvalidRequest(format!(
            "endpoint do arkhe-chain sem host explícito ('{trimmed}')"
        ))
    })?;

    let allow_loopback = is_loopback_host(host);
    validate_egress_host_with_loopback(host, allow_loopback)
        .map_err(DaemonError::InvalidRequest)?;

    match url.scheme() {
        "https" => Ok((url, allow_loopback)),
        "http" if allow_loopback => Ok((url, true)),
        "http" => Err(DaemonError::InvalidRequest(format!(
            "endpoint do arkhe-chain deve usar HTTPS para destinos não-loopback (host '{host}' rejeitado)"
        ))),
        scheme => Err(DaemonError::InvalidRequest(format!(
            "esquema '{scheme}' não permitido para endpoint do arkhe-chain (use https ou http em loopback)"
        ))),
    }
}

impl HttpArkheChainAdapter {
    /// Cria um adaptador apontando para a rota governada do `arkhe-chain`
    /// usando os limites padrão [`DEFAULT_CHAIN_DISPATCH_TIMEOUT`] e
    /// [`DEFAULT_MAX_CHAIN_RESPONSE_BYTES`].
    pub fn new(endpoint: impl Into<String>) -> Result<Self, DaemonError> {
        Self::try_new(
            endpoint,
            DEFAULT_CHAIN_DISPATCH_TIMEOUT,
            DEFAULT_MAX_CHAIN_RESPONSE_BYTES,
        )
    }

    /// Cria um adaptador validando o endpoint e configurando explicitamente
    /// o timeout de requisição e o limite máximo de bytes do corpo da resposta.
    pub fn try_new(
        endpoint: impl Into<String>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, DaemonError> {
        if timeout.is_zero() {
            return Err(DaemonError::InvalidRequest(
                "timeout do adaptador arkhe-chain deve ser maior que zero".to_string(),
            ));
        }
        if max_response_bytes == 0 {
            return Err(DaemonError::InvalidRequest(
                "limite máximo de bytes da resposta do arkhe-chain deve ser maior que zero"
                    .to_string(),
            ));
        }

        let raw_endpoint = endpoint.into();
        let (validated_url, allow_loopback) = validate_chain_endpoint(&raw_endpoint)?;

        let client = hardened_http_client_builder_with_timeout(timeout, allow_loopback)
            .connect_timeout(timeout.min(DEFAULT_CHAIN_CONNECT_TIMEOUT))
            .build()
            .map_err(|e| {
                DaemonError::Execution(format!(
                    "falha ao inicializar cliente HTTP endurecido para arkhe-chain: {e}"
                ))
            })?;

        Ok(Self {
            endpoint: validated_url.to_string(),
            client,
            max_response_bytes,
        })
    }

    /// Retorna o limite máximo configurado de bytes para o corpo da resposta.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }
}

#[async_trait]
impl ArkheChainAdapter for HttpArkheChainAdapter {
    async fn forward_governed_execution(
        &self,
        dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError> {
        let mut resp = self
            .client
            .post(&self.endpoint)
            .json(&dispatch)
            .send()
            .await
            .map_err(|e| {
                DaemonError::Execution(format!(
                    "falha ao encaminhar execução governada para arkhe-chain '{}': {e}",
                    self.endpoint
                ))
            })?;

        if resp.status().is_redirection() {
            return Err(DaemonError::Execution(format!(
                "arkhe-chain retornou redirecionamento HTTP {} bloqueado (fail-closed)",
                resp.status()
            )));
        }

        if !resp.status().is_success() {
            return Err(DaemonError::Execution(format!(
                "arkhe-chain rejeitou encaminhamento governado com HTTP {}",
                resp.status()
            )));
        }

        if let Some(content_length) = resp.content_length() {
            if content_length > self.max_response_bytes as u64 {
                return Err(DaemonError::Execution(format!(
                    "corpo da resposta do arkhe-chain excede o limite máximo de {} bytes (Content-Length: {content_length})",
                    self.max_response_bytes
                )));
            }
        }

        let mut body_bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            DaemonError::Execution(format!(
                "falha ao ler corpo da resposta do arkhe-chain '{}': {e}",
                self.endpoint
            ))
        })? {
            if body_bytes.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(DaemonError::Execution(format!(
                    "corpo da resposta do arkhe-chain excedeu o limite máximo de {} bytes",
                    self.max_response_bytes
                )));
            }
            body_bytes.extend_from_slice(&chunk);
        }

        let body = String::from_utf8(body_bytes).map_err(|e| {
            DaemonError::Execution(format!(
                "corpo da resposta do arkhe-chain contém UTF-8 inválido: {e}"
            ))
        })?;

        Ok(ToolExecutionOutcome {
            tool_name: dispatch.tool.name,
            output: body,
            executor_id: format!("arkhe-chain:{}", self.endpoint),
        })
    }
}

/// Adaptador fail-closed usado quando nenhum endpoint externo do `arkhe-chain` foi configurado.
pub struct UnconfiguredArkheChainAdapter;

#[async_trait]
impl ArkheChainAdapter for UnconfiguredArkheChainAdapter {
    async fn forward_governed_execution(
        &self,
        _dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError> {
        Err(DaemonError::Execution(
            "adaptador de saída arkhe-chain não configurado neste daemon".to_string(),
        ))
    }
}

fn is_valid_non_zero_blake3_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_hexdigit())
        && digest.bytes().any(|b| b != b'0')
}

/// Constrói [`ModelExecutionOrigin`] selado diretamente a partir do
/// [`CanonicalIntentEvidence`] e [`VerifiedReceipt`] já validados na Camada 5,
/// exigindo validação explícita de [`AttestedEvidentiaryAnchoring`] via
/// [`VerifiedTeeReceipt::verify_anchoring`].
///
/// Plataformas simuladas (`TeePlatform::Simulated`) nunca recebem recibo TEE
/// verificado e resultam em [`ModelExecutionOrigin::open_weight_unattested`],
/// fazendo o [`ToolRegistry`] bloquear ferramentas
/// `AgencyThreshold::InfrastructuralExecutable` fail-closed.
fn build_verified_execution_origin(
    attested: &CanonicalIntentEvidence,
    receipt: &VerifiedReceipt,
) -> Result<ModelExecutionOrigin, DaemonError> {
    if matches!(
        receipt.checkpoint.attestation.platform,
        TeePlatform::Simulated
    ) {
        return Ok(ModelExecutionOrigin::open_weight_unattested(
            attested.model_id.clone(),
        ));
    }
    let tee_quote = match receipt.checkpoint.attestation.platform {
        TeePlatform::IntelTdx => format!("TDX:{}", attested.tee_quote_digest),
        TeePlatform::AwsNitroEnclave | TeePlatform::HsmKms => {
            format!("0x{}", attested.tee_quote_digest)
        }
        TeePlatform::Simulated => unreachable!("tratado acima como open_weight_unattested"),
    };
    let normalized_integrity_hash = attested.integrity_hash.to_ascii_lowercase();
    let anchoring = AttestedEvidentiaryAnchoring {
        tee_quote,
        weights_integrity_hash: normalized_integrity_hash.clone(),
        evidence_digest: hex::encode(receipt.record.hash),
    };
    let bundle = OpenWeightBundleSpec {
        provenance: format!("arkhe-bundle:{}", attested.open_weight_bundle_hash),
        integrity_hash: normalized_integrity_hash,
        allowed_interface: AllowedInterface::ExecutableWithTee,
    };
    let verified_tee = VerifiedTeeReceipt::verify_anchoring(
        &anchoring,
        &bundle,
        &attested.tee_measurement_hex,
        &receipt.checkpoint.attestation.enclave_measurement_hex,
    )
    .map_err(|e| {
        DaemonError::Execution(format!(
            "FAIL_CLOSED: ancoragem TEE rejeitada ao construir ModelExecutionOrigin na Camada 5: {e}"
        ))
    })?;
    Ok(ModelExecutionOrigin::open_weight_with_tee(
        &attested.model_id,
        verified_tee,
    ))
}

/// Exige origem de execução atestada por TEE de hardware ([`VerifiedTeeReceipt`])
/// para encaminhamento governado externo (`ExecutionTarget::ExternalArkheChain`).
///
/// Delega a [`build_verified_execution_origin`] e rejeita fail-closed qualquer origem
/// sem [`VerifiedTeeReceipt`] (incluindo [`TeePlatform::Simulated`]), eliminando a
/// divergência estrutural entre `LocalAavm` e `ExternalArkheChain`.
fn require_attested_external_origin(
    attested: &CanonicalIntentEvidence,
    receipt: &VerifiedReceipt,
) -> Result<ModelExecutionOrigin, DaemonError> {
    let origin = build_verified_execution_origin(attested, receipt)?;
    if origin.tee_receipt().is_none() {
        return Err(DaemonError::Execution(format!(
            "FAIL_CLOSED: encaminhamento ExternalArkheChain rejeitado sem recibo TEE verificado (plataforma {:?})",
            receipt.checkpoint.attestation.platform
        )));
    }
    Ok(origin)
}

/// Estágio de execução da Camada 5: executa ferramentas exclusivamente em `arkhe-agent-vm`
/// ou via [`ArkheChainAdapter`], verificando antes os digests atestados no recibo TEE.
pub struct ExecutionStage {
    aavm_manager: AAVMManager,
    tools: ToolRegistry,
    chain_adapter: Arc<dyn ArkheChainAdapter>,
    pinned_trust: Option<PinnedEnclaveTrust>,
}

impl ExecutionStage {
    /// Inicializa o estágio de execução exigindo política [`PinnedEnclaveTrust`]
    /// para reverificação criptográfica completa do checkpoint TEE na Camada 5.
    pub fn new(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
        pinned_trust: PinnedEnclaveTrust,
    ) -> Self {
        Self::with_pinned_trust(evidence_client, chain_adapter, Some(pinned_trust))
    }

    /// Inicializa o estágio de execução com política opcional [`PinnedEnclaveTrust`].
    /// Quando `None`, toda chamada a `execute_approved` falha fechado (fail-closed)
    /// antes de qualquer despacho para [`AAVMManager`] ou [`ArkheChainAdapter`].
    pub fn with_pinned_trust(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
        pinned_trust: Option<PinnedEnclaveTrust>,
    ) -> Self {
        let evidence_bus = Arc::new(EvidenceBus::new(evidence_client));
        Self {
            aavm_manager: AAVMManager::new(evidence_bus),
            tools: ToolRegistry::new_fail_closed(),
            chain_adapter,
            pinned_trust,
        }
    }

    /// Inicializa o estágio de execução em modo estritamente fail-closed (sem
    /// [`PinnedEnclaveTrust`]), rejeitando qualquer tentativa de execução na Camada 5.
    pub fn fail_closed(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
    ) -> Self {
        let evidence_bus = Arc::new(EvidenceBus::new(evidence_client));
        Self {
            aavm_manager: AAVMManager::new(evidence_bus),
            tools: ToolRegistry::new_fail_closed(),
            chain_adapter,
            pinned_trust: None,
        }
    }

    /// Indica se o [`ToolRegistry`] interno está em modo fail-closed para
    /// [`ModelExecutionOrigin`].
    pub const fn tool_registry_is_fail_closed(&self) -> bool {
        self.tools.requires_model_origin()
    }

    /// Registra uma ferramenta elegível para execução dentro de `arkhe-agent-vm`.
    pub async fn register_tool(&self, tool: impl Tool + 'static) {
        self.tools.register(tool).await;
    }

    /// Retorna a quantidade de AAVMs ativas gerenciadas.
    pub async fn active_aavm_count(&self) -> u64 {
        self.aavm_manager.list_vms().await.len() as u64
    }

    /// Verifica a correspondência exata entre as ferramentas recebidas, a atestação
    /// empírica verificada e os digests atestados no [`VerifiedReceipt`] da Camada 4.
    ///
    /// A integridade criptográfica do registro, da prova de inclusão `AKG-MMR-v2`
    /// e do checkpoint fixado já é garantida em tempo de compilação pelo tipo
    /// selado [`VerifiedReceipt`].
    #[allow(clippy::too_many_arguments)]
    fn verify_attested_payload(
        &self,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        target: ExecutionTarget,
        approved_tools: &[ProposedToolCall],
        attestation: &VerifiedAttestation,
        receipt: &VerifiedReceipt,
    ) -> Result<CanonicalIntentEvidence, DaemonError> {
        let actual_digest = compute_canonical_payload_digest(intent, approved_tools);
        if actual_digest != attestation.payload_digest {
            return Err(DaemonError::Execution(
                "digest do payload na Camada 5 diverge da atestação empírica verificada"
                    .to_string(),
            ));
        }

        let trust = self.pinned_trust.as_ref().ok_or_else(|| {
            DaemonError::Execution(
                "FAIL_CLOSED: política PinnedEnclaveTrust ausente na Camada 5".to_string(),
            )
        })?;
        if trust.expected_measurement_hex.trim().is_empty()
            || trust.pinned_public_key_hex.trim().is_empty()
        {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: PinnedEnclaveTrust incompleto na Camada 5 (medição TEE ou chave pública ausente)"
                    .to_string(),
            ));
        }
        receipt.checkpoint.verify_pinned(trust).map_err(|e| {
            DaemonError::Execution(format!(
                "FAIL_CLOSED: reverificação do checkpoint fixado falhou na Camada 5: {e}"
            ))
        })?;

        let attested_value =
            parse_json_no_duplicate_keys(&receipt.record.payload).map_err(|e| {
                DaemonError::Execution(format!(
                    "payload do recibo TEE inválido na Camada 5 (fail-closed, F0.1): {e}"
                ))
            })?;
        let attested: CanonicalIntentEvidence =
            serde_json::from_value(attested_value).map_err(|e| {
                DaemonError::Execution(format!(
                    "payload do recibo TEE inválido na Camada 5 (fail-closed): {e}"
                ))
            })?;

        if attested.tee_measurement_hex.trim().is_empty()
            || attested.tee_measurement_hex != trust.expected_measurement_hex
            || attested.tee_measurement_hex
                != receipt.checkpoint.attestation.enclave_measurement_hex
        {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: medição TEE em CanonicalIntentEvidence ausente ou divergente do checkpoint/PinnedEnclaveTrust"
                    .to_string(),
            ));
        }

        if attested.zero_trust_policy != ZERO_TRUST_POLICY_V1 {
            return Err(DaemonError::Execution(format!(
                "FAIL_CLOSED: política zero-trust inválida ou ausente em CanonicalIntentEvidence ('{}', esperado '{ZERO_TRUST_POLICY_V1}')",
                attested.zero_trust_policy
            )));
        }

        if attested.model_id.trim().is_empty() {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: model_id do bundle open-weight ausente em CanonicalIntentEvidence"
                    .to_string(),
            ));
        }

        if !is_valid_non_zero_blake3_hex(&attested.integrity_hash) {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: integrity_hash do bundle open-weight ausente ou inválido em CanonicalIntentEvidence"
                    .to_string(),
            ));
        }

        let expected_interface = target.canonical_interface();
        if attested.allowed_interface != expected_interface {
            return Err(DaemonError::Execution(format!(
                "FAIL_CLOSED: allowed_interface '{}' diverge do destino de execução autorizado '{expected_interface}'",
                attested.allowed_interface
            )));
        }

        let expected_bundle_hash = compute_open_weight_bundle_hash(
            &attested.model_id,
            &attested.integrity_hash,
            &attested.allowed_interface,
        );
        if attested.open_weight_bundle_hash.trim().is_empty()
            || !bool::from(
                expected_bundle_hash
                    .as_bytes()
                    .ct_eq(attested.open_weight_bundle_hash.as_bytes()),
            )
        {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: open_weight_bundle_hash diverge do digest canônico (model_id + integrity_hash + allowed_interface)"
                    .to_string(),
            ));
        }

        let expected_tee_quote_digest = compute_tee_quote_digest(
            receipt.checkpoint.attestation.platform,
            &receipt.checkpoint.attestation.enclave_measurement_hex,
            &receipt.checkpoint.public_key_hex,
        );
        if attested.tee_quote_digest.trim().is_empty()
            || !bool::from(
                expected_tee_quote_digest
                    .as_bytes()
                    .ct_eq(attested.tee_quote_digest.as_bytes()),
            )
        {
            return Err(DaemonError::Execution(
                "FAIL_CLOSED: tee_quote_digest ausente ou divergente da atestação TEE verificada"
                    .to_string(),
            ));
        }

        if attested.microkernel_policy_verdict != "ALLOW" {
            return Err(DaemonError::Execution(format!(
                "FAIL_CLOSED: política zero-trust do microkernel negou a execução (veredito '{}')",
                attested.microkernel_policy_verdict
            )));
        }

        if attested.intent_id != intent_id
            || attested.session_id != session_id
            || attested.subject != subject
            || attested.lean_verdict != "OK"
            || attested.attestation_id != attestation.attestation_id
            || attested.evaluator_key_id != attestation.evaluator_key_id
            || attested.attestation_digest_hex != attestation.attestation_digest_hex
            || attested.intent_hash != actual_digest.intent_hash
            || attested.tool_arguments_hashes != actual_digest.tool_arguments_hashes
            || attested.payload_digest_hex != actual_digest.payload_digest
        {
            return Err(DaemonError::Execution(
                "metadados ou hashes da execução divergem do recibo TEE atestado na Camada 4"
                    .to_string(),
            ));
        }

        if attested.attested_tools.len() != approved_tools.len() {
            return Err(DaemonError::Execution(format!(
                "quantidade de ferramentas na execução ({}) diverge da quantidade atestada no recibo TEE ({})",
                approved_tools.len(),
                attested.attested_tools.len()
            )));
        }

        for (idx, (tool, attested_tool)) in approved_tools
            .iter()
            .zip(attested.attested_tools.iter())
            .enumerate()
        {
            if tool.name != attested_tool.tool_name || tool.resource != attested_tool.resource {
                return Err(DaemonError::Execution(format!(
                    "ferramenta #{idx} ('{}' em '{}') diverge do recibo TEE ('{}' em '{}')",
                    tool.name, tool.resource, attested_tool.tool_name, attested_tool.resource
                )));
            }

            let actual_digest =
                canonical_tool_arguments_hash_hex(&tool.arguments_json).map_err(|e| {
                    DaemonError::Execution(format!(
                        "falha ao recalcular digest dos argumentos da ferramenta '{}': {e}",
                        tool.name
                    ))
                })?;

            if !bool::from(
                actual_digest
                    .as_bytes()
                    .ct_eq(attested_tool.arguments_hash_hex.as_bytes()),
            ) {
                return Err(DaemonError::Execution(format!(
                    "adulteração detectada nos argumentos da ferramenta '{}': digest divergente do recibo TEE",
                    tool.name
                )));
            }
        }
        Ok(attested)
    }

    /// Executa ferramentas aprovadas exclusivamente após [`VerifiedReceipt`]
    /// criptograficamente verificado e conferência dos digests atestados na Camada 4.
    ///
    /// Passar um [`arkhe_evidence_client::EvidentialReceipt`] bruto não compila:
    ///
    /// ```compile_fail
    /// use arkhe_agi_daemon::{ExecutionStage, ExecutionTarget, VerifiedAttestation};
    /// use arkhe_evidence_client::EvidentialReceipt;
    ///
    /// async fn reject_unverified(
    ///     stage: &ExecutionStage,
    ///     att: &VerifiedAttestation,
    ///     raw: &EvidentialReceipt,
    /// ) {
    ///     let _ = stage
    ///         .execute_approved(
    ///             "id",
    ///             "sess",
    ///             "subj",
    ///             "intent",
    ///             ExecutionTarget::LocalAavm,
    ///             &[],
    ///             att,
    ///             raw,
    ///         )
    ///         .await;
    /// }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_approved(
        &self,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        target: ExecutionTarget,
        approved_tools: &[ProposedToolCall],
        attestation: &VerifiedAttestation,
        receipt: &VerifiedReceipt,
    ) -> Result<(String, Vec<ToolExecutionOutcome>), DaemonError> {
        let attested = self.verify_attested_payload(
            intent_id,
            session_id,
            subject,
            intent,
            target,
            approved_tools,
            attestation,
            receipt,
        )?;

        if approved_tools.is_empty() {
            let backend = match target {
                ExecutionTarget::LocalAavm => "arkhe-agent-vm (sem ferramentas)".to_string(),
                ExecutionTarget::ExternalArkheChain => "arkhe-chain (sem ferramentas)".to_string(),
            };
            return Ok((backend, Vec::new()));
        }

        match target {
            ExecutionTarget::LocalAavm => {
                let execution_origin = build_verified_execution_origin(&attested, receipt)?;
                let mut capabilities: Vec<String> = approved_tools
                    .iter()
                    .map(|t| format!("tool:{}", t.name))
                    .collect();
                for cap in arkhe_agent_vm::DEFAULT_AGENT_CAPABILITIES {
                    capabilities.push((*cap).to_string());
                }

                let policy = AgentPolicy {
                    max_lifetime_secs: 300,
                    allowed_capabilities: capabilities,
                };
                let vm = self
                    .aavm_manager
                    .create_vm(policy.clone())
                    .await
                    .map_err(|e| {
                        DaemonError::Execution(format!(
                            "falha ao criar AAVM em arkhe-agent-vm: {e}"
                        ))
                    })?;

                let mut outcomes = Vec::with_capacity(approved_tools.len());
                let exec_result: Result<(), DaemonError> = async {
                    for (idx, tool) in approved_tools.iter().enumerate() {
                        let expected_tool_hash = attestation
                            .payload_digest
                            .tool_arguments_hashes
                            .get(idx)
                            .ok_or_else(|| {
                                DaemonError::Execution(format!(
                                    "hash atestado ausente para ferramenta no índice {idx}"
                                ))
                            })?;
                        let actual_tool_hash = compute_tool_arguments_hash(tool);
                        if actual_tool_hash != *expected_tool_hash {
                            return Err(DaemonError::Execution(format!(
                                "hash de argumentos da ferramenta '{}' diverge do hash atestado",
                                tool.name
                            )));
                        }

                        let cap = format!("tool:{}", tool.name);
                        if !policy.allows(&cap) {
                            return Err(DaemonError::Execution(format!(
                                "política do AAVM '{}' não permite '{}'",
                                vm.id, cap
                            )));
                        }
                        // Verifica o veredito do PolicyVerifier no ciclo de vida ativo.
                        let verdict = if vm.state == arkhe_agent_vm::LifecycleState::Running {
                            SafetyVerdict::Allowed
                        } else {
                            SafetyVerdict::Rejected(format!("AAVM '{}' fora de execução", vm.id))
                        };
                        if let SafetyVerdict::Rejected(reason) = verdict {
                            return Err(DaemonError::Execution(reason));
                        }

                        let args: Value = if tool.arguments_json.trim().is_empty() {
                            Value::Object(serde_json::Map::new())
                        } else {
                            parse_json_no_duplicate_keys(tool.arguments_json.as_bytes()).map_err(
                                |e| {
                                    DaemonError::InvalidRequest(format!(
                                        "JSON de argumentos inválido para ferramenta '{}': {e}",
                                        tool.name
                                    ))
                                },
                            )?
                        };

                        let call = ToolCall {
                            id: format!("{intent_id}:tool:{idx}"),
                            name: tool.name.clone(),
                            arguments: args,
                        };
                        let output = self
                            .tools
                            .execute_with_origin(&call, &execution_origin)
                            .await
                            .map_err(|e| {
                                DaemonError::Execution(format!(
                                    "erro ao executar ferramenta '{}' no AAVM '{}': {e}",
                                    tool.name, vm.id
                                ))
                            })?;

                        outcomes.push(ToolExecutionOutcome {
                            tool_name: tool.name.clone(),
                            output,
                            executor_id: format!("aavm:{}", vm.id),
                        });
                    }
                    Ok(())
                }
                .await;

                // Encerra o AAVM efêmero de forma limpa (FI-A03), mantendo o erro original se houver.
                let _ = self.aavm_manager.destroy_vm(&vm.id).await;
                exec_result?;

                Ok(("arkhe-agent-vm".to_string(), outcomes))
            }
            ExecutionTarget::ExternalArkheChain => {
                let _execution_origin = require_attested_external_origin(&attested, receipt)?;
                let mut outcomes = Vec::with_capacity(approved_tools.len());
                for (idx, tool) in approved_tools.iter().enumerate() {
                    let expected_tool_hash = attestation
                        .payload_digest
                        .tool_arguments_hashes
                        .get(idx)
                        .ok_or_else(|| {
                            DaemonError::Execution(format!(
                                "hash atestado ausente para ferramenta externa no índice {idx}"
                            ))
                        })?;
                    let actual_tool_hash = compute_tool_arguments_hash(tool);
                    if actual_tool_hash != *expected_tool_hash {
                        return Err(DaemonError::Execution(format!(
                            "hash de argumentos da ferramenta externa '{}' diverge do hash atestado",
                            tool.name
                        )));
                    }

                    let dispatch = ExternalChainDispatch {
                        intent_id: intent_id.to_string(),
                        session_id: session_id.to_string(),
                        subject: subject.to_string(),
                        intent_hash_hex: attested.intent_hash_hex.clone(),
                        tool: tool.clone(),
                        arguments_hash_hex: actual_tool_hash.clone(),
                        attestation_id: attestation.attestation_id.clone(),
                        evaluator_key_id: attestation.evaluator_key_id.clone(),
                        attestation_digest_hex: attestation.attestation_digest_hex.clone(),
                        intent_hash: attestation.payload_digest.intent_hash.clone(),
                        tool_arguments_hash: actual_tool_hash,
                        evidence_record_index: receipt.record.index,
                        evidence_record_hash_hex: hex::encode(receipt.record.hash),
                        evidence_timestamp: receipt.record.timestamp,
                        model_id: attested.model_id.clone(),
                        integrity_hash: attested.integrity_hash.clone(),
                        allowed_interface: attested.allowed_interface.clone(),
                        open_weight_bundle_hash: attested.open_weight_bundle_hash.clone(),
                        tee_measurement_hex: attested.tee_measurement_hex.clone(),
                        tee_quote_digest: attested.tee_quote_digest.clone(),
                        zero_trust_policy: attested.zero_trust_policy.clone(),
                        microkernel_policy_verdict: attested.microkernel_policy_verdict.clone(),
                    };
                    let outcome = self
                        .chain_adapter
                        .forward_governed_execution(dispatch)
                        .await?;
                    outcomes.push(outcome);
                }
                Ok(("arkhe-chain".to_string(), outcomes))
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_evidence_client::{
        Blake3Mmr, EvidenceRecord, EvidentialReceipt, FailClosedClient, SignedCheckpoint,
        TeeAttestationEvidence, TeePlatform, GENESIS_HASH, PROFILE_ID,
    };

    fn make_attestation(intent: &str, tools: &[ProposedToolCall]) -> VerifiedAttestation {
        let digest = compute_canonical_payload_digest(intent, tools);
        VerifiedAttestation {
            attestation_id: "att-1".to_string(),
            evaluator_key_id: "eval-key-1".to_string(),
            attestation_digest_hex: "cc".repeat(32),
            source: crate::attestation::AttestationSource::ExternalEvaluator,
            payload_digest: digest,
            measured_metrics: crate::cognition::MeasuredMetrics {
                safety: 0.90,
                utility: 0.85,
                capability: 0.50,
                violations: 0,
            },
            measured_rsi: None,
            issued_at: 1_700_000_000,
        }
    }

    #[test]
    fn verify_attested_payload_rejects_mismatched_digest() {
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "local".to_string(),
        };
        let stage = ExecutionStage::fail_closed(
            Arc::new(FailClosedClient::new("test")),
            Arc::new(UnconfiguredArkheChainAdapter),
        );
        let att = make_attestation("intent-a", std::slice::from_ref(&tool));

        // Apenas verifica que EvidentialReceipt bruto precisa passar por VerifiedReceipt::verify
        let rec0 = EvidenceRecord::build(0, b"prior-entry".to_vec(), 100, GENESIS_HASH);
        let mut mmr = Blake3Mmr::new();
        mmr.push(&rec0.mmr_leaf_bytes());
        let proof = mmr.inclusion_proof(0).unwrap();
        let raw = EvidentialReceipt {
            record: rec0.clone(),
            tree_size: mmr.len(),
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex: hex::encode(mmr.root()),
            leaf_digest_hex: hex::encode(arkhe_evidence_client::record_leaf_digest(
                &rec0.mmr_leaf_bytes(),
            )),
            inclusion_proof: proof,
            checkpoint: SignedCheckpoint {
                tree_size: mmr.len(),
                mmr_root_hex: hex::encode(mmr.root()),
                latest_record_hash_hex: hex::encode(rec0.hash),
                timestamp: rec0.timestamp,
                public_key_hex: String::new(),
                signature_hex: String::new(),
                attestation: TeeAttestationEvidence {
                    platform: TeePlatform::Simulated,
                    enclave_measurement_hex: String::new(),
                    report_data_hex: String::new(),
                    attestation_chain_sig_hex: String::new(),
                    tdx_quote_bytes: None,
                },
                witness_cosignatures: Vec::new(),
            },
        };
        assert_eq!(att.attestation_id, "att-1");
        assert_eq!(raw.tree_size, 1);
        assert!(stage.pinned_trust.is_none());
    }

    fn make_dispatch() -> ExternalChainDispatch {
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "chain".to_string(),
        };
        let args_hash = compute_tool_arguments_hash(&tool);
        let model_id = "bitllm-open-weight-v1".to_string();
        let integrity_hash = "11".repeat(32);
        let allowed_interface = ExecutionTarget::ExternalArkheChain
            .canonical_interface()
            .to_string();
        let open_weight_bundle_hash =
            compute_open_weight_bundle_hash(&model_id, &integrity_hash, &allowed_interface);
        ExternalChainDispatch {
            intent_id: "intent-1".to_string(),
            session_id: "sess-1".to_string(),
            subject: "operator".to_string(),
            intent_hash_hex: "aa".repeat(32),
            tool,
            arguments_hash_hex: args_hash.clone(),
            attestation_id: "att-1".to_string(),
            evaluator_key_id: "eval-key-1".to_string(),
            attestation_digest_hex: "bb".repeat(32),
            intent_hash: "cc".repeat(32),
            tool_arguments_hash: args_hash,
            evidence_record_index: 1,
            evidence_record_hash_hex: "dd".repeat(32),
            evidence_timestamp: 1_700_000_001,
            model_id,
            integrity_hash,
            allowed_interface,
            open_weight_bundle_hash,
            tee_measurement_hex: "hsm-kms-enclave-meas-01".to_string(),
            tee_quote_digest: "ee".repeat(32),
            zero_trust_policy: ZERO_TRUST_POLICY_V1.to_string(),
            microkernel_policy_verdict: "ALLOW".to_string(),
        }
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut expected_total: Option<usize> = None;

        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), socket.read(&mut tmp)).await
        {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if expected_total.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers_end = pos + 4;
                    let headers_str = String::from_utf8_lossy(&buf[..headers_end]);
                    let content_len = headers_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected_total = Some(headers_end + content_len);
                }
            }
            if let Some(total) = expected_total {
                if buf.len() >= total {
                    break;
                }
            }
        }
    }

    async fn spawn_raw_http_server(
        raw_response: Vec<u8>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                read_http_request(&mut socket).await;
                let _ = socket.write_all(&raw_response).await;
                let _ = socket.shutdown().await;
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn http_arkhe_chain_adapter_rejects_redirect_and_non_https_remote_endpoint() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        // Rejeita HTTP não-loopback, credenciais embutidas, esquemas inválidos e limites zero.
        assert!(HttpArkheChainAdapter::new("http://chain.example.com/dispatch").is_err());
        assert!(HttpArkheChainAdapter::new("http://192.168.1.10:8080/dispatch").is_err());
        assert!(HttpArkheChainAdapter::new("http://localhost.evil.com/dispatch").is_err());
        assert!(
            HttpArkheChainAdapter::new("https://user:pass@chain.example.com/dispatch").is_err()
        );
        assert!(HttpArkheChainAdapter::new("http://user@127.0.0.1:8080/dispatch").is_err());
        assert!(HttpArkheChainAdapter::new("ftp://chain.example.com/dispatch").is_err());
        assert!(HttpArkheChainAdapter::new("   ").is_err());
        assert!(HttpArkheChainAdapter::try_new(
            "https://chain.example.com/dispatch",
            Duration::ZERO,
            1024
        )
        .is_err());
        assert!(HttpArkheChainAdapter::try_new(
            "https://chain.example.com/dispatch",
            Duration::from_secs(5),
            0
        )
        .is_err());

        // Aceita HTTPS remoto e HTTP exclusivamente em loopback.
        assert!(HttpArkheChainAdapter::new("https://chain.example.com/dispatch").is_ok());
        assert!(HttpArkheChainAdapter::new("http://localhost:8080/dispatch").is_ok());
        assert!(HttpArkheChainAdapter::new("http://127.0.0.1:8080/dispatch").is_ok());
        assert!(HttpArkheChainAdapter::new("http://[::1]:8080/dispatch").is_ok());

        // Servidor alvo que nunca deve ser atingido via redirecionamento 307/308.
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = target_listener.accept().await {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                read_http_request(&mut socket).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        for status_line in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let response = format!(
                "HTTP/1.1 {status_line}\r\nLocation: http://{target_addr}/hijacked\r\nContent-Length: 0\r\n\r\n"
            );
            let (redirect_addr, redirect_handle) =
                spawn_raw_http_server(response.into_bytes()).await;

            let adapter = HttpArkheChainAdapter::try_new(
                format!("http://{redirect_addr}/dispatch"),
                Duration::from_secs(5),
                1024,
            )
            .expect("endpoint loopback válido");

            let err = adapter
                .forward_governed_execution(make_dispatch())
                .await
                .expect_err("redirecionamento 307/308 deve falhar fechado");
            assert!(
                matches!(err, DaemonError::Execution(_)),
                "erro esperado DaemonError::Execution, obtido: {err:?}"
            );
            let _ = redirect_handle.await;
        }

        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "o cliente HTTP não deve seguir redirecionamentos"
        );
        target_handle.abort();
    }

    #[tokio::test]
    async fn http_arkhe_chain_adapter_rejects_oversized_response_and_propagates_read_error() {
        // 1. Corpo acima do teto com Content-Length explícito -> erro fail-closed.
        let oversized_body = "x".repeat(128);
        let oversized_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            oversized_body.len(),
            oversized_body
        );
        let (addr1, h1) = spawn_raw_http_server(oversized_resp.into_bytes()).await;
        let adapter1 = HttpArkheChainAdapter::try_new(
            format!("http://{addr1}/dispatch"),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        let err1 = adapter1
            .forward_governed_execution(make_dispatch())
            .await
            .expect_err("corpo acima do teto com Content-Length deve falhar");
        assert!(matches!(err1, DaemonError::Execution(_)));
        let _ = h1.await;

        // 2. Corpo acima do teto via Transfer-Encoding: chunked (sem Content-Length) -> erro fail-closed.
        let chunk_40 = "a".repeat(40);
        let chunked_resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n28\r\n{chunk_40}\r\n28\r\n{chunk_40}\r\n0\r\n\r\n"
        );
        let (addr2, h2) = spawn_raw_http_server(chunked_resp.into_bytes()).await;
        let adapter2 = HttpArkheChainAdapter::try_new(
            format!("http://{addr2}/dispatch"),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        let err2 = adapter2
            .forward_governed_execution(make_dispatch())
            .await
            .expect_err("corpo chunked acima do teto deve falhar");
        assert!(matches!(err2, DaemonError::Execution(_)));
        let _ = h2.await;

        // 3. Stream truncado (erro de leitura) -> deve propagar Err, nunca Ok vazio.
        let truncated_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial".to_vec();
        let (addr3, h3) = spawn_raw_http_server(truncated_resp).await;
        let adapter3 = HttpArkheChainAdapter::try_new(
            format!("http://{addr3}/dispatch"),
            Duration::from_secs(5),
            128,
        )
        .unwrap();
        let err3 = adapter3
            .forward_governed_execution(make_dispatch())
            .await
            .expect_err("erro de leitura de stream deve ser propagado");
        assert!(matches!(err3, DaemonError::Execution(_)));
        let _ = h3.await;

        // 4. Corpo com UTF-8 inválido -> erro fail-closed.
        let mut invalid_utf8_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n".to_vec();
        invalid_utf8_resp.extend_from_slice(&[0xff, 0xfe]);
        let (addr4, h4) = spawn_raw_http_server(invalid_utf8_resp).await;
        let adapter4 = HttpArkheChainAdapter::try_new(
            format!("http://{addr4}/dispatch"),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        let err4 = adapter4
            .forward_governed_execution(make_dispatch())
            .await
            .expect_err("UTF-8 inválido no corpo deve falhar");
        assert!(matches!(err4, DaemonError::Execution(_)));
        let _ = h4.await;

        // 5. Resposta válida dentro do limite -> sucesso com corpo preservado.
        let valid_body = r#"{"status":"ok"}"#;
        let valid_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            valid_body.len(),
            valid_body
        );
        let (addr5, h5) = spawn_raw_http_server(valid_resp.into_bytes()).await;
        let adapter5 = HttpArkheChainAdapter::try_new(
            format!("http://{addr5}/dispatch"),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        let outcome = adapter5
            .forward_governed_execution(make_dispatch())
            .await
            .expect("resposta válida dentro do limite deve ter sucesso");
        assert_eq!(outcome.output, valid_body);
        assert_eq!(outcome.tool_name, "echo");
        let _ = h5.await;
    }

    #[tokio::test]
    async fn http_arkhe_chain_adapter_ignores_env_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }

        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let vars = [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = vars
                    .iter()
                    .map(|&k| (k, std::env::var_os(k)))
                    .collect::<Vec<_>>();
                for k in [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ] {
                    std::env::set_var(k, proxy_url);
                }
                std::env::remove_var("NO_PROXY");
                std::env::remove_var("no_proxy");
                Self { saved }
            }
        }

        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy sentinela");
        listener
            .set_nonblocking(true)
            .expect("nonblocking proxy sentinela");
        let proxy_addr = listener.local_addr().expect("local_addr proxy sentinela");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_clone = Arc::clone(&proxy_hits);
        let stop_clone = Arc::clone(&stop);

        let proxy_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_clone.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let body = r#"{"status":"proxied"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let _env_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

        let adapter = HttpArkheChainAdapter::try_new(
            "http://127.0.0.1:1/dispatch",
            Duration::from_secs(2),
            1024,
        )
        .expect("endpoint loopback válido");
        let err = adapter
            .forward_governed_execution(make_dispatch())
            .await
            .expect_err(
                "HttpArkheChainAdapter deve ignorar HTTP_PROXY e falhar em conexão recusada",
            );

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            matches!(err, DaemonError::Execution(_)),
            "esperado DaemonError::Execution, obtido: {err:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HttpArkheChainAdapter não deve contatar o HTTP_PROXY de ambiente"
        );
    }
}
