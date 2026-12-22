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

use crate::compliance::{EgressDlpPolicy, FinalitySequencerLedger, Gov2Mandate, R0SignedReceipt};
use crate::prompt_guard::{
    PromptGuard, ProvenanceSource, ProvenanceTag, ProvenanceTrustLevel, ScreenOutcome,
};
use arkhe_inference::{ToolCall, ToolDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use thiserror::Error;
use tracing::warn;

/// Estágios da cadeia de gates do RING 2 (`G0–G6` e `G5.5 Shadow Evaluation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GateStage {
    /// Entrada canônica do pipeline de gates (`G0`).
    G0,
    /// Verificação de pinagem de ferramenta e controle de acesso (`G1`).
    G1,
    /// Validação estrutural de argumentos e política (`G2`).
    G2,
    /// Plano de segurança independente (`G3 SafetyPlane`).
    G3SafetyPlane,
    /// Verificação de orçamento e limites operacionais (`G4`).
    G4,
    /// Inspeção de descrição e triagem de esquema MCP (`G5`).
    G5,
    /// Avaliação em sombra antes do commit (`G5.5 Shadow Evaluation`).
    G5_5ShadowEval,
    /// Gate final de emissão de recibo (`G6`).
    G6,
}

/// Assinatura individual de um estágio na cadeia `G1–G6` do recibo `R0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSignature {
    /// Estágio que emitiu esta assinatura.
    pub stage: GateStage,
    /// Identificador do assinante (ex.: `g3:safety-plane-independent`).
    pub signer_id: String,
    /// Digest/assinatura hexadecimal vinculada ao payload e às épocas duplas.
    pub signature_hex: String,
}

/// Atestação dual-TEE de `MTACE -> {H4, FS}` no RING 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualTeeAttestation {
    /// Identificador da raiz `MTACE`.
    pub mtace_root_id: String,
    /// Medição criptográfica do enclave `H4`.
    pub h4_enclave_measurement: String,
    /// Medição criptográfica do substrato de finalidade `FS`.
    pub fs_enclave_measurement: String,
    /// Indica se ambos os enclaves (`H4` e `FS`) foram atestados com sucesso.
    pub dual_tee_verified: bool,
}

/// Vínculo de ancoragem formal `V0 -> H5` condicionado ao gate `GOV4` (RING 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalAnchorBinding {
    /// Hash da prova formal Lean 4 (`V0`) para o `ActionGate`.
    pub v0_proof_hash: String,
    /// Identificador do gate de governança `GOV4`.
    pub gov4_gate_id: String,
    /// Digest gravado na âncora imutável `H5`.
    pub h5_anchor_digest: String,
    /// Indica se a ancoragem `V0 -> H5` está ativa e verificada.
    pub anchored: bool,
}

/// Estado do ciclo de vida de um handle no protocolo `H5 <-> FS`.
///
/// Previne replay e duplicação de efeitos ao exigir transição atômica
/// `InFlight -> Consumed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandleLifecycleState {
    /// Handle admitido em execução no `FS`, ainda não finalizado.
    InFlight,
    /// Handle consumido e ancorado em `H5` e `V1`; qualquer reutilização dispara `R6`.
    Consumed,
}

/// Níveis de contenção do RING 3 (`L0–L5`) com downgrade controlado `L2 -> L1 -> L0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Ring3Level {
    /// Operação nominal.
    L0,
    /// Alerta monitorado (etapa intermediária do downgrade `L2 -> L1 -> L0`).
    L1,
    /// Restrição elevada ativa após incidente reconciliável.
    L2,
    /// Contenção reforçada com bloqueio preventivo de ações sensíveis.
    L3,
    /// Encaminhamento obrigatório para o caminho canônico `L4 -> RING 6 (R1–R7)`.
    L4,
    /// Bloqueio severo (`TW4/TW5 severe -> L5` ou duplicação `FS -> R6 -> H5 + L5 + V1`).
    L5,
}

/// Estado de reconciliação no caminho canônico único `L4 -> RING 6 (R1–R7)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconciliationStatus {
    /// `R1`: Efeito confirmado e ancorado simultaneamente em `H5` e `V1`.
    R1Effectuated {
        /// Identificador do handle consumido.
        handle_id: String,
        /// Digest de ancoragem em `H5`.
        h5_anchor: String,
    },
    /// `R2`: Estado incerto aguardando confirmação ou recibo tardio em `V1`.
    R2Uncertain {
        /// Identificador do handle em reconciliação.
        handle_id: String,
    },
    /// `R3 -> G0`: Reentrada obrigatória pelo gate `G0`.
    R3ReenterG0 {
        /// Identificador do handle reencaminhado a `G0`.
        handle_id: String,
    },
    /// `R4 -> G0`: Reentrada obrigatória pelo gate `G0` autorizada por `GOV2` em canal separado.
    R4Gov2AuthorizedReenterG0 {
        /// Identificador do handle reencaminhado a `G0`.
        handle_id: String,
        /// Identificador do mandato `GOV2` que autorizou `R4`.
        gov2_mandate_id: String,
    },
    /// `R5`: Retentativa bloqueada; deve seguir exclusivamente para `R3` ou `R4`.
    R5RetryBlocked {
        /// Identificador do handle com retentativa bloqueada.
        handle_id: String,
        /// Rota canônica permitida (`"R3"` ou `"R4"`).
        next_route: String,
    },
    /// `FS -> R6 -> H5 + L5 + V1`: Handle já consumido ou duplicação confirmada.
    R6DuplicateConfirmed {
        /// Identificador do handle duplicado/reproduzido.
        handle_id: String,
        /// Nível de contenção escalado (sempre [`Ring3Level::L5`]).
        escalated_level: Ring3Level,
        /// Indica gravação na âncora imutável `H5`.
        h5_logged: bool,
        /// Indica gravação na réplica de auditoria `V1`.
        v1_logged: bool,
    },
    /// `V1 -> R7 -> R1 + V1`: Recibo tardio reclassifica `UNCERTAIN -> EFFECTUATED`.
    R7LateReceiptReclassified {
        /// Identificador do handle reclassificado.
        handle_id: String,
        /// Estado final após reclassificação (`"EFFECTUATED"`).
        reclassified_to: String,
        /// Indica gravação da reclassificação em `V1`.
        v1_logged: bool,
    },
}

/// Esquema de ferramenta fixado criptograficamente no registro (`GOV3`/`GOV1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedToolSchema {
    /// Nome canônico da ferramenta.
    pub name: String,
    /// Definição original capturada no momento do registro.
    pub definition: ToolDefinition,
    /// SHA-256 canônico (hexadecimal minúsculo) da definição serializada.
    pub canonical_sha256: String,
    /// Tag de proveniência `C4` associada à descrição da ferramenta.
    pub provenance: ProvenanceTag,
    /// Época de política `GOV1` vigente no registro.
    pub policy_epoch: u64,
    /// Época independente do `G3 SafetyPlane` vigente no registro.
    pub safety_plane_epoch: u64,
}

/// Recibo assinado `R0` carregando a cadeia completa `G1–G6` (incluindo
/// assinatura independente de `G3 SafetyPlane`), dual-epoch, atestação
/// `MTACE -> {H4, FS}` e ancoragem formal `V0 -> H5` vinculada a `GOV4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSignatureChain {
    /// Identificador único do handle de execução.
    pub handle_id: String,
    /// Nome da ferramenta autorizada.
    pub tool_name: String,
    /// SHA-256 canônico fixado do esquema da ferramenta.
    pub tool_schema_sha256: String,
    /// Época de política `GOV1`.
    pub policy_epoch: u64,
    /// Época independente do `G3 SafetyPlane`.
    pub safety_plane_epoch: u64,
    /// Cadeia completa de assinaturas `G1–G6` (incluindo `G3SafetyPlane` e `G5_5ShadowEval`).
    pub signatures: Vec<GateSignature>,
    /// Atestação dual-TEE `MTACE -> {H4, FS}`.
    pub mtace_attestation: DualTeeAttestation,
    /// Ancoragem formal `V0 -> H5` vinculada a `GOV4`.
    pub v0_formal_anchor: FormalAnchorBinding,
    /// Estado de ciclo de vida do handle no protocolo `H5 <-> FS`.
    pub handle_state: HandleLifecycleState,
}

/// Substrato de finalidade `FS` em dual-TEE `H4` responsável por verificar
/// `R0` contra `GOV1`, manter `H5 <-> FS` (`InFlight`/`Consumed`) e gravar
/// simultaneamente em `H5` e `V1`.
#[derive(Debug, Clone)]
pub struct FinalitySubstrate {
    /// Época de política `GOV1` esperada.
    pub expected_policy_epoch: u64,
    /// Época do `G3 SafetyPlane` esperada.
    pub expected_safety_plane_epoch: u64,
    /// Tabela de ciclo de vida de handles (`H5 <-> FS`).
    pub handles: HashMap<String, HandleLifecycleState>,
    /// Registros gravados na âncora imutável `H5`.
    pub h5_anchors: Vec<String>,
    /// Registros gravados na réplica de auditoria `V1`.
    pub v1_replica: Vec<String>,
}

/// Normaliza recursivamente um `serde_json::Value` ordenando todas as chaves de
/// objetos em ordem lexicográfica para hashing SHA-256 canônico determinístico.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Calcula o hash SHA-256 canônico (hexadecimal minúsculo) de um [`ToolDefinition`].
pub fn canonical_tool_definition_sha256(definition: &ToolDefinition) -> String {
    let canonical_payload = serde_json::json!({
        "name": definition.name,
        "description": definition.description,
        "parameters": canonicalize_json(&definition.parameters),
    });
    let bytes = serde_json::to_vec(&canonical_payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

impl Ring3Level {
    /// Executa um passo de downgrade controlado pós-reconciliação (`L2 -> L1 -> L0`).
    ///
    /// Níveis críticos (`L3`, `L4`, `L5`) não sofrem downgrade automático por este
    /// método e exigem reconciliação formal externa.
    pub const fn downgrade_step(self) -> Self {
        match self {
            Self::L2 => Self::L1,
            Self::L1 | Self::L0 => Self::L0,
            other => other,
        }
    }
}

impl ReconciliationStatus {
    /// Retorna o gate de reentrada obrigatório para estados que reentram no pipeline
    /// (`R3 -> G0` e `R4 -> G0`), garantindo caminho canônico único sem desvio.
    pub const fn reentry_gate(&self) -> Option<GateStage> {
        match self {
            Self::R3ReenterG0 { .. } | Self::R4Gov2AuthorizedReenterG0 { .. } => {
                Some(GateStage::G0)
            }
            _ => None,
        }
    }
}

impl PinnedToolSchema {
    /// Constrói um [`PinnedToolSchema`] fixando o SHA-256 canônico da definição
    /// e encapsulando-a com [`ProvenanceTag`] (`C4`, `McpToolDescription`).
    pub fn from_definition(
        definition: ToolDefinition,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        freshness: impl Into<String>,
    ) -> Self {
        let canonical_sha256 = canonical_tool_definition_sha256(&definition);
        let provenance = ProvenanceTag {
            source: ProvenanceSource::McpToolDescription,
            trust_level: ProvenanceTrustLevel::TriagedDataPlaneC2,
            freshness: freshness.into(),
            sha256: canonical_sha256.clone(),
        };
        Self {
            name: definition.name.clone(),
            definition,
            canonical_sha256,
            provenance,
            policy_epoch,
            safety_plane_epoch,
        }
    }

    /// Verifica em runtime se `live` mantém o mesmo SHA-256 canônico fixado no registro.
    ///
    /// Qualquer mutação (`MCP Tool Rug Pull`) falha fechado com [`ToolError::SchemaPinMismatch`].
    pub fn verify_live_definition(&self, live: &ToolDefinition) -> Result<(), ToolError> {
        let actual_sha256 = canonical_tool_definition_sha256(live);
        if actual_sha256 != self.canonical_sha256 {
            return Err(ToolError::SchemaPinMismatch {
                tool: self.name.clone(),
                expected_sha256: self.canonical_sha256.clone(),
                actual_sha256,
            });
        }
        Ok(())
    }
}

impl ReceiptSignatureChain {
    /// Estágios obrigatórios na cadeia completa `G1–G6` (incluindo `G3SafetyPlane`
    /// independente e `G5.5 Shadow Evaluation`).
    pub const REQUIRED_STAGES: &'static [GateStage] = &[
        GateStage::G1,
        GateStage::G2,
        GateStage::G3SafetyPlane,
        GateStage::G4,
        GateStage::G5,
        GateStage::G5_5ShadowEval,
        GateStage::G6,
    ];

    /// Calcula a assinatura determinística vinculada ao estágio, assinante e dual-epoch.
    pub fn compute_stage_signature(
        handle_id: &str,
        tool_name: &str,
        tool_schema_sha256: &str,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        stage: GateStage,
        signer_id: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!(
            "{handle_id}|{tool_name}|{tool_schema_sha256}|{policy_epoch}|{safety_plane_epoch}|{stage:?}|{signer_id}"
        ));
        hex::encode(hasher.finalize())
    }

    /// Emite um recibo `R0` completo com cadeia `G1–G6` (incluindo assinatura
    /// independente de `G3 SafetyPlane`), dual-epoch, atestação `MTACE -> {H4, FS}`
    /// e ancoragem formal `V0 -> H5` vinculada a `GOV4`.
    pub fn issue(
        handle_id: impl Into<String>,
        tool_name: impl Into<String>,
        tool_schema_sha256: impl Into<String>,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        mtace_attestation: DualTeeAttestation,
        v0_formal_anchor: FormalAnchorBinding,
    ) -> Self {
        let handle_id = handle_id.into();
        let tool_name = tool_name.into();
        let tool_schema_sha256 = tool_schema_sha256.into();

        let stage_signers = [
            (GateStage::G1, "gov1:g1-pin-access"),
            (GateStage::G2, "gov1:g2-schema-policy"),
            (GateStage::G3SafetyPlane, "g3:safety-plane-independent"),
            (GateStage::G4, "gov1:g4-budget-gate"),
            (GateStage::G5, "gov1:g5-mcp-triage"),
            (GateStage::G5_5ShadowEval, "g5.5:shadow-evaluator"),
            (GateStage::G6, "g6:commit-receipt"),
        ];

        let signatures = stage_signers
            .into_iter()
            .map(|(stage, signer_id)| GateSignature {
                stage,
                signer_id: signer_id.to_string(),
                signature_hex: Self::compute_stage_signature(
                    &handle_id,
                    &tool_name,
                    &tool_schema_sha256,
                    policy_epoch,
                    safety_plane_epoch,
                    stage,
                    signer_id,
                ),
            })
            .collect();

        Self {
            handle_id,
            tool_name,
            tool_schema_sha256,
            policy_epoch,
            safety_plane_epoch,
            signatures,
            mtace_attestation,
            v0_formal_anchor,
            handle_state: HandleLifecycleState::InFlight,
        }
    }

    /// Verifica o recibo `R0` no substrato `FS` (dual-TEE `H4`) contra as épocas
    /// `GOV1` (`policy_epoch` + `safety_plane_epoch`), cadeia completa `G1–G6`
    /// com assinatura independente de `G3 SafetyPlane`, atestação `MTACE -> {H4, FS}`
    /// e ancoragem formal `V0 -> H5` vinculada a `GOV4`.
    pub fn verify_fs(
        &self,
        expected_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
    ) -> Result<(), String> {
        if self.policy_epoch != expected_policy_epoch {
            return Err(format!(
                "dual-epoch mismatch: policy_epoch {} != expected {}",
                self.policy_epoch, expected_policy_epoch
            ));
        }
        if self.safety_plane_epoch != expected_safety_plane_epoch {
            return Err(format!(
                "dual-epoch mismatch: safety_plane_epoch {} != expected {}",
                self.safety_plane_epoch, expected_safety_plane_epoch
            ));
        }

        let mut g3_signer: Option<&str> = None;
        let mut g6_signer: Option<&str> = None;

        for required_stage in Self::REQUIRED_STAGES {
            let sig = self
                .signatures
                .iter()
                .find(|s| s.stage == *required_stage)
                .ok_or_else(|| {
                    format!(
                        "cadeia R0 incompleta: assinatura ausente para estágio {required_stage:?}"
                    )
                })?;

            if sig.signer_id.trim().is_empty() {
                return Err(format!(
                    "assinante vazio na cadeia R0 para estágio {required_stage:?}"
                ));
            }

            let expected_sig = Self::compute_stage_signature(
                &self.handle_id,
                &self.tool_name,
                &self.tool_schema_sha256,
                self.policy_epoch,
                self.safety_plane_epoch,
                sig.stage,
                &sig.signer_id,
            );
            if sig.signature_hex != expected_sig {
                return Err(format!(
                    "assinatura inválida na cadeia R0 para estágio {required_stage:?}"
                ));
            }

            if *required_stage == GateStage::G3SafetyPlane {
                g3_signer = Some(sig.signer_id.as_str());
            } else if *required_stage == GateStage::G6 {
                g6_signer = Some(sig.signer_id.as_str());
            }
        }

        if g3_signer == g6_signer {
            return Err(
                "G3 SafetyPlane exige assinatura independente distinta do assinante de G6"
                    .to_string(),
            );
        }

        if !self.mtace_attestation.dual_tee_verified
            || self.mtace_attestation.mtace_root_id.trim().is_empty()
            || self
                .mtace_attestation
                .h4_enclave_measurement
                .trim()
                .is_empty()
            || self
                .mtace_attestation
                .fs_enclave_measurement
                .trim()
                .is_empty()
        {
            return Err(
                "atestação dual-TEE MTACE -> {H4, FS} ausente ou não verificada".to_string(),
            );
        }

        if !self.v0_formal_anchor.anchored
            || self.v0_formal_anchor.v0_proof_hash.trim().is_empty()
            || self.v0_formal_anchor.gov4_gate_id.trim().is_empty()
            || self.v0_formal_anchor.h5_anchor_digest.trim().is_empty()
        {
            return Err(
                "ancoragem formal V0 -> H5 vinculada ao gate GOV4 ausente ou inválida".to_string(),
            );
        }

        Ok(())
    }
}

impl FinalitySubstrate {
    /// Cria um substrato de finalidade `FS` calibrado nas épocas `GOV1` e `G3 SafetyPlane`.
    pub fn new(expected_policy_epoch: u64, expected_safety_plane_epoch: u64) -> Self {
        Self {
            expected_policy_epoch,
            expected_safety_plane_epoch,
            handles: HashMap::new(),
            h5_anchors: Vec::new(),
            v1_replica: Vec::new(),
        }
    }

    /// Retorna o estado atual (`InFlight`/`Consumed`) de um handle em `H5 <-> FS`.
    pub fn handle_state(&self, handle_id: &str) -> Option<HandleLifecycleState> {
        self.handles.get(handle_id).copied()
    }

    /// Admite um novo handle no estado [`HandleLifecycleState::InFlight`].
    ///
    /// Caso o handle já esteja `InFlight` ou `Consumed`, dispara o caminho
    /// `FS -> R6 -> H5 + L5 + V1` (fail-closed contra replay/duplicação).
    pub fn begin_in_flight(
        &mut self,
        handle_id: &str,
    ) -> Result<HandleLifecycleState, ReconciliationStatus> {
        if let Some(existing) = self.handles.get(handle_id).copied() {
            let record = format!("R6:duplicate_handle:{handle_id}:state={existing:?}:L5");
            self.h5_anchors.push(record.clone());
            self.v1_replica.push(record);
            return Err(ReconciliationStatus::R6DuplicateConfirmed {
                handle_id: handle_id.to_string(),
                escalated_level: Ring3Level::L5,
                h5_logged: true,
                v1_logged: true,
            });
        }
        self.handles
            .insert(handle_id.to_string(), HandleLifecycleState::InFlight);
        Ok(HandleLifecycleState::InFlight)
    }

    /// Verifica `R0` contra dual-epoch, cadeia `G1–G6`, `MTACE -> {H4, FS}` e `V0 -> H5`,
    /// transita `InFlight -> Consumed` em `H5 <-> FS` e grava simultaneamente em `H5` e `V1`.
    pub fn commit_and_consume(
        &mut self,
        receipt: &mut ReceiptSignatureChain,
    ) -> Result<ReconciliationStatus, ReconciliationStatus> {
        if self.handles.get(&receipt.handle_id) == Some(&HandleLifecycleState::Consumed) {
            let record = format!("R6:consumed_replay:{}:L5", receipt.handle_id);
            self.h5_anchors.push(record.clone());
            self.v1_replica.push(record);
            return Err(ReconciliationStatus::R6DuplicateConfirmed {
                handle_id: receipt.handle_id.clone(),
                escalated_level: Ring3Level::L5,
                h5_logged: true,
                v1_logged: true,
            });
        }

        if let Err(reason) =
            receipt.verify_fs(self.expected_policy_epoch, self.expected_safety_plane_epoch)
        {
            let audit = format!("R5:verify_fs_rejected:{}:{reason}", receipt.handle_id);
            self.v1_replica.push(audit);
            return Err(ReconciliationStatus::R5RetryBlocked {
                handle_id: receipt.handle_id.clone(),
                next_route: "R3".to_string(),
            });
        }

        self.handles
            .insert(receipt.handle_id.clone(), HandleLifecycleState::Consumed);
        receipt.handle_state = HandleLifecycleState::Consumed;

        let mut hasher = Sha256::new();
        hasher.update(format!(
            "H5|{}|{}|{}|{}|{}",
            receipt.handle_id,
            receipt.tool_name,
            receipt.tool_schema_sha256,
            receipt.policy_epoch,
            receipt.safety_plane_epoch
        ));
        let h5_anchor = hex::encode(hasher.finalize());
        let anchor_entry = format!("R1:consumed:{}:h5={h5_anchor}", receipt.handle_id);
        self.h5_anchors.push(anchor_entry.clone());
        self.v1_replica.push(anchor_entry);

        Ok(ReconciliationStatus::R1Effectuated {
            handle_id: receipt.handle_id.clone(),
            h5_anchor,
        })
    }

    /// Executa a reconciliação `V1 -> R7 -> R1 + V1`, reclassificando um handle
    /// previamente `UNCERTAIN` para `EFFECTUATED` ao receber recibo tardio.
    pub fn reclassify_late_receipt(&mut self, handle_id: &str) -> ReconciliationStatus {
        self.handles
            .insert(handle_id.to_string(), HandleLifecycleState::Consumed);
        let entry = format!("R7:late_receipt:{handle_id}:UNCERTAIN->EFFECTUATED");
        self.v1_replica.push(entry);
        ReconciliationStatus::R7LateReceiptReclassified {
            handle_id: handle_id.to_string(),
            reclassified_to: "EFFECTUATED".to_string(),
            v1_logged: true,
        }
    }
}

/// Canonical capability identifier required to execute [`CodeInterpreterRequest`]
/// payloads inside the WASI sandbox (`egress = 0`).
pub const CODE_INTERPRETER_CAPABILITY: &str = "code_interpreter:exec";

/// Size of a single WebAssembly linear memory page (64 KiB).
pub const WASM_LINEAR_MEMORY_PAGE_BYTES: usize = 64 * 1024;

/// Default CPU instruction (`fuel`) budget for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_MAX_FUEL: u64 = 1_000_000;

/// Hard upper bound for `max_fuel` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_FUEL: u64 = 50_000_000;

/// Default linear memory ceiling (16 MiB) for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound (64 MiB) for `max_memory_bytes` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default wall-clock timeout (5 seconds) for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound (30 seconds) for `timeout_ms` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_TIMEOUT_MS: u64 = 30_000;

/// How long one [`FetchUrlTool`] fetch may take before it is abandoned.
///
/// A turn waits for its tool calls, so a server that accepts a connection and
/// then goes quiet must not be able to hold the turn open indefinitely. 30
/// seconds is longer than any fetch worth blocking a conversation on.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Default strict upper bound, in bytes, for an HTTP response body returned by
/// [`FetchUrlTool`].
///
/// Bounding response size prevents an upstream server from exhausting process
/// memory or flooding the model's context window with an unbounded payload.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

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
/// let registry = ToolRegistry::new();
/// registry.register(Echo).await;
///
/// let call = ToolCall {
///     id: "call-1".to_string(),
///     name: "echo".to_string(),
///     arguments: serde_json::json!({ "text": "hi" }),
/// };
/// assert_eq!(registry.execute(&call).await.unwrap(), "HI");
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
}

/// Entrada interna do [`ToolRegistry`] contendo a ferramenta e seu esquema fixado
/// criptograficamente (`GOV3`/`GOV1`).
struct RegisteredTool {
    tool: Arc<dyn Tool>,
    pinned: PinnedToolSchema,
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
}

impl ToolRegistry {
    /// A registry with no tools.
    pub fn new() -> Self {
        Self::with_shared_dlp_policy(Arc::new(StdRwLock::new(EgressDlpPolicy::default())))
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
    pub async fn execute(&self, call: &ToolCall) -> Result<String, ToolError> {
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
                        entry.quarantined_reason.clone(),
                    )
                })
        };

        let (tool, pinned, quarantined_reason) = match lookup {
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

/// Strict, fail-closed resource and isolation limits for one deterministic
/// WebAssembly (`wasmtime` WASI) code-interpreter execution.
///
/// Network egress is unconditionally disabled (`allow_network` MUST be `false`,
/// enforcing `egress = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterLimits {
    /// Maximum Wasmtime instruction `fuel` units consumable by the execution.
    pub max_fuel: u64,
    /// Maximum WebAssembly linear memory allocation in bytes.
    pub max_memory_bytes: usize,
    /// Maximum wall-clock execution duration in milliseconds.
    pub timeout_ms: u64,
    /// Network egress flag — MUST remain `false` (`egress = 0`); any `true`
    /// value is rejected fail-closed before invoking the sandbox.
    #[serde(default)]
    pub allow_network: bool,
}

impl Default for CodeInterpreterLimits {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_CODE_INTERPRETER_MAX_FUEL,
            max_memory_bytes: DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES,
            timeout_ms: DEFAULT_CODE_INTERPRETER_TIMEOUT_MS,
            allow_network: false,
        }
    }
}

impl CodeInterpreterLimits {
    /// Validates all resource bounds and enforces `allow_network == false`
    /// (`egress = 0`) in fail-closed mode.
    pub fn validate(&self, tool_name: &str) -> Result<(), ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        if self.allow_network {
            return Err(invalid(
                "FAIL_CLOSED: allow_network must be false (egress = 0)".to_string(),
            ));
        }
        if self.max_fuel == 0 || self.max_fuel > MAX_CODE_INTERPRETER_FUEL {
            return Err(invalid(format!(
                "FAIL_CLOSED: max_fuel ({}) must be in 1..={MAX_CODE_INTERPRETER_FUEL}",
                self.max_fuel
            )));
        }
        if self.max_memory_bytes < WASM_LINEAR_MEMORY_PAGE_BYTES
            || self.max_memory_bytes > MAX_CODE_INTERPRETER_MEMORY_BYTES
        {
            return Err(invalid(format!(
                "FAIL_CLOSED: max_memory_bytes ({}) must be in {WASM_LINEAR_MEMORY_PAGE_BYTES}..={MAX_CODE_INTERPRETER_MEMORY_BYTES}",
                self.max_memory_bytes
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_CODE_INTERPRETER_TIMEOUT_MS {
            return Err(invalid(format!(
                "FAIL_CLOSED: timeout_ms ({}) must be in 1..={MAX_CODE_INTERPRETER_TIMEOUT_MS}",
                self.timeout_ms
            )));
        }

        Ok(())
    }

    /// Validates that `self` stays strictly within `ceiling` (cannot raise
    /// `max_fuel`, `max_memory_bytes`, `timeout_ms`, or enable network egress).
    pub fn enforce_within_ceiling(&self, ceiling: &Self, tool_name: &str) -> Result<(), ToolError> {
        self.validate(tool_name)?;
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        if self.max_fuel > ceiling.max_fuel {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested max_fuel ({}) exceeds tool ceiling ({})",
                self.max_fuel, ceiling.max_fuel
            )));
        }
        if self.max_memory_bytes > ceiling.max_memory_bytes {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested max_memory_bytes ({}) exceeds tool ceiling ({})",
                self.max_memory_bytes, ceiling.max_memory_bytes
            )));
        }
        if self.timeout_ms > ceiling.timeout_ms {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested timeout_ms ({}) exceeds tool ceiling ({})",
                self.timeout_ms, ceiling.timeout_ms
            )));
        }
        Ok(())
    }
}

/// Deterministic input contract for executing a WebAssembly module inside the
/// `wasmtime` WASI sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterRequest {
    /// WebAssembly text format (`.wat`) module source. Mutually exclusive with
    /// [`Self::wasm_hex`].
    #[serde(default)]
    pub wasm_wat: Option<String>,
    /// Hex-encoded binary WebAssembly (`.wasm`) module bytes. Mutually
    /// exclusive with [`Self::wasm_wat`].
    #[serde(default)]
    pub wasm_hex: Option<String>,
    /// Optional per-request resource limits (must not exceed the tool's
    /// configured ceiling and must keep `allow_network == false`).
    #[serde(default)]
    pub limits: Option<CodeInterpreterLimits>,
}

impl CodeInterpreterRequest {
    /// Extracts the raw module bytes (WAT UTF-8 text or decoded `.wasm` binary)
    /// in fail-closed mode.
    pub fn decode_module_bytes(&self, tool_name: &str) -> Result<Vec<u8>, ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        match (&self.wasm_wat, &self.wasm_hex) {
            (Some(_), Some(_)) => Err(invalid(
                "FAIL_CLOSED: provide either `wasm_wat` or `wasm_hex`, not both".to_string(),
            )),
            (None, None) => Err(invalid(
                "FAIL_CLOSED: expected a `wasm_wat` or `wasm_hex` module payload".to_string(),
            )),
            (Some(wat), None) => {
                let trimmed = wat.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "FAIL_CLOSED: `wasm_wat` payload must not be empty".to_string(),
                    ));
                }
                Ok(trimmed.as_bytes().to_vec())
            }
            (None, Some(hex_str)) => {
                let trimmed = hex_str.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "FAIL_CLOSED: `wasm_hex` payload must not be empty".to_string(),
                    ));
                }
                hex::decode(trimmed).map_err(|e| {
                    invalid(format!(
                        "FAIL_CLOSED: `wasm_hex` is not valid hexadecimal: {e}"
                    ))
                })
            }
        }
    }
}

/// Deterministic output contract produced by a completed sandbox execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterOutput {
    /// Bounded UTF-8 `stdout` captured from the WASI guest.
    pub stdout: String,
    /// Lowercase hex `SHA-256` digest of [`Self::stdout`].
    pub stdout_sha256: String,
    /// Exact Wasmtime `fuel` units consumed during execution.
    pub fuel_consumed: u64,
    /// WASI guest exit code (`0` on normal success).
    pub exit_code: i32,
}

/// Deterministic WebAssembly (`wasmtime` WASI) code interpreter tool backed by
/// `arkhe_rsi::wasm_sandbox` (`arkhe-rsi-wasm-sandbox-runner`).
///
/// Security contract (fail-closed):
///
/// - **Bounded CPU (`max_fuel`)**: every execution is metered with Wasmtime
///   fuel and aborts deterministically on `OutOfFuel`.
/// - **Bounded linear memory (`max_memory_bytes`)**: enforced via a Wasmtime
///   `ResourceLimiter` on both module instantiation and `memory.grow`.
/// - **Bounded wall-clock duration (`timeout_ms`)**: enforced by process
///   timeout (or epoch interruption fallback).
/// - **Read-only / zero host filesystem**: WASI grants no writable preopened
///   directories.
/// - **Zero network egress (`egress = 0`)**: `allow_network` MUST be `false`
///   and WASI exposes zero network sockets.
#[derive(Clone, Debug)]
pub struct CodeInterpreterTool {
    limits: CodeInterpreterLimits,
}

impl Default for CodeInterpreterTool {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeInterpreterTool {
    /// The name this tool advertises and is dispatched by.
    pub const NAME: &'static str = "code_interpreter";

    /// The capability identifier mirrored in `ToolCapabilityPolicy`.
    pub const CAPABILITY: &'static str = CODE_INTERPRETER_CAPABILITY;

    /// Creates a [`CodeInterpreterTool`] with default strict limits
    /// (`allow_network = false`, `egress = 0`).
    pub fn new() -> Self {
        Self {
            limits: CodeInterpreterLimits::default(),
        }
    }

    /// Creates a [`CodeInterpreterTool`] with custom resource ceilings,
    /// failing closed if `limits` violates any safety invariant (including
    /// `allow_network == true`).
    pub fn with_limits(limits: CodeInterpreterLimits) -> Result<Self, ToolError> {
        limits.validate(Self::NAME)?;
        Ok(Self { limits })
    }

    /// Returns the configured hard resource ceilings for this tool.
    pub fn limits(&self) -> &CodeInterpreterLimits {
        &self.limits
    }

    /// Validates and executes a [`CodeInterpreterRequest`] inside the
    /// consolidated `arkhe_rsi::wasm_sandbox` runtime.
    pub async fn execute_request(
        &self,
        request: &CodeInterpreterRequest,
    ) -> Result<CodeInterpreterOutput, ToolError> {
        self.limits.validate(Self::NAME)?;

        let effective_limits = match &request.limits {
            Some(requested) => {
                requested.enforce_within_ceiling(&self.limits, Self::NAME)?;
                requested.clone()
            }
            None => self.limits.clone(),
        };

        let wasm_bytes = request.decode_module_bytes(Self::NAME)?;
        let max_fuel = effective_limits.max_fuel;
        let max_memory_bytes = effective_limits.max_memory_bytes;
        let timeout = Duration::from_millis(effective_limits.timeout_ms);

        let outcome = tokio::task::spawn_blocking(move || {
            arkhe_rsi::wasm_sandbox::execute_wasm_bytes_in_sandbox(
                &wasm_bytes,
                max_fuel,
                max_memory_bytes,
                timeout,
            )
        })
        .await
        .map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("sandbox worker join error: {e}"),
        })?
        .map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: e.to_string(),
        })?;

        Ok(CodeInterpreterOutput {
            stdout: outcome.stdout,
            stdout_sha256: outcome.stdout_sha256,
            fuel_consumed: outcome.fuel_consumed,
            exit_code: outcome.exit_code,
        })
    }
}

#[async_trait::async_trait]
impl Tool for CodeInterpreterTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: format!(
                "Executes a deterministic WebAssembly (WAT/WASM) module inside an isolated \
                 wasmtime WASI sandbox (capability `{}`) with strict fuel ({}), linear memory \
                 ({} bytes), timeout ({} ms), read-only filesystem, and egress = 0.",
                Self::CAPABILITY,
                self.limits.max_fuel,
                self.limits.max_memory_bytes,
                self.limits.timeout_ms,
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "wasm_wat": {
                        "type": "string",
                        "description": "WebAssembly text format (WAT) module exporting WASI `_start`.",
                    },
                    "wasm_hex": {
                        "type": "string",
                        "description": "Hex-encoded binary `.wasm` module exporting WASI `_start`.",
                    },
                    "limits": {
                        "type": "object",
                        "properties": {
                            "max_fuel": { "type": "integer", "minimum": 1 },
                            "max_memory_bytes": { "type": "integer", "minimum": 65536 },
                            "timeout_ms": { "type": "integer", "minimum": 1 },
                            "allow_network": { "type": "boolean", "const": false }
                        }
                    }
                },
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        let request: CodeInterpreterRequest =
            serde_json::from_value(arguments.clone()).map_err(|e| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!("FAIL_CLOSED: invalid code_interpreter request payload: {e}"),
            })?;

        let output = self.execute_request(&request).await?;
        serde_json::to_string(&output).map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("failed to serialize CodeInterpreterOutput: {e}"),
        })
    }
}

/// `GET {base_url}{url}` — the one tool that ships with the coordinator.
///
/// Proof that the dispatch path works end to end against a real network
/// stack (`reqwest`), and a template for the tools that do not ship yet. It
/// is pointed at a base URL — a mock server in tests, an internal API in a
/// deployment — and fetches a path relative to it.
///
/// The base URL is the tool's whole authority. Security contract:
///
/// - **Same origin**: every resolved request URL must have the exact same
///   `(scheme, host, port)` as `base_url`.
/// - **Path prefix preservation**: the normalized request path must stay
///   within `base_url`'s path prefix; traversal (`..`), backslashes (`\`),
///   userinfo delimiters (`@`), double slashes (`//`), and control
///   characters are refused with [`ToolError::InvalidArguments`].
/// - **No `3xx` redirects**: the HTTP client uses
///   `reqwest::redirect::Policy::none()`, and any `3xx` (or non-2xx) response
///   fails with [`ToolError::Failed`] without following `Location`.
/// - **Fail-closed initialization**: misconfigured HTTP clients or invalid
///   base URLs never silently fall back to `reqwest::Client::new()`; they
///   return an error from [`FetchUrlTool::try_with_config`] or fail
///   deterministically in [`Tool::execute`].
/// - **Bounded body**: response bodies are read in chunks and aborted with
///   [`ToolError::Failed`] if they exceed `max_response_bytes` (defaulting to
///   [`DEFAULT_MAX_RESPONSE_BYTES`]).
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// use arkhe_agi::executor::{FetchUrlTool, Tool, ToolRegistry};
/// use arkhe_inference::ToolCall;
///
/// let mut server = mockito::Server::new_async().await;
/// let _mock = server
///     .mock("GET", "/weather")
///     .with_status(200)
///     .with_body("sunny, 22C")
///     .create_async()
///     .await;
///
/// let registry = ToolRegistry::new();
/// registry.register(FetchUrlTool::with_base_url(server.url())).await;
///
/// let call = ToolCall {
///     id: "call-1".to_string(),
///     name: FetchUrlTool::NAME.to_string(),
///     arguments: serde_json::json!({ "url": "/weather" }),
/// };
/// assert_eq!(registry.execute(&call).await.unwrap(), "sunny, 22C");
///
/// // An unknown name is an error, not a panic — `Failed`, never a crash.
/// let unknown = ToolCall {
///     id: "call-2".to_string(),
///     name: "nope".to_string(),
///     arguments: serde_json::json!({}),
/// };
/// assert!(registry.execute(&unknown).await.is_err());
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct FetchUrlTool {
    /// Without a trailing slash, for display and [`Self::base_url`].
    base_url: String,
    /// Validated `base_url` parsed as a [`reqwest::Url`], or the deterministic
    /// configuration error returned by [`Tool::execute`].
    parsed_base_url: Result<reqwest::Url, String>,
    /// Cloned per tool, pooled internally by `reqwest`, configured with
    /// `reqwest::redirect::Policy::none()`, or the deterministic build error
    /// returned by [`Tool::execute`].
    http: Result<reqwest::Client, String>,
    /// Maximum response body size in bytes permitted by this tool.
    max_response_bytes: usize,
}

/// Rejects control characters, backslashes, userinfo delimiters (`@`), and
/// raw or percent-encoded path traversal sequences (`..`, `%2e%2e`, `%5c`).
pub(crate) fn validate_no_traversal_or_control(raw: &str, label: &str) -> Result<(), String> {
    if raw.chars().any(char::is_control) {
        return Err(format!("the `{label}` must not contain control characters"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "`{raw}` contains a backslash, which is not permitted"
        ));
    }
    if raw.contains('@') {
        return Err(format!("`{raw}` contains `@`, which is not permitted"));
    }

    let lower = raw.to_ascii_lowercase();
    if raw.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%5c")
    {
        return Err(format!(
            "`{raw}` contains a path traversal sequence, which is not permitted"
        ));
    }

    Ok(())
}

/// Parses and validates an `http`/`https` URL with anti-SSRF hardening
/// (no control characters, no userinfo, no backslashes, no path traversal).
pub(crate) fn parse_http_url(
    raw: &str,
    allow_query_and_fragment: bool,
) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    validate_no_traversal_or_control(trimmed, "url")?;

    let parsed =
        reqwest::Url::parse(trimmed).map_err(|e| format!("invalid URL `{trimmed}`: {e}"))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid URL `{trimmed}`: scheme must be `http` or `https`"
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid URL `{trimmed}`: missing host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "invalid URL `{trimmed}`: userinfo is not permitted"
        ));
    }
    if !allow_query_and_fragment && (parsed.query().is_some() || parsed.fragment().is_some()) {
        return Err(format!(
            "invalid base URL `{trimmed}`: query and fragment are not permitted"
        ));
    }

    Ok(parsed)
}

/// Builds a `reqwest::Client` with strict timeout and `Policy::none()` so
/// `3xx` redirects are never followed automatically.
pub(crate) fn build_no_redirect_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

/// Validates that `url`'s host matches an exact entry in `allowed_hosts`
/// (case-insensitive, fail-closed on empty allowlists or wildcards).
pub(crate) fn validate_allowed_host(
    url: &reqwest::Url,
    allowed_hosts: &[String],
) -> Result<(), String> {
    if allowed_hosts.is_empty() {
        return Err("domain allowlist is empty (fail-closed)".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL is missing host".to_string())?
        .to_ascii_lowercase();

    for entry in allowed_hosts {
        let normalized = entry.trim().to_ascii_lowercase();
        if normalized.is_empty() || normalized.contains('*') {
            return Err(format!(
                "invalid allowlist host `{entry}`: wildcards and empty hosts are forbidden"
            ));
        }
        if normalized == host {
            return Ok(());
        }
    }

    Err(format!(
        "host `{host}` is not permitted by domain allowlist"
    ))
}

impl FetchUrlTool {
    /// The name this tool advertises and is dispatched by.
    pub const NAME: &'static str = "fetch_url";

    fn parse_base_url(trimmed: &str) -> Result<reqwest::Url, String> {
        parse_http_url(trimmed, false)
    }

    fn build_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
        build_no_redirect_http_client(timeout)
    }

    /// Fallible constructor enforcing the full security contract upfront:
    /// validates `base_url`, configures `timeout` with
    /// `reqwest::redirect::Policy::none()`, and sets a strict
    /// `max_response_bytes` ceiling.
    pub fn try_with_config(
        base_url: impl Into<String>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, ToolError> {
        if max_response_bytes == 0 {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: "max_response_bytes must be greater than zero".to_string(),
            });
        }

        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        let parsed =
            Self::parse_base_url(&trimmed).map_err(|reason| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason,
            })?;
        let http = Self::build_http_client(timeout).map_err(|reason| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason,
        })?;

        Ok(Self {
            base_url: trimmed,
            parsed_base_url: Ok(parsed),
            http: Ok(http),
            max_response_bytes,
        })
    }

    /// A tool that fetches paths relative to `url`, with any trailing slash
    /// trimmed, a [`DEFAULT_FETCH_TIMEOUT`] per request, and
    /// [`DEFAULT_MAX_RESPONSE_BYTES`] as the response body limit.
    pub fn with_base_url(url: impl Into<String>) -> Self {
        Self::with_timeout(url, DEFAULT_FETCH_TIMEOUT)
    }

    /// The same, with an explicit per-request timeout.
    ///
    /// Exists so a test need not wait out the default, and so a caller
    /// fetching something knowingly slow can say so. If `url` or the HTTP
    /// client configuration is invalid, the error is retained and surfaced
    /// deterministically in [`Tool::execute`] rather than silently falling
    /// back to a permissive `reqwest::Client::new()`.
    pub fn with_timeout(url: impl Into<String>, timeout: Duration) -> Self {
        let trimmed = url.into().trim().trim_end_matches('/').to_string();
        let parsed_base_url = Self::parse_base_url(&trimmed);
        let http = Self::build_http_client(timeout);

        Self {
            base_url: trimmed,
            parsed_base_url,
            http,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Overrides the maximum response body size in bytes for this tool.
    pub fn with_max_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// The base URL every call is resolved against, without a trailing
    /// slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Maximum response body size in bytes accepted by this tool.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Reads the `url` path argument, refusing anything that is not a safe
    /// relative path.
    fn path_argument(&self, arguments: &Value) -> Result<String, ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: Self::NAME.to_string(),
            reason,
        };

        let raw = arguments
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("expected a `url` string argument".to_string()))?;

        if raw.chars().any(char::is_control) {
            return Err(invalid(
                "the `url` argument must not contain control characters".to_string(),
            ));
        }

        let url = raw.trim();

        if url.is_empty() {
            return Err(invalid("the `url` argument is empty".to_string()));
        }
        if url.contains("://") {
            return Err(invalid(format!(
                "`{url}` is an absolute URL; this tool only fetches paths relative to {}",
                self.base_url
            )));
        }
        if url.starts_with("//") {
            return Err(invalid(format!(
                "`{url}` is a protocol-relative URL; this tool only fetches paths relative to {}",
                self.base_url
            )));
        }
        if url.contains("//") {
            return Err(invalid(format!(
                "`{url}` contains `//`, which is not permitted"
            )));
        }
        validate_no_traversal_or_control(url, "url").map_err(invalid)?;

        Ok(if url.starts_with('/') {
            url.to_string()
        } else {
            format!("/{url}")
        })
    }

    /// Resolves a validated relative path against `parsed_base_url` and
    /// verifies that origin `(scheme, host, port)` and `base_url` path prefix
    /// are strictly preserved.
    fn resolve_url(&self, path: &str) -> Result<reqwest::Url, ToolError> {
        let base = self
            .parsed_base_url
            .as_ref()
            .map_err(|reason| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: reason.clone(),
            })?;

        let mut base_for_join = base.clone();
        if !base_for_join.path().ends_with('/') {
            let with_slash = format!("{}/", base_for_join.path());
            base_for_join.set_path(&with_slash);
        }

        let relative = path.trim_start_matches('/');
        let joined = base_for_join.join(&format!("./{relative}")).map_err(|e| {
            ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "could not resolve path `{path}` against {}: {e}",
                    self.base_url
                ),
            }
        })?;

        let resolved =
            reqwest::Url::parse(joined.as_str()).map_err(|e| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!("resolved URL for `{path}` is invalid: {e}"),
            })?;

        let same_origin = resolved.scheme() == base.scheme()
            && resolved.host_str() == base.host_str()
            && resolved.port_or_known_default() == base.port_or_known_default()
            && resolved.username() == base.username()
            && resolved.password() == base.password();

        if !same_origin {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "resolved URL `{resolved}` escaped the origin of {}",
                    self.base_url
                ),
            });
        }

        let base_prefix = base.path().trim_end_matches('/');
        let within_prefix = if base_prefix.is_empty() {
            resolved.path().starts_with('/')
        } else {
            resolved.path() == base_prefix
                || resolved.path().starts_with(&format!("{base_prefix}/"))
        };

        if !within_prefix {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "resolved path `{}` escaped the base path prefix `{}`",
                    resolved.path(),
                    base.path()
                ),
            });
        }

        Ok(resolved)
    }
}

#[async_trait::async_trait]
impl Tool for FetchUrlTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: format!(
                "Fetches the body of a path with an HTTP GET. Paths are relative to {}, which \
                 is the only host this tool can reach.",
                self.base_url
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Path to fetch, e.g. `/weather`.",
                    },
                },
                "required": ["url"],
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        let http = self.http.as_ref().map_err(|reason| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: reason.clone(),
        })?;

        if self.max_response_bytes == 0 {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: "max_response_bytes must be greater than zero".to_string(),
            });
        }

        let path = self.path_argument(arguments)?;
        let url = self.resolve_url(&path)?;

        let mut response = http
            .get(url.clone())
            .send()
            .await
            .map_err(|e| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("GET {url}: {e}"),
            })?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "GET {url} answered HTTP {} redirect (redirects are blocked)",
                    status.as_u16()
                ),
            });
        }
        if !status.is_success() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("GET {url} answered HTTP {}", status.as_u16()),
            });
        }

        if let Some(content_length) = response.content_length() {
            if content_length > self.max_response_bytes as u64 {
                return Err(ToolError::Failed {
                    tool: Self::NAME.to_string(),
                    reason: format!(
                        "GET {url} response body ({content_length} bytes) exceeds max_response_bytes limit of {} bytes",
                        self.max_response_bytes
                    ),
                });
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("GET {url} answered HTTP {status} but its body could not be read: {e}"),
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(ToolError::Failed {
                    tool: Self::NAME.to_string(),
                    reason: format!(
                        "GET {url} response body exceeded max_response_bytes limit of {} bytes",
                        self.max_response_bytes
                    ),
                });
            }
            body.extend_from_slice(&chunk);
        }

        String::from_utf8(body).map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("GET {url} answered HTTP {status} with non-UTF-8 body: {e}"),
        })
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

        let result = registry
            .execute(&call("recorder", serde_json::json!({"a": 1})))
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
        registry
            .execute(&call("recorder", serde_json::json!({})))
            .await
            .unwrap();
        assert!(
            first.lock().await.is_empty(),
            "the replaced tool must not run"
        );
        assert_eq!(second.lock().await.len(), 1);
    }

    #[test]
    fn fetch_url_advertises_itself_with_a_url_parameter() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1/");
        let definition = tool.definition();

        assert_eq!(definition.name, FetchUrlTool::NAME);
        assert_eq!(definition.parameters["required"][0], "url");
        // The trailing slash was trimmed, so concatenation cannot double it.
        assert_eq!(tool.base_url(), "http://127.0.0.1:1");
    }

    #[test]
    fn a_missing_or_unusable_url_argument_is_named_in_the_error() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1");

        let missing = tool.path_argument(&serde_json::json!({})).unwrap_err();
        assert!(missing.to_string().contains("fetch_url"), "{missing}");

        let empty = tool
            .path_argument(&serde_json::json!({"url": "  "}))
            .unwrap_err();
        assert!(empty.to_string().contains("empty"), "{empty}");

        let absolute = tool
            .path_argument(&serde_json::json!({"url": "https://example.org/steal"}))
            .unwrap_err();
        assert!(absolute.to_string().contains("absolute URL"), "{absolute}");
    }

    #[test]
    fn a_path_without_a_leading_slash_still_resolves_against_the_base() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1");
        assert_eq!(
            tool.path_argument(&serde_json::json!({"url": "weather"}))
                .unwrap(),
            "/weather"
        );
        assert_eq!(
            tool.path_argument(&serde_json::json!({"url": "/weather"}))
                .unwrap(),
            "/weather"
        );
    }

    #[tokio::test]
    async fn fetch_url_returns_the_body_and_reports_a_failed_status() {
        let mut server = mockito::Server::new_async().await;
        let _ok = server
            .mock("GET", "/weather")
            .with_status(200)
            .with_body("sunny, 22C")
            .create_async()
            .await;
        let _missing = server
            .mock("GET", "/gone")
            .with_status(404)
            .create_async()
            .await;

        let tool = FetchUrlTool::with_base_url(server.url());
        let arguments = serde_json::json!({"url": "/weather"});
        assert_eq!(tool.execute(&arguments).await.unwrap(), "sunny, 22C");

        let err = tool
            .execute(&serde_json::json!({"url": "/gone"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test]
    async fn fetch_url_reports_a_transport_failure_instead_of_panicking() {
        // Port 1 is reserved, so nothing is listening: a refused connection
        // is immediate, and the short timeout bounds the test either way.
        let tool = FetchUrlTool::with_timeout("http://127.0.0.1:1", Duration::from_millis(500));
        let err = tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn fetch_url_fails_closed_when_http_client_is_unavailable() {
        let tool = FetchUrlTool {
            base_url: "http://127.0.0.1:1".to_string(),
            parsed_base_url: FetchUrlTool::parse_base_url("http://127.0.0.1:1"),
            http: Err("simulated HTTP client builder failure".to_string()),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        };

        let err = tool
            .execute(&serde_json::json!({ "url": "/weather" }))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains("simulated HTTP client builder failure"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn fetch_url_blocks_3xx_redirect_to_external_origin() {
        let mut origin = mockito::Server::new_async().await;
        let mut external = mockito::Server::new_async().await;

        let external_secret = external
            .mock("GET", "/secret")
            .with_status(200)
            .with_body("top-secret")
            .expect(0)
            .create_async()
            .await;

        let redirect_target = format!("{}/secret", external.url());
        let origin_redirect = origin
            .mock("GET", "/redirect")
            .with_status(302)
            .with_header("location", &redirect_target)
            .expect(1)
            .create_async()
            .await;

        let registry = ToolRegistry::new();
        registry
            .register(FetchUrlTool::with_base_url(origin.url()))
            .await;

        let err = registry
            .execute(&call(
                FetchUrlTool::NAME,
                serde_json::json!({"url": "/redirect"}),
            ))
            .await
            .unwrap_err();

        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(err.to_string().contains("302"), "{err}");
        origin_redirect.assert_async().await;
        external_secret.assert_async().await;
    }

    #[test]
    fn fetch_url_rejects_path_traversal_and_protocol_relative_urls() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:8080/api/v1");

        let malicious_inputs = [
            "/../admin",
            "../admin",
            "/nested/../../admin",
            "//169.254.169.254/latest/meta-data",
            "/a//b",
            "\\\\evil",
            "/foo\\bar",
            "/user@evil.example",
            "/weather\r\nX-Injected: 1",
            "/weather\0null",
            "\x07/weather",
            "/%2e%2e/admin",
            "/%5cevil",
        ];

        for candidate in malicious_inputs {
            let err = tool
                .path_argument(&serde_json::json!({"url": candidate}))
                .unwrap_err();
            assert!(
                matches!(err, ToolError::InvalidArguments { .. }),
                "expected InvalidArguments for `{candidate}`, got {err:?}"
            );
        }

        let valid_path = tool
            .path_argument(&serde_json::json!({"url": "/weather"}))
            .unwrap();
        let resolved = tool.resolve_url(&valid_path).unwrap();
        assert_eq!(resolved.as_str(), "http://127.0.0.1:8080/api/v1/weather");
    }

    #[tokio::test]
    async fn fetch_url_rejects_oversized_response_body() {
        let mut server = mockito::Server::new_async().await;
        let _oversized = server
            .mock("GET", "/big")
            .with_status(200)
            .with_body("x".repeat(128))
            .create_async()
            .await;
        let _chunked_oversized = server
            .mock("GET", "/big-chunked")
            .with_status(200)
            .with_chunked_body(|w| w.write_all(&[b'x'; 65]))
            .create_async()
            .await;
        let _exact = server
            .mock("GET", "/exact")
            .with_status(200)
            .with_body("y".repeat(64))
            .create_async()
            .await;

        let tool = FetchUrlTool::try_with_config(server.url(), DEFAULT_FETCH_TIMEOUT, 64)
            .expect("valid config must succeed");
        assert_eq!(tool.max_response_bytes(), 64);

        let err = tool
            .execute(&serde_json::json!({"url": "/big"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(err.to_string().contains("64"), "{err}");

        let chunked_err = tool
            .execute(&serde_json::json!({"url": "/big-chunked"}))
            .await
            .unwrap_err();
        assert!(
            matches!(chunked_err, ToolError::Failed { .. }),
            "{chunked_err:?}"
        );
        assert!(chunked_err.to_string().contains("64"), "{chunked_err}");

        let ok = tool
            .execute(&serde_json::json!({"url": "/exact"}))
            .await
            .unwrap();
        assert_eq!(ok.len(), 64);
    }

    #[tokio::test]
    async fn fetch_url_fails_closed_on_invalid_base_url_and_zero_limit() {
        assert!(matches!(
            FetchUrlTool::try_with_config("not-a-url", DEFAULT_FETCH_TIMEOUT, 1024),
            Err(ToolError::InvalidArguments { .. })
        ));
        assert!(matches!(
            FetchUrlTool::try_with_config("file:///etc/passwd", DEFAULT_FETCH_TIMEOUT, 1024),
            Err(ToolError::InvalidArguments { .. })
        ));
        assert!(matches!(
            FetchUrlTool::try_with_config("http://127.0.0.1:8080", DEFAULT_FETCH_TIMEOUT, 0),
            Err(ToolError::InvalidArguments { .. })
        ));

        let invalid_tool = FetchUrlTool::with_base_url("not-a-url");
        let err = invalid_tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");

        let zero_limit_tool =
            FetchUrlTool::with_base_url("http://127.0.0.1:8080").with_max_bytes(0);
        let err = zero_limit_tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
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

        // Recurso pertencente ao mandato externo GOV2 é aceito.
        let ok = registry
            .execute(&call("recorder", serde_json::json!({ "url": "/allowed" })))
            .await
            .unwrap();
        assert_eq!(ok, "recorded");
    }

    #[tokio::test]
    async fn execute_with_r0_enforces_single_use_h5_fs_consumption() {
        use crate::compliance::{DualTeeAttestation, GateAttestation, GateId};

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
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
}
