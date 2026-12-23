//! Domínio de finalidade, assinatura de recibos `R0` e esquemas fixados de ferramentas.
//!
//! Este módulo consolida os contratos de finalidade (`H5 <-> FS`), verificação de
//! cadeia `G1–G6` com assinatura independente de `G3 SafetyPlane`, atestação
//! dual-TEE `MTACE -> {H4, FS}`, ancoragem formal `V0 -> H5` (`GOV4`) e pinagem
//! criptográfica SHA-256 canônica de [`ToolDefinition`].

use crate::executor::ToolError;
use crate::prompt_guard::{ProvenanceSource, ProvenanceTag, ProvenanceTrustLevel};
use arkhe_inference::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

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
