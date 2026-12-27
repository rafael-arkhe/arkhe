//! Estado de quarentena em rede L10 e escrita durável de trilha correlacionada (`CorrelatedAuditRecord`).

use arkhe_federation_proto::{
    ensure_protocol_version, sign_correlated_audit_record, sign_quarantine_ack,
    validate_request_peer_identity, verify_quarantine_order_any_trusted, CoherenceReport,
    CorrelatedAuditRecord, CrossValidationAttestation, FederationQuarantineService,
    NetworkQuarantineOrder, OodHoldState, QuarantineAck, WorkloadIdentityBinding, PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tonic::{Request, Response, Status};

/// Capacidade padrão da fila limitada do actor de escrita de auditoria correlacionada.
pub const DEFAULT_AUDIT_WRITER_QUEUE_CAPACITY: usize = 256;

/// Código de erro fail-closed retornado quando a fila limitada do sink de auditoria satura.
pub const AUDIT_SINK_OVERLOADED_CODE: &str = "AUDIT_SINK_OVERLOADED";

/// Variável de ambiente que define o caminho do arquivo de estado persistente da quarentena L10.
pub const ARKHE_QUARANTINE_STATE_PATH: &str = "ARKHE_QUARANTINE_STATE_PATH";

const QUARANTINE_STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWorkloadIdentityBinding {
    workload_id: String,
    binary_sha256_hex: String,
    trusted_base_manifest_digest_hex: String,
    compiler_version: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedCrossValidationAttestation {
    protocol_version: String,
    hub_id: String,
    region_id: String,
    subject_digest_hex: String,
    approved: bool,
    verdict_code: i32,
    attested_at_unix: i64,
    canonical_digest_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
    workload_identity: Option<PersistedWorkloadIdentityBinding>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedQuarantineOrder {
    schema_version: u32,
    protocol_version: String,
    order_id: String,
    issuer_hub_id: String,
    region_id: String,
    reason: String,
    coherence_score_e6: u64,
    threshold_e6: u64,
    issued_at_unix: i64,
    expires_at_unix: i64,
    attestations: Vec<PersistedCrossValidationAttestation>,
    canonical_digest_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
    ood_hold_state: i32,
}

fn decode_hex_field(field: &str, value: &str) -> Result<Vec<u8>, String> {
    hex::decode(value).map_err(|e| {
        format!("FAIL_CLOSED: invalid hex field '{field}' in persisted quarantine state: {e}")
    })
}

impl PersistedQuarantineOrder {
    fn from_order(order: &NetworkQuarantineOrder) -> Self {
        let attestations = order
            .attestations
            .iter()
            .map(|att| PersistedCrossValidationAttestation {
                protocol_version: att.protocol_version.clone(),
                hub_id: att.hub_id.clone(),
                region_id: att.region_id.clone(),
                subject_digest_hex: hex::encode(&att.subject_digest),
                approved: att.approved,
                verdict_code: att.verdict_code,
                attested_at_unix: att.attested_at_unix,
                canonical_digest_hex: hex::encode(&att.canonical_digest),
                signer_public_key_hex: hex::encode(&att.signer_public_key),
                signature_hex: hex::encode(&att.signature),
                workload_identity: att.workload_identity.as_ref().map(|w| {
                    PersistedWorkloadIdentityBinding {
                        workload_id: w.workload_id.clone(),
                        binary_sha256_hex: hex::encode(&w.binary_sha256),
                        trusted_base_manifest_digest_hex: hex::encode(
                            &w.trusted_base_manifest_digest,
                        ),
                        compiler_version: w.compiler_version.clone(),
                    }
                }),
            })
            .collect();

        Self {
            schema_version: QUARANTINE_STATE_SCHEMA_VERSION,
            protocol_version: order.protocol_version.clone(),
            order_id: order.order_id.clone(),
            issuer_hub_id: order.issuer_hub_id.clone(),
            region_id: order.region_id.clone(),
            reason: order.reason.clone(),
            coherence_score_e6: order.coherence_score_e6,
            threshold_e6: order.threshold_e6,
            issued_at_unix: order.issued_at_unix,
            expires_at_unix: order.expires_at_unix,
            attestations,
            canonical_digest_hex: hex::encode(&order.canonical_digest),
            signer_public_key_hex: hex::encode(&order.signer_public_key),
            signature_hex: hex::encode(&order.signature),
            ood_hold_state: order.ood_hold_state,
        }
    }

    fn into_order(self) -> Result<NetworkQuarantineOrder, String> {
        if self.schema_version != QUARANTINE_STATE_SCHEMA_VERSION {
            return Err(format!(
                "FAIL_CLOSED: unsupported quarantine state schema_version {} (expected {})",
                self.schema_version, QUARANTINE_STATE_SCHEMA_VERSION
            ));
        }

        let mut attestations = Vec::with_capacity(self.attestations.len());
        for att in self.attestations {
            let workload_identity = match att.workload_identity {
                Some(w) => Some(WorkloadIdentityBinding {
                    workload_id: w.workload_id,
                    binary_sha256: decode_hex_field("binary_sha256_hex", &w.binary_sha256_hex)?,
                    trusted_base_manifest_digest: decode_hex_field(
                        "trusted_base_manifest_digest_hex",
                        &w.trusted_base_manifest_digest_hex,
                    )?,
                    compiler_version: w.compiler_version,
                }),
                None => None,
            };
            attestations.push(CrossValidationAttestation {
                protocol_version: att.protocol_version,
                hub_id: att.hub_id,
                region_id: att.region_id,
                subject_digest: decode_hex_field("subject_digest_hex", &att.subject_digest_hex)?,
                approved: att.approved,
                verdict_code: att.verdict_code,
                attested_at_unix: att.attested_at_unix,
                canonical_digest: decode_hex_field(
                    "canonical_digest_hex",
                    &att.canonical_digest_hex,
                )?,
                signer_public_key: decode_hex_field(
                    "signer_public_key_hex",
                    &att.signer_public_key_hex,
                )?,
                signature: decode_hex_field("signature_hex", &att.signature_hex)?,
                workload_identity,
            });
        }

        Ok(NetworkQuarantineOrder {
            protocol_version: self.protocol_version,
            order_id: self.order_id,
            issuer_hub_id: self.issuer_hub_id,
            region_id: self.region_id,
            reason: self.reason,
            coherence_score_e6: self.coherence_score_e6,
            threshold_e6: self.threshold_e6,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            attestations,
            canonical_digest: decode_hex_field("canonical_digest_hex", &self.canonical_digest_hex)?,
            signer_public_key: decode_hex_field(
                "signer_public_key_hex",
                &self.signer_public_key_hex,
            )?,
            signature: decode_hex_field("signature_hex", &self.signature_hex)?,
            ood_hold_state: self.ood_hold_state,
        })
    }
}

fn persist_order_atomically(path: &Path, order: &NetworkQuarantineOrder) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to create quarantine state directory '{}': {e}",
                parent.display()
            )
        })?;
    }

    let persisted = PersistedQuarantineOrder::from_order(order);
    let payload = serde_json::to_vec(&persisted).map_err(|e| {
        format!("FAIL_CLOSED: failed to serialize NetworkQuarantineOrder for persistence: {e}")
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quarantine_state");
    let tmp_path = parent.join(format!(
        ".{file_name}.{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let write_res = (|| -> Result<(), String> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to open temp quarantine state file '{}': {e}",
                    tmp_path.display()
                )
            })?;
        tmp_file.write_all(&payload).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to write temp quarantine state file '{}': {e}",
                tmp_path.display()
            )
        })?;
        tmp_file.sync_all().map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to fsync temp quarantine state file '{}': {e}",
                tmp_path.display()
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "FAIL_CLOSED: failed to atomically rename quarantine state '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    let dir = File::open(parent).map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to open quarantine state parent directory '{}' for fsync: {e}",
            parent.display()
        )
    })?;
    dir.sync_all().map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to fsync quarantine state parent directory '{}': {e}",
            parent.display()
        )
    })?;

    Ok(())
}

fn load_persisted_order(
    path: &Path,
    trusted_quarantine_keys: &[VerifyingKey],
    now_unix: i64,
) -> Result<Option<NetworkQuarantineOrder>, String> {
    if !path.exists() {
        return Ok(None);
    }

    let content = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to read persisted quarantine state '{}': {e}",
            path.display()
        )
    })?;
    let persisted: PersistedQuarantineOrder = serde_json::from_str(&content).map_err(|e| {
        format!(
            "FAIL_CLOSED: corrupted or invalid persisted quarantine state '{}': {e}",
            path.display()
        )
    })?;
    let order = persisted.into_order()?;

    ensure_protocol_version(&order.protocol_version).map_err(|e| {
        format!(
            "FAIL_CLOSED: persisted quarantine state '{}' has invalid protocol_version: {e}",
            path.display()
        )
    })?;
    verify_quarantine_order_any_trusted(&order, trusted_quarantine_keys).map_err(|e| {
        format!(
            "FAIL_CLOSED: persisted quarantine state '{}' failed Ed25519 verification: {e}",
            path.display()
        )
    })?;

    if order.expires_at_unix <= order.issued_at_unix {
        return Err(format!(
            "FAIL_CLOSED: persisted quarantine state '{}' has invalid window (expires_at_unix={} <= issued_at_unix={})",
            path.display(),
            order.expires_at_unix,
            order.issued_at_unix
        ));
    }

    if order.expires_at_unix <= now_unix {
        return Ok(None);
    }

    Ok(Some(order))
}

#[allow(clippy::result_large_err)]
fn validate_order_temporal_and_monotonic(
    incoming: &NetworkQuarantineOrder,
    current: Option<&NetworkQuarantineOrder>,
    now_unix: i64,
) -> Result<(), Status> {
    if incoming.expires_at_unix <= incoming.issued_at_unix {
        return Err(Status::failed_precondition(format!(
            "FAIL_CLOSED: INVALID_QUARANTINE_WINDOW: expires_at_unix ({}) must be greater than issued_at_unix ({})",
            incoming.expires_at_unix, incoming.issued_at_unix
        )));
    }
    if incoming.expires_at_unix <= now_unix {
        return Err(Status::failed_precondition(format!(
            "FAIL_CLOSED: EXPIRED_QUARANTINE_ORDER: expires_at_unix ({}) <= now_unix ({})",
            incoming.expires_at_unix, now_unix
        )));
    }
    if let Some(active) = current {
        let is_downgrade = incoming.issued_at_unix < active.issued_at_unix
            || (incoming.issued_at_unix == active.issued_at_unix
                && incoming.expires_at_unix < active.expires_at_unix);
        if is_downgrade {
            return Err(Status::failed_precondition(format!(
                "FAIL_CLOSED: STALE_QUARANTINE_ORDER: incoming (issued_at_unix={}, expires_at_unix={}) cannot downgrade active order '{}' (issued_at_unix={}, expires_at_unix={})",
                incoming.issued_at_unix,
                incoming.expires_at_unix,
                active.order_id,
                active.issued_at_unix,
                active.expires_at_unix
            )));
        }
    }
    Ok(())
}

/// Configuração de fila finita para o actor assíncrono de escrita de auditoria correlacionada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditWriterQueueConfig {
    /// Capacidade máxima finita do canal `mpsc` entre handlers gRPC e o actor de escrita.
    pub capacity: usize,
    /// Atraso bloqueante opcional simulando latência de `sync_data`, restrito a testes.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    pub test_sync_delay: Option<Duration>,
}

impl Default for AuditWriterQueueConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_AUDIT_WRITER_QUEUE_CAPACITY,
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            test_sync_delay: None,
        }
    }
}

impl AuditWriterQueueConfig {
    /// Cria uma configuração de fila finita, falhando fechado se `capacity == 0`.
    pub fn new(capacity: usize) -> Result<Self, String> {
        if capacity == 0 {
            return Err("FAIL_CLOSED: AuditWriterQueueConfig.capacity must be >= 1".into());
        }
        Ok(Self {
            capacity,
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            test_sync_delay: None,
        })
    }

    /// Valida a configuração em modo fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.capacity == 0 {
            return Err("FAIL_CLOSED: AuditWriterQueueConfig.capacity must be >= 1".into());
        }
        Ok(())
    }

    /// Configura um atraso simulado de `sync_data` exclusivamente para testes de regressão.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    #[must_use]
    pub fn with_test_sync_delay(mut self, delay: Duration) -> Self {
        self.test_sync_delay = Some(delay);
        self
    }
}

/// Escritor durável em NDJSON encadeado por BLAKE3 e assinado em Ed25519 para `CorrelatedAuditRecord`.
#[derive(Debug)]
pub struct NdjsonCorrelatedAuditWriter {
    pub(crate) path: PathBuf,
    pub(crate) file: File,
    pub(crate) hub_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) sequence: u64,
    pub(crate) prev_hash: Vec<u8>,
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    pub(crate) test_sync_delay: Option<Duration>,
}

impl NdjsonCorrelatedAuditWriter {
    /// Abre ou cria o arquivo NDJSON de auditoria correlacionada, retomando `logical_clock` e `prev_hash`
    /// e mantendo o descritor `File` aberto para reutilização entre registros.
    pub fn open(
        path: PathBuf,
        hub_id: String,
        region_id: String,
        signing_key: SigningKey,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "FAIL_CLOSED: failed to create correlated audit directory '{}': {e}",
                        parent.display()
                    )
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to open correlated audit log '{}': {e}",
                    path.display()
                )
            })?;

        let existing = read_correlated_audit_log(&path)?;
        let mut sequence = 0u64;
        let mut prev_hash = vec![0u8; 32];
        for rec in existing {
            if rec.instance_id == hub_id {
                sequence = sequence.max(rec.logical_clock);
                if rec.canonical_digest.len() == 32 {
                    prev_hash = rec.canonical_digest;
                }
            }
        }

        Ok(Self {
            path,
            file,
            hub_id,
            region_id,
            signing_key,
            sequence,
            prev_hash,
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            test_sync_delay: None,
        })
    }

    /// Persiste um registro correlacionado assinado com `sync_data` e retorna o registro emitido.
    pub fn append_event(
        &mut self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, String> {
        let next_clock = self.sequence.saturating_add(1);
        let payload_digest = blake3::hash(detail.as_bytes()).as_bytes().to_vec();
        let error_code = if event_kind.contains("quarantined") || event_kind.contains("rejected") {
            detail.to_string()
        } else {
            String::new()
        };

        let mut record = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.to_string(),
            instance_id: self.hub_id.clone(),
            region_id: self.region_id.clone(),
            correlation_id: trace_id.to_string(),
            logical_clock: next_clock,
            source_component: service_name.to_string(),
            stage: event_kind.to_string(),
            intent_digest: subject_digest,
            error_code,
            payload_digest,
            prev_hash: self.prev_hash.clone(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: None,
        };
        let digest = sign_correlated_audit_record(&mut record, &self.signing_key);

        let line = json!({
            "protocol_version": record.protocol_version,
            "instance_id": record.instance_id,
            "region_id": record.region_id,
            "correlation_id": record.correlation_id,
            "logical_clock": record.logical_clock,
            "source_component": record.source_component,
            "stage": record.stage,
            "intent_digest_hex": hex::encode(&record.intent_digest),
            "error_code": record.error_code,
            "payload_digest_hex": hex::encode(&record.payload_digest),
            "prev_hash_hex": hex::encode(&record.prev_hash),
            "canonical_digest_hex": hex::encode(&record.canonical_digest),
            "signer_public_key_hex": hex::encode(&record.signer_public_key),
            "signature_hex": hex::encode(&record.signature),
        });
        let mut serialized = serde_json::to_string(&line)
            .map_err(|e| format!("FAIL_CLOSED: failed to serialize CorrelatedAuditRecord: {e}"))?;
        serialized.push('\n');

        self.file.write_all(serialized.as_bytes()).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to write correlated audit log '{}': {e}",
                self.path.display()
            )
        })?;
        self.file.sync_data().map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to fsync correlated audit log '{}': {e}",
                self.path.display()
            )
        })?;
        #[cfg(any(test, feature = "test-constitutional-evaluator"))]
        if let Some(delay) = self.test_sync_delay {
            std::thread::sleep(delay);
        }

        self.sequence = next_clock;
        self.prev_hash = digest.to_vec();
        Ok(record)
    }

    /// Caminho do arquivo NDJSON durável.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Lê todos os registros [`CorrelatedAuditRecord`] de um arquivo NDJSON compatível com L10.
pub fn read_correlated_audit_log(path: &Path) -> Result<Vec<CorrelatedAuditRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to read correlated audit log '{}': {e}",
            path.display()
        )
    })?;
    let mut records = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "FAIL_CLOSED: invalid JSON in correlated audit log line {}: {e}",
                idx + 1
            )
        })?;
        let get_str = |k: &str| -> Result<String, String> {
            val.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    format!(
                        "FAIL_CLOSED: missing string field '{k}' in audit log line {}",
                        idx + 1
                    )
                })
        };
        let get_hex = |k: &str| -> Result<Vec<u8>, String> {
            let s = get_str(k)?;
            hex::decode(&s).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid hex field '{k}' in audit log line {}: {e}",
                    idx + 1
                )
            })
        };
        let logical_clock = val
            .get("logical_clock")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                format!(
                    "FAIL_CLOSED: missing u64 'logical_clock' in audit log line {}",
                    idx + 1
                )
            })?;
        records.push(CorrelatedAuditRecord {
            protocol_version: get_str("protocol_version")?,
            instance_id: get_str("instance_id")?,
            region_id: get_str("region_id")?,
            correlation_id: get_str("correlation_id")?,
            logical_clock,
            source_component: get_str("source_component")?,
            stage: get_str("stage")?,
            intent_digest: get_hex("intent_digest_hex")?,
            error_code: get_str("error_code")?,
            payload_digest: get_hex("payload_digest_hex")?,
            prev_hash: get_hex("prev_hash_hex")?,
            canonical_digest: get_hex("canonical_digest_hex")?,
            signer_public_key: get_hex("signer_public_key_hex")?,
            signature: get_hex("signature_hex")?,
            acal_attestation: None,
        });
    }
    Ok(records)
}

enum AuditWriteReply {
    Async(tokio::sync::oneshot::Sender<Result<(), String>>),
    Sync(std::sync::mpsc::SyncSender<Result<(), String>>),
}

impl AuditWriteReply {
    fn send(self, result: Result<(), String>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

struct AuditWriteCommand {
    service_name: String,
    event_kind: String,
    trace_id: String,
    subject_digest: Vec<u8>,
    detail: String,
    reply: AuditWriteReply,
}

/// Handle clonável para o actor dedicado de escrita de auditoria em thread OS isolada.
#[derive(Debug)]
pub(crate) struct AsyncAuditWriterHandle {
    sender: tokio::sync::mpsc::Sender<AuditWriteCommand>,
    capacity: usize,
}

impl AsyncAuditWriterHandle {
    fn spawn(
        #[allow(unused_mut)] mut writer: NdjsonCorrelatedAuditWriter,
        config: AuditWriterQueueConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        #[cfg(any(test, feature = "test-constitutional-evaluator"))]
        {
            writer.test_sync_delay = config.test_sync_delay;
        }
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<AuditWriteCommand>(config.capacity);
        std::thread::Builder::new()
            .name("arkhe-audit-writer".to_string())
            .spawn(move || {
                let mut writer = writer;
                while let Some(cmd) = receiver.blocking_recv() {
                    let result = writer
                        .append_event(
                            &cmd.service_name,
                            &cmd.event_kind,
                            &cmd.trace_id,
                            cmd.subject_digest,
                            &cmd.detail,
                        )
                        .map(|_| ());
                    cmd.reply.send(result);
                }
            })
            .map_err(|e| format!("FAIL_CLOSED: failed to spawn audit writer actor thread: {e}"))?;

        Ok(Self {
            sender,
            capacity: config.capacity,
        })
    }

    #[allow(clippy::result_large_err)]
    fn map_try_send_error(&self, err: TrySendError<AuditWriteCommand>) -> Status {
        match err {
            TrySendError::Full(_) => Status::resource_exhausted(format!(
                "FAIL_CLOSED: {AUDIT_SINK_OVERLOADED_CODE}: bounded audit writer queue (capacity={}) is full",
                self.capacity
            )),
            TrySendError::Closed(_) => {
                Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit writer actor channel closed")
            }
        }
    }

    #[allow(clippy::result_large_err)]
    async fn emit_async(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let cmd = AuditWriteCommand {
            service_name: service_name.to_string(),
            event_kind: event_kind.to_string(),
            trace_id: trace_id.to_string(),
            subject_digest,
            detail: detail.to_string(),
            reply: AuditWriteReply::Async(reply_tx),
        };
        self.sender
            .try_send(cmd)
            .map_err(|err| self.map_try_send_error(err))?;
        let write_result = reply_rx.await.map_err(|_| {
            Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit writer actor terminated")
        })?;
        write_result
            .map_err(|err| Status::internal(format!("FAIL_CLOSED: AUDIT_SINK_FAILED: {err}")))
    }

    #[allow(clippy::result_large_err)]
    fn emit_sync(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let cmd = AuditWriteCommand {
            service_name: service_name.to_string(),
            event_kind: event_kind.to_string(),
            trace_id: trace_id.to_string(),
            subject_digest,
            detail: detail.to_string(),
            reply: AuditWriteReply::Sync(reply_tx),
        };
        self.sender
            .try_send(cmd)
            .map_err(|err| self.map_try_send_error(err))?;
        let write_result = reply_rx.recv().map_err(|_| {
            Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit writer actor terminated")
        })?;
        write_result
            .map_err(|err| Status::internal(format!("FAIL_CLOSED: AUDIT_SINK_FAILED: {err}")))
    }
}

/// Estado compartilhado de quarentena L10 e auditoria correlacionada para os serviços gRPC da federação.
#[derive(Debug)]
pub struct L10QuarantineState {
    pub(crate) node_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) trusted_quarantine_keys: Vec<VerifyingKey>,
    pub(crate) active_order: RwLock<Option<NetworkQuarantineOrder>>,
    pub(crate) state_path: Option<PathBuf>,
    pub(crate) persist_lock: tokio::sync::Mutex<()>,
    pub(crate) audit_writer: Option<AsyncAuditWriterHandle>,
    pub(crate) max_in_flight_audits: usize,
}

impl L10QuarantineState {
    /// Cria o estado de quarentena L10 com conjunto de chaves confiáveis para `NetworkQuarantineOrder`.
    pub fn new(
        node_id: String,
        region_id: String,
        signing_key: SigningKey,
        trusted_quarantine_keys: Vec<VerifyingKey>,
    ) -> Result<Self, String> {
        if trusted_quarantine_keys.is_empty() {
            return Err(
                "FAIL_CLOSED: trusted_quarantine_keys must contain at least one verifying key"
                    .into(),
            );
        }
        Ok(Self {
            node_id,
            region_id,
            signing_key,
            trusted_quarantine_keys,
            active_order: RwLock::new(None),
            state_path: None,
            persist_lock: tokio::sync::Mutex::new(()),
            audit_writer: None,
            max_in_flight_audits: DEFAULT_AUDIT_WRITER_QUEUE_CAPACITY,
        })
    }

    /// Configura o caminho do arquivo de persistência atômica da `NetworkQuarantineOrder` ativa.
    ///
    /// Se o arquivo já existir no boot, decodifica o envelope fechado, revalida `protocol_version`,
    /// invariantes temporais e assinatura Ed25519 contra `trusted_quarantine_keys`, falhando fechado
    /// (`Err("FAIL_CLOSED: ...")`) em caso de corrupção ou assinatura inválida.
    pub fn with_state_path(mut self, path: PathBuf) -> Result<Self, String> {
        let loaded =
            load_persisted_order(&path, &self.trusted_quarantine_keys, Utc::now().timestamp())?;
        if let Some(order) = loaded {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| "FAIL_CLOSED: quarantine state lock poisoned".to_string())?;
            *guard = Some(order);
        }
        self.state_path = Some(path);
        Ok(self)
    }

    /// Anexa um escritor durável de auditoria correlacionada (`CorrelatedAuditRecord`) em NDJSON
    /// usando a capacidade configurada em [`Self::max_in_flight_audits`].
    pub fn with_audit_path(self, path: PathBuf) -> Result<Self, String> {
        let config = AuditWriterQueueConfig::new(self.max_in_flight_audits)?;
        self.with_audit_path_and_config(path, config)
    }

    /// Anexa um escritor durável de auditoria correlacionada (`CorrelatedAuditRecord`) em NDJSON
    /// usando a configuração de fila finita [`AuditWriterQueueConfig`].
    pub fn with_audit_path_and_config(
        mut self,
        path: PathBuf,
        config: AuditWriterQueueConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        let writer = NdjsonCorrelatedAuditWriter::open(
            path,
            self.node_id.clone(),
            self.region_id.clone(),
            self.signing_key.clone(),
        )?;
        self.max_in_flight_audits = config.capacity;
        self.audit_writer = Some(AsyncAuditWriterHandle::spawn(writer, config)?);
        Ok(self)
    }

    /// Configura o limite máximo de escritas de auditoria concorrentes em voo (fail-closed para `0`).
    pub fn with_max_in_flight_audits(mut self, max_in_flight: usize) -> Result<Self, String> {
        if max_in_flight == 0 {
            return Err("FAIL_CLOSED: max_in_flight_audits must be >= 1".into());
        }
        self.max_in_flight_audits = max_in_flight;
        Ok(self)
    }

    /// Retorna o limite máximo configurado de escritas de auditoria concorrentes em voo.
    #[must_use]
    pub fn max_in_flight_audits(&self) -> usize {
        self.max_in_flight_audits
    }

    /// Carrega configuração L10 a partir de variáveis de ambiente (`ARKHE_TRUSTED_QUARANTINE_KEYS_HEX`,
    /// `ARKHE_CORRELATED_AUDIT_PATH`, `ARKHE_QUARANTINE_STATE_PATH`, `ARKHE_NODE_ID`, `ARKHE_REGION_ID`).
    ///
    /// Retorna `Ok(None)` quando nenhuma variável L10 estiver definida. Caso uma esteja definida,
    /// valida todas as entradas em modo fail-closed.
    pub fn from_env(
        default_node_id: &str,
        signing_key: SigningKey,
    ) -> Result<Option<Arc<Self>>, String> {
        let keys_raw = std::env::var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let audit_path_raw = std::env::var("ARKHE_CORRELATED_AUDIT_PATH")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let state_path_raw = std::env::var(ARKHE_QUARANTINE_STATE_PATH)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        if keys_raw.is_none() && audit_path_raw.is_none() && state_path_raw.is_none() {
            return Ok(None);
        }

        let keys_csv = keys_raw.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH/ARKHE_QUARANTINE_STATE_PATH requires ARKHE_TRUSTED_QUARANTINE_KEYS_HEX"
                .to_string()
        })?;
        let mut trusted = Vec::new();
        for entry in keys_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let bytes = hex::decode(entry).map_err(|e| {
                format!("FAIL_CLOSED: invalid hex in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                "FAIL_CLOSED: ARKHE_TRUSTED_QUARANTINE_KEYS_HEX entries must be 32-byte Ed25519 keys"
                    .to_string()
            })?;
            let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid Ed25519 key in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}"
                )
            })?;
            trusted.push(vk);
        }

        let node_id = std::env::var("ARKHE_NODE_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default_node_id.to_string());
        let region_id = std::env::var("ARKHE_REGION_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "default".to_string());

        let mut state = Self::new(node_id, region_id, signing_key, trusted)?;
        if let Some(max_raw) = std::env::var("ARKHE_MAX_IN_FLIGHT_AUDITS")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            let parsed = max_raw.parse::<usize>().map_err(|e| {
                format!("FAIL_CLOSED: invalid ARKHE_MAX_IN_FLIGHT_AUDITS '{max_raw}': {e}")
            })?;
            state = state.with_max_in_flight_audits(parsed)?;
        }
        if let Some(path) = audit_path_raw {
            state = state.with_audit_path(PathBuf::from(path))?;
        }
        if let Some(state_path) = state_path_raw {
            state = state.with_state_path(PathBuf::from(state_path))?;
        }
        Ok(Some(Arc::new(state)))
    }

    /// Retorna `true` se uma ordem de quarentena L10 estiver ativa neste serviço.
    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.active_order
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
    }

    /// Retorna cópia da ordem de quarentena ativa, se houver.
    #[must_use]
    pub fn active_order(&self) -> Option<NetworkQuarantineOrder> {
        self.active_order
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Valida versão de protocolo, assinatura Ed25519, janela temporal e monotonicidade estrita,
    /// persiste atomicamente em disco (quando configurado) e atualiza o estado em memória.
    #[allow(clippy::result_large_err)]
    fn validate_and_persist_order(
        &self,
        order: NetworkQuarantineOrder,
        now_unix: i64,
    ) -> Result<([u8; 32], String, String), Status> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let (order_digest, _signer) =
            verify_quarantine_order_any_trusted(&order, &self.trusted_quarantine_keys)
                .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        {
            let guard = self
                .active_order
                .read()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            validate_order_temporal_and_monotonic(&order, guard.as_ref(), now_unix)?;
        }

        if let Some(path) = &self.state_path {
            persist_order_atomically(path, &order).map_err(Status::internal)?;
        }

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            validate_order_temporal_and_monotonic(&order, guard.as_ref(), now_unix)?;
            *guard = Some(order);
        }

        Ok((order_digest, order_id, reason))
    }

    /// Variante assíncrona de [`Self::validate_and_persist_order`] que despacha o I/O de disco
    /// (`write + fsync + rename + dir fsync`) via `tokio::task::spawn_blocking` sem segurar
    /// `RwLockWriteGuard` durante a escrita.
    #[allow(clippy::result_large_err)]
    async fn validate_and_persist_order_async(
        &self,
        order: NetworkQuarantineOrder,
        now_unix: i64,
    ) -> Result<([u8; 32], String, String), Status> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let (order_digest, _signer) =
            verify_quarantine_order_any_trusted(&order, &self.trusted_quarantine_keys)
                .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        let _persist_guard = self.persist_lock.lock().await;
        {
            let guard = self
                .active_order
                .read()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            validate_order_temporal_and_monotonic(&order, guard.as_ref(), now_unix)?;
        }

        if let Some(path) = self.state_path.clone() {
            let order_for_disk = order.clone();
            tokio::task::spawn_blocking(move || persist_order_atomically(&path, &order_for_disk))
                .await
                .map_err(|e| {
                    Status::internal(format!(
                        "FAIL_CLOSED: quarantine persistence task failed: {e}"
                    ))
                })?
                .map_err(Status::internal)?;
        }

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            validate_order_temporal_and_monotonic(&order, guard.as_ref(), now_unix)?;
            *guard = Some(order);
        }

        Ok((order_digest, order_id, reason))
    }

    /// Verifica e aplica uma `NetworkQuarantineOrder` assinada, emitindo `QuarantineAck` assinado
    /// e registrando na trilha correlacionada.
    #[allow(clippy::result_large_err)]
    pub fn apply_order(&self, order: NetworkQuarantineOrder) -> Result<QuarantineAck, Status> {
        self.apply_order_at(order, Utc::now().timestamp())
    }

    /// Variante com relógio injetável (`now_unix`) de [`Self::apply_order`] para validação determinística.
    #[allow(clippy::result_large_err)]
    pub fn apply_order_at(
        &self,
        order: NetworkQuarantineOrder,
        now_unix: i64,
    ) -> Result<QuarantineAck, Status> {
        let (order_digest, order_id, reason) = self.validate_and_persist_order(order, now_unix)?;

        self.emit_audit_record(
            "federation_quarantine",
            "quarantine_applied",
            &order_id,
            order_digest.to_vec(),
            &reason,
        )?;

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.to_string(),
            hub_id: self.node_id.clone(),
            region_id: self.region_id.clone(),
            order_id,
            quarantine_active: true,
            acked_at_unix: now_unix,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(ack)
    }

    /// Extrai metadados da ordem ativa de quarentena e solta imediatamente o `RwLockReadGuard`.
    #[allow(clippy::result_large_err)]
    fn read_quarantined_audit_info(
        &self,
        service_name: &str,
    ) -> Result<Option<(String, Vec<u8>, String)>, Status> {
        let guard = self
            .active_order
            .read()
            .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
        Ok(guard.as_ref().map(|order| {
            let detail = format!(
                "FAIL_CLOSED: NETWORK_QUARANTINED: service={service_name} order_id={} reason={}",
                order.order_id, order.reason
            );
            (
                order.order_id.clone(),
                order.canonical_digest.clone(),
                detail,
            )
        }))
    }

    /// Falha fechado com `Status::failed_precondition` quando o nó está sob quarentena L10.
    #[allow(clippy::result_large_err)]
    pub fn check_not_quarantined(&self, service_name: &str) -> Result<(), Status> {
        if let Some((order_id, canonical_digest, detail)) =
            self.read_quarantined_audit_info(service_name)?
        {
            let _ = self.emit_audit_record(
                service_name,
                "rejected_quarantined",
                &order_id,
                canonical_digest,
                &detail,
            );
            return Err(Status::failed_precondition(detail));
        }
        Ok(())
    }

    /// Emite um `CorrelatedAuditRecord` durável quando o sink de auditoria está configurado.
    #[allow(clippy::result_large_err)]
    pub fn emit_audit_record(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let Some(writer) = &self.audit_writer else {
            return Ok(());
        };
        writer.emit_sync(service_name, event_kind, trace_id, subject_digest, detail)
    }

    /// Verifica e aplica uma `NetworkQuarantineOrder` assinada de forma assíncrona,
    /// emitindo `QuarantineAck` assinado e registrando na trilha correlacionada.
    #[allow(clippy::result_large_err)]
    pub async fn apply_order_async(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, Status> {
        self.apply_order_async_at(order, Utc::now().timestamp())
            .await
    }

    /// Variante assíncrona com relógio injetável (`now_unix`) de [`Self::apply_order_async`].
    #[allow(clippy::result_large_err)]
    pub async fn apply_order_async_at(
        &self,
        order: NetworkQuarantineOrder,
        now_unix: i64,
    ) -> Result<QuarantineAck, Status> {
        let (order_digest, order_id, reason) = self
            .validate_and_persist_order_async(order, now_unix)
            .await?;

        self.emit_audit_record_async(
            "federation_quarantine",
            "quarantine_applied",
            &order_id,
            order_digest.to_vec(),
            &reason,
        )
        .await?;

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.to_string(),
            hub_id: self.node_id.clone(),
            region_id: self.region_id.clone(),
            order_id,
            quarantine_active: true,
            acked_at_unix: now_unix,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(ack)
    }

    /// Falha fechado com `Status::failed_precondition` quando o nó está sob quarentena L10
    /// (versão assíncrona para handlers gRPC), soltando `active_order.read()` antes de auditar.
    #[allow(clippy::result_large_err)]
    pub async fn check_not_quarantined_async(&self, service_name: &str) -> Result<(), Status> {
        if let Some((order_id, canonical_digest, detail)) =
            self.read_quarantined_audit_info(service_name)?
        {
            let _ = self
                .emit_audit_record_async(
                    service_name,
                    "rejected_quarantined",
                    &order_id,
                    canonical_digest,
                    &detail,
                )
                .await;
            return Err(Status::failed_precondition(detail));
        }
        Ok(())
    }

    /// Emite um `CorrelatedAuditRecord` durável de forma assíncrona quando o sink de auditoria
    /// está configurado, falhando fechado com `AUDIT_SINK_OVERLOADED` sob saturação da fila.
    #[allow(clippy::result_large_err)]
    pub async fn emit_audit_record_async(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let Some(writer) = &self.audit_writer else {
            return Ok(());
        };
        writer
            .emit_async(service_name, event_kind, trace_id, subject_digest, detail)
            .await
    }
}

/// Servidor gRPC `FederationQuarantineService` montado junto aos serviços da federação para receber
/// `PropagateQuarantine` via mTLS.
pub struct FederationQuarantineGrpcService {
    state: Arc<L10QuarantineState>,
    allowed_peers: Vec<String>,
}

impl FederationQuarantineGrpcService {
    /// Cria o servidor gRPC de quarentena vinculado ao estado compartilhado [`L10QuarantineState`].
    #[must_use]
    pub fn new(state: Arc<L10QuarantineState>, allowed_peers: Vec<String>) -> Self {
        Self {
            state,
            allowed_peers,
        }
    }

    /// Retorna referência ao estado de quarentena subjacente.
    #[must_use]
    pub fn state(&self) -> &Arc<L10QuarantineState> {
        &self.state
    }
}

#[tonic::async_trait]
impl FederationQuarantineService for FederationQuarantineGrpcService {
    async fn report_coherence(
        &self,
        _request: Request<CoherenceReport>,
    ) -> Result<Response<QuarantineAck>, Status> {
        Err(Status::unimplemented(
            "FAIL_CLOSED: leaf federation service accepts PropagateQuarantine only",
        ))
    }

    async fn propagate_quarantine(
        &self,
        request: Request<NetworkQuarantineOrder>,
    ) -> Result<Response<QuarantineAck>, Status> {
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        let order = request.into_inner();
        let ack = self.state.apply_order_async(order).await?;
        tracing::warn!(
            event = "federation_quarantine.applied",
            peer = %peer_id,
            node_id = %ack.hub_id,
            order_id = %ack.order_id,
        );
        Ok(Response::new(ack))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::{sign_quarantine_order, verify_correlated_audit_record};
    use std::time::Duration;

    #[test]
    fn with_max_in_flight_audits_rejects_zero_fail_closed() {
        let node_key = SigningKey::from_bytes(&[51u8; 32]);
        let hub_key = SigningKey::from_bytes(&[52u8; 32]);
        let state = L10QuarantineState::new(
            "node-1".into(),
            "us-east-1".into(),
            node_key,
            vec![hub_key.verifying_key()],
        )
        .unwrap();
        assert_eq!(
            state.max_in_flight_audits(),
            DEFAULT_AUDIT_WRITER_QUEUE_CAPACITY
        );
        let err = state.with_max_in_flight_audits(0).unwrap_err();
        assert!(err.contains("FAIL_CLOSED:"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn check_not_quarantined_async_drops_rwlock_and_offloads_fsync_without_stalling() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-quarantine-unit-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let audit_path = tmp_dir.join("audit.ndjson");

        let node_key = SigningKey::from_bytes(&[61u8; 32]);
        let hub_key = SigningKey::from_bytes(&[62u8; 32]);
        let queue_cfg = AuditWriterQueueConfig::new(2)
            .unwrap()
            .with_test_sync_delay(Duration::from_millis(120));
        let state = Arc::new(
            L10QuarantineState::new(
                "node-unit".into(),
                "us-east-1".into(),
                node_key.clone(),
                vec![hub_key.verifying_key()],
            )
            .unwrap()
            .with_audit_path_and_config(audit_path.clone(), queue_cfg)
            .unwrap(),
        );
        assert_eq!(state.max_in_flight_audits(), 2);

        let now = Utc::now().timestamp();
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-unit-1".into(),
            issuer_hub_id: "hub-unit".into(),
            region_id: "us-east-1".into(),
            reason: "unit_test_quarantine".into(),
            coherence_score_e6: 950_000,
            threshold_e6: 850_000,
            issued_at_unix: now,
            expires_at_unix: now + 3_600,
            ood_hold_state: OodHoldState::Quarantined as i32,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, &hub_key);
        state.apply_order_async(order).await.unwrap();

        let state_for_task = Arc::clone(&state);
        let check_handle = tokio::spawn(async move {
            state_for_task
                .check_not_quarantined_async("cognition")
                .await
        });

        // Avança o runtime single-thread: a tarefa despacha a escrita para o actor sem travar o worker.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Prova que o RwLockReadGuard foi solto antes do await do fsync: try_write() precisa ter sucesso.
        assert!(
            state.active_order.try_write().is_ok(),
            "RwLockReadGuard must be released before awaiting audit fsync"
        );

        // Prova que o único worker Tokio permanece responsivo enquanto o fsync está em execução.
        let worker_responsive = tokio::time::timeout(Duration::from_millis(50), async {
            tokio::task::yield_now().await;
            true
        })
        .await
        .expect("single-threaded Tokio worker must not stall while audit writer is busy");
        assert!(worker_responsive);

        let err = check_handle.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("NETWORK_QUARANTINED"));

        let records = read_correlated_audit_log(&audit_path).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].stage, "quarantine_applied");
        assert_eq!(records[1].stage, "rejected_quarantined");
        for rec in &records {
            verify_correlated_audit_record(rec, &node_key.verifying_key()).unwrap();
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn apply_order_at_enforces_temporal_window_expiration_and_strict_monotonicity() {
        let node_key = SigningKey::from_bytes(&[71u8; 32]);
        let hub_key = SigningKey::from_bytes(&[72u8; 32]);
        let state = L10QuarantineState::new(
            "node-monotonic".into(),
            "sa-east-1".into(),
            node_key,
            vec![hub_key.verifying_key()],
        )
        .unwrap();

        let make_order = |id: &str, issued: i64, expires: i64| {
            let mut order = NetworkQuarantineOrder {
                protocol_version: PROTOCOL_VERSION.into(),
                order_id: id.into(),
                issuer_hub_id: "hub-1".into(),
                region_id: "sa-east-1".into(),
                reason: "test".into(),
                coherence_score_e6: 950_000,
                threshold_e6: 850_000,
                issued_at_unix: issued,
                expires_at_unix: expires,
                ood_hold_state: OodHoldState::Quarantined as i32,
                ..Default::default()
            };
            sign_quarantine_order(&mut order, &hub_key);
            order
        };

        let now = 2_000_000_000;

        // 1. Janela inválida (expires_at_unix <= issued_at_unix) -> rejeitada fail-closed.
        let err_invalid_win = state
            .apply_order_at(make_order("q-bad-win", now, now), now - 10)
            .unwrap_err();
        assert_eq!(err_invalid_win.code(), tonic::Code::FailedPrecondition);
        assert!(err_invalid_win
            .message()
            .contains("INVALID_QUARANTINE_WINDOW"));
        assert!(!state.is_quarantined());

        // 2. Ordem já expirada (expires_at_unix <= now) -> rejeitada fail-closed.
        let err_expired = state
            .apply_order_at(make_order("q-expired", now - 100, now), now)
            .unwrap_err();
        assert_eq!(err_expired.code(), tonic::Code::FailedPrecondition);
        assert!(err_expired.message().contains("EXPIRED_QUARANTINE_ORDER"));
        assert!(!state.is_quarantined());

        // 3. Ordem válida -> aceita.
        let ack = state
            .apply_order_at(make_order("q-active", now, now + 3_600), now)
            .unwrap();
        assert_eq!(ack.order_id, "q-active");
        assert!(state.is_quarantined());

        // 4. Downgrade por issued_at_unix menor -> rejeitado.
        let err_stale_issued = state
            .apply_order_at(make_order("q-old-issued", now - 1, now + 7_200), now)
            .unwrap_err();
        assert_eq!(err_stale_issued.code(), tonic::Code::FailedPrecondition);
        assert!(err_stale_issued
            .message()
            .contains("STALE_QUARANTINE_ORDER"));
        assert_eq!(
            state.active_order().map(|o| o.order_id),
            Some("q-active".into())
        );

        // 5. Downgrade por mesmo issued_at_unix e expires_at_unix menor -> rejeitado.
        let err_stale_expires = state
            .apply_order_at(make_order("q-old-expires", now, now + 1_800), now)
            .unwrap_err();
        assert_eq!(err_stale_expires.code(), tonic::Code::FailedPrecondition);
        assert!(err_stale_expires
            .message()
            .contains("STALE_QUARANTINE_ORDER"));
        assert_eq!(
            state.active_order().map(|o| o.order_id),
            Some("q-active".into())
        );

        // 6. Extensão monotônica (mesmo issued_at_unix, expires_at_unix maior) -> aceita.
        let ack_ext = state
            .apply_order_at(make_order("q-extended", now, now + 7_200), now)
            .unwrap();
        assert_eq!(ack_ext.order_id, "q-extended");
        assert_eq!(
            state.active_order().map(|o| o.order_id),
            Some("q-extended".into())
        );
    }

    #[test]
    fn with_state_path_rejects_unknown_json_fields_fail_closed() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-quarantine-deny-unknown-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let state_path = tmp_dir.join("state.json");

        let node_key = SigningKey::from_bytes(&[73u8; 32]);
        let hub_key = SigningKey::from_bytes(&[74u8; 32]);
        let state = L10QuarantineState::new(
            "node-deny".into(),
            "sa-east-1".into(),
            node_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_state_path(state_path.clone())
        .unwrap();

        let now = Utc::now().timestamp();
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-deny-unknown".into(),
            issuer_hub_id: "hub-1".into(),
            region_id: "sa-east-1".into(),
            reason: "test".into(),
            coherence_score_e6: 950_000,
            threshold_e6: 850_000,
            issued_at_unix: now,
            expires_at_unix: now + 3_600,
            ood_hold_state: OodHoldState::Quarantined as i32,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, &hub_key);
        state.apply_order(order).unwrap();

        // Injeta campo desconhecido no JSON persistido.
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("unexpected_field".into(), json!(true));
        std::fs::write(&state_path, serde_json::to_string(&val).unwrap()).unwrap();

        let err = L10QuarantineState::new(
            "node-deny".into(),
            "sa-east-1".into(),
            node_key,
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_state_path(state_path)
        .expect_err("campo desconhecido deve falhar fechado no boot");
        assert!(
            err.contains("FAIL_CLOSED:"),
            "erro esperado com FAIL_CLOSED:, obtido: {err}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn from_env_loads_quarantine_state_path_and_fails_closed_without_keys() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("env lock");

        let prev_keys = std::env::var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX").ok();
        let prev_audit = std::env::var("ARKHE_CORRELATED_AUDIT_PATH").ok();
        let prev_state = std::env::var(ARKHE_QUARANTINE_STATE_PATH).ok();

        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-quarantine-env-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let state_path = tmp_dir.join("env_state.json");

        let node_key = SigningKey::from_bytes(&[75u8; 32]);
        let hub_key = SigningKey::from_bytes(&[76u8; 32]);

        // 1. ARKHE_QUARANTINE_STATE_PATH sem chaves confiáveis -> FAIL_CLOSED.
        std::env::remove_var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX");
        std::env::remove_var("ARKHE_CORRELATED_AUDIT_PATH");
        std::env::set_var(ARKHE_QUARANTINE_STATE_PATH, &state_path);
        let err = L10QuarantineState::from_env("node-env", node_key.clone())
            .expect_err("ARKHE_QUARANTINE_STATE_PATH sem chaves deve falhar fechado");
        assert!(err.contains("FAIL_CLOSED:"));

        // 2. Com chaves confiáveis e estado persistido -> recarrega quarentena no boot.
        let now = Utc::now().timestamp();
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-env-persisted".into(),
            issuer_hub_id: "hub-env".into(),
            region_id: "sa-east-1".into(),
            reason: "env_boot_reload".into(),
            coherence_score_e6: 950_000,
            threshold_e6: 850_000,
            issued_at_unix: now,
            expires_at_unix: now + 3_600,
            ood_hold_state: OodHoldState::Quarantined as i32,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, &hub_key);
        persist_order_atomically(&state_path, &order).unwrap();

        std::env::set_var(
            "ARKHE_TRUSTED_QUARANTINE_KEYS_HEX",
            hex::encode(hub_key.verifying_key().to_bytes()),
        );
        let loaded = L10QuarantineState::from_env("node-env", node_key)
            .unwrap()
            .expect("from_env deve retornar Some(state)");
        assert!(loaded.is_quarantined());
        assert_eq!(
            loaded.active_order().map(|o| o.order_id),
            Some("q-env-persisted".into())
        );

        match prev_keys {
            Some(v) => std::env::set_var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX", v),
            None => std::env::remove_var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX"),
        }
        match prev_audit {
            Some(v) => std::env::set_var("ARKHE_CORRELATED_AUDIT_PATH", v),
            None => std::env::remove_var("ARKHE_CORRELATED_AUDIT_PATH"),
        }
        match prev_state {
            Some(v) => std::env::set_var(ARKHE_QUARANTINE_STATE_PATH, v),
            None => std::env::remove_var(ARKHE_QUARANTINE_STATE_PATH),
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
