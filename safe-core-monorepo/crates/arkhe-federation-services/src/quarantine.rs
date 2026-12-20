//! Estado de quarentena em rede L10 e escrita durável de trilha correlacionada (`CorrelatedAuditRecord`).

use arkhe_federation_proto::{
    ensure_protocol_version, sign_correlated_audit_record, sign_quarantine_ack,
    validate_request_peer_identity, verify_quarantine_order_any_trusted, CoherenceReport,
    CorrelatedAuditRecord, FederationQuarantineService, NetworkQuarantineOrder, QuarantineAck,
    PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};

/// Limite padrão de escritas de auditoria concorrentes em voo via `spawn_blocking`.
pub const DEFAULT_MAX_IN_FLIGHT_AUDITS: usize = 64;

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
}

impl NdjsonCorrelatedAuditWriter {
    /// Abre ou cria o arquivo NDJSON de auditoria correlacionada, retomando `logical_clock` e `prev_hash`.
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

/// Estado compartilhado de quarentena L10 e auditoria correlacionada para os serviços gRPC da federação.
#[derive(Debug)]
pub struct L10QuarantineState {
    pub(crate) node_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) trusted_quarantine_keys: Vec<VerifyingKey>,
    pub(crate) active_order: RwLock<Option<NetworkQuarantineOrder>>,
    pub(crate) audit_writer: Option<Arc<Mutex<NdjsonCorrelatedAuditWriter>>>,
    pub(crate) max_in_flight_audits: usize,
    pub(crate) audit_semaphore: Arc<Semaphore>,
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
            audit_writer: None,
            max_in_flight_audits: DEFAULT_MAX_IN_FLIGHT_AUDITS,
            audit_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_IN_FLIGHT_AUDITS)),
        })
    }

    /// Anexa um escritor durável de auditoria correlacionada (`CorrelatedAuditRecord`) em NDJSON.
    pub fn with_audit_path(mut self, path: PathBuf) -> Result<Self, String> {
        let writer = NdjsonCorrelatedAuditWriter::open(
            path,
            self.node_id.clone(),
            self.region_id.clone(),
            self.signing_key.clone(),
        )?;
        self.audit_writer = Some(Arc::new(Mutex::new(writer)));
        Ok(self)
    }

    /// Configura o limite máximo de escritas de auditoria concorrentes em voo (fail-closed para `0`).
    pub fn with_max_in_flight_audits(mut self, max_in_flight: usize) -> Result<Self, String> {
        if max_in_flight == 0 {
            return Err("FAIL_CLOSED: max_in_flight_audits must be >= 1".into());
        }
        self.max_in_flight_audits = max_in_flight;
        self.audit_semaphore = Arc::new(Semaphore::new(max_in_flight));
        Ok(self)
    }

    /// Retorna o limite máximo configurado de escritas de auditoria concorrentes em voo.
    #[must_use]
    pub fn max_in_flight_audits(&self) -> usize {
        self.max_in_flight_audits
    }

    /// Carrega configuração L10 a partir de variáveis de ambiente (`ARKHE_TRUSTED_QUARANTINE_KEYS_HEX`,
    /// `ARKHE_CORRELATED_AUDIT_PATH`, `ARKHE_NODE_ID`, `ARKHE_REGION_ID`).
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

        if keys_raw.is_none() && audit_path_raw.is_none() {
            return Ok(None);
        }

        let keys_csv = keys_raw.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH requires ARKHE_TRUSTED_QUARANTINE_KEYS_HEX"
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

    /// Verifica e aplica uma `NetworkQuarantineOrder` assinada, emitindo `QuarantineAck` assinado
    /// e registrando na trilha correlacionada.
    #[allow(clippy::result_large_err)]
    pub fn apply_order(&self, order: NetworkQuarantineOrder) -> Result<QuarantineAck, Status> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let (order_digest, _signer) =
            verify_quarantine_order_any_trusted(&order, &self.trusted_quarantine_keys)
                .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            *guard = Some(order);
        }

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
            acked_at_unix: Utc::now().timestamp(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(ack)
    }

    /// Verifica e aplica uma `NetworkQuarantineOrder` assinada de forma assíncrona,
    /// despachando a escrita durável de auditoria fora das threads worker do Tokio.
    #[allow(clippy::result_large_err)]
    pub async fn apply_order_async(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, Status> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let (order_digest, _signer) =
            verify_quarantine_order_any_trusted(&order, &self.trusted_quarantine_keys)
                .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
            *guard = Some(order);
        }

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
            acked_at_unix: Utc::now().timestamp(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(ack)
    }

    /// Clona apenas os metadados mínimos da ordem de quarentena ativa e solta o `RwLockReadGuard`.
    #[allow(clippy::result_large_err)]
    fn active_quarantine_metadata(&self) -> Result<Option<(String, String, Vec<u8>)>, Status> {
        let guard = self
            .active_order
            .read()
            .map_err(|_| Status::internal("FAIL_CLOSED: quarantine state lock poisoned"))?;
        Ok(guard.as_ref().map(|order| {
            (
                order.order_id.clone(),
                order.reason.clone(),
                order.canonical_digest.clone(),
            )
        }))
    }

    /// Falha fechado com `Status::failed_precondition` quando o nó está sob quarentena L10.
    #[allow(clippy::result_large_err)]
    pub fn check_not_quarantined(&self, service_name: &str) -> Result<(), Status> {
        if let Some((order_id, reason, canonical_digest)) = self.active_quarantine_metadata()? {
            let detail = format!(
                "FAIL_CLOSED: NETWORK_QUARANTINED: service={service_name} order_id={order_id} reason={reason}"
            );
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

    /// Versão assíncrona de [`Self::check_not_quarantined`] que libera o `RwLockReadGuard`
    /// antes de despachar o registro de auditoria fora das threads worker do Tokio.
    #[allow(clippy::result_large_err)]
    pub async fn check_not_quarantined_async(&self, service_name: &str) -> Result<(), Status> {
        if let Some((order_id, reason, canonical_digest)) = self.active_quarantine_metadata()? {
            let detail = format!(
                "FAIL_CLOSED: NETWORK_QUARANTINED: service={service_name} order_id={order_id} reason={reason}"
            );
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
        let Some(writer_lock) = &self.audit_writer else {
            return Ok(());
        };
        let mut writer = writer_lock.lock().map_err(|_| {
            Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit writer lock poisoned")
        })?;
        writer
            .append_event(service_name, event_kind, trace_id, subject_digest, detail)
            .map_err(|err| Status::internal(format!("FAIL_CLOSED: AUDIT_SINK_FAILED: {err}")))?;
        Ok(())
    }

    /// Emite um `CorrelatedAuditRecord` durável fora das threads worker do Tokio via
    /// `tokio::task::spawn_blocking`, limitado por [`Self::max_in_flight_audits`].
    #[allow(clippy::result_large_err)]
    pub async fn emit_audit_record_async(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let Some(writer_lock) = self.audit_writer.as_ref().map(Arc::clone) else {
            return Ok(());
        };
        let permit = Arc::clone(&self.audit_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| {
                Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit semaphore closed")
            })?;

        let service_name = service_name.to_string();
        let event_kind = event_kind.to_string();
        let trace_id = trace_id.to_string();
        let detail = detail.to_string();

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut writer = writer_lock.lock().map_err(|_| {
                Status::internal("FAIL_CLOSED: AUDIT_SINK_FAILED: audit writer lock poisoned")
            })?;
            writer
                .append_event(
                    &service_name,
                    &event_kind,
                    &trace_id,
                    subject_digest,
                    &detail,
                )
                .map_err(|err| {
                    Status::internal(format!("FAIL_CLOSED: AUDIT_SINK_FAILED: {err}"))
                })?;
            Ok(())
        })
        .await
        .map_err(|err| {
            Status::internal(format!(
                "FAIL_CLOSED: AUDIT_SINK_FAILED: blocking audit task failed: {err}"
            ))
        })?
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
    use std::sync::atomic::{AtomicBool, Ordering};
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
        assert_eq!(state.max_in_flight_audits(), DEFAULT_MAX_IN_FLIGHT_AUDITS);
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
        let state = Arc::new(
            L10QuarantineState::new(
                "node-unit".into(),
                "us-east-1".into(),
                node_key.clone(),
                vec![hub_key.verifying_key()],
            )
            .unwrap()
            .with_max_in_flight_audits(2)
            .unwrap()
            .with_audit_path(audit_path.clone())
            .unwrap(),
        );

        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-unit-1".into(),
            issuer_hub_id: "hub-unit".into(),
            region_id: "us-east-1".into(),
            reason: "unit_test_quarantine".into(),
            coherence_score_e6: 950_000,
            threshold_e6: 850_000,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, &hub_key);
        state.apply_order_async(order).await.unwrap();

        // Bloqueia o Mutex do escritor em uma thread OS externa para simular fsync lento.
        let writer_lock = Arc::clone(state.audit_writer.as_ref().unwrap());
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let release = Arc::new(AtomicBool::new(false));
        let release_bg = Arc::clone(&release);
        let holder = std::thread::spawn(move || {
            let _guard = writer_lock.lock().unwrap();
            locked_tx.send(()).unwrap();
            while !release_bg.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        locked_rx.recv().unwrap();

        let state_for_task = Arc::clone(&state);
        let check_handle = tokio::spawn(async move {
            state_for_task
                .check_not_quarantined_async("cognition")
                .await
        });

        // Avança o runtime single-thread: a tarefa deve entrar em spawn_blocking sem travar o worker.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Prova que o RwLockReadGuard foi solto antes do await do fsync: try_write() precisa ter sucesso.
        assert!(
            state.active_order.try_write().is_ok(),
            "RwLockReadGuard must be released before awaiting audit fsync"
        );

        // Prova que o único worker Tokio permanece responsivo enquanto o fsync está bloqueado.
        let worker_responsive = tokio::time::timeout(Duration::from_millis(100), async {
            tokio::task::yield_now().await;
            true
        })
        .await
        .expect("single-threaded Tokio worker must not stall while audit writer is blocked");
        assert!(worker_responsive);

        release.store(true, Ordering::Release);
        holder.join().unwrap();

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
}
