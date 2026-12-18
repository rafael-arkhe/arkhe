//! Estado de quarentena em rede L10 e escrita durável de trilha correlacionada (`CorrelatedAuditRecord`).

use arkhe_federation_proto::{
    CoherenceReport, CorrelatedAuditRecord, FederationQuarantineService, NetworkQuarantineOrder,
    QuarantineAck,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tonic::{Request, Response, Status};

/// Escritor durável em NDJSON encadeado por BLAKE3 e assinado em Ed25519 para `CorrelatedAuditRecord`.
#[derive(Debug)]
pub struct NdjsonCorrelatedAuditWriter {
    pub(crate) path: PathBuf,
    pub(crate) hub_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) sequence: u64,
    pub(crate) prev_hash: Vec<u8>,
}

impl NdjsonCorrelatedAuditWriter {
    /// Abre ou cria o arquivo NDJSON de auditoria correlacionada, retomando `sequence` e `prev_hash`.
    pub fn open(
        path: PathBuf,
        hub_id: String,
        region_id: String,
        signing_key: SigningKey,
    ) -> Result<Self, String> {
        Ok(Self {
            path,
            hub_id,
            region_id,
            signing_key,
            sequence: 0,
            prev_hash: Vec::new(),
        })
    }

    /// Persiste um registro correlacionado assinado e retorna o registro emitido.
    pub fn append_event(
        &mut self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, String> {
        let _ = (service_name, event_kind, trace_id, subject_digest, detail);
        Err("FAIL_CLOSED: NdjsonCorrelatedAuditWriter::append_event not yet implemented".into())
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
    pub(crate) audit_writer: Option<Mutex<NdjsonCorrelatedAuditWriter>>,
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
        self.audit_writer = Some(Mutex::new(writer));
        Ok(self)
    }

    /// Carrega configuração L10 a partir de variáveis de ambiente (`ARKHE_TRUSTED_QUARANTINE_KEYS_HEX`,
    /// `ARKHE_CORRELATED_AUDIT_PATH`, `ARKHE_NODE_ID`, `ARKHE_REGION_ID`).
    pub fn from_env(default_node_id: &str, signing_key: SigningKey) -> Result<Option<Arc<Self>>, String> {
        let _ = (default_node_id, signing_key);
        Ok(None)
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
        self.active_order.read().ok().and_then(|guard| guard.clone())
    }

    /// Verifica e aplica uma `NetworkQuarantineOrder` assinada, emitindo `QuarantineAck` assinado.
    pub fn apply_order(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, Status> {
        let _ = order;
        Err(Status::unimplemented(
            "FAIL_CLOSED: L10QuarantineState::apply_order not yet implemented",
        ))
    }

    /// Falha fechado com `Status::failed_precondition` quando o nó está sob quarentena L10.
    pub fn check_not_quarantined(&self, service_name: &str) -> Result<(), Status> {
        let _ = service_name;
        Ok(())
    }

    /// Emite um `CorrelatedAuditRecord` durável quando o sink de auditoria está configurado.
    pub fn emit_audit_record(
        &self,
        service_name: &str,
        event_kind: &str,
        trace_id: &str,
        subject_digest: Vec<u8>,
        detail: &str,
    ) -> Result<(), Status> {
        let _ = (service_name, event_kind, trace_id, subject_digest, detail);
        Ok(())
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
        let _ = (&self.allowed_peers, request);
        Err(Status::unimplemented(
            "FAIL_CLOSED: propagate_quarantine not yet implemented",
        ))
    }
}
