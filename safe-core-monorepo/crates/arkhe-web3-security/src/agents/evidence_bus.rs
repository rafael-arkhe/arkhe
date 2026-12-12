//! Barramento de evidências assíncrono vinculado a um [`EvidentialClient`]
//! remoto append-only (mTLS/SPIFFE) em modo fail-closed.
//!
//! Todo veredito produzido pelo pipeline é registrado no serviço evidencial em
//! enclave TEE (que emite carimbos estritamente monotônicos internos) antes de
//! ser armazenado no cache local de inspeção.

use std::sync::Arc;

use arkhe_evidence_client::{EvidenceClientError, EvidentialClient, EvidentialReceipt};
use serde::Serialize;

use crate::{InvariantId, InvariantVerdict};

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvidence {
    pub invariant_id: InvariantId,
    pub verdict: InvariantVerdict,
}

/// Barramento evidencial fail-closed.
///
/// Requer explicitamente um [`EvidentialClient`] remoto compartilhado em [`Self::new`];
/// não gera daemons locais efêmeros nem possui acesso a `EvidenceChain`.
///
/// ```compile_fail
/// use arkhe_evidence_client::EvidenceChain;
/// let _ = EvidenceChain::new();
/// ```
pub struct EvidenceBus {
    records: tokio::sync::Mutex<Vec<AuditEvidence>>,
    client: Arc<dyn EvidentialClient>,
}

impl EvidenceBus {
    /// Cria um [`EvidenceBus`] conectado ao [`EvidentialClient`] remoto compartilhado.
    pub fn new(client: Arc<dyn EvidentialClient>) -> Self {
        Self::with_client(client)
    }

    /// Alias explícito para [`Self::new`].
    pub fn with_client(client: Arc<dyn EvidentialClient>) -> Self {
        Self {
            records: tokio::sync::Mutex::new(Vec::new()),
            client,
        }
    }

    /// Anexa `evidence` no serviço evidencial remoto em modo fail-closed.
    ///
    /// Nenhum carimbo de tempo do host operacional é enviado: o enclave TEE emite
    /// carimbo estritamente monotônico no momento do recebimento.
    pub async fn store(
        &self,
        evidence: AuditEvidence,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        let payload = serde_json::to_vec(&evidence)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        let receipt = self.client.append(payload).await?;
        self.records.lock().await.push(evidence);
        Ok(receipt)
    }

    pub async fn all(&self) -> Vec<AuditEvidence> {
        self.records.lock().await.clone()
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialClient> {
        &self.client
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_evidence_client::{FailClosedClient, LocalDevSimulatorClient};

    #[tokio::test]
    async fn stores_and_returns_evidence_in_order() {
        let bus = EvidenceBus::new(LocalDevSimulatorClient::new_arc());
        bus.store(AuditEvidence {
            invariant_id: "FI-W03",
            verdict: InvariantVerdict::Holds,
        })
        .await
        .unwrap();
        bus.store(AuditEvidence {
            invariant_id: "FI-W04",
            verdict: InvariantVerdict::violated("reentrant call detected"),
        })
        .await
        .unwrap();

        let all = bus.all().await;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].invariant_id, "FI-W03");
        assert_eq!(all[1].invariant_id, "FI-W04");
        assert_eq!(bus.evidential_client().len().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn fails_closed_when_evidential_client_is_unavailable() {
        let bus = EvidenceBus::new(Arc::new(FailClosedClient::new("daemon down")));
        let res = bus
            .store(AuditEvidence {
                invariant_id: "FI-W03",
                verdict: InvariantVerdict::Holds,
            })
            .await;
        assert!(res.is_err());
        assert!(bus.all().await.is_empty());
    }
}
