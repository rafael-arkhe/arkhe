//! Async evidence bus bound to an isolated append-only [`EvidentialClient`]
//! (`I-WG-01`) in fail-closed mode. Every verdict the pipeline produces is
//! persisted through the isolated evidential daemon before being cached for
//! local inspection.

use std::sync::Arc;

use arkhe_evidence::{
    EvidenceClientError, EvidentialClient, EvidentialReceipt, UnixEvidentialClient,
};
use serde::Serialize;

use crate::{InvariantId, InvariantVerdict};

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvidence {
    pub invariant_id: InvariantId,
    pub verdict: InvariantVerdict,
}

pub struct EvidenceBus {
    records: tokio::sync::Mutex<Vec<AuditEvidence>>,
    client: Arc<dyn EvidentialClient>,
}

impl Default for EvidenceBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceBus {
    /// Connects to the external `arkhe-evidential-daemon` configured via
    /// `ARKHE_EVIDENTIAL_SOCKET` in fail-closed mode.
    pub fn new() -> Self {
        Self::with_client(UnixEvidentialClient::from_env())
    }

    pub fn with_client(client: Arc<dyn EvidentialClient>) -> Self {
        Self {
            records: tokio::sync::Mutex::new(Vec::new()),
            client,
        }
    }

    /// Appends `evidence` to the isolated evidential daemon in fail-closed mode.
    /// If the daemon is unreachable or rejects the write, returns `Err` without
    /// caching the unlogged verdict.
    pub async fn store(
        &self,
        evidence: AuditEvidence,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        let payload = serde_json::to_vec(&evidence)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        let ts = chrono::Utc::now().timestamp() as u64;
        let receipt = self.client.append(payload, ts).await?;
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

    #[tokio::test]
    async fn stores_and_returns_evidence_in_order() {
        let client = arkhe_evidence::spawn_ephemeral_isolated_client().expect("ephemeral client");
        let bus = EvidenceBus::with_client(client);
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
        let bus = EvidenceBus::with_client(Arc::new(arkhe_evidence::FailClosedClient::new(
            "daemon down",
        )));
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
