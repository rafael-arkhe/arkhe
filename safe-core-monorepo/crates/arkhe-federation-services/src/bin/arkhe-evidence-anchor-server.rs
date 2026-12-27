//! Binário mTLS gRPC da camada de ancoragem evidencial (`arkhe-evidence-client`).

#![deny(unsafe_code)]

use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_federation_proto::{EvidenceAnchorServiceServer, FederationQuarantineServiceServer};
use arkhe_federation_services::config::{
    build_resilient_mtls_server, load_trusted_workloads_from_env, load_verifying_key_env,
    ServiceRuntimeConfig,
};
use arkhe_federation_services::{
    ArkheRuntimeFederationAdapter, EvidenceAnchorGrpcService, FederationQuarantineGrpcService,
    L10QuarantineState,
};
use ed25519_dalek::VerifyingKey;
use std::sync::Arc;

fn load_trusted_hub_signers() -> Result<Vec<VerifyingKey>, String> {
    if let Ok(raw) = std::env::var("ARKHE_TRUSTED_HUB_KEYS_HEX") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let mut keys = Vec::new();
            for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let bytes = hex::decode(entry).map_err(|e| {
                    format!("FAIL_CLOSED: invalid hex in ARKHE_TRUSTED_HUB_KEYS_HEX: {e}")
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    "FAIL_CLOSED: ARKHE_TRUSTED_HUB_KEYS_HEX entries must be 32-byte Ed25519 keys"
                        .to_string()
                })?;
                let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                    format!("FAIL_CLOSED: invalid Ed25519 key in ARKHE_TRUSTED_HUB_KEYS_HEX: {e}")
                })?;
                keys.push(vk);
            }
            if !keys.is_empty() {
                return Ok(keys);
            }
        }
    }
    let single = load_verifying_key_env("ARKHE_TRUSTED_RUNTIME_KEY_HEX")?;
    Ok(vec![single])
}

fn load_min_quorum() -> Result<usize, String> {
    match std::env::var("ARKHE_ANCHOR_MIN_QUORUM") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("FAIL_CLOSED: invalid ARKHE_ANCHOR_MIN_QUORUM: {e}")),
        _ => Ok(1),
    }
}

fn build_evidential_client() -> Arc<dyn EvidentialClient> {
    #[cfg(feature = "local-dev-simulator")]
    {
        if std::env::var("ARKHE_EVIDENCE_USE_SIMULATOR")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
        {
            return Arc::new(arkhe_evidence_client::LocalDevSimulatorClient::new());
        }
    }
    Arc::new(FailClosedClient::new(
        "remote TEE arkhe-evidence-service endpoint not configured",
    ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50053")?;
    let trusted_hub_signers = load_trusted_hub_signers()?;
    let trusted_workloads = load_trusted_workloads_from_env()?;
    let min_quorum = load_min_quorum()?;
    let client = build_evidential_client();
    let runtime_adapter = match std::env::var("ARKHE_RUNTIME_URL") {
        Ok(url) if !url.trim().is_empty() => Some(ArkheRuntimeFederationAdapter::from_env()?),
        _ => None,
    };
    let quarantine_state =
        L10QuarantineState::from_env("arkhe-evidence-anchor", cfg.signing_key.clone())?;
    let quarantine_svc = quarantine_state.clone().map(|state| {
        FederationQuarantineServiceServer::new(FederationQuarantineGrpcService::new(
            state,
            cfg.allowed_peers.clone(),
        ))
    });

    let svc = EvidenceAnchorGrpcService::try_new(
        cfg.signing_key.clone(),
        trusted_hub_signers,
        min_quorum,
        cfg.allowed_peers.clone(),
        client,
    )?
    .try_with_trusted_workloads(trusted_workloads)?
    .with_runtime_adapter(runtime_adapter)
    .with_quarantine_state(quarantine_state);

    println!(
        "{{\"event\":\"evidence_anchor.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\",\"min_quorum\":{},\"trusted_workloads_count\":{},\"runtime_adapter_enabled\":{},\"l10_quarantine_enabled\":{}}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes()),
        svc.min_quorum(),
        svc.trusted_workloads().map_or(0, <[_]>::len),
        svc.runtime_adapter().is_some(),
        quarantine_svc.is_some()
    );

    build_resilient_mtls_server(&cfg)?
        .add_service(EvidenceAnchorServiceServer::new(svc))
        .add_optional_service(quarantine_svc)
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
