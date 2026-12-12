//! Binário mTLS gRPC da camada de ancoragem evidencial (`arkhe-evidence-client`).

#![deny(unsafe_code)]

use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_federation_proto::EvidenceAnchorServiceServer;
use arkhe_federation_services::config::{load_optional_verifying_key_env, ServiceRuntimeConfig};
use arkhe_federation_services::EvidenceAnchorGrpcService;
use std::sync::Arc;
use tonic::transport::Server;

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
    let trusted_runtime_signer = load_optional_verifying_key_env("ARKHE_TRUSTED_RUNTIME_KEY_HEX")?;
    let client = build_evidential_client();

    let svc = EvidenceAnchorGrpcService::new(
        cfg.signing_key,
        trusted_runtime_signer,
        cfg.allowed_peers,
        client,
    );

    println!(
        "{{\"event\":\"evidence_anchor.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes())
    );

    Server::builder()
        .tls_config(cfg.mtls.server_tls_config())?
        .timeout(cfg.rpc_timeout)
        .add_service(EvidenceAnchorServiceServer::new(svc))
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
