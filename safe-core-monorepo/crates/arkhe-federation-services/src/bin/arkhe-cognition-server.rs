//! Binário mTLS gRPC da camada de cognição (`arkhe-agi`).

#![deny(unsafe_code)]

use arkhe_federation_proto::CognitionServiceServer;
use arkhe_federation_services::config::{load_optional_verifying_key_env, ServiceRuntimeConfig};
use arkhe_federation_services::CognitionGrpcService;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50051")?;
    let trusted_intent_signer = load_optional_verifying_key_env("ARKHE_TRUSTED_GATEWAY_KEY_HEX")?;
    let svc = CognitionGrpcService::new(cfg.signing_key, trusted_intent_signer, cfg.allowed_peers);

    println!(
        "{{\"event\":\"cognition.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes())
    );

    Server::builder()
        .tls_config(cfg.mtls.server_tls_config())?
        .timeout(cfg.rpc_timeout)
        .add_service(CognitionServiceServer::new(svc))
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
