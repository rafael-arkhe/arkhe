//! Binário mTLS gRPC da camada de verificação formal (`arkhe-agi-lean-bridge`).

#![deny(unsafe_code)]

use arkhe_federation_proto::FormalVerificationServiceServer;
use arkhe_federation_services::config::{load_optional_verifying_key_env, ServiceRuntimeConfig};
use arkhe_federation_services::{FormalVerificationGrpcService, LeanVerifierBackend};
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50052")?;
    let trusted_intent_signer = load_optional_verifying_key_env("ARKHE_TRUSTED_GATEWAY_KEY_HEX")?;
    let trusted_cognition_signer =
        load_optional_verifying_key_env("ARKHE_TRUSTED_COGNITION_KEY_HEX")?;
    let require_ffi = std::env::var("ARKHE_LEAN_REQUIRE_FFI")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let backend = LeanVerifierBackend::from_env(require_ffi)?;

    let svc = FormalVerificationGrpcService::new(
        cfg.signing_key,
        trusted_intent_signer,
        trusted_cognition_signer,
        cfg.allowed_peers,
        backend,
    );

    println!(
        "{{\"event\":\"verifier.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes())
    );

    Server::builder()
        .tls_config(cfg.mtls.server_tls_config())?
        .timeout(cfg.rpc_timeout)
        .add_service(FormalVerificationServiceServer::new(svc))
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
