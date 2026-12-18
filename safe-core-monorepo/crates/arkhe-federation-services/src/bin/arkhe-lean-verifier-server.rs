//! Binário mTLS gRPC da camada de verificação formal (`arkhe-agi-lean-bridge`).

#![deny(unsafe_code)]

use arkhe_federation_proto::{FederationQuarantineServiceServer, FormalVerificationServiceServer};
use arkhe_federation_services::config::{load_verifying_key_env, ServiceRuntimeConfig};
use arkhe_federation_services::{
    ArkheRuntimeFederationAdapter, FederationQuarantineGrpcService, FormalVerificationGrpcService,
    L10QuarantineState, LeanVerifierBackend,
};
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50052")?;
    let trusted_intent_signer = load_verifying_key_env("ARKHE_TRUSTED_GATEWAY_KEY_HEX")?;
    let trusted_cognition_signer = load_verifying_key_env("ARKHE_TRUSTED_COGNITION_KEY_HEX")?;
    let require_ffi = std::env::var("ARKHE_LEAN_REQUIRE_FFI")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let backend = LeanVerifierBackend::from_env(require_ffi)?;
    let runtime_adapter = match std::env::var("ARKHE_RUNTIME_URL") {
        Ok(url) if !url.trim().is_empty() => Some(ArkheRuntimeFederationAdapter::from_env()?),
        _ => None,
    };
    let quarantine_state =
        L10QuarantineState::from_env("arkhe-lean-verifier", cfg.signing_key.clone())?;
    let quarantine_svc = quarantine_state.clone().map(|state| {
        FederationQuarantineServiceServer::new(FederationQuarantineGrpcService::new(
            state,
            cfg.allowed_peers.clone(),
        ))
    });

    let svc = FormalVerificationGrpcService::new(
        cfg.signing_key,
        trusted_intent_signer,
        trusted_cognition_signer,
        cfg.allowed_peers,
        backend,
    )
    .with_runtime_adapter(runtime_adapter)
    .with_quarantine_state(quarantine_state);

    println!(
        "{{\"event\":\"verifier.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\",\"runtime_adapter_enabled\":{},\"l10_quarantine_enabled\":{}}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes()),
        svc.runtime_adapter().is_some(),
        quarantine_svc.is_some()
    );

    Server::builder()
        .tls_config(cfg.mtls.server_tls_config())?
        .timeout(cfg.rpc_timeout)
        .add_service(FormalVerificationServiceServer::new(svc))
        .add_optional_service(quarantine_svc)
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
