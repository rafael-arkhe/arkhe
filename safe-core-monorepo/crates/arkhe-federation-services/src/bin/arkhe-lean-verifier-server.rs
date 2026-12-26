//! Binário mTLS gRPC da camada de verificação formal (`arkhe-agi-lean-bridge`).

#![deny(unsafe_code)]

use arkhe_federation_proto::{FederationQuarantineServiceServer, FormalVerificationServiceServer};
use arkhe_federation_services::config::{
    build_resilient_mtls_server, load_trusted_verifier_keys_from_env,
    load_trusted_workloads_from_env, load_verifier_quorum_k_from_env, load_verifying_key_env,
    ServiceRuntimeConfig,
};
use arkhe_federation_services::{
    ArkheRuntimeFederationAdapter, FederationQuarantineGrpcService, FormalVerificationGrpcService,
    L10QuarantineState, LeanVerifierBackend,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50052")?;
    let trusted_intent_signer = load_verifying_key_env("ARKHE_TRUSTED_GATEWAY_KEY_HEX")?;
    let trusted_cognition_signer = load_verifying_key_env("ARKHE_TRUSTED_COGNITION_KEY_HEX")?;
    let trusted_workloads = load_trusted_workloads_from_env()?;
    if trusted_workloads.is_empty() {
        return Err("FAIL_CLOSED: trusted_workloads não pode ser vazio em produção".into());
    }
    let trusted_verifiers = load_trusted_verifier_keys_from_env(&cfg.signing_key.verifying_key())?;
    let required_quorum = load_verifier_quorum_k_from_env(trusted_verifiers.len())?;
    let require_ffi = std::env::var("ARKHE_LEAN_REQUIRE_FFI")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(true);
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
        cfg.signing_key.clone(),
        trusted_intent_signer,
        trusted_cognition_signer,
        cfg.allowed_peers.clone(),
        backend,
    )
    .with_trusted_verifiers(trusted_verifiers)
    .with_required_quorum(required_quorum)
    .with_trusted_workloads(trusted_workloads)
    .with_runtime_adapter(runtime_adapter)
    .with_quarantine_state(quarantine_state);

    println!(
        "{{\"event\":\"verifier.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\",\"trusted_verifiers_count\":{},\"required_quorum\":{},\"trusted_workloads_count\":{},\"runtime_adapter_enabled\":{},\"l10_quarantine_enabled\":{}}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes()),
        svc.trusted_verifiers().len(),
        svc.required_quorum(),
        svc.trusted_workloads().map_or(0, <[_]>::len),
        svc.runtime_adapter().is_some(),
        quarantine_svc.is_some()
    );

    build_resilient_mtls_server(&cfg)?
        .add_service(FormalVerificationServiceServer::new(svc))
        .add_optional_service(quarantine_svc)
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}
