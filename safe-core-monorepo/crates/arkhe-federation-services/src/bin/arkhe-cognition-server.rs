//! Binário mTLS gRPC da camada de cognição (`arkhe-agi`).

#![deny(unsafe_code)]

use arkhe_federation_proto::{CognitionServiceServer, FederationQuarantineServiceServer};
use arkhe_federation_services::config::{load_verifying_key_env, ServiceRuntimeConfig};
use arkhe_federation_services::{
    ArkheRuntimeFederationAdapter, CognitionGrpcService, FederationQuarantineGrpcService,
    L10QuarantineState,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use tonic::transport::Server;

fn build_cognition_service_from_env(
    signing_key: SigningKey,
    trusted_intent_signer: VerifyingKey,
    allowed_peers: Vec<String>,
) -> Result<CognitionGrpcService, Box<dyn std::error::Error>> {
    let runtime_adapter = match std::env::var("ARKHE_RUNTIME_URL") {
        Ok(url) if !url.trim().is_empty() => Some(ArkheRuntimeFederationAdapter::from_env()?),
        _ => None,
    };
    let quarantine_state = L10QuarantineState::from_env("arkhe-cognition", signing_key.clone())?;
    Ok(
        CognitionGrpcService::new(signing_key, trusted_intent_signer, allowed_peers)
            .with_runtime_adapter(runtime_adapter)
            .with_quarantine_state(quarantine_state),
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceRuntimeConfig::from_env("0.0.0.0:50051")?;
    let trusted_intent_signer = load_verifying_key_env("ARKHE_TRUSTED_GATEWAY_KEY_HEX")?;
    let allowed_peers = cfg.allowed_peers.clone();
    let svc = build_cognition_service_from_env(
        cfg.signing_key,
        trusted_intent_signer,
        cfg.allowed_peers,
    )?;
    let quarantine_svc = svc.quarantine_state().cloned().map(|state| {
        FederationQuarantineServiceServer::new(FederationQuarantineGrpcService::new(
            state,
            allowed_peers,
        ))
    });

    println!(
        "{{\"event\":\"cognition.server_start\",\"listen\":\"{}\",\"pubkey_hex\":\"{}\",\"runtime_adapter_enabled\":{},\"l10_quarantine_enabled\":{}}}",
        cfg.listen_addr,
        hex::encode(svc.verifying_key().to_bytes()),
        svc.runtime_adapter().is_some(),
        quarantine_svc.is_some()
    );

    Server::builder()
        .tls_config(cfg.mtls.server_tls_config())?
        .timeout(cfg.rpc_timeout)
        .add_service(CognitionServiceServer::new(svc))
        .add_optional_service(quarantine_svc)
        .serve(cfg.listen_addr)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn cognition_server_wires_runtime_adapter_from_env() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        let prev_url = std::env::var("ARKHE_RUNTIME_URL").ok();
        let prev_key = std::env::var("ARKHE_RUNTIME_DELEGATION_KEY").ok();
        let prev_actor = std::env::var("ARKHE_RUNTIME_ACTOR").ok();

        let signing_key = SigningKey::from_bytes(&[0x11; 32]);
        let trusted = signing_key.verifying_key();

        // 1. Sem ARKHE_RUNTIME_URL -> adaptador desabilitado (None)
        std::env::remove_var("ARKHE_RUNTIME_URL");
        std::env::remove_var("ARKHE_RUNTIME_DELEGATION_KEY");
        let svc_off = build_cognition_service_from_env(
            SigningKey::from_bytes(&[0x11; 32]),
            trusted,
            vec!["gateway.arkhe.local".to_string()],
        )
        .expect("sem ARKHE_RUNTIME_URL deve iniciar sem adaptador");
        assert!(svc_off.runtime_adapter().is_none());

        // 2. Com ARKHE_RUNTIME_URL definido mas sem ARKHE_RUNTIME_DELEGATION_KEY -> FAIL_CLOSED
        std::env::set_var("ARKHE_RUNTIME_URL", "http://127.0.0.1:8080");
        let err = match build_cognition_service_from_env(
            SigningKey::from_bytes(&[0x11; 32]),
            trusted,
            vec!["gateway.arkhe.local".to_string()],
        ) {
            Ok(_) => panic!("ARKHE_RUNTIME_URL sem chave delegada deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {err}"
        );

        // 3. Com ARKHE_RUNTIME_URL e ARKHE_RUNTIME_DELEGATION_KEY -> adaptador conectado
        std::env::set_var(
            "ARKHE_RUNTIME_DELEGATION_KEY",
            "cognition-server-delegated-secret-32b",
        );
        std::env::set_var("ARKHE_RUNTIME_ACTOR", "arkhe-cognition-server");
        let svc_on = build_cognition_service_from_env(
            SigningKey::from_bytes(&[0x11; 32]),
            trusted,
            vec!["gateway.arkhe.local".to_string()],
        )
        .expect("com ARKHE_RUNTIME_URL e chave delegada deve conectar adaptador");
        assert!(svc_on.runtime_adapter().is_some());

        // Restaurar ambiente
        match prev_url {
            Some(v) => std::env::set_var("ARKHE_RUNTIME_URL", v),
            None => std::env::remove_var("ARKHE_RUNTIME_URL"),
        }
        match prev_key {
            Some(v) => std::env::set_var("ARKHE_RUNTIME_DELEGATION_KEY", v),
            None => std::env::remove_var("ARKHE_RUNTIME_DELEGATION_KEY"),
        }
        match prev_actor {
            Some(v) => std::env::set_var("ARKHE_RUNTIME_ACTOR", v),
            None => std::env::remove_var("ARKHE_RUNTIME_ACTOR"),
        }
    }
}
