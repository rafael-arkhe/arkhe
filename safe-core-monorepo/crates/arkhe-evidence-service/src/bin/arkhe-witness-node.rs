//! Binário independente do nó testemunha (`arkhe-witness-node`).
//!
//! Executa em processo/host separado do `arkhe-evidence-service`, com chave privada
//! Ed25519 provisionada em disco, persistência atômica de `(last_tree_size, last_mmr_root_hex)`,
//! verificação de atestação e assinatura do enclave, e autenticação mTLS + SPIFFE.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity};
use arkhe_evidence_service::{
    load_ed25519_signing_key_from_path, spawn_witness_mtls_server_with_config, MtlsKeepAliveConfig,
    MtlsServerConfig, WitnessNodeService,
};
use serde::Serialize;

#[derive(Serialize)]
struct WitnessReadyMetadata {
    addr: String,
    witness_id: String,
    public_key_hex: String,
}

fn required_env(key: &str) -> Result<String, String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("variável de ambiente obrigatória ausente: {key}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let witness_id = required_env("ARKHE_WITNESS_ID")?;
    let bind_raw =
        std::env::var("ARKHE_WITNESS_BIND").unwrap_or_else(|_| "127.0.0.1:0".to_string());
    let bind_addr: SocketAddr = bind_raw
        .parse()
        .map_err(|e| format!("endereço inválido em ARKHE_WITNESS_BIND ('{bind_raw}'): {e}"))?;

    let state_path = PathBuf::from(required_env("ARKHE_WITNESS_STATE_PATH")?);
    let signing_key_path = PathBuf::from(required_env("ARKHE_WITNESS_SIGNING_KEY_PATH")?);
    let pinned_trust_path = PathBuf::from(required_env("ARKHE_WITNESS_PINNED_TRUST_JSON")?);

    let server_cert_pem = std::fs::read(required_env("ARKHE_WITNESS_SERVER_CERT_PEM")?)
        .map_err(|e| format!("falha ao ler certificado mTLS da testemunha: {e}"))?;
    let server_key_pem = std::fs::read(required_env("ARKHE_WITNESS_SERVER_KEY_PEM")?)
        .map_err(|e| format!("falha ao ler chave privada mTLS da testemunha: {e}"))?;
    let client_ca_pem = std::fs::read(required_env("ARKHE_WITNESS_CLIENT_CA_PEM")?)
        .map_err(|e| format!("falha ao ler CA de clientes da testemunha: {e}"))?;

    let allowed_raw = required_env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS")?;
    let mut allowed_client_spiffe_ids = Vec::new();
    for entry in allowed_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        allowed_client_spiffe_ids.push(
            SpiffeIdentity::parse(entry)
                .map_err(|e| format!("SPIFFE ID inválido '{entry}': {e}"))?,
        );
    }
    if allowed_client_spiffe_ids.is_empty() {
        return Err("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS deve conter ao menos um SPIFFE ID".into());
    }

    let signing_key = load_ed25519_signing_key_from_path(&signing_key_path)
        .map_err(|e| format!("falha ao carregar chave Ed25519 da testemunha: {e}"))?;

    let trust_bytes = std::fs::read(&pinned_trust_path).map_err(|e| {
        format!(
            "falha ao ler PinnedEnclaveTrust '{}': {e}",
            pinned_trust_path.display()
        )
    })?;
    let enclave_trust: PinnedEnclaveTrust = serde_json::from_slice(&trust_bytes)
        .map_err(|e| format!("JSON de PinnedEnclaveTrust inválido: {e}"))?;

    let node = Arc::new(
        WitnessNodeService::open(witness_id, signing_key, enclave_trust, state_path)
            .map_err(|e| format!("falha ao inicializar nó testemunha: {e}"))?,
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: server_cert_pem,
        server_private_key_pem: server_key_pem,
        client_ca_cert_pem: client_ca_pem,
        allowed_client_spiffe_ids,
    };

    let handle = spawn_witness_mtls_server_with_config(
        bind_addr,
        server_tls,
        Arc::clone(&node),
        MtlsKeepAliveConfig::default(),
    )
    .await
    .map_err(|e| format!("falha ao iniciar servidor mTLS da testemunha: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_WITNESS_READY_FILE") {
        let meta = WitnessReadyMetadata {
            addr: handle.addr.to_string(),
            witness_id: node.witness_id().to_string(),
            public_key_hex: node.public_key_hex(),
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp");
        std::fs::write(&tmp_path, payload)?;
        std::fs::rename(&tmp_path, &ready_path)?;
    }

    eprintln!(
        "arkhe-witness-node '{}' escutando em {} (mTLS + SPIFFE)",
        node.witness_id(),
        handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
