//! Binário independente do nó testemunha (`arkhe-witness-node`).
//!
//! Executa fora do host do enclave, persiste estado monotônico `(tree_size, mmr_root)`
//! em disco, verifica quotes Intel TDX DCAP via `arkhe-tee` (`CollateralPolicy::FailClosedOnStale`)
//! e emite coassinaturas Ed25519 sobre mTLS + SPIFFE.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity, TrustedWitness};
use arkhe_evidence_service::{spawn_witness_mtls_server, MtlsServerConfig, WitnessNodeService};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::Serialize;

#[derive(Serialize)]
struct WitnessReadyMetadata {
    addr: String,
    trusted_witness: TrustedWitness,
}

fn required_env(key: &str) -> Result<String, String> {
    std::env::var(key).map_err(|_| format!("variável de ambiente obrigatória ausente: {key}"))
}

fn load_or_create_signing_key(key_path: &Path) -> Result<SigningKey, String> {
    if key_path.exists() {
        let hex_str = std::fs::read_to_string(key_path)
            .map_err(|e| format!("falha ao ler chave Ed25519 '{}': {e}", key_path.display()))?;
        let raw = hex::decode(hex_str.trim())
            .map_err(|e| format!("chave Ed25519 hexadecimal inválida: {e}"))?;
        let seed: [u8; 32] = raw.try_into().map_err(|_| {
            "chave Ed25519 da testemunha deve conter exatamente 32 bytes".to_string()
        })?;
        return Ok(SigningKey::from_bytes(&seed));
    }

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("falha ao criar diretório da chave: {e}"))?;
        }
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(key_path).map_err(|e| {
        format!(
            "falha ao criar arquivo de chave '{}': {e}",
            key_path.display()
        )
    })?;
    file.write_all(hex::encode(seed).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("falha ao persistir chave Ed25519: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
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
    let key_path = PathBuf::from(required_env("ARKHE_WITNESS_SIGNING_KEY_PATH")?);
    let signing_key = load_or_create_signing_key(&key_path)?;

    let trust_path = required_env("ARKHE_WITNESS_PINNED_TRUST_JSON")?;
    let trust_bytes = std::fs::read(&trust_path)
        .map_err(|e| format!("falha ao ler PinnedEnclaveTrust '{trust_path}': {e}"))?;
    let pinned_trust: PinnedEnclaveTrust = serde_json::from_slice(&trust_bytes)
        .map_err(|e| format!("JSON inválido em ARKHE_WITNESS_PINNED_TRUST_JSON: {e}"))?;

    let server_cert_pem = std::fs::read(required_env("ARKHE_WITNESS_SERVER_CERT_PEM")?)
        .map_err(|e| format!("falha ao ler certificado da testemunha: {e}"))?;
    let server_key_pem = std::fs::read(required_env("ARKHE_WITNESS_SERVER_KEY_PEM")?)
        .map_err(|e| format!("falha ao ler chave privada TLS da testemunha: {e}"))?;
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

    let witness = Arc::new(
        WitnessNodeService::open(&witness_id, signing_key, pinned_trust, &state_path)
            .map_err(|e| format!("falha ao inicializar estado da testemunha: {e}"))?,
    );
    let descriptor = witness.trusted_descriptor();

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: server_cert_pem,
        server_private_key_pem: server_key_pem,
        client_ca_cert_pem: client_ca_pem,
        allowed_client_spiffe_ids,
    };

    let handle = spawn_witness_mtls_server(bind_addr, server_tls, witness)
        .await
        .map_err(|e| format!("falha ao iniciar servidor mTLS da testemunha: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_WITNESS_READY_FILE") {
        let meta = WitnessReadyMetadata {
            addr: handle.addr.to_string(),
            trusted_witness: descriptor,
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp");
        std::fs::write(&tmp_path, payload)?;
        std::fs::rename(&tmp_path, &ready_path)?;
    }

    eprintln!(
        "arkhe-witness-node '{}' escutando em {} (mTLS + SPIFFE)",
        witness_id, handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
