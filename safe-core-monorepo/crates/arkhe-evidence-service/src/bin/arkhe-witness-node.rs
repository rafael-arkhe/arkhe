//! Binário independente do nó testemunha (`arkhe-witness-node`).
//!
//! Executa em processo/host separado do `arkhe-evidence-service`, com chave privada
//! Ed25519 provisionada em disco, persistência atômica de `(last_tree_size, last_mmr_root_hex)`,
//! verificação de atestação e assinatura do enclave, e autenticação mTLS + SPIFFE.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity};
use arkhe_evidence_service::{
    load_ed25519_signing_key_from_path, load_secret_bytes_strict, read_file_bounded,
    spawn_witness_mtls_server_with_config, sync_parent_dir, GrpcTransportConfig, MtlsServerConfig,
    WitnessNodeService,
};
use serde::Serialize;

/// Tamanho máximo (em bytes) aceito para certificados e bundles CA em PEM.
const MAX_CERT_PEM_BYTES: usize = 512 * 1024;

/// Tamanho máximo (em bytes) aceito para arquivos JSON de configuração da testemunha.
const MAX_JSON_CONFIG_BYTES: usize = 1024 * 1024;

#[derive(Serialize)]
struct WitnessReadyMetadata {
    addr: String,
    transport: String,
    witness_id: String,
    public_key_hex: String,
}

fn required_env(key: &str) -> Result<String, String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("variável de ambiente obrigatória ausente: {key}"))
}

fn optional_duration_ms(key: &str, default: Duration) -> Result<Duration, String> {
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => {
            let ms: u64 = raw
                .trim()
                .parse()
                .map_err(|e| format!("valor inválido em {key} ('{raw}'): {e}"))?;
            if ms == 0 {
                return Err(format!("{key} deve ser maior que zero"));
            }
            Ok(Duration::from_millis(ms))
        }
        _ => Ok(default),
    }
}

fn optional_opt_duration_ms(
    key: &str,
    default: Option<Duration>,
) -> Result<Option<Duration>, String> {
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => {
            let ms: u64 = raw
                .trim()
                .parse()
                .map_err(|e| format!("valor inválido em {key} ('{raw}'): {e}"))?;
            if ms == 0 {
                return Err(format!("{key} deve ser maior que zero"));
            }
            Ok(Some(Duration::from_millis(ms)))
        }
        _ => Ok(default),
    }
}

fn load_witness_grpc_transport_config() -> Result<GrpcTransportConfig, String> {
    let transport_mode = std::env::var("ARKHE_WITNESS_TRANSPORT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "grpc".to_string());
    if !transport_mode.eq_ignore_ascii_case("grpc") {
        return Err(format!(
            "transporte não suportado em ARKHE_WITNESS_TRANSPORT ('{transport_mode}'): apenas 'grpc' sobre mTLS HTTP/2 é aceito"
        ));
    }

    let defaults = GrpcTransportConfig::default();
    Ok(GrpcTransportConfig {
        http2_keep_alive_interval: optional_duration_ms(
            "ARKHE_WITNESS_HTTP2_KEEPALIVE_INTERVAL_MS",
            defaults.http2_keep_alive_interval,
        )?,
        http2_keep_alive_timeout: optional_duration_ms(
            "ARKHE_WITNESS_HTTP2_KEEPALIVE_TIMEOUT_MS",
            defaults.http2_keep_alive_timeout,
        )?,
        idle_timeout: optional_opt_duration_ms(
            "ARKHE_WITNESS_IDLE_TIMEOUT_MS",
            defaults.idle_timeout,
        )?,
        max_connection_age: optional_opt_duration_ms(
            "ARKHE_WITNESS_MAX_CONNECTION_AGE_MS",
            defaults.max_connection_age,
        )?,
    })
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

    let server_cert_path = required_env("ARKHE_WITNESS_SERVER_CERT_PEM")?;
    let server_cert_pem = read_file_bounded(
        Path::new(&server_cert_path),
        MAX_CERT_PEM_BYTES,
        "certificado mTLS da testemunha",
    )
    .map_err(|e| format!("falha ao ler certificado mTLS da testemunha: {e}"))?;
    let server_key_path = required_env("ARKHE_WITNESS_SERVER_KEY_PEM")?;
    let server_key_pem = load_secret_bytes_strict(Path::new(&server_key_path))
        .map_err(|e| format!("falha ao ler chave privada mTLS da testemunha: {e}"))?;
    let client_ca_path = required_env("ARKHE_WITNESS_CLIENT_CA_PEM")?;
    let client_ca_pem = read_file_bounded(
        Path::new(&client_ca_path),
        MAX_CERT_PEM_BYTES,
        "CA de clientes da testemunha",
    )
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

    let trust_bytes = read_file_bounded(
        &pinned_trust_path,
        MAX_JSON_CONFIG_BYTES,
        "PinnedEnclaveTrust",
    )
    .map_err(|e| {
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
        server_private_key_pem: server_key_pem.to_vec(),
        client_ca_cert_pem: client_ca_pem,
        allowed_client_spiffe_ids,
    };

    let grpc_transport = load_witness_grpc_transport_config()?;
    let handle = spawn_witness_mtls_server_with_config(
        bind_addr,
        server_tls,
        grpc_transport,
        Arc::clone(&node),
    )
    .await
    .map_err(|e| format!("falha ao iniciar servidor gRPC/mTLS da testemunha: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_WITNESS_READY_FILE") {
        let meta = WitnessReadyMetadata {
            addr: handle.addr.to_string(),
            transport: "grpc".to_string(),
            witness_id: node.witness_id().to_string(),
            public_key_hex: node.public_key_hex(),
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp");
        let mut tmp_file = std::fs::File::create(&tmp_path)?;
        tmp_file.write_all(&payload)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        std::fs::rename(&tmp_path, &ready_path)?;
        sync_parent_dir(Path::new(&ready_path))?;
    }

    eprintln!(
        "arkhe-witness-node '{}' escutando em {} (gRPC HTTP/2 + mTLS + SPIFFE)",
        node.witness_id(),
        handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
