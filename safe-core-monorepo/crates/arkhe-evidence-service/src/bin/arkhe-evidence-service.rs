//! Binário isolado do serviço evidencial em enclave TEE (`arkhe-evidence-service`).
//!
//! Executa em processo separado do `arkhe-agi-daemon`, autenticando clientes via
//! mTLS + SPIFFE/SPIRE e assinando recibos evidenciais com chave `ML-DSA-65`
//! selada no enclave e quórum de testemunhas.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity, TeePlatform};
use arkhe_evidence_service::{
    spawn_mtls_service, InMemoryWitness, MtlsServerConfig, RemoteWitness, SealedEnclaveSigner,
    TeeEvidentialService, WitnessQuorumAnchor,
};
use ed25519_dalek::SigningKey;
use serde::Serialize;

#[derive(Serialize)]
struct ReadyMetadata {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

fn required_env(key: &str) -> Result<String, String> {
    std::env::var(key).map_err(|_| format!("variável de ambiente obrigatória ausente: {key}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_raw =
        std::env::var("ARKHE_EVIDENCE_BIND").unwrap_or_else(|_| "127.0.0.1:0".to_string());
    let bind_addr: SocketAddr = bind_raw
        .parse()
        .map_err(|e| format!("endereço inválido em ARKHE_EVIDENCE_BIND ('{bind_raw}'): {e}"))?;

    let wal_path = PathBuf::from(required_env("ARKHE_EVIDENCE_WAL_PATH")?);
    let server_cert_pem = std::fs::read(required_env("ARKHE_EVIDENCE_SERVER_CERT_PEM")?)
        .map_err(|e| format!("falha ao ler certificado do servidor: {e}"))?;
    let server_key_pem = std::fs::read(required_env("ARKHE_EVIDENCE_SERVER_KEY_PEM")?)
        .map_err(|e| format!("falha ao ler chave privada do servidor: {e}"))?;
    let client_ca_pem = std::fs::read(required_env("ARKHE_EVIDENCE_CLIENT_CA_PEM")?)
        .map_err(|e| format!("falha ao ler CA de clientes: {e}"))?;

    let allowed_raw = required_env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS")?;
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
        return Err("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS deve conter ao menos um SPIFFE ID".into());
    }

    let measurement = std::env::var("ARKHE_EVIDENCE_MEASUREMENT")
        .unwrap_or_else(|_| "tdx-mrtd-arkhe-enclave-v1".to_string());
    let quorum: usize = std::env::var("ARKHE_EVIDENCE_QUORUM")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);

    let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, &measurement, &att_root_key)
            .map_err(|e| format!("falha ao inicializar assinador do enclave: {e}"))?,
    );

    let w1 = Arc::new(InMemoryWitness::from_seed("witness-alpha", [1u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("witness-beta", [2u8; 32]));
    let w3 = Arc::new(InMemoryWitness::from_seed("witness-gamma", [3u8; 32]));

    let trusted_witnesses = vec![
        w1.trusted_descriptor(),
        w2.trusted_descriptor(),
        w3.trusted_descriptor(),
    ];
    let pinned_trust = signer.pinned_trust(trusted_witnesses, quorum);
    let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1, w2, w3];
    let quorum_anchor = Arc::new(
        WitnessQuorumAnchor::new(witnesses, quorum, pinned_trust.clone())
            .map_err(|e| format!("falha ao configurar quórum de testemunhas: {e}"))?,
    );

    let service = Arc::new(
        TeeEvidentialService::open(&wal_path, signer, quorum_anchor)
            .await
            .map_err(|e| {
                format!(
                    "falha ao abrir WAL evidencial '{}': {e}",
                    wal_path.display()
                )
            })?,
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: server_cert_pem,
        server_private_key_pem: server_key_pem,
        client_ca_cert_pem: client_ca_pem,
        allowed_client_spiffe_ids,
    };

    let handle = spawn_mtls_service(bind_addr, server_tls, service)
        .await
        .map_err(|e| format!("falha ao iniciar servidor mTLS do enclave: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_EVIDENCE_READY_FILE") {
        let meta = ReadyMetadata {
            addr: handle.addr.to_string(),
            pinned_trust,
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp");
        std::fs::write(&tmp_path, payload)?;
        std::fs::rename(&tmp_path, &ready_path)?;
    }

    eprintln!(
        "arkhe-evidence-service escutando em {} (mTLS + SPIFFE)",
        handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
