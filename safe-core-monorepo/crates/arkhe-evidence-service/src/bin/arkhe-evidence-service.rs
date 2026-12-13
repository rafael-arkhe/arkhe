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
use std::time::Duration;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity, TeePlatform};
use arkhe_evidence_service::{
    load_auth_token_file, load_ed25519_signing_key_file, load_ml_dsa_65_signing_key_file,
    load_secret_bytes_strict, spawn_mtls_service, MtlsServerConfig, RemoteSocketWitness,
    RemoteWitness, SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
    DEFAULT_WITNESS_IO_TIMEOUT,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct ReadyMetadata {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

#[derive(Deserialize)]
struct WitnessEndpointSpec {
    socket_path: PathBuf,
    auth_token_file: PathBuf,
    #[serde(default)]
    witness_id: Option<String>,
    #[serde(default)]
    public_key_hex: Option<String>,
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
    let server_key_path = PathBuf::from(required_env("ARKHE_EVIDENCE_SERVER_KEY_PEM")?);
    let server_key_pem = load_secret_bytes_strict(&server_key_path)
        .map_err(|e| format!("falha ao ler chave privada do servidor: {e}"))?
        .to_vec();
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
    let witness_timeout = std::env::var("ARKHE_EVIDENCE_WITNESS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_WITNESS_IO_TIMEOUT);

    // Carrega chaves provisionadas a partir de arquivos de segredo com permissões estritas 0o600.
    let att_root_key_path =
        PathBuf::from(required_env("ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE")?);
    let att_root_key = load_ed25519_signing_key_file(&att_root_key_path)
        .map_err(|e| format!("falha ao carregar chave raiz de atestação: {e}"))?;

    let signing_key_path = PathBuf::from(required_env("ARKHE_EVIDENCE_SIGNING_KEY_FILE")?);
    let signing_key = load_ml_dsa_65_signing_key_file(&signing_key_path)
        .map_err(|e| format!("falha ao carregar chave privada ML-DSA-65 do enclave: {e}"))?;

    let signer = Arc::new(
        SealedEnclaveSigner::from_provisioned_keys(
            TeePlatform::IntelTdx,
            &measurement,
            signing_key,
            &att_root_key,
        )
        .map_err(|e| format!("falha ao inicializar assinador do enclave: {e}"))?,
    );

    // Conecta às testemunhas remotas executadas em processos OS isolados via Unix sockets autenticados.
    let witnesses_cfg_path = PathBuf::from(required_env("ARKHE_EVIDENCE_WITNESSES_CONFIG")?);
    let witnesses_cfg_bytes = std::fs::read(&witnesses_cfg_path).map_err(|e| {
        format!(
            "falha ao ler configuração de testemunhas '{}': {e}",
            witnesses_cfg_path.display()
        )
    })?;
    let witness_specs: Vec<WitnessEndpointSpec> = serde_json::from_slice(&witnesses_cfg_bytes)
        .map_err(|e| format!("JSON inválido em ARKHE_EVIDENCE_WITNESSES_CONFIG: {e}"))?;
    if witness_specs.is_empty() {
        return Err("ARKHE_EVIDENCE_WITNESSES_CONFIG deve declarar ao menos uma testemunha".into());
    }

    let mut trusted_witnesses = Vec::with_capacity(witness_specs.len());
    let mut witnesses: Vec<Arc<dyn RemoteWitness>> = Vec::with_capacity(witness_specs.len());
    for spec in witness_specs {
        let token = load_auth_token_file(&spec.auth_token_file).map_err(|e| {
            format!(
                "falha ao carregar token da testemunha '{}': {e}",
                spec.socket_path.display()
            )
        })?;
        let witness = RemoteSocketWitness::connect_and_describe(
            &spec.socket_path,
            token,
            witness_timeout,
            spec.witness_id.as_deref(),
            spec.public_key_hex.as_deref(),
        )
        .await
        .map_err(|e| {
            format!(
                "falha ao conectar à testemunha isolada '{}': {e}",
                spec.socket_path.display()
            )
        })?;
        trusted_witnesses.push(witness.trusted_descriptor());
        witnesses.push(Arc::new(witness));
    }

    let pinned_trust = signer.pinned_trust(trusted_witnesses, quorum);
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
