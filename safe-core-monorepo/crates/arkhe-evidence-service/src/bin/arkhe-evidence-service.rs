//! Binário isolado do serviço evidencial em enclave TEE/HSM (`arkhe-evidence-service`).
//!
//! Executa em processo separado do `arkhe-agi-daemon`, autenticando clientes via
//! mTLS + SPIFFE/SPIRE, assinando checkpoints com chave `ML-DSA-65` não exportável
//! via Intel TDX DCAP ([`TdxEnclaveSigner`]) ou KMS/HSM remoto ([`KmsEnclaveSigner`]),
//! e ancorando checkpoints em um quórum remoto de nós `arkhe-witness-node` via mTLS + SPIFFE.
//!
//! Nenhuma chave privada ou semente hardcoded existe neste binário: a inicialização
//! falha fechado caso qualquer credencial ou endpoint de testemunha esteja ausente.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity, TeeAttestationEvidence};
use arkhe_evidence_service::{
    load_secret_bytes_strict, spawn_mtls_service_with_config, GrpcTransportConfig,
    KmsEnclaveSigner, KmsSignerConfig, MtlsServerConfig, RemoteMtlsWitness,
    RemoteMtlsWitnessConfig, RemoteWitness, TeeEvidentialService, WitnessQuorumAnchor,
    DEFAULT_KMS_CONNECT_TIMEOUT, DEFAULT_KMS_RPC_TIMEOUT, DEFAULT_WITNESS_CONNECT_TIMEOUT,
    DEFAULT_WITNESS_RPC_TIMEOUT,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct ReadyMetadata {
    addr: String,
    transport: String,
    pinned_trust: PinnedEnclaveTrust,
}

#[derive(Debug, Deserialize)]
struct RemoteWitnessEntry {
    witness_id: String,
    public_key_hex: String,
    endpoint: String,
    #[serde(default = "default_server_name")]
    server_name: String,
    expected_spiffe_id: String,
}

fn default_server_name() -> String {
    "localhost".to_string()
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

fn load_evidence_grpc_transport_config() -> Result<GrpcTransportConfig, String> {
    let transport_mode = std::env::var("ARKHE_EVIDENCE_TRANSPORT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "grpc".to_string());
    if !transport_mode.eq_ignore_ascii_case("grpc") {
        return Err(format!(
            "transporte não suportado em ARKHE_EVIDENCE_TRANSPORT ('{transport_mode}'): apenas 'grpc' sobre mTLS HTTP/2 é aceito"
        ));
    }

    let defaults = GrpcTransportConfig::default();
    Ok(GrpcTransportConfig {
        http2_keep_alive_interval: optional_duration_ms(
            "ARKHE_EVIDENCE_HTTP2_KEEPALIVE_INTERVAL_MS",
            defaults.http2_keep_alive_interval,
        )?,
        http2_keep_alive_timeout: optional_duration_ms(
            "ARKHE_EVIDENCE_HTTP2_KEEPALIVE_TIMEOUT_MS",
            defaults.http2_keep_alive_timeout,
        )?,
        idle_timeout: optional_opt_duration_ms(
            "ARKHE_EVIDENCE_IDLE_TIMEOUT_MS",
            defaults.idle_timeout,
        )?,
        max_connection_age: optional_opt_duration_ms(
            "ARKHE_EVIDENCE_MAX_CONNECTION_AGE_MS",
            defaults.max_connection_age,
        )?,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let grpc_transport = load_evidence_grpc_transport_config()?;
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

    let workload_spiffe_id =
        SpiffeIdentity::parse(&required_env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID")?)
            .map_err(|e| format!("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID inválido: {e}"))?;

    // Certificados mTLS de saída para chamadas ao KMS e às testemunhas (por padrão reutiliza o SVID do serviço).
    let outbound_cert_pem = match std::env::var("ARKHE_EVIDENCE_OUTBOUND_CERT_PEM") {
        Ok(p) if !p.trim().is_empty() => std::fs::read(&p)
            .map_err(|e| format!("falha ao ler certificado mTLS de saída '{p}': {e}"))?,
        _ => server_cert_pem.clone(),
    };
    let outbound_key_pem = match std::env::var("ARKHE_EVIDENCE_OUTBOUND_KEY_PEM") {
        Ok(p) if !p.trim().is_empty() => std::fs::read(&p)
            .map_err(|e| format!("falha ao ler chave privada mTLS de saída '{p}': {e}"))?,
        _ => server_key_pem.clone(),
    };
    let outbound_ca_pem = match std::env::var("ARKHE_EVIDENCE_OUTBOUND_CA_PEM") {
        Ok(p) if !p.trim().is_empty() => {
            std::fs::read(&p).map_err(|e| format!("falha ao ler CA mTLS de saída '{p}': {e}"))?
        }
        _ => client_ca_pem.clone(),
    };

    // Configuração obrigatória do assinador KMS/HSM (`TeePlatform::HsmKms`).
    let kms_endpoint = required_env("ARKHE_EVIDENCE_KMS_ENDPOINT")?;
    let kms_key_id = required_env("ARKHE_EVIDENCE_KMS_KEY_ID")?;
    let kms_public_key_hex = required_env("ARKHE_EVIDENCE_KMS_PUBLIC_KEY_HEX")?;
    let kms_attestation_path = required_env("ARKHE_EVIDENCE_KMS_ATTESTATION_JSON")?;
    let attestation_root_public_key_hex =
        required_env("ARKHE_EVIDENCE_ATTESTATION_ROOT_PUBKEY_HEX")?;
    let kms_server_name = std::env::var("ARKHE_EVIDENCE_KMS_SERVER_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(default_server_name);
    let expected_kms_spiffe_id =
        SpiffeIdentity::parse(&required_env("ARKHE_EVIDENCE_KMS_SPIFFE_ID")?)
            .map_err(|e| format!("ARKHE_EVIDENCE_KMS_SPIFFE_ID inválido: {e}"))?;
    let kms_connect_timeout = optional_duration_ms(
        "ARKHE_EVIDENCE_KMS_CONNECT_TIMEOUT_MS",
        DEFAULT_KMS_CONNECT_TIMEOUT,
    )?;
    let kms_rpc_timeout =
        optional_duration_ms("ARKHE_EVIDENCE_KMS_RPC_TIMEOUT_MS", DEFAULT_KMS_RPC_TIMEOUT)?;

    let att_bytes = std::fs::read(&kms_attestation_path).map_err(|e| {
        format!("falha ao ler pacote de atestação KMS '{kms_attestation_path}': {e}")
    })?;
    let attestation: TeeAttestationEvidence = serde_json::from_slice(&att_bytes)
        .map_err(|e| format!("JSON de atestação KMS inválido: {e}"))?;

    let signer = Arc::new(
        KmsEnclaveSigner::with_session_config(
            KmsSignerConfig {
                endpoint: kms_endpoint,
                server_name: kms_server_name,
                workload_spiffe_id: workload_spiffe_id.clone(),
                expected_kms_spiffe_id,
                client_cert_pem: outbound_cert_pem.clone(),
                client_key_pem: outbound_key_pem.clone(),
                ca_bundle_pem: outbound_ca_pem.clone(),
                key_id: kms_key_id,
                public_key_hex: kms_public_key_hex,
                attestation,
                attestation_root_public_key_hex,
                connect_timeout: kms_connect_timeout,
                rpc_timeout: kms_rpc_timeout,
            },
            KmsSessionConfig::default(),
        )
        .map_err(|e| format!("falha ao inicializar assinador KMS/HSM: {e}"))?,
    );

    // Configuração obrigatória do quórum remoto de testemunhas mTLS.
    let witnesses_path = required_env("ARKHE_EVIDENCE_WITNESSES_JSON")?;
    let witnesses_raw = std::fs::read(&witnesses_path)
        .map_err(|e| format!("falha ao ler lista de testemunhas '{witnesses_path}': {e}"))?;
    let witness_entries: Vec<RemoteWitnessEntry> = serde_json::from_slice(&witnesses_raw)
        .map_err(|e| format!("JSON de testemunhas inválido: {e}"))?;
    if witness_entries.is_empty() {
        return Err("ARKHE_EVIDENCE_WITNESSES_JSON deve declarar ao menos uma testemunha".into());
    }

    let witness_connect_timeout = optional_duration_ms(
        "ARKHE_EVIDENCE_WITNESS_CONNECT_TIMEOUT_MS",
        DEFAULT_WITNESS_CONNECT_TIMEOUT,
    )?;
    let witness_rpc_timeout = optional_duration_ms(
        "ARKHE_EVIDENCE_WITNESS_RPC_TIMEOUT_MS",
        DEFAULT_WITNESS_RPC_TIMEOUT,
    )?;

    let quorum: usize = match std::env::var("ARKHE_EVIDENCE_QUORUM") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse()
            .map_err(|e| format!("valor inválido em ARKHE_EVIDENCE_QUORUM ('{raw}'): {e}"))?,
        _ => 2,
    };

    let mut witnesses: Vec<Arc<dyn RemoteWitness>> = Vec::with_capacity(witness_entries.len());
    let mut trusted_witnesses = Vec::with_capacity(witness_entries.len());
    for entry in witness_entries {
        let expected_witness_spiffe_id =
            SpiffeIdentity::parse(&entry.expected_spiffe_id).map_err(|e| {
                format!(
                    "SPIFFE ID inválido para testemunha '{}' ('{}'): {e}",
                    entry.witness_id, entry.expected_spiffe_id
                )
            })?;
        let witness = Arc::new(
            RemoteMtlsWitness::with_transport_config(
                RemoteMtlsWitnessConfig {
                    witness_id: entry.witness_id,
                    public_key_hex: entry.public_key_hex,
                    endpoint: entry.endpoint,
                    server_name: entry.server_name,
                    workload_spiffe_id: workload_spiffe_id.clone(),
                    expected_witness_spiffe_id,
                    client_cert_pem: outbound_cert_pem.clone(),
                    client_key_pem: outbound_key_pem.clone(),
                    ca_bundle_pem: outbound_ca_pem.clone(),
                    connect_timeout: witness_connect_timeout,
                    rpc_timeout: witness_rpc_timeout,
                },
                grpc_transport,
            )
            .map_err(|e| format!("falha ao configurar testemunha gRPC/mTLS: {e}"))?,
        );

        let witnesses_path = required_env("ARKHE_EVIDENCE_WITNESSES_JSON")?;
        let witnesses_raw = std::fs::read(&witnesses_path)
            .map_err(|e| format!("falha ao ler lista de testemunhas '{witnesses_path}': {e}"))?;
        let witness_entries: Vec<RemoteWitnessEntry> = serde_json::from_slice(&witnesses_raw)
            .map_err(|e| format!("JSON de testemunhas inválido: {e}"))?;
        if witness_entries.is_empty() {
            return Err(
                "ARKHE_EVIDENCE_WITNESSES_JSON deve declarar ao menos uma testemunha".into(),
            );
        }

        let witness_connect_timeout = optional_duration_ms(
            "ARKHE_EVIDENCE_WITNESS_CONNECT_TIMEOUT_MS",
            DEFAULT_WITNESS_CONNECT_TIMEOUT,
        )?;
        let witness_rpc_timeout = optional_duration_ms(
            "ARKHE_EVIDENCE_WITNESS_RPC_TIMEOUT_MS",
            DEFAULT_WITNESS_RPC_TIMEOUT,
        )?;

        let mut witnesses: Vec<Arc<dyn RemoteWitness>> = Vec::with_capacity(witness_entries.len());
        let mut trusted_witnesses = Vec::with_capacity(witness_entries.len());
        for entry in witness_entries {
            let expected_witness_spiffe_id = SpiffeIdentity::parse(&entry.expected_spiffe_id)
                .map_err(|e| {
                    format!(
                        "SPIFFE ID inválido para testemunha '{}' ('{}'): {e}",
                        entry.witness_id, entry.expected_spiffe_id
                    )
                })?;
            let witness = Arc::new(
                RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
                    witness_id: entry.witness_id,
                    public_key_hex: entry.public_key_hex,
                    endpoint: entry.endpoint,
                    server_name: entry.server_name,
                    workload_spiffe_id: workload_spiffe_id.clone(),
                    expected_witness_spiffe_id,
                    client_cert_pem: outbound_cert_pem.clone(),
                    client_key_pem: outbound_key_pem.clone(),
                    ca_bundle_pem: outbound_ca_pem.clone(),
                    connect_timeout: witness_connect_timeout,
                    rpc_timeout: witness_rpc_timeout,
                })
                .map_err(|e| format!("falha ao configurar testemunha mTLS: {e}"))?,
            );
            trusted_witnesses.push(witness.trusted_descriptor());
            witnesses.push(witness);
        }

        let pinned_trust = kms_signer.pinned_trust(trusted_witnesses, quorum);
        let quorum_anchor = Arc::new(
            WitnessQuorumAnchor::new(witnesses, quorum, pinned_trust.clone())
                .map_err(|e| format!("falha ao configurar quórum de testemunhas: {e}"))?,
        );
        (kms_signer, quorum_anchor, pinned_trust)
    };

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

    let handle = spawn_mtls_service_with_config(bind_addr, server_tls, grpc_transport, service)
        .await
        .map_err(|e| format!("falha ao iniciar servidor gRPC/mTLS do enclave: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_EVIDENCE_READY_FILE") {
        let meta = ReadyMetadata {
            addr: handle.addr.to_string(),
            transport: "grpc".to_string(),
            pinned_trust,
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp");
        std::fs::write(&tmp_path, payload)?;
        std::fs::rename(&tmp_path, &ready_path)?;
    }

    eprintln!(
        "arkhe-evidence-service escutando em {} (gRPC HTTP/2 + KMS/HSM + mTLS + SPIFFE)",
        handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
