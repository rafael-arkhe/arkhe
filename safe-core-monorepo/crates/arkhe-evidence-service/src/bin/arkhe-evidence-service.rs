//! Binário isolado do serviço evidencial em enclave TEE/HSM (`arkhe-evidence-service`).
//!
//! Executa em processo separado do `arkhe-agi-daemon`, autenticando clientes via
//! mTLS + SPIFFE/SPIRE, delegando assinaturas `ML-DSA-65` a um KMS/HSM remoto
//! não exportável ([`KmsEnclaveSigner`]) e ancorando checkpoints em um quórum de
//! nós testemunha remotos (`arkhe-witness-node`) sobre mTLS + SPIFFE.
//!
//! Nenhuma chave privada ou semente hardcoded existe neste binário: a inicialização
//! falha fechado caso qualquer credencial KMS, pacote de atestação ou endpoint de
//! testemunha esteja ausente.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{
    PinnedEnclaveTrust, SpiffeIdentity, TeeAttestationEvidence, TeePlatform, TrustedWitness,
};
use arkhe_evidence_service::{
    load_auth_token_file, load_ed25519_signing_key_file, load_ml_dsa_65_signing_key_file,
    load_secret_bytes_strict, spawn_mtls_service, EnclaveSigner, KmsEnclaveSigner, KmsSignerConfig,
    MtlsServerConfig, RemoteMtlsWitness, RemoteMtlsWitnessConfig, RemoteSocketWitness,
    RemoteWitness, SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
    DEFAULT_KMS_CONNECT_TIMEOUT, DEFAULT_KMS_RPC_TIMEOUT, DEFAULT_WITNESS_CONNECT_TIMEOUT,
    DEFAULT_WITNESS_IO_TIMEOUT, DEFAULT_WITNESS_RPC_TIMEOUT,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct ReadyMetadata {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

struct RuntimeConfig {
    server_key_pem: Vec<u8>,
    signer: Arc<dyn EnclaveSigner>,
    witnesses: Vec<Arc<dyn RemoteWitness>>,
    pinned_trust: PinnedEnclaveTrust,
    mode_label: &'static str,
}

#[derive(Deserialize)]
struct WitnessSocketSpec {
    socket_path: PathBuf,
    auth_token_file: PathBuf,
    #[serde(default)]
    witness_id: Option<String>,
    #[serde(default)]
    public_key_hex: Option<String>,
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

async fn connect_socket_witnesses(
    witnesses_cfg_path: &PathBuf,
    witness_timeout: Duration,
) -> Result<(Vec<Arc<dyn RemoteWitness>>, Vec<TrustedWitness>), Box<dyn std::error::Error>> {
    let witnesses_cfg_bytes = std::fs::read(witnesses_cfg_path).map_err(|e| {
        format!(
            "falha ao ler configuração de testemunhas '{}': {e}",
            witnesses_cfg_path.display()
        )
    })?;
    let witness_specs: Vec<WitnessSocketSpec> = serde_json::from_slice(&witnesses_cfg_bytes)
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

    Ok((witnesses, trusted_witnesses))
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

    let quorum: usize = match std::env::var("ARKHE_EVIDENCE_QUORUM") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse()
            .map_err(|e| format!("valor inválido em ARKHE_EVIDENCE_QUORUM ('{raw}'): {e}"))?,
        _ => 2,
    };

    let use_provisioned_key_files = std::env::var_os("ARKHE_EVIDENCE_SIGNING_KEY_FILE").is_some()
        || std::env::var_os("ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE").is_some();

    let runtime = if use_provisioned_key_files {
        let server_key_pem = load_secret_bytes_strict(&server_key_path)
            .map_err(|e| format!("falha ao ler chave privada do servidor: {e}"))?
            .to_vec();

        let measurement = std::env::var("ARKHE_EVIDENCE_MEASUREMENT")
            .unwrap_or_else(|_| "intel-tdx-arkhe-evidence-v1".to_string());
        let witness_timeout = optional_duration_ms(
            "ARKHE_EVIDENCE_WITNESS_TIMEOUT_MS",
            DEFAULT_WITNESS_IO_TIMEOUT,
        )?;

        // Carrega chaves provisionadas a partir de arquivos de segredo com permissões estritas 0o600.
        let att_root_key_path =
            PathBuf::from(required_env("ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE")?);
        let att_root_key = load_ed25519_signing_key_file(&att_root_key_path)
            .map_err(|e| format!("falha ao carregar chave raiz de atestação: {e}"))?;

        let signing_key_path = PathBuf::from(required_env("ARKHE_EVIDENCE_SIGNING_KEY_FILE")?);
        let signing_key = load_ml_dsa_65_signing_key_file(&signing_key_path)
            .map_err(|e| format!("falha ao carregar chave privada ML-DSA-65 do enclave: {e}"))?;

        let sealed_signer = Arc::new(
            SealedEnclaveSigner::from_provisioned_keys(
                TeePlatform::IntelTdx,
                &measurement,
                signing_key,
                &att_root_key,
            )
            .map_err(|e| format!("falha ao inicializar assinador do enclave: {e}"))?,
        );

        let witnesses_cfg_path = PathBuf::from(required_env("ARKHE_EVIDENCE_WITNESSES_CONFIG")?);
        let (witnesses, trusted_witnesses) =
            connect_socket_witnesses(&witnesses_cfg_path, witness_timeout).await?;
        let pinned_trust = sealed_signer.pinned_trust(trusted_witnesses, quorum);
        RuntimeConfig {
            server_key_pem,
            signer: sealed_signer,
            witnesses,
            pinned_trust,
            mode_label: "chaves 0600 + testemunhas Unix isoladas",
        }
    } else {
        let server_key_pem = std::fs::read(&server_key_path)
            .map_err(|e| format!("falha ao ler chave privada do servidor: {e}"))?;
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
            Ok(p) if !p.trim().is_empty() => std::fs::read(&p)
                .map_err(|e| format!("falha ao ler CA mTLS de saída '{p}': {e}"))?,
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

        let kms_signer = Arc::new(
            KmsEnclaveSigner::new(KmsSignerConfig {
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
            })
            .map_err(|e| format!("falha ao inicializar assinador KMS/HSM: {e}"))?,
        );

        let (witnesses, trusted_witnesses) = if let Ok(cfg_path) =
            std::env::var("ARKHE_EVIDENCE_WITNESSES_CONFIG")
        {
            if !cfg_path.trim().is_empty() {
                let witness_timeout = optional_duration_ms(
                    "ARKHE_EVIDENCE_WITNESS_TIMEOUT_MS",
                    DEFAULT_WITNESS_IO_TIMEOUT,
                )?;
                connect_socket_witnesses(&PathBuf::from(cfg_path), witness_timeout).await?
            } else {
                return Err("ARKHE_EVIDENCE_WITNESSES_CONFIG não pode ser vazio".into());
            }
        } else {
            // Configuração obrigatória do quórum remoto de testemunhas mTLS.
            let witnesses_path = required_env("ARKHE_EVIDENCE_WITNESSES_JSON")?;
            let witnesses_raw = std::fs::read(&witnesses_path).map_err(|e| {
                format!("falha ao ler lista de testemunhas '{witnesses_path}': {e}")
            })?;
            let witness_entries: Vec<RemoteWitnessEntry> =
                serde_json::from_slice(&witnesses_raw)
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

            let mut witnesses: Vec<Arc<dyn RemoteWitness>> =
                Vec::with_capacity(witness_entries.len());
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
            (witnesses, trusted_witnesses)
        };

        let pinned_trust = kms_signer.pinned_trust(trusted_witnesses, quorum);
        RuntimeConfig {
            server_key_pem,
            signer: kms_signer,
            witnesses,
            pinned_trust,
            mode_label: "KMS/HSM + mTLS + SPIFFE",
        }
    };

    let RuntimeConfig {
        server_key_pem,
        signer,
        witnesses,
        pinned_trust,
        mode_label,
    } = runtime;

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
        "arkhe-evidence-service escutando em {} ({mode_label})",
        handle.addr
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
