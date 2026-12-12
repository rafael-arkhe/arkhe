//! Carregamento fail-closed de configuração mTLS, identidades permitidas e chaves Ed25519.

use arkhe_federation_proto::{MtlsMaterials, DEFAULT_RPC_TIMEOUT};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::env;
use std::net::SocketAddr;
use std::time::Duration;

/// Configuração comum fail-closed para os servidores gRPC da federação.
#[derive(Debug, Clone)]
pub struct ServiceRuntimeConfig {
    /// Endereço TCP de escuta do servidor gRPC.
    pub listen_addr: SocketAddr,
    /// Materiais mTLS (CA, certificado folha e chave privada).
    pub mtls: MtlsMaterials,
    /// Lista de identidades X.509 (SAN DNS/URI ou CN) autorizadas a chamar este serviço.
    pub allowed_peers: Vec<String>,
    /// Chave privada Ed25519 usada para assinar respostas canônicas.
    pub signing_key: SigningKey,
    /// Timeout estrito para operações RPC.
    pub rpc_timeout: Duration,
}

impl ServiceRuntimeConfig {
    /// Carrega toda a configuração a partir de variáveis de ambiente em modo fail-closed.
    pub fn from_env(default_addr: &str) -> Result<Self, String> {
        let listen_raw = env::var("ARKHE_LISTEN_ADDR").unwrap_or_else(|_| default_addr.into());
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|e| format!("ARKHE_LISTEN_ADDR inválido '{listen_raw}': {e}"))?;

        let ca_path =
            env::var("ARKHE_MTLS_CA_CERT").map_err(|_| "ARKHE_MTLS_CA_CERT é obrigatório")?;
        let cert_path = env::var("ARKHE_MTLS_CERT").map_err(|_| "ARKHE_MTLS_CERT é obrigatório")?;
        let key_path = env::var("ARKHE_MTLS_KEY").map_err(|_| "ARKHE_MTLS_KEY é obrigatório")?;

        let ca_cert_pem = std::fs::read(&ca_path)
            .map_err(|e| format!("falha ao ler ARKHE_MTLS_CA_CERT '{ca_path}': {e}"))?;
        let cert_pem = std::fs::read(&cert_path)
            .map_err(|e| format!("falha ao ler ARKHE_MTLS_CERT '{cert_path}': {e}"))?;
        let key_pem = std::fs::read(&key_path)
            .map_err(|e| format!("falha ao ler ARKHE_MTLS_KEY '{key_path}': {e}"))?;

        let allowed_raw =
            env::var("ARKHE_ALLOWED_PEERS").map_err(|_| "ARKHE_ALLOWED_PEERS é obrigatório")?;
        let allowed_peers: Vec<String> = allowed_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if allowed_peers.is_empty() {
            return Err("ARKHE_ALLOWED_PEERS não pode ser vazio".into());
        }

        let signing_key = load_signing_key_env("ARKHE_SIGNING_KEY_HEX")?;
        let rpc_timeout = env::var("ARKHE_RPC_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_RPC_TIMEOUT);

        Ok(Self {
            listen_addr,
            mtls: MtlsMaterials {
                ca_cert_pem,
                cert_pem,
                key_pem,
            },
            allowed_peers,
            signing_key,
            rpc_timeout,
        })
    }
}

/// Decodifica uma chave privada Ed25519 (32 bytes hex) de uma variável de ambiente.
pub fn load_signing_key_env(var: &str) -> Result<SigningKey, String> {
    let raw = env::var(var).map_err(|_| format!("{var} é obrigatório"))?;
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("{var} hex inválido: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{var} deve conter exatamente 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Decodifica uma chave pública Ed25519 opcional (32 bytes hex) de uma variável de ambiente.
pub fn load_optional_verifying_key_env(var: &str) -> Result<Option<VerifyingKey>, String> {
    let Ok(raw) = env::var(var) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("{var} hex inválido: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{var} deve conter exatamente 32 bytes (64 hex chars)"))?;
    let key =
        VerifyingKey::from_bytes(&arr).map_err(|e| format!("{var} chave pública inválida: {e}"))?;
    Ok(Some(key))
}
