//! Carregamento fail-closed de configuração mTLS, identidades permitidas e chaves Ed25519.

use arkhe_federation_proto::{
    apply_server_resilience, MtlsMaterials, MtlsServerResilienceConfig, DEFAULT_RPC_TIMEOUT,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;
use tonic::transport::Server;

/// Erro fail-closed ao construir ou configurar um servidor gRPC mTLS resiliente da federação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// Falha ao configurar TLS/mTLS no servidor `tonic`.
    TlsConfig(String),
    /// Falha ao validar ou aplicar parâmetros de resiliência HTTP/2 (`MtlsServerResilienceConfig`).
    Resilience(String),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsConfig(msg) | Self::Resilience(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ServiceError {}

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
    /// Parâmetros canônicos de resiliência HTTP/2 aplicados ao servidor gRPC mTLS.
    pub resilience: MtlsServerResilienceConfig,
}

fn parse_optional_env_usize(var: &str, default: usize) -> Result<usize, String> {
    match env::var(var) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("FAIL_CLOSED: {var} não pode ser vazio"));
            }
            trimmed
                .parse::<usize>()
                .map_err(|e| format!("FAIL_CLOSED: {var} inválido '{raw}': {e}"))
        }
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => {
            Err(format!("FAIL_CLOSED: {var} contém UTF-8 inválido"))
        }
    }
}

fn parse_optional_env_secs(var: &str, default: Duration) -> Result<Duration, String> {
    match env::var(var) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("FAIL_CLOSED: {var} não pode ser vazio"));
            }
            let secs = trimmed
                .parse::<u64>()
                .map_err(|e| format!("FAIL_CLOSED: {var} inválido '{raw}': {e}"))?;
            Ok(Duration::from_secs(secs))
        }
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => {
            Err(format!("FAIL_CLOSED: {var} contém UTF-8 inválido"))
        }
    }
}

/// Carrega e valida [`MtlsServerResilienceConfig`] a partir de variáveis de ambiente em modo fail-closed.
pub fn load_resilience_config_from_env() -> Result<MtlsServerResilienceConfig, String> {
    let defaults = MtlsServerResilienceConfig::default();
    let resilience = MtlsServerResilienceConfig {
        concurrency_limit_per_connection: parse_optional_env_usize(
            "ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN",
            defaults.concurrency_limit_per_connection,
        )?,
        http2_keepalive_interval: parse_optional_env_secs(
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS",
            defaults.http2_keepalive_interval,
        )?,
        http2_keepalive_timeout: parse_optional_env_secs(
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS",
            defaults.http2_keepalive_timeout,
        )?,
    };
    resilience
        .validate()
        .map_err(|e| format!("FAIL_CLOSED: configuração de resiliência HTTP/2 inválida: {e}"))?;
    Ok(resilience)
}

/// Constrói um [`tonic::transport::Server`] com mTLS obrigatório, timeout RPC e resiliência HTTP/2 fail-closed.
pub fn build_resilient_mtls_server(cfg: &ServiceRuntimeConfig) -> Result<Server, ServiceError> {
    let server = Server::builder()
        .tls_config(cfg.mtls.server_tls_config())
        .map_err(|e| {
            ServiceError::TlsConfig(format!("FAIL_CLOSED: falha ao configurar mTLS: {e}"))
        })?
        .timeout(cfg.rpc_timeout);

    apply_server_resilience(server, &cfg.resilience).map_err(|e| {
        ServiceError::Resilience(format!(
            "FAIL_CLOSED: falha ao aplicar resiliência HTTP/2 no servidor mTLS: {e}"
        ))
    })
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
        let resilience = load_resilience_config_from_env()?;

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
            resilience,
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

/// Decodifica uma chave pública Ed25519 obrigatória (32 bytes hex) de uma variável de ambiente em modo fail-closed.
pub fn load_verifying_key_env(var: &str) -> Result<VerifyingKey, String> {
    let raw = env::var(var).map_err(|_| format!("FAIL_CLOSED: {var} é obrigatório"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("FAIL_CLOSED: {var} não pode ser vazio"));
    }
    let bytes =
        hex::decode(trimmed).map_err(|e| format!("FAIL_CLOSED: {var} hex inválido: {e}"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        format!("FAIL_CLOSED: {var} deve conter exatamente 32 bytes (64 hex chars)")
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("FAIL_CLOSED: {var} chave pública inválida: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_verifying_key_env_rejects_unset_var() {
        let var = "ARKHE_TEST_UNSET_TRUSTED_KEY_HEX";
        env::remove_var(var);
        let err = load_verifying_key_env(var).unwrap_err();
        assert!(err.contains("FAIL_CLOSED:"));
        assert!(err.contains(var));
    }

    #[test]
    fn load_verifying_key_env_rejects_blank_var() {
        let var = "ARKHE_TEST_BLANK_TRUSTED_KEY_HEX";
        env::set_var(var, "   \t\n ");
        let err = load_verifying_key_env(var).unwrap_err();
        env::remove_var(var);
        assert!(err.contains("FAIL_CLOSED:"));
        assert!(err.contains(var));
    }

    #[test]
    fn load_verifying_key_env_rejects_invalid_hex_and_length() {
        let var_hex = "ARKHE_TEST_BAD_HEX_TRUSTED_KEY_HEX";
        env::set_var(var_hex, "zzzz");
        let err_hex = load_verifying_key_env(var_hex).unwrap_err();
        env::remove_var(var_hex);
        assert!(err_hex.contains("FAIL_CLOSED:"));
        assert!(err_hex.contains(var_hex));

        let var_len = "ARKHE_TEST_SHORT_TRUSTED_KEY_HEX";
        env::set_var(var_len, "deadbeef");
        let err_len = load_verifying_key_env(var_len).unwrap_err();
        env::remove_var(var_len);
        assert!(err_len.contains("FAIL_CLOSED:"));
        assert!(err_len.contains(var_len));
    }

    #[test]
    fn load_verifying_key_env_rejects_invalid_ed25519_bytes() {
        let var = "ARKHE_TEST_INVALID_POINT_TRUSTED_KEY_HEX";
        // 32 bytes that do not decompress to a valid Edwards25519 point (y = 2 with sign bit 0).
        let mut invalid = [0u8; 32];
        invalid[0] = 2;
        env::set_var(var, hex::encode(invalid));
        let err = load_verifying_key_env(var).unwrap_err();
        env::remove_var(var);
        assert!(err.contains("FAIL_CLOSED:"));
        assert!(err.contains(var));
    }

    #[test]
    fn load_verifying_key_env_accepts_valid_key() {
        let var = "ARKHE_TEST_VALID_TRUSTED_KEY_HEX";
        let expected = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        env::set_var(var, format!("  {}  ", hex::encode(expected.to_bytes())));
        let loaded = load_verifying_key_env(var).unwrap();
        env::remove_var(var);
        assert_eq!(loaded, expected);
    }

    static RESILIENCE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn load_resilience_config_from_env_uses_defaults_and_overrides() {
        let _guard = RESILIENCE_ENV_LOCK.lock().expect("resilience env lock");
        let vars = [
            "ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN",
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS",
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS",
        ];
        for v in vars {
            env::remove_var(v);
        }

        let defaults = load_resilience_config_from_env().expect("defaults devem ser válidos");
        assert_eq!(defaults, MtlsServerResilienceConfig::default());

        env::set_var("ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN", "64");
        env::set_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS", "45");
        env::set_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS", "15");
        let custom = load_resilience_config_from_env().expect("overrides válidos devem passar");
        assert_eq!(custom.concurrency_limit_per_connection, 64);
        assert_eq!(custom.http2_keepalive_interval, Duration::from_secs(45));
        assert_eq!(custom.http2_keepalive_timeout, Duration::from_secs(15));

        for v in vars {
            env::remove_var(v);
        }
    }

    #[test]
    fn load_resilience_config_from_env_rejects_zero_and_malformed_fail_closed() {
        let _guard = RESILIENCE_ENV_LOCK.lock().expect("resilience env lock");
        let vars = [
            "ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN",
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS",
            "ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS",
        ];

        for bad_var in vars {
            for v in vars {
                env::remove_var(v);
            }
            env::set_var(bad_var, "0");
            let err_zero = load_resilience_config_from_env().unwrap_err();
            assert!(
                err_zero.contains("FAIL_CLOSED:"),
                "{bad_var}=0 deve falhar fechado, obtido: {err_zero}"
            );

            env::set_var(bad_var, "nao-numerico");
            let err_bad = load_resilience_config_from_env().unwrap_err();
            assert!(
                err_bad.contains("FAIL_CLOSED:"),
                "{bad_var} inválido deve falhar fechado, obtido: {err_bad}"
            );
        }

        for v in vars {
            env::remove_var(v);
        }
    }
}
