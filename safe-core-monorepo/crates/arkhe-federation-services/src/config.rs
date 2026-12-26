//! Carregamento fail-closed de configuração mTLS, identidades permitidas e chaves Ed25519.

use arkhe_federation_proto::{
    apply_server_resilience, validate_workload_identity_binding, MtlsMaterials,
    MtlsServerResilienceConfig, WorkloadIdentityBinding, DEFAULT_RPC_TIMEOUT,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use std::collections::BTreeSet;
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

/// Carrega e valida a allowlist fechada de chaves públicas Ed25519 dos verificadores confiáveis
/// a partir de `ARKHE_TRUSTED_VERIFIER_KEYS_HEX` (separadas por vírgula) em modo fail-closed.
///
/// Rejeita ausência, valores vazios, entradas malformadas, chaves duplicadas e qualquer lista
/// que não inclua a própria chave pública (`self_verifying_key`) deste verificador.
pub fn load_trusted_verifier_keys_from_env(
    self_verifying_key: &VerifyingKey,
) -> Result<Vec<VerifyingKey>, String> {
    const VAR: &str = "ARKHE_TRUSTED_VERIFIER_KEYS_HEX";
    let raw = match env::var(VAR) {
        Ok(v) => v,
        Err(env::VarError::NotPresent) => {
            return Err(format!("FAIL_CLOSED: {VAR} é obrigatório"));
        }
        Err(env::VarError::NotUnicode(_)) => {
            return Err(format!("FAIL_CLOSED: {VAR} contém UTF-8 inválido"));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("FAIL_CLOSED: {VAR} não pode ser vazio"));
    }

    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut keys = Vec::new();
    for entry in trimmed.split(',') {
        let hex_key = entry.trim();
        if hex_key.is_empty() {
            return Err(format!(
                "FAIL_CLOSED: {VAR} contém entrada vazia na lista de chaves"
            ));
        }
        let bytes =
            hex::decode(hex_key).map_err(|e| format!("FAIL_CLOSED: {VAR} hex inválido: {e}"))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            format!("FAIL_CLOSED: {VAR} deve conter chaves de exatamente 32 bytes (64 hex chars)")
        })?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|e| format!("FAIL_CLOSED: {VAR} chave pública Ed25519 inválida: {e}"))?;
        if !seen.insert(arr) {
            return Err(format!("FAIL_CLOSED: {VAR} contém chave pública duplicada"));
        }
        keys.push(vk);
    }

    if !seen.contains(&self_verifying_key.to_bytes()) {
        return Err(format!(
            "FAIL_CLOSED: {VAR} deve incluir a própria chave pública do verificador"
        ));
    }

    Ok(keys)
}

/// Carrega e valida o limiar mínimo de quórum `k` (`ARKHE_VERIFIER_QUORUM_K >= 1`)
/// em modo fail-closed, garantindo `1 <= k <= trusted_verifiers_len`.
pub fn load_verifier_quorum_k_from_env(trusted_verifiers_len: usize) -> Result<u32, String> {
    const VAR: &str = "ARKHE_VERIFIER_QUORUM_K";
    if trusted_verifiers_len == 0 {
        return Err("FAIL_CLOSED: allowlist de verificadores confiáveis não pode ser vazia".into());
    }
    let k = match env::var(VAR) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("FAIL_CLOSED: {VAR} não pode ser vazio"));
            }
            trimmed
                .parse::<u32>()
                .map_err(|e| format!("FAIL_CLOSED: {VAR} inválido '{raw}': {e}"))?
        }
        Err(env::VarError::NotPresent) => 1,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(format!("FAIL_CLOSED: {VAR} contém UTF-8 inválido"));
        }
    };
    if k < 1 {
        return Err(format!("FAIL_CLOSED: {VAR} deve ser >= 1, recebido {k}"));
    }
    if (k as usize) > trusted_verifiers_len {
        return Err(format!(
            "FAIL_CLOSED: {VAR} ({k}) excede a quantidade de verificadores confiáveis ({trusted_verifiers_len})"
        ));
    }
    Ok(k)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadIdentityBindingJson {
    workload_id: String,
    binary_sha256: String,
    trusted_base_manifest_digest: String,
    compiler_version: String,
}

fn decode_non_zero_digest_hex(field: &str, raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 {
        return Err(format!(
            "FAIL_CLOSED: {field} deve ter 32 bytes (64 caracteres hex), recebido {} caracteres",
            hex_part.len()
        ));
    }
    let bytes =
        hex::decode(hex_part).map_err(|e| format!("FAIL_CLOSED: hex inválido em {field}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {field} deve ter exatamente 32 bytes"))?;
    if arr == [0u8; 32] {
        return Err(format!(
            "FAIL_CLOSED: {field} não pode ser um digest todo-zero ([0u8; 32])"
        ));
    }
    Ok(arr.to_vec())
}

/// Valida estrutura e integridade de um [`WorkloadIdentityBinding`] em produção,
/// rejeitando `compiler_version` sintético (`rustc-pkg-*`) em modo fail-closed.
pub fn validate_production_workload_binding<'a>(
    kind: &'static str,
    binding: Option<&'a WorkloadIdentityBinding>,
) -> Result<&'a WorkloadIdentityBinding, String> {
    let validated = validate_workload_identity_binding(kind, binding)
        .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
    let compiler = validated.compiler_version.trim();
    if compiler.to_ascii_lowercase().starts_with("rustc-pkg-") {
        return Err(format!(
            "FAIL_CLOSED: {kind} rejeita compiler_version sintético '{compiler}' em produção"
        ));
    }
    Ok(validated)
}

impl WorkloadIdentityBindingJson {
    fn into_validated_binding(self, kind: &'static str) -> Result<WorkloadIdentityBinding, String> {
        let binding = WorkloadIdentityBinding {
            workload_id: self.workload_id.trim().to_string(),
            binary_sha256: decode_non_zero_digest_hex("binary_sha256", &self.binary_sha256)?,
            trusted_base_manifest_digest: decode_non_zero_digest_hex(
                "trusted_base_manifest_digest",
                &self.trusted_base_manifest_digest,
            )?,
            compiler_version: self.compiler_version.trim().to_string(),
        };
        validate_production_workload_binding(kind, Some(&binding))?;
        Ok(binding)
    }
}

fn read_json_or_file_env(json_var: &str, file_var: &str) -> Result<String, String> {
    let json_val = env::var(json_var).ok();
    let file_val = env::var(file_var).ok();
    let has_json = json_val.as_deref().is_some_and(|v| !v.trim().is_empty());
    let has_file = file_val.as_deref().is_some_and(|v| !v.trim().is_empty());
    if has_json && has_file {
        return Err(format!(
            "FAIL_CLOSED: defina apenas {json_var} ou {file_var}, nunca ambos simultaneamente"
        ));
    }
    if let Some(raw) = json_val {
        if raw.trim().is_empty() {
            return Err(format!("FAIL_CLOSED: {json_var} não pode ser vazio"));
        }
        return Ok(raw);
    }
    if let Some(path) = file_val {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(format!("FAIL_CLOSED: {file_var} não pode ser vazio"));
        }
        let content = std::fs::read_to_string(trimmed)
            .map_err(|e| format!("FAIL_CLOSED: falha ao ler {file_var} ({trimmed}): {e}"))?;
        if content.trim().is_empty() {
            return Err(format!(
                "FAIL_CLOSED: arquivo {file_var} ({trimmed}) está vazio"
            ));
        }
        return Ok(content);
    }
    Err(format!(
        "FAIL_CLOSED: {json_var} (ou {file_var}) é obrigatório para atestação de workload em produção"
    ))
}

/// Carrega e valida a allowlist fechada de `trusted_workloads` a partir de
/// `ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON` ou `ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE`
/// em modo fail-closed.
pub fn load_trusted_workloads_from_env() -> Result<Vec<WorkloadIdentityBinding>, String> {
    let raw = read_json_or_file_env(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
    )?;
    let parsed: Vec<WorkloadIdentityBindingJson> = serde_json::from_str(&raw).map_err(|e| {
        format!("FAIL_CLOSED: JSON inválido em ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON: {e}")
    })?;
    if parsed.is_empty() {
        return Err(
            "FAIL_CLOSED: ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON deve conter ao menos um workload confiável"
                .into(),
        );
    }
    parsed
        .into_iter()
        .map(|entry| entry.into_validated_binding("ServiceRuntimeConfig.trusted_workloads"))
        .collect()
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

    static TRUSTED_WORKLOADS_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn clear_trusted_workloads_env() {
        env::remove_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON");
        env::remove_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE");
    }

    #[test]
    fn load_trusted_workloads_from_env_parses_json_and_file() {
        let _guard = TRUSTED_WORKLOADS_ENV_LOCK
            .lock()
            .expect("trusted workloads env lock");
        clear_trusted_workloads_env();

        let valid_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod","binary_sha256":"{}","trusted_base_manifest_digest":"0x{}","compiler_version":"rustc 1.85.0"}}]"#,
            "11".repeat(32),
            "22".repeat(32),
        );
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", &valid_json);
        let loaded = load_trusted_workloads_from_env().expect("JSON válido deve carregar");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].workload_id, "arkhe-runtime:prod");
        assert_eq!(loaded[0].binary_sha256, vec![0x11; 32]);
        assert_eq!(loaded[0].trusted_base_manifest_digest, vec![0x22; 32]);
        assert_eq!(loaded[0].compiler_version, "rustc 1.85.0");

        clear_trusted_workloads_env();
        let path = env::temp_dir().join(format!(
            "arkhe-trusted-workloads-{}.json",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, &valid_json).expect("write temp trusted workloads");
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE", &path);
        let loaded_file = load_trusted_workloads_from_env().expect("arquivo válido deve carregar");
        let _ = std::fs::remove_file(&path);
        clear_trusted_workloads_env();
        assert_eq!(loaded_file, loaded);
    }

    #[test]
    fn load_trusted_workloads_from_env_fails_closed_on_invalid_inputs() {
        let _guard = TRUSTED_WORKLOADS_ENV_LOCK
            .lock()
            .expect("trusted workloads env lock");
        clear_trusted_workloads_env();

        // Ausente
        let err_missing = load_trusted_workloads_from_env().unwrap_err();
        assert!(err_missing.contains("FAIL_CLOSED:"));

        // Ambos definidos simultaneamente
        let valid_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc 1.85.0"}}]"#,
            "11".repeat(32),
            "22".repeat(32),
        );
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", &valid_json);
        env::set_var(
            "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
            "/tmp/unused.json",
        );
        let err_both = load_trusted_workloads_from_env().unwrap_err();
        assert!(err_both.contains("FAIL_CLOSED:"));
        clear_trusted_workloads_env();

        // Lista vazia
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", "[]");
        assert!(load_trusted_workloads_from_env()
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Campo desconhecido (deny_unknown_fields)
        let unknown_field_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc 1.85.0","extra":true}}]"#,
            "11".repeat(32),
            "22".repeat(32),
        );
        env::set_var(
            "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
            &unknown_field_json,
        );
        assert!(load_trusted_workloads_from_env()
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Digest todo-zero
        let zero_digest_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc 1.85.0"}}]"#,
            "00".repeat(32),
            "22".repeat(32),
        );
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", &zero_digest_json);
        assert!(load_trusted_workloads_from_env()
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // compiler_version sintético rustc-pkg-*
        let synthetic_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-pkg-0.1.0"}}]"#,
            "11".repeat(32),
            "22".repeat(32),
        );
        env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", &synthetic_json);
        let err_synth = load_trusted_workloads_from_env().unwrap_err();
        assert!(err_synth.contains("FAIL_CLOSED:"));
        assert!(err_synth.contains("rustc-pkg-0.1.0"));

        clear_trusted_workloads_env();
    }

    static VERIFIER_QUORUM_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn clear_verifier_quorum_env() {
        env::remove_var("ARKHE_TRUSTED_VERIFIER_KEYS_HEX");
        env::remove_var("ARKHE_VERIFIER_QUORUM_K");
    }

    #[test]
    fn load_trusted_verifier_keys_from_env_enforces_fail_closed_and_self_key() {
        let _guard = VERIFIER_QUORUM_ENV_LOCK
            .lock()
            .expect("verifier quorum env lock");
        clear_verifier_quorum_env();

        let self_vk = SigningKey::from_bytes(&[10u8; 32]).verifying_key();
        let peer_vk = SigningKey::from_bytes(&[11u8; 32]).verifying_key();
        let self_hex = hex::encode(self_vk.to_bytes());
        let peer_hex = hex::encode(peer_vk.to_bytes());

        // Ausente
        assert!(load_trusted_verifier_keys_from_env(&self_vk)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Vazio
        env::set_var("ARKHE_TRUSTED_VERIFIER_KEYS_HEX", "   ");
        assert!(load_trusted_verifier_keys_from_env(&self_vk)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Sem a própria chave
        env::set_var("ARKHE_TRUSTED_VERIFIER_KEYS_HEX", &peer_hex);
        let err_missing_self = load_trusted_verifier_keys_from_env(&self_vk).unwrap_err();
        assert!(err_missing_self.contains("FAIL_CLOSED:"));

        // Duplicada
        env::set_var(
            "ARKHE_TRUSTED_VERIFIER_KEYS_HEX",
            format!("{self_hex},{self_hex}"),
        );
        assert!(load_trusted_verifier_keys_from_env(&self_vk)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Entrada vazia no meio
        env::set_var(
            "ARKHE_TRUSTED_VERIFIER_KEYS_HEX",
            format!("{self_hex},,{peer_hex}"),
        );
        assert!(load_trusted_verifier_keys_from_env(&self_vk)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Válida com própria chave + peer
        env::set_var(
            "ARKHE_TRUSTED_VERIFIER_KEYS_HEX",
            format!(" {self_hex} , {peer_hex} "),
        );
        let loaded =
            load_trusted_verifier_keys_from_env(&self_vk).expect("lista válida deve carregar");
        assert_eq!(loaded, vec![self_vk, peer_vk]);

        clear_verifier_quorum_env();
    }

    #[test]
    fn load_verifier_quorum_k_from_env_enforces_bounds_fail_closed() {
        let _guard = VERIFIER_QUORUM_ENV_LOCK
            .lock()
            .expect("verifier quorum env lock");
        clear_verifier_quorum_env();

        // Allowlist vazia falha fechado
        assert!(load_verifier_quorum_k_from_env(0)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Ausente usa default seguro 1
        assert_eq!(load_verifier_quorum_k_from_env(2).unwrap(), 1);

        // Zero falha fechado
        env::set_var("ARKHE_VERIFIER_QUORUM_K", "0");
        assert!(load_verifier_quorum_k_from_env(2)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Acima de n falha fechado
        env::set_var("ARKHE_VERIFIER_QUORUM_K", "3");
        assert!(load_verifier_quorum_k_from_env(2)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Vazio e malformado falham fechado
        env::set_var("ARKHE_VERIFIER_QUORUM_K", "  ");
        assert!(load_verifier_quorum_k_from_env(2)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));
        env::set_var("ARKHE_VERIFIER_QUORUM_K", "dois");
        assert!(load_verifier_quorum_k_from_env(2)
            .unwrap_err()
            .contains("FAIL_CLOSED:"));

        // Válido dentro do intervalo
        env::set_var("ARKHE_VERIFIER_QUORUM_K", "2");
        assert_eq!(load_verifier_quorum_k_from_env(2).unwrap(), 2);

        clear_verifier_quorum_env();
    }
}
