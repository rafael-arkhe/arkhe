//! Assinadores plugáveis (`OvbSigner`) para pacotes `.ovb` v2 (ML-DSA-65).
//!
//! Fornece:
//! - A trait [`OvbSigner`] como ponto de extensão para qualquer backend de
//!   assinatura ML-DSA-65 (FIPS 204).
//! - [`LocalMlDsa65Signer`]: chave privada ML-DSA-65 local com geração via
//!   CSPRNG do sistema, persistência em PEM e zeroização automática em memória
//!   herdada de [`arkhe_pqc_core::MlDsa65PrivateKey`].
//! - Implementação direta de [`OvbSigner`] para
//!   [`arkhe_crypto_pqc::HybridSigningKey`] e [`arkhe_pqc_core::MlDsa65PrivateKey`].
//! - [`ExternalOvbSigner`]: ponto de extensão baseado em callback para
//!   provedores KMS ou HSM externos.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use arkhe_crypto_pqc::HybridSigningKey;
use arkhe_pqc_core::{
    generate_ml_dsa_65_keypair, MlDsa65PrivateKey, ML_DSA_65_SK_LEN as CORE_ML_DSA_65_SK_LEN,
};
use arkhe_verify_wasm::encoding::ML_DSA_65_PK_LEN;
use arkhe_verify_wasm::encoding::{decode_hex, encode_hex};
use arkhe_verify_wasm::pqc::ML_DSA_CONTEXT;
use arkhe_verify_wasm::{VerifyError, ML_DSA_65_SIG_LEN};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

/// Rótulo PEM canônico para chaves privadas ML-DSA-65 do Arkhe.
pub const ML_DSA_65_PEM_LABEL: &str = "ARKHE ML-DSA-65 PRIVATE KEY";

/// Tamanho da chave privada ML-DSA-65 (FIPS 204), em bytes.
pub const ML_DSA_65_SK_LEN: usize = CORE_ML_DSA_65_SK_LEN;

/// Tamanho máximo (em bytes) aceito ao carregar um arquivo de chave privada ML-DSA-65.
pub const MAX_SECRET_KEY_FILE_BYTES: usize = 64 * 1024;

/// Alias canônico para [`MAX_SECRET_KEY_FILE_BYTES`] (tamanho máximo em bytes de arquivo de chave privada ML-DSA-65).
pub const MAX_SIGNING_KEY_FILE_BYTES: usize = MAX_SECRET_KEY_FILE_BYTES;

/// Assinador criptográfico plugável para construção de pacotes `.ovb` v2.
///
/// Qualquer backend que produza assinaturas ML-DSA-65 (FIPS 204) sobre os
/// bytes canônicos do manifesto e dos recibos AFiR — seja chave local,
/// chave híbrida pós-quântica ou serviço KMS/HSM externo — pode implementar
/// esta trait.
pub trait OvbSigner: Send + Sync {
    /// Nome do algoritmo declarado no manifesto `.ovb` (padrão: `"ML-DSA-65"`).
    fn algorithm(&self) -> &str {
        "ML-DSA-65"
    }

    /// Chave pública ML-DSA-65 (1952 bytes, FIPS 204) gravada no manifesto.
    fn public_key_bytes(&self) -> Vec<u8>;

    /// Assina `message` usando ML-DSA-65 (FIPS 204) e devolve 3309 bytes.
    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError>;

    /// Assina `message` usando ML-DSA-65 (FIPS 204) com um contexto de separação
    /// de domínio explícito e devolve 3309 bytes.
    fn sign_with_context(
        &self,
        message: &[u8],
        _context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        self.sign(message)
    }
}

/// Assinador local baseado em uma chave privada ML-DSA-65 (`arkhe-pqc-core`).
///
/// Não implementa `Drop` manualmente: [`MlDsa65PrivateKey`] já herda
/// `ZeroizeOnDrop` internamente, garantindo a limpeza do material secreto em
/// memória ao sair de escopo.
pub struct LocalMlDsa65Signer {
    private_key: MlDsa65PrivateKey,
    public_key: [u8; ML_DSA_65_PK_LEN],
}

impl LocalMlDsa65Signer {
    /// Gera um novo par de chaves ML-DSA-65 usando o CSPRNG do sistema operacional.
    pub fn generate() -> Result<Self, VerifyError> {
        let (pk, sk) = generate_ml_dsa_65_keypair().map_err(|_| {
            VerifyError::InvalidOvb("falha ao gerar par de chaves ML-DSA-65".into())
        })?;
        Ok(Self {
            private_key: sk,
            public_key: pk.to_bytes(),
        })
    }

    /// Deriva deterministicamente um assinador ML-DSA-65 a partir de uma semente
    /// numérica (uso exclusivo para testes e demonstrações reproduzíveis).
    pub fn from_demo_seed(seed: u64) -> Self {
        let (public_key, private_key) = arkhe_verify_wasm::pqc::deterministic_mldsa65_keypair(seed);
        Self {
            private_key,
            public_key,
        }
    }

    /// Constrói um assinador a partir de uma chave privada ML-DSA-65 já carregada.
    pub fn from_private_key(private_key: MlDsa65PrivateKey) -> Self {
        let public_key = private_key.public_key().to_bytes();
        Self {
            private_key,
            public_key,
        }
    }

    /// Constrói um assinador a partir dos bytes brutos da chave privada (4032 bytes).
    pub fn from_private_key_bytes(mut bytes: [u8; ML_DSA_65_SK_LEN]) -> Result<Self, VerifyError> {
        let sk_res = MlDsa65PrivateKey::from_bytes(&bytes);
        bytes.zeroize();
        let sk = sk_res.map_err(|_| {
            VerifyError::InvalidOvb("bytes inválidos para chave privada ML-DSA-65".into())
        })?;
        Ok(Self::from_private_key(sk))
    }

    /// Interpreta uma chave privada ML-DSA-65 a partir de PEM, hex ou bytes brutos.
    pub fn from_pem_or_bytes(raw: &[u8]) -> Result<Self, VerifyError> {
        if raw.len() == ML_DSA_65_SK_LEN {
            let mut arr = [0u8; ML_DSA_65_SK_LEN];
            arr.copy_from_slice(raw);
            return Self::from_private_key_bytes(arr);
        }

        let text = std::str::from_utf8(raw).map_err(|_| {
            VerifyError::InvalidOvb(format!(
                "arquivo de chave não é PEM/hex UTF-8 nem chave bruta de {ML_DSA_65_SK_LEN} bytes"
            ))
        })?;
        Self::from_pem_or_hex(text)
    }

    /// Interpreta uma chave privada ML-DSA-65 em formato PEM ou hexadecimal.
    pub fn from_pem_or_hex(text: &str) -> Result<Self, VerifyError> {
        let trimmed = text.trim();
        let mut decoded = if trimmed.contains("-----BEGIN ") {
            let mut b64_body = String::new();
            let mut in_body = false;
            for line in trimmed.lines() {
                let line = line.trim();
                if line.starts_with("-----BEGIN ") {
                    in_body = true;
                    continue;
                }
                if line.starts_with("-----END ") {
                    break;
                }
                if in_body && !line.is_empty() {
                    b64_body.push_str(line);
                }
            }
            BASE64
                .decode(b64_body.as_bytes())
                .map_err(|e| VerifyError::InvalidBase64(e.to_string()))?
        } else {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            decode_hex(&compact)?
        };

        if decoded.len() != ML_DSA_65_SK_LEN {
            let actual = decoded.len();
            decoded.zeroize();
            return Err(VerifyError::WrongLength {
                expected: ML_DSA_65_SK_LEN,
                actual,
            });
        }

        let mut arr = [0u8; ML_DSA_65_SK_LEN];
        arr.copy_from_slice(&decoded);
        decoded.zeroize();
        Self::from_private_key_bytes(arr)
    }

    /// Carrega um assinador ML-DSA-65 a partir de um arquivo local (PEM, hex ou binário)
    /// aplicando falha fechada: anti-symlink (`O_NOFOLLOW`), arquivo regular, permissões
    /// `mode & 0o177 == 0` em Unix, teto de `64 KiB` e buffer `Zeroizing`.
    pub fn load_from_file(path: &Path) -> Result<Self, VerifyError> {
        let file = open_secret_file_strict(path)?;
        let mut raw = Zeroizing::new(Vec::new());
        let limit = (MAX_SECRET_KEY_FILE_BYTES as u64).saturating_add(1);
        file.take(limit).read_to_end(&mut raw).map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível ler a chave em '{}': {e}",
                path.display()
            ))
        })?;
        if raw.len() > MAX_SECRET_KEY_FILE_BYTES {
            return Err(VerifyError::InvalidOvb(format!(
                "arquivo de chave privada '{}' excede o limite máximo de {MAX_SECRET_KEY_FILE_BYTES} bytes",
                path.display()
            )));
        }
        if raw.is_empty() {
            return Err(VerifyError::InvalidOvb(format!(
                "arquivo de chave privada '{}' está vazio",
                path.display()
            )));
        }
        Self::from_pem_or_bytes(&raw)
    }

    /// Serializa a chave privada no formato PEM canônico do Arkhe.
    pub fn to_pem(&self) -> String {
        let mut raw = self.private_key.to_bytes();
        let b64 = BASE64.encode(raw);
        raw.zeroize();

        let mut pem = String::new();
        pem.push_str(&format!("-----BEGIN {ML_DSA_65_PEM_LABEL}-----\n"));
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str(&format!("-----END {ML_DSA_65_PEM_LABEL}-----\n"));
        pem
    }

    /// Retorna a chave pública ML-DSA-65 codificada em hexadecimal minúsculo.
    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key)
    }

    /// Grava o par de chaves em disco de forma atômica: arquivos temporários
    /// (`0600` em Unix para a chave privada) + `sync_all` + commit atômico
    /// (`hard_link`/`rename`) + `sync_parent_dir`.
    ///
    /// Quando `overwrite` é `false`, recusa sobrescrita de forma atômica
    /// (sem janela TOCTOU), retornando erro explícito `AlreadyExists` sem
    /// alterar arquivos existentes nem deixar arquivos temporários órfãos.
    pub fn save_keypair_files(
        &self,
        key_path: &Path,
        pub_path: &Path,
        overwrite: bool,
    ) -> Result<(), VerifyError> {
        if !overwrite {
            if key_path.exists() {
                return Err(already_exists_error(key_path, true));
            }
            if pub_path.exists() {
                return Err(already_exists_error(pub_path, false));
            }
        }

        let pem = Zeroizing::new(self.to_pem());
        let pub_hex = format!("{}\n", self.public_key_hex());

        let tmp_key_path = write_atomic_temp_file(key_path, pem.as_bytes(), true)?;
        let tmp_pub_path = match write_atomic_temp_file(pub_path, pub_hex.as_bytes(), false) {
            Ok(p) => p,
            Err(err) => {
                let _ = fs::remove_file(&tmp_key_path);
                return Err(err);
            }
        };

        if let Err(err) = commit_temp_file(&tmp_key_path, key_path, overwrite, true) {
            let _ = fs::remove_file(&tmp_key_path);
            let _ = fs::remove_file(&tmp_pub_path);
            return Err(err);
        }

        if let Err(err) = commit_temp_file(&tmp_pub_path, pub_path, overwrite, false) {
            let _ = fs::remove_file(&tmp_pub_path);
            if !overwrite {
                let _ = fs::remove_file(key_path);
            }
            return Err(err);
        }

        sync_parent_dir(key_path)?;
        if key_path.parent() != pub_path.parent() {
            sync_parent_dir(pub_path)?;
        }
        Ok(())
    }
}

fn open_secret_file_strict(path: &Path) -> Result<fs::File, VerifyError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                VerifyError::InvalidOvb(format!(
                    "não foi possível abrir a chave privada '{}' (O_NOFOLLOW): {e}",
                    path.display()
                ))
            })?
    };

    #[cfg(not(unix))]
    let file = {
        let sym_meta = fs::symlink_metadata(path).map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível inspecionar a chave privada '{}': {e}",
                path.display()
            ))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(VerifyError::InvalidOvb(format!(
                "arquivo de chave privada '{}' não pode ser symlink",
                path.display()
            )));
        }
        fs::File::open(path).map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível abrir a chave privada '{}': {e}",
                path.display()
            ))
        })?
    };

    let meta = file.metadata().map_err(|e| {
        VerifyError::InvalidOvb(format!(
            "não foi possível inspecionar metadados da chave privada '{}': {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(VerifyError::InvalidOvb(format!(
            "caminho de chave privada '{}' não é um arquivo regular",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o177) != 0 {
            return Err(VerifyError::InvalidOvb(format!(
                "arquivo de chave privada '{}' possui permissões {:04o} mais amplas que 0600",
                path.display(),
                mode
            )));
        }
    }

    Ok(file)
}

fn already_exists_error(path: &Path, secret: bool) -> VerifyError {
    let label = if secret {
        "chave privada"
    } else {
        "chave pública"
    };
    VerifyError::InvalidOvb(format!(
        "arquivo de {label} já existe em '{}' (AlreadyExists): use --force apenas quando a substituição for intencional",
        path.display()
    ))
}

fn unique_temp_path(target: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keypair");
    parent.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()))
}

fn write_atomic_temp_file(
    target: &Path,
    data: &[u8],
    secret: bool,
) -> Result<PathBuf, VerifyError> {
    let label = if secret {
        "chave privada"
    } else {
        "chave pública"
    };
    let tmp_path = unique_temp_path(target);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        if secret {
            opts.mode(0o600);
        }
    }

    let mut file = opts.open(&tmp_path).map_err(|e| {
        VerifyError::InvalidOvb(format!(
            "não foi possível criar arquivo temporário de {label} '{}': {e}",
            tmp_path.display()
        ))
    })?;

    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(VerifyError::InvalidOvb(format!(
                "não foi possível aplicar permissões 0600 à chave privada '{}': {e}",
                tmp_path.display()
            )));
        }
    }

    if let Err(e) = file.write_all(data) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(VerifyError::InvalidOvb(format!(
            "não foi possível gravar a {label} em '{}': {e}",
            tmp_path.display()
        )));
    }

    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(VerifyError::InvalidOvb(format!(
            "não foi possível sincronizar o arquivo temporário de {label} '{}': {e}",
            tmp_path.display()
        )));
    }

    drop(file);
    Ok(tmp_path)
}

fn commit_temp_file(
    tmp_path: &Path,
    target: &Path,
    overwrite: bool,
    secret: bool,
) -> Result<(), VerifyError> {
    let label = if secret {
        "chave privada"
    } else {
        "chave pública"
    };
    if overwrite {
        fs::rename(tmp_path, target).map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível substituir o arquivo de {label} '{}': {e}",
                target.display()
            ))
        })
    } else {
        match fs::hard_link(tmp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(tmp_path);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(already_exists_error(target, secret))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                if target.exists() {
                    return Err(already_exists_error(target, secret));
                }
                fs::rename(tmp_path, target).map_err(|re| {
                    VerifyError::InvalidOvb(format!(
                        "não foi possível gravar o arquivo de {label} '{}': {re}",
                        target.display()
                    ))
                })
            }
            Err(e) => Err(VerifyError::InvalidOvb(format!(
                "não foi possível publicar o arquivo de {label} '{}': {e}",
                target.display()
            ))),
        }
    }
}

fn sync_parent_dir(path: &Path) -> Result<(), VerifyError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = fs::File::open(parent).map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível abrir o diretório pai '{}' para sincronização: {e}",
                parent.display()
            ))
        })?;
        dir.sync_all().map_err(|e| {
            VerifyError::InvalidOvb(format!(
                "não foi possível sincronizar o diretório pai '{}': {e}",
                parent.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

impl OvbSigner for LocalMlDsa65Signer {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        self.sign_with_context(message, ML_DSA_CONTEXT)
    }

    fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        if context.is_empty() {
            return Err(VerifyError::InvalidSignature);
        }
        self.private_key
            .sign(message, context)
            .map_err(|_| VerifyError::InvalidSignature)
    }
}

impl OvbSigner for MlDsa65PrivateKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key().to_bytes().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        self.sign_with_context(message, ML_DSA_CONTEXT)
    }

    fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        if context.is_empty() {
            return Err(VerifyError::InvalidSignature);
        }
        self.sign(message, context)
            .map_err(|_| VerifyError::InvalidSignature)
    }
}

impl OvbSigner for HybridSigningKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key().ml_dsa_bytes().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        <Self as OvbSigner>::sign_with_context(self, message, ML_DSA_CONTEXT)
    }

    fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        let fips_ctx = arkhe_verify_primitives::signature::Fips204Context::from_bytes(context)
            .ok_or(VerifyError::InvalidSignature)?;
        let hybrid_sig = self
            .sign_with_context(message, fips_ctx)
            .map_err(|_| VerifyError::InvalidSignature)?;
        Ok(hybrid_sig.ml_sig)
    }
}

type SignCallback =
    Box<dyn Fn(&[u8], &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> + Send + Sync>;

/// Ponto de extensão para assinadores externos (KMS, HSM, PKCS#11 ou RPC).
///
/// Permite conectar um provedor remoto de assinatura ML-DSA-65 fornecendo a
/// chave pública previamente exportada e um callback thread-safe que executa a
/// assinatura remota.
pub struct ExternalOvbSigner {
    provider_name: String,
    public_key: [u8; ML_DSA_65_PK_LEN],
    callback: SignCallback,
}

impl ExternalOvbSigner {
    /// Cria um assinador externo validando o tamanho da chave pública ML-DSA-65.
    pub fn new<F>(
        provider_name: impl Into<String>,
        public_key_bytes: &[u8],
        callback: F,
    ) -> Result<Self, VerifyError>
    where
        F: Fn(&[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> + Send + Sync + 'static,
    {
        Self::new_with_context(provider_name, public_key_bytes, move |msg, _ctx| {
            callback(msg)
        })
    }

    /// Cria um assinador externo com suporte explícito ao contexto FIPS 204.
    pub fn new_with_context<F>(
        provider_name: impl Into<String>,
        public_key_bytes: &[u8],
        callback: F,
    ) -> Result<Self, VerifyError>
    where
        F: Fn(&[u8], &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> + Send + Sync + 'static,
    {
        let public_key: [u8; ML_DSA_65_PK_LEN] =
            public_key_bytes
                .try_into()
                .map_err(|_| VerifyError::WrongLength {
                    expected: ML_DSA_65_PK_LEN,
                    actual: public_key_bytes.len(),
                })?;
        Ok(Self {
            provider_name: provider_name.into(),
            public_key,
            callback: Box::new(callback),
        })
    }

    /// Nome descritivo do provedor KMS/HSM configurado.
    pub fn provider_name(&self) -> &str {
        &self.provider_name
    }
}

impl OvbSigner for ExternalOvbSigner {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        (self.callback)(message, ML_DSA_CONTEXT)
    }

    fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
        (self.callback)(message, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blake3_bytes, build_ovb_bundle, verify_ovb_bundle_with_trust_root, OvbBundleSpec,
        OvbPolicySpec, OvbReceiptSpec, TrustRoot,
    };
    use arkhe_crypto_pqc::generate_hybrid_keypair;

    fn sample_spec() -> OvbBundleSpec {
        OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![OvbReceiptSpec {
                id: "AFIR-01".to_string(),
                sequence: 1,
                event_type: "release.artifact".to_string(),
                amount_minor: 0,
                currency: "N/A".to_string(),
                payload_blake3: blake3_bytes(b"sample-artifact"),
            }],
            artifacts: Vec::new(),
        }
    }

    #[test]
    fn local_mldsa65_signer_pem_roundtrip_and_ovb_verification() {
        let signer = LocalMlDsa65Signer::generate().expect("keygen");
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("signer.key");
        let pub_path = dir.path().join("signer.pub");

        signer
            .save_keypair_files(&key_path, &pub_path, false)
            .expect("save keypair");
        let loaded = LocalMlDsa65Signer::load_from_file(&key_path).expect("load key");
        assert_eq!(loaded.public_key_hex(), signer.public_key_hex());

        let bundle = build_ovb_bundle(&sample_spec(), &loaded).expect("build bundle");
        let tr = TrustRoot::parse(&format!("[\"{}\"]", loaded.public_key_hex())).expect("tr");
        let report = verify_ovb_bundle_with_trust_root(&bundle, Some(&tr));
        assert!(report.ok, "unexpected failure: {:?}", report.error);
        assert_eq!(report.passed_phases, 10);
    }

    #[test]
    fn hybrid_signing_key_signs_valid_ovb_bundle() {
        let kp = generate_hybrid_keypair().expect("hybrid keygen");
        let bundle = build_ovb_bundle(&sample_spec(), &kp.signing_key).expect("build bundle");
        let pk_hex = encode_hex(&kp.verifying_key.ml_dsa_bytes());
        let tr = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("tr");
        let report = verify_ovb_bundle_with_trust_root(&bundle, Some(&tr));
        assert!(report.ok, "unexpected failure: {:?}", report.error);
        assert_eq!(report.passed_phases, 10);
    }

    #[test]
    fn external_ovb_signer_delegates_to_callback() {
        let inner = LocalMlDsa65Signer::generate().expect("keygen");
        let pk = inner.public_key_bytes();
        let external = ExternalOvbSigner::new_with_context("mock-hsm", &pk, move |msg, ctx| {
            inner.sign_with_context(msg, ctx)
        })
        .expect("external signer");
        assert_eq!(external.provider_name(), "mock-hsm");

        let bundle = build_ovb_bundle(&sample_spec(), &external).expect("build bundle");
        let tr = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk))).expect("tr");
        let report = verify_ovb_bundle_with_trust_root(&bundle, Some(&tr));
        assert!(report.ok, "unexpected failure: {:?}", report.error);
    }

    #[test]
    fn save_keypair_files_refuses_overwrite_without_force_and_preserves_bytes() {
        let first = LocalMlDsa65Signer::generate().expect("keygen 1");
        let second = LocalMlDsa65Signer::generate().expect("keygen 2");
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("signer.key");
        let pub_path = dir.path().join("signer.pub");

        first
            .save_keypair_files(&key_path, &pub_path, false)
            .expect("initial save");

        let orig_key_bytes = fs::read(&key_path).expect("read original key");
        let orig_pub_bytes = fs::read(&pub_path).expect("read original pub");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "private key must have mode 0600");
        }

        // Collision on key_path (and pub_path) must fail with AlreadyExists and preserve bytes.
        let err = second
            .save_keypair_files(&key_path, &pub_path, false)
            .expect_err("must refuse overwrite when overwrite=false");
        let msg = err.to_string();
        assert!(
            msg.contains("AlreadyExists") && msg.contains("--force"),
            "unexpected error message: {msg}"
        );
        assert_eq!(fs::read(&key_path).unwrap(), orig_key_bytes);
        assert_eq!(fs::read(&pub_path).unwrap(), orig_pub_bytes);

        // Collision only on pub_path must fail and not leave behind a stray new key_path.
        let new_key_path = dir.path().join("fresh.key");
        let err_pub = second
            .save_keypair_files(&new_key_path, &pub_path, false)
            .expect_err("must refuse overwrite when pub_path exists");
        assert!(err_pub.to_string().contains("AlreadyExists"));
        assert!(
            !new_key_path.exists(),
            "stray private key must be cleaned up"
        );
        assert_eq!(fs::read(&pub_path).unwrap(), orig_pub_bytes);

        // With overwrite=true, both files are replaced and Unix mode remains 0600.
        second
            .save_keypair_files(&key_path, &pub_path, true)
            .expect("overwrite with force");
        assert_ne!(fs::read(&key_path).unwrap(), orig_key_bytes);
        assert_ne!(fs::read(&pub_path).unwrap(), orig_pub_bytes);
        let reloaded = LocalMlDsa65Signer::load_from_file(&key_path).expect("reload overwritten");
        assert_eq!(reloaded.public_key_hex(), second.public_key_hex());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "overwritten private key must keep mode 0600");
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_from_file_rejects_permissive_0644_key() {
        use std::os::unix::fs::PermissionsExt;

        let signer = LocalMlDsa65Signer::generate().expect("keygen");
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("permissive.key");
        let pub_path = dir.path().join("permissive.pub");

        signer
            .save_keypair_files(&key_path, &pub_path, false)
            .expect("save keypair");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 on key");

        let err = match LocalMlDsa65Signer::load_from_file(&key_path) {
            Err(err) => err,
            Ok(_) => panic!("chave privada ML-DSA-65 com modo 0644 deve ser rejeitada"),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("0600") && msg.contains("0644"),
            "mensagem de erro deve apontar permissão 0644 > 0600, obtido: {msg}"
        );
    }

    #[test]
    fn load_from_file_rejects_oversized_key_file() {
        let signer = LocalMlDsa65Signer::generate().expect("keygen");
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("oversized.key");
        let padded_pem = format!(
            "{}{}",
            " ".repeat(MAX_SIGNING_KEY_FILE_BYTES + 64),
            signer.to_pem()
        );
        fs::write(&key_path, padded_pem).expect("write oversized padded pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 on oversized key");
        }

        let err = match LocalMlDsa65Signer::load_from_file(&key_path) {
            Err(err) => err,
            Ok(_) => {
                panic!("arquivo de chave acima de MAX_SIGNING_KEY_FILE_BYTES deve ser rejeitado")
            }
        };
        let msg = err.to_string();
        assert!(
            msg.contains("limite máximo"),
            "mensagem de erro deve indicar limite máximo excedido, obtido: {msg}"
        );
    }
}
