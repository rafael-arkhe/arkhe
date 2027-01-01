//! Carregamento estrito de arquivos de segredo e chaves criptográficas provisionadas.
//!
//! Todas as rotinas aplicam falha fechada (fail-closed):
//! - Exigem arquivo regular existente com permissões não mais amplas que `0o600` em Unix;
//! - Zeram buffers secretos em memória (`zeroize::Zeroizing`) após decodificação;
//! - Rejeitam sementes de teste conhecidas ou degeneradas (por exemplo, todos os bytes iguais).

use std::path::Path;

use arkhe_core::strict_json::{from_slice_strict, DEFAULT_MAX_JSON_DEPTH};
use arkhe_evidence_client::EvidenceClientError;
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey, ML_DSA_65_SK_LEN};
use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// Tamanho máximo (em bytes) aceito ao carregar um arquivo de segredo/chave em [`load_secret_bytes_strict`].
pub const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Tamanho máximo (em bytes) aceito ao carregar cadeias de certificados PEM ou bundles de CA.
pub const MAX_PEM_CERT_BUNDLE_BYTES: usize = 256 * 1024;

/// Tamanho máximo (em bytes) aceito ao carregar arquivos JSON de configuração e atestação em disco.
pub const MAX_CONFIG_JSON_BYTES: usize = 1024 * 1024;

/// Desserializa `bytes` em `T` aplicando parse JSON estrito AACA-F0.1
/// ([`arkhe_core::strict_json::from_slice_strict`]) com profundidade máxima padrão
/// ([`arkhe_core::strict_json::DEFAULT_MAX_JSON_DEPTH`]).
///
/// Rejeita chaves duplicadas (incluindo escapes Unicode equivalentes e colisões NFC),
/// profundidade de aninhamento excessiva e tokens remanescentes após o valor raiz.
pub fn decode_strict_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, EvidenceClientError> {
    from_slice_strict(bytes, DEFAULT_MAX_JSON_DEPTH)
        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))
}

/// Lê até `max_bytes` de `path` via `File::open` + `.take(max_bytes + 1)`,
/// falhando fechado (`Rejected`) se o arquivo exceder o limite configurado.
pub fn read_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, EvidenceClientError> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|e| {
        EvidenceClientError::Io(format!("falha ao ler {label} '{}': {e}", path.display()))
    })?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|e| {
        EvidenceClientError::Io(format!("falha ao ler {label} '{}': {e}", path.display()))
    })?;
    if bytes.len() > max_bytes {
        return Err(EvidenceClientError::Rejected(format!(
            "{label} '{}' excede o limite máximo de {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Lê até `max_bytes` de `path` como UTF-8 via [`read_file_bounded`],
/// falhando fechado se o arquivo exceder o limite configurado.
pub fn read_file_to_string_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, EvidenceClientError> {
    let bytes = read_file_bounded(path, max_bytes, label)?;
    String::from_utf8(bytes).map_err(|e| {
        EvidenceClientError::Io(format!(
            "{label} '{}' não contém UTF-8 válido: {e}",
            path.display()
        ))
    })
}

/// Sincroniza o diretório pai de `path` (`fsync`) após `std::fs::rename` atômico em Unix.
pub fn sync_parent_dir(path: &Path) -> Result<(), EvidenceClientError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = std::fs::File::open(parent).map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha ao abrir diretório pai '{}' para sincronização: {e}",
                parent.display()
            ))
        })?;
        dir.sync_all().map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha ao sincronizar diretório pai '{}': {e}",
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

/// Lê um arquivo de segredo verificando estritamente permissões `0o600` (ou mais restritas) em Unix.
///
/// Rejeita arquivos inexistentes, não regulares (como diretórios ou FIFOs) ou com
/// bits de permissão de grupo, outros ou execução habilitados (`mode & 0o177 != 0`).
pub fn load_secret_bytes_strict(path: &Path) -> Result<Zeroizing<Vec<u8>>, EvidenceClientError> {
    use std::io::Read;

    let meta = std::fs::metadata(path).map_err(|e| {
        EvidenceClientError::Io(format!(
            "falha ao inspecionar arquivo de segredo '{}': {e}",
            path.display()
        ))
    })?;

    if !meta.is_file() {
        return Err(EvidenceClientError::Rejected(format!(
            "caminho de segredo '{}' não é um arquivo regular",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o177) != 0 {
            return Err(EvidenceClientError::Rejected(format!(
                "arquivo de segredo '{}' possui permissões {:04o} mais amplas que 0600",
                path.display(),
                mode
            )));
        }
    }

    let file = std::fs::File::open(path).map_err(|e| {
        EvidenceClientError::Io(format!(
            "falha ao ler arquivo de segredo '{}': {e}",
            path.display()
        ))
    })?;
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = (MAX_SECRET_FILE_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes).map_err(|e| {
        EvidenceClientError::Io(format!(
            "falha ao ler arquivo de segredo '{}': {e}",
            path.display()
        ))
    })?;

    if bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(EvidenceClientError::Rejected(format!(
            "arquivo de segredo '{}' excede o limite máximo de {MAX_SECRET_FILE_BYTES} bytes",
            path.display()
        )));
    }

    if bytes.is_empty() {
        return Err(EvidenceClientError::Rejected(format!(
            "arquivo de segredo '{}' está vazio",
            path.display()
        )));
    }

    Ok(bytes)
}

/// Carrega um token de autenticação Bearer a partir de arquivo com permissões `0o600`.
pub fn load_auth_token_file(path: &Path) -> Result<Zeroizing<String>, EvidenceClientError> {
    let raw = load_secret_bytes_strict(path)?;
    let text = std::str::from_utf8(&raw).map_err(|e| {
        EvidenceClientError::Rejected(format!(
            "arquivo de token '{}' não contém UTF-8 válido: {e}",
            path.display()
        ))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(EvidenceClientError::Rejected(format!(
            "arquivo de token '{}' está vazio após remoção de espaços",
            path.display()
        )));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Retorna `true` se a semente de 32 bytes corresponde a uma constante degenerada/de teste
/// (por exemplo, todos os bytes idênticos como `[0x00; 32]`, `[0x01; 32]`, `[0x42; 32]`, `[0xff; 32]`,
/// ou sequência aritmética trivial `0..32`).
fn is_rejected_test_seed(seed: &[u8; 32]) -> bool {
    if seed.iter().all(|&b| b == seed[0]) {
        return true;
    }
    if seed.iter().enumerate().all(|(i, &b)| b == i as u8) {
        return true;
    }
    false
}

/// Decodifica uma semente secreta de 32 bytes a partir de bytes brutos (32 bytes) ou hexadecimal (64 caracteres).
fn decode_32_byte_secret(
    raw: &[u8],
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, EvidenceClientError> {
    if raw.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(raw);
        return Ok(seed);
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|e| {
                EvidenceClientError::Crypto(format!(
                    "hexadecimal inválido no arquivo de chave '{}': {e}",
                    path.display()
                ))
            })?);
            if decoded.len() == 32 {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&decoded);
                return Ok(seed);
            }
        }
    }

    Err(EvidenceClientError::Crypto(format!(
        "arquivo de chave '{}' deve conter 32 bytes brutos ou 64 caracteres hexadecimais (recebido {} bytes)",
        path.display(),
        raw.len()
    )))
}

/// Carrega uma chave privada Ed25519 a partir de um arquivo provisionado com permissões `0o600`.
///
/// Aceita 32 bytes brutos ou 64 caracteres hexadecimais, rejeita sementes de teste conhecidas
/// e zera os buffers intermediários em memória após a construção da chave.
pub fn load_ed25519_signing_key_file(path: &Path) -> Result<SigningKey, EvidenceClientError> {
    let raw = load_secret_bytes_strict(path)?;
    let seed = decode_32_byte_secret(&raw, path)?;
    if is_rejected_test_seed(&seed) {
        return Err(EvidenceClientError::Rejected(format!(
            "arquivo de chave Ed25519 '{}' contém semente de teste/constante proibida",
            path.display()
        )));
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// Carrega uma chave privada `ML-DSA-65` a partir de um arquivo provisionado com permissões `0o600`.
///
/// Aceita:
/// - chave privada FIPS 204 completa (`4032` bytes brutos ou `8064` caracteres hexadecimais), ou
/// - semente `xi` de 32 bytes (`32` bytes brutos ou `64` caracteres hexadecimais), derivada via
///   [`keygen_ml_dsa_65_from_seed`].
///
/// Rejeita sementes de teste/degeneradas e zera os buffers intermediários após carregamento.
pub fn load_ml_dsa_65_signing_key_file(
    path: &Path,
) -> Result<MlDsa65PrivateKey, EvidenceClientError> {
    let raw = load_secret_bytes_strict(path)?;

    // Caso 1: chave privada completa em bytes brutos (4032 bytes).
    if raw.len() == ML_DSA_65_SK_LEN {
        if raw.iter().all(|&b| b == raw[0]) {
            return Err(EvidenceClientError::Rejected(format!(
                "arquivo de chave ML-DSA-65 '{}' contém bytes degenerados proibidos",
                path.display()
            )));
        }
        return MlDsa65PrivateKey::from_bytes(&raw).map_err(|e| {
            EvidenceClientError::Crypto(format!(
                "chave privada ML-DSA-65 inválida em '{}': {e}",
                path.display()
            ))
        });
    }

    // Caso 2: chave privada completa em hexadecimal (8064 caracteres).
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == ML_DSA_65_SK_LEN * 2 {
            let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|e| {
                EvidenceClientError::Crypto(format!(
                    "hexadecimal ML-DSA-65 inválido em '{}': {e}",
                    path.display()
                ))
            })?);
            if decoded.iter().all(|&b| b == decoded[0]) {
                return Err(EvidenceClientError::Rejected(format!(
                    "arquivo de chave ML-DSA-65 '{}' contém bytes degenerados proibidos",
                    path.display()
                )));
            }
            return MlDsa65PrivateKey::from_bytes(&decoded).map_err(|e| {
                EvidenceClientError::Crypto(format!(
                    "chave privada ML-DSA-65 inválida em '{}': {e}",
                    path.display()
                ))
            });
        }
    }

    // Caso 3: semente xi de 32 bytes (bruta ou hexadecimal).
    let seed = decode_32_byte_secret(&raw, path)?;
    if is_rejected_test_seed(&seed) {
        return Err(EvidenceClientError::Rejected(format!(
            "arquivo de semente ML-DSA-65 '{}' contém semente de teste/constante proibida",
            path.display()
        )));
    }
    let (_pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
    Ok(sk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_with_mode(path: &Path, data: &[u8], mode: u32) {
        std::fs::write(path, data).expect("write secret fixture");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("chmod secret fixture");
    }

    fn non_trivial_seed(tag: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = tag
                .wrapping_mul(31)
                .wrapping_add((i as u8).wrapping_mul(17));
        }
        out
    }

    #[test]
    fn rejects_missing_and_permissive_key_files() {
        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing.key");
        assert!(matches!(
            load_ed25519_signing_key_file(&missing),
            Err(EvidenceClientError::Io(_))
        ));

        let seed = non_trivial_seed(7);
        for bad_mode in [0o644, 0o640, 0o660, 0o700, 0o604] {
            let p = dir.path().join(format!("key_{bad_mode:o}.bin"));
            write_with_mode(&p, &seed, bad_mode);
            let err = load_ed25519_signing_key_file(&p)
                .expect_err("permissão mais ampla que 0600 deve ser rejeitada");
            assert!(matches!(err, EvidenceClientError::Rejected(_)));
        }
    }

    #[test]
    fn rejects_known_hardcoded_test_seeds() {
        let dir = TempDir::new().expect("tempdir");
        for byte in [0x00u8, 0x01, 0x02, 0x03, 0x42, 0xff] {
            let p = dir.path().join(format!("test_seed_{byte:02x}.bin"));
            write_with_mode(&p, &[byte; 32], 0o600);
            assert!(matches!(
                load_ed25519_signing_key_file(&p),
                Err(EvidenceClientError::Rejected(_))
            ));
            assert!(matches!(
                load_ml_dsa_65_signing_key_file(&p),
                Err(EvidenceClientError::Rejected(_))
            ));
        }
    }

    #[test]
    fn loads_valid_0600_ed25519_and_ml_dsa_65_keys() {
        let dir = TempDir::new().expect("tempdir");
        let ed_seed = non_trivial_seed(11);
        let ed_raw = dir.path().join("ed_raw.key");
        write_with_mode(&ed_raw, &ed_seed, 0o600);
        let k1 = load_ed25519_signing_key_file(&ed_raw).expect("load raw ed25519");

        let ed_hex = dir.path().join("ed_hex.key");
        write_with_mode(
            &ed_hex,
            format!("{}\n", hex::encode(ed_seed)).as_bytes(),
            0o400,
        );
        let k2 = load_ed25519_signing_key_file(&ed_hex).expect("load hex ed25519");
        assert_eq!(k1.verifying_key().to_bytes(), k2.verifying_key().to_bytes());

        let mldsa_seed = non_trivial_seed(29);
        let mldsa_path = dir.path().join("mldsa_seed.key");
        write_with_mode(&mldsa_path, hex::encode(mldsa_seed).as_bytes(), 0o600);
        let sk = load_ml_dsa_65_signing_key_file(&mldsa_path).expect("load ml-dsa-65 seed");

        let mldsa_full_path = dir.path().join("mldsa_full.key");
        write_with_mode(&mldsa_full_path, &sk.to_bytes(), 0o600);
        let sk_full =
            load_ml_dsa_65_signing_key_file(&mldsa_full_path).expect("load ml-dsa-65 full bytes");
        assert_eq!(sk.public_key().to_bytes(), sk_full.public_key().to_bytes());
    }
}
