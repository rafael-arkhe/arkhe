//! Fronteira de assinatura em enclave TEE/HSM (`ML-DSA-65` não exportável),
//! geração de quote Intel TDX DCAP, selagem derivada de hardware e relógio
//! estritamente monotônico do enclave.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_evidence_client::SignedCheckpoint;
use arkhe_evidence_client::{
    EvidenceClientError, PinnedEnclaveTrust, TeeAttestationEvidence, TeePlatform, TrustedWitness,
    ML_DSA_65_CTX,
};
#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey};
use arkhe_tee::{derive_report_data, generate_tdx_quote, parse_tdx_quote, REPORT_DATA_LEN};
#[cfg(any(test, feature = "local-dev-simulator"))]
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rand::rngs::SysRng;
use rand::TryRng as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Separador de domínio para derivação de chave de selagem do enclave.
const SEALING_KEY_DOMAIN: &str = "arkhe-evidence-service/tdx-sealing-key/v1";
/// Separador de domínio para o fluxo de cifra BLAKE3 da selagem de chave.
const SEALING_STREAM_DOMAIN: &str = "arkhe-evidence-service/tdx-seal-stream/v1";
/// Separador de domínio para o MAC autenticado da selagem de chave.
const SEALING_MAC_DOMAIN: &str = "arkhe-evidence-service/tdx-seal-mac/v1";

/// Relógio estritamente monotônico pertencente ao enclave evidencial.
///
/// Jamais aceita carimbos de tempo fornecidos pelo host operacional: cada
/// evento recebe `max(wall_clock_enclave, ultimo + 1)`.
#[derive(Debug)]
pub struct MonotonicEnclaveClock {
    last_timestamp: AtomicU64,
}

impl MonotonicEnclaveClock {
    /// Cria um novo relógio monotônico de enclave inicializado no instante atual.
    pub fn new() -> Self {
        let now = current_enclave_unix_secs();
        Self {
            last_timestamp: AtomicU64::new(now),
        }
    }

    /// Cria um relógio inicializado com um valor base específico (útil em testes).
    pub fn with_initial(initial: u64) -> Self {
        Self {
            last_timestamp: AtomicU64::new(initial),
        }
    }

    /// Emite o próximo carimbo estritamente crescente (`> 0` e `> anterior`).
    pub fn next_timestamp(&self) -> u64 {
        let wall = current_enclave_unix_secs();
        loop {
            let prev = self.last_timestamp.load(Ordering::SeqCst);
            let next = wall.max(prev.saturating_add(1)).max(1);
            if self
                .last_timestamp
                .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return next;
            }
        }
    }
}

impl Default for MonotonicEnclaveClock {
    fn default() -> Self {
        Self::new()
    }
}

fn current_enclave_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
        .max(1)
}

/// Contrato de assinatura em hardware/enclave TEE ou HSM.
///
/// A chave privada `ML-DSA-65` permanece selada dentro da implementação e não
/// existe método para exportá-la ou serializá-la para fora do enclave.
pub trait EnclaveSigner: Send + Sync {
    /// Plataforma de hardware que custodía a chave.
    fn platform(&self) -> TeePlatform;

    /// Chave pública `ML-DSA-65` em hexadecimal.
    fn public_key_hex(&self) -> &str;

    /// Evidência de atestação remota vinculando medição do enclave e chave pública.
    fn attestation(&self) -> TeeAttestationEvidence;

    /// Assina os bytes canônicos do checkpoint usando a chave `ML-DSA-65` selada.
    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError>;
}

/// Provedor de quotes Intel TDX DCAP a partir de `report_data` (64 bytes).
pub trait TdxQuoteProvider: Send + Sync {
    /// Solicita uma quote Intel TDX DCAP bruta vinculando `report_data`.
    fn get_tdx_quote(
        &self,
        report_data: &[u8; REPORT_DATA_LEN],
    ) -> Result<Vec<u8>, EvidenceClientError>;
}

/// Provedor de produção que obtém quotes Intel TDX reais via Linux TSM configfs
/// (`/sys/kernel/config/tsm/report`) ou `/dev/tdx-guest`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxTdxQuoteProvider;

impl TdxQuoteProvider for LinuxTdxQuoteProvider {
    fn get_tdx_quote(
        &self,
        report_data: &[u8; REPORT_DATA_LEN],
    ) -> Result<Vec<u8>, EvidenceClientError> {
        generate_tdx_quote(report_data).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!(
                "falha ao gerar quote Intel TDX de hardware: {e}"
            ))
        })
    }
}

/// Provedor de chave de selagem derivada de hardware TEE para persistir
/// sementes `ML-DSA-65` cifradas entre reinicializações do enclave.
///
/// A chave privada bruta nunca é gravada em armazenamento não cifrado do host.
pub trait HardwareSealingKeyProvider: Send + Sync {
    /// Deriva uma chave simétrica de 32 bytes vinculada ao contexto do hardware/enclave.
    fn derive_sealing_key(&self, context: &[u8]) -> Result<[u8; 32], EvidenceClientError>;
}

/// Provedor de selagem derivado de uma quote Intel TDX de inicialização (`MRTD` +
/// `MR_OWNER` + `MR_CONFIG_ID` + entropia selada do enclave), garantindo que o
/// blob selado fique vinculado criptograficamente à medição do enclave.
pub struct TdxHardwareSealingKeyProvider {
    hardware_secret: [u8; 32],
}

impl TdxHardwareSealingKeyProvider {
    /// Deriva o provedor de selagem a partir de uma quote TDX de boot e um segredo
    /// derivado de hardware/KMS interno do enclave (nunca gravado em disco).
    pub fn from_tdx_quote_and_secret(
        boot_quote_bytes: &[u8],
        hardware_secret: [u8; 32],
    ) -> Result<Self, EvidenceClientError> {
        let meta = parse_tdx_quote(boot_quote_bytes).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!(
                "falha ao analisar quote TDX para derivação de chave de selagem: {e}"
            ))
        })?;
        let mut hasher = blake3::Hasher::new_derive_key(SEALING_KEY_DOMAIN);
        hasher.update(&hardware_secret);
        hasher.update(meta.mr_td.as_bytes());
        hasher.update(meta.mr_config_id.as_bytes());
        hasher.update(meta.mr_owner.as_bytes());
        hasher.update(meta.mr_owner_config.as_bytes());
        let derived = *hasher.finalize().as_bytes();
        Ok(Self {
            hardware_secret: derived,
        })
    }

    /// Constrói a partir de uma chave de selagem de 32 bytes já derivada por hardware/TSM.
    pub fn from_raw_key(hardware_secret: [u8; 32]) -> Self {
        Self { hardware_secret }
    }
}

impl Drop for TdxHardwareSealingKeyProvider {
    fn drop(&mut self) {
        self.hardware_secret.zeroize();
    }
}

impl HardwareSealingKeyProvider for TdxHardwareSealingKeyProvider {
    fn derive_sealing_key(&self, context: &[u8]) -> Result<[u8; 32], EvidenceClientError> {
        let mut hasher = blake3::Hasher::new_derive_key(SEALING_KEY_DOMAIN);
        hasher.update(&self.hardware_secret);
        hasher.update(context);
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Tamanho máximo (em bytes) aceito ao carregar um [`SealedKeyBlob`] selado em disco.
pub const MAX_SEALED_KEY_BLOB_BYTES: usize = 16 * 1024;

/// Blob autenticado e cifrado contendo a semente `ML-DSA-65` selada por hardware.
///
/// Usa fluxo cifrado BLAKE3 com nonce aleatório de 24 bytes + MAC BLAKE3 autenticado
/// (verificado em tempo constante) cobrindo versão, contexto AAD, nonce e texto cifrado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedKeyBlob {
    /// Versão do formato do blob selado (`1`).
    pub version: u32,
    /// Nonce aleatório de 24 bytes em hexadecimal.
    pub nonce_hex: String,
    /// Semente `ML-DSA-65` cifrada (32 bytes) em hexadecimal.
    pub ciphertext_hex: String,
    /// Tag MAC BLAKE3 de 32 bytes em hexadecimal.
    pub tag_hex: String,
}

impl SealedKeyBlob {
    /// Sela uma semente de 32 bytes usando a chave derivada de hardware e `aad`.
    pub fn seal(
        sealing_key: &[u8; 32],
        aad: &[u8],
        seed: &[u8; 32],
    ) -> Result<Self, EvidenceClientError> {
        let mut nonce = [0u8; 24];
        SysRng.try_fill_bytes(&mut nonce).map_err(|e| {
            EvidenceClientError::Crypto(format!("falha ao gerar nonce aleatório do SO: {e}"))
        })?;

        let mut keystream = derive_keystream(sealing_key, &nonce);
        let mut ciphertext = [0u8; 32];
        for i in 0..32 {
            ciphertext[i] = seed[i] ^ keystream[i];
        }
        keystream.zeroize();

        let tag = compute_seal_mac(sealing_key, 1, aad, &nonce, &ciphertext);

        Ok(Self {
            version: 1,
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            tag_hex: hex::encode(tag),
        })
    }

    /// Dessela e autentica a semente de 32 bytes, falhando fechado se a tag MAC
    /// ou o contexto AAD não conferirem.
    pub fn unseal(
        &self,
        sealing_key: &[u8; 32],
        aad: &[u8],
    ) -> Result<[u8; 32], EvidenceClientError> {
        if self.version != 1 {
            return Err(EvidenceClientError::Crypto(format!(
                "versão de blob selado não suportada: {}",
                self.version
            )));
        }
        let nonce_bytes = hex::decode(&self.nonce_hex)
            .map_err(|e| EvidenceClientError::Crypto(format!("nonce selado inválido: {e}")))?;
        let nonce: [u8; 24] = nonce_bytes.try_into().map_err(|_| {
            EvidenceClientError::Crypto("nonce selado deve ter 24 bytes".to_string())
        })?;
        let ct_bytes = hex::decode(&self.ciphertext_hex)
            .map_err(|e| EvidenceClientError::Crypto(format!("ciphertext selado inválido: {e}")))?;
        let ciphertext: [u8; 32] = ct_bytes.try_into().map_err(|_| {
            EvidenceClientError::Crypto("ciphertext selado deve ter 32 bytes".to_string())
        })?;
        let tag_bytes = hex::decode(&self.tag_hex)
            .map_err(|e| EvidenceClientError::Crypto(format!("tag MAC selada inválida: {e}")))?;
        let provided_tag: [u8; 32] = tag_bytes.try_into().map_err(|_| {
            EvidenceClientError::Crypto("tag MAC selada deve ter 32 bytes".to_string())
        })?;

        let expected_tag = compute_seal_mac(sealing_key, self.version, aad, &nonce, &ciphertext);
        if !bool::from(provided_tag.ct_eq(&expected_tag)) {
            return Err(EvidenceClientError::Crypto(
                "falha na autenticação do blob selado (chave de hardware ou AAD divergente)"
                    .to_string(),
            ));
        }

        let mut keystream = derive_keystream(sealing_key, &nonce);
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ciphertext[i] ^ keystream[i];
        }
        keystream.zeroize();
        Ok(seed)
    }
}

fn derive_keystream(sealing_key: &[u8; 32], nonce: &[u8; 24]) -> [u8; 32] {
    let mut subkey = blake3::derive_key(SEALING_STREAM_DOMAIN, sealing_key);
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    hasher.update(nonce);
    let out = *hasher.finalize().as_bytes();
    subkey.zeroize();
    out
}

fn compute_seal_mac(
    sealing_key: &[u8; 32],
    version: u32,
    aad: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8; 32],
) -> [u8; 32] {
    let mut mac_key = blake3::derive_key(SEALING_MAC_DOMAIN, sealing_key);
    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(&version.to_be_bytes());
    hasher.update(&(aad.len() as u64).to_be_bytes());
    hasher.update(aad);
    hasher.update(nonce);
    hasher.update(ciphertext);
    let tag = *hasher.finalize().as_bytes();
    mac_key.zeroize();
    tag
}

/// Assinador de enclave Intel TDX nativo com chave `ML-DSA-65` gerada ou desselada
/// exclusivamente dentro da memória do convidado TDX e quote DCAP real obtida via
/// Linux TSM configfs (`/sys/kernel/config/tsm/report`) ou `/dev/tdx-guest`.
pub struct TdxEnclaveSigner {
    enclave_measurement_hex: String,
    rtmrs_hex: Vec<String>,
    public_key_hex: String,
    /// Chave privada `ML-DSA-65` não exportável (sem getter público).
    secret_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
}

impl TdxEnclaveSigner {
    /// Gera um novo par `ML-DSA-65` dentro do enclave TDX usando o provedor padrão
    /// de hardware Linux ([`LinuxTdxQuoteProvider`]).
    pub fn generate_hardware() -> Result<Self, EvidenceClientError> {
        Self::generate_with_provider(&LinuxTdxQuoteProvider)
    }

    /// Gera um novo par `ML-DSA-65` dentro do enclave TDX e solicita a quote DCAP
    /// ao `quote_provider` informado, vinculando `report_data = arkhe_tee::derive_report_data(&pk)`.
    pub fn generate_with_provider(
        quote_provider: &dyn TdxQuoteProvider,
    ) -> Result<Self, EvidenceClientError> {
        let mut seed = [0u8; 32];
        SysRng.try_fill_bytes(&mut seed).map_err(|e| {
            EvidenceClientError::Crypto(format!("falha ao gerar semente aleatória do SO: {e}"))
        })?;
        let res = Self::from_seed_and_quote_provider(&seed, quote_provider);
        seed.zeroize();
        res
    }

    /// Carrega um par `ML-DSA-65` selado de `sealed_key_path` (ou gera e sela um novo
    /// caso o arquivo não exista), usando exclusivamente a chave derivada de hardware
    /// do `sealing_provider`. Nenhum byte em texto claro da chave privada toca o disco.
    pub fn load_or_generate_sealed(
        sealed_key_path: &Path,
        quote_provider: &dyn TdxQuoteProvider,
        sealing_provider: &dyn HardwareSealingKeyProvider,
    ) -> Result<Self, EvidenceClientError> {
        let aad = b"arkhe-tdx-ml-dsa-65-enclave-key-v1";
        let mut sealing_key = sealing_provider.derive_sealing_key(aad)?;

        let mut seed = if sealed_key_path.exists() {
            let raw = crate::keys::read_file_bounded(
                sealed_key_path,
                MAX_SEALED_KEY_BLOB_BYTES,
                "chave selada",
            )
            .inspect_err(|_| {
                sealing_key.zeroize();
            })?;
            let blob: SealedKeyBlob = crate::decode_strict_json(&raw).map_err(|e| {
                sealing_key.zeroize();
                EvidenceClientError::Serialization(format!("blob de chave selada inválido: {e}"))
            })?;
            let unsealed = blob.unseal(&sealing_key, aad);
            sealing_key.zeroize();
            unsealed?
        } else {
            let mut fresh_seed = [0u8; 32];
            SysRng.try_fill_bytes(&mut fresh_seed).map_err(|e| {
                sealing_key.zeroize();
                EvidenceClientError::Crypto(format!("falha ao gerar semente aleatória do SO: {e}"))
            })?;
            let blob = SealedKeyBlob::seal(&sealing_key, aad, &fresh_seed);
            sealing_key.zeroize();
            let blob = match blob {
                Ok(b) => b,
                Err(e) => {
                    fresh_seed.zeroize();
                    return Err(e);
                }
            };
            if let Err(e) = persist_sealed_blob(sealed_key_path, &blob) {
                fresh_seed.zeroize();
                return Err(e);
            }
            fresh_seed
        };

        let signer_res = Self::from_seed_and_quote_provider(&seed, quote_provider);
        seed.zeroize();
        signer_res
    }

    fn from_seed_and_quote_provider(
        seed: &[u8; 32],
        quote_provider: &dyn TdxQuoteProvider,
    ) -> Result<Self, EvidenceClientError> {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(seed);
        let pk_bytes = pk.to_bytes();
        let public_key_hex = hex::encode(pk_bytes);

        let report_data = derive_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);

        let raw_quote = quote_provider.get_tdx_quote(&report_data)?;
        let meta = parse_tdx_quote(&raw_quote).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!(
                "quote Intel TDX retornada pelo hardware é inválida: {e}"
            ))
        })?;
        if !meta.report_data_matches(&pk_bytes) {
            return Err(EvidenceClientError::AttestationFailed(
                "report_data da quote Intel TDX não corresponde à chave pública ML-DSA-65 gerada"
                    .to_string(),
            ));
        }

        let enclave_measurement_hex = meta.mr_td_hex();
        let rtmrs_hex = meta.rtmrs.iter().map(|r| r.to_hex()).collect();
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: enclave_measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: Some(raw_quote),
        };

        Ok(Self {
            enclave_measurement_hex,
            rtmrs_hex,
            public_key_hex,
            secret_key: sk,
            attestation,
        })
    }

    /// Medição `MRTD` extraída da quote Intel TDX de hardware em hexadecimal.
    pub fn mr_td_hex(&self) -> &str {
        &self.enclave_measurement_hex
    }

    /// Medições `RTMR0..RTMR3` extraídas da quote Intel TDX em hexadecimal.
    pub fn rtmrs_hex(&self) -> &[String] {
        &self.rtmrs_hex
    }

    /// Constrói a política [`PinnedEnclaveTrust`] para este enclave Intel TDX,
    /// exigindo verificação de quote DCAP real com `CollateralPolicy::FailClosedOnStale`.
    pub fn pinned_trust(
        &self,
        trusted_witnesses: Vec<TrustedWitness>,
        witness_quorum_threshold: usize,
        tdx_pccs_url: Option<String>,
        tdx_collateral_cache_dir: Option<String>,
        tdx_collateral_ttl_secs: Option<u64>,
        tdx_offline_cache_only: bool,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: TeePlatform::IntelTdx,
            expected_measurement_hex: self.enclave_measurement_hex.clone(),
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: self.public_key_hex.clone(),
            trusted_witnesses,
            witness_quorum_threshold,
            expected_rtmr_hex: Some(self.rtmrs_hex.clone()),
            tdx_pccs_url,
            tdx_collateral_cache_dir,
            tdx_collateral_ttl_secs,
            tdx_offline_cache_only,
            require_hardware_tdx_quote: true,
        }
    }
}

impl EnclaveSigner for TdxEnclaveSigner {
    fn platform(&self) -> TeePlatform {
        TeePlatform::IntelTdx
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn attestation(&self) -> TeeAttestationEvidence {
        self.attestation.clone()
    }

    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError> {
        let sig = self.secret_key.sign(message, ML_DSA_65_CTX).map_err(|e| {
            EvidenceClientError::Crypto(format!(
                "falha na assinatura ML-DSA-65 dentro do enclave TDX: {e}"
            ))
        })?;
        Ok(hex::encode(sig))
    }
}

fn persist_sealed_blob(path: &Path, blob: &SealedKeyBlob) -> Result<(), EvidenceClientError> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(blob)
        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;

    let tmp_path = path.with_extension("sealed.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    std::fs::rename(&tmp_path, path).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    crate::keys::sync_parent_dir(path)?;
    Ok(())
}

/// Implementação simulada em memória de [`EnclaveSigner`] mantendo a chave privada `ML-DSA-65`
/// encapsulada sem método de exportação, vinculada via `arkhe_tee::derive_report_data`.
///
/// Disponível exclusivamente em testes ou com a feature `local-dev-simulator`
/// (bloqueada em builds de produção por `compile_error!`).
#[cfg(any(test, feature = "local-dev-simulator"))]
pub struct SealedEnclaveSigner {
    platform: TeePlatform,
    enclave_measurement_hex: String,
    public_key_hex: String,
    /// Chave privada `ML-DSA-65` não exportável (nenhum getter público).
    secret_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
    attestation_root_public_key_hex: String,
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl SealedEnclaveSigner {
    /// Constrói um assinador selado a partir de uma chave privada `ML-DSA-65`
    /// e de uma chave raiz de atestação provisionadas externamente.
    pub fn from_provisioned_keys(
        platform: TeePlatform,
        enclave_measurement_hex: impl Into<String>,
        secret_key: MlDsa65PrivateKey,
        attestation_root_key: &SigningKey,
    ) -> Result<Self, EvidenceClientError> {
        let pk_bytes = secret_key.public_key().to_bytes();
        let public_key_hex = hex::encode(pk_bytes);

        let report_data = derive_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);
        let enclave_measurement_hex = enclave_measurement_hex.into();

        let att_msg = TeeAttestationEvidence::signing_bytes(
            platform,
            &enclave_measurement_hex,
            &report_data_hex,
        );
        let att_sig = attestation_root_key.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform,
            enclave_measurement_hex: enclave_measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };

        Ok(Self {
            platform,
            enclave_measurement_hex,
            public_key_hex,
            secret_key,
            attestation,
            attestation_root_public_key_hex: hex::encode(
                attestation_root_key.verifying_key().to_bytes(),
            ),
        })
    }

    /// Gera uma nova identidade selada `ML-DSA-65` em memória apenas para desenvolvimento
    /// local e testes (`test` ou feature `local-dev-simulator`).
    #[cfg(any(test, feature = "local-dev-simulator"))]
    pub fn generate(
        platform: TeePlatform,
        enclave_measurement_hex: impl Into<String>,
        attestation_root_key: &SigningKey,
    ) -> Result<Self, EvidenceClientError> {
        let (_pk, sk) = generate_ml_dsa_65_keypair().map_err(|e| {
            EvidenceClientError::Crypto(format!("falha ao gerar par ML-DSA-65 no enclave: {e}"))
        })?;
        Self::from_provisioned_keys(platform, enclave_measurement_hex, sk, attestation_root_key)
    }

    /// Constrói a política [`PinnedEnclaveTrust`] correspondente a este enclave
    /// simulado e ao conjunto de testemunhas confiáveis fornecido.
    pub fn pinned_trust(
        &self,
        trusted_witnesses: Vec<TrustedWitness>,
        witness_quorum_threshold: usize,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: self.platform,
            expected_measurement_hex: self.enclave_measurement_hex.clone(),
            attestation_root_public_key_hex: self.attestation_root_public_key_hex.clone(),
            pinned_public_key_hex: self.public_key_hex.clone(),
            trusted_witnesses,
            witness_quorum_threshold,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
        }
    }

    /// Constrói um [`SignedCheckpoint`] pré-testemunhas assinado no enclave.
    pub fn sign_checkpoint(
        &self,
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Result<SignedCheckpoint, EvidenceClientError> {
        let msg =
            SignedCheckpoint::signing_bytes(tree_size, mmr_root, latest_record_hash, timestamp);
        let signature_hex = self.sign_checkpoint_bytes(&msg)?;
        Ok(SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(latest_record_hash),
            timestamp,
            public_key_hex: self.public_key_hex.clone(),
            signature_hex,
            attestation: self.attestation.clone(),
            witness_cosignatures: Vec::new(),
        })
    }
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl EnclaveSigner for SealedEnclaveSigner {
    fn platform(&self) -> TeePlatform {
        self.platform
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn attestation(&self) -> TeeAttestationEvidence {
        self.attestation.clone()
    }

    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError> {
        let sig = self.secret_key.sign(message, ML_DSA_65_CTX).map_err(|e| {
            EvidenceClientError::Crypto(format!(
                "falha na assinatura ML-DSA-65 dentro do enclave: {e}"
            ))
        })?;
        Ok(hex::encode(sig))
    }
}
