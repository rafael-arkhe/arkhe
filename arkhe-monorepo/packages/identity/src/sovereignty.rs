//! Contratos e verificadores nativos de Soberania Federada (`P-01`, `P-02`, `P-03` e `P-05`).
//!
//! Todos os payloads desserializáveis aplicam `#[serde(deny_unknown_fields)]` e a crate
//! impõe `#![deny(unsafe_code)]`.

use crate::derivation::pqc;
use crate::error::IdentityError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256, Sha3_256};
use std::collections::HashSet;

/// Interface comum fail-closed para verificadores de Soberania Federada.
pub trait SovereigntyVerifier {
    /// Estrutura de entrada verificada.
    type Input;
    /// Recibo determinístico emitido apenas em caso de verificação bem-sucedida.
    type Receipt;

    /// Valida `input` no instante `now_unix_secs`, falhando fechado em qualquer violação.
    fn verify(
        &self,
        input: &Self::Input,
        now_unix_secs: u64,
    ) -> Result<Self::Receipt, IdentityError>;
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn update_len_prefixed(hasher: &mut impl Digest, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn fail_closed(control: &'static str, reason: impl Into<String>) -> IdentityError {
    IdentityError::Sovereignty {
        control,
        reason: reason.into(),
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(control: &'static str, field: &str, raw: &str) -> Result<Vec<u8>, IdentityError> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(fail_closed(
            control,
            format!("campo hexadecimal inválido ou vazio: {field}"),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for pair in chunks {
        let hi = decode_hex_nibble(pair[0])
            .ok_or_else(|| fail_closed(control, format!("caractere hex inválido em {field}")))?;
        let lo = decode_hex_nibble(pair[1])
            .ok_or_else(|| fail_closed(control, format!("caractere hex inválido em {field}")))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn parse_nonzero_evm_address(
    control: &'static str,
    field: &str,
    raw: &str,
) -> Result<[u8; 20], IdentityError> {
    if !raw.starts_with("0x") && !raw.starts_with("0X") {
        return Err(fail_closed(
            control,
            format!("endereço EVM sem prefixo 0x: {field}"),
        ));
    }
    let decoded = decode_hex(control, field, raw)?;
    let arr: [u8; 20] = decoded.try_into().map_err(|_| {
        fail_closed(
            control,
            format!("endereço EVM deve ter exatamente 20 bytes: {field}"),
        )
    })?;
    if arr.iter().all(|&b| b == 0) {
        return Err(fail_closed(
            control,
            format!("endereço EVM zero proibido: {field}"),
        ));
    }
    Ok(arr)
}

fn parse_nonzero_bytes32(
    control: &'static str,
    field: &str,
    raw: &str,
) -> Result<[u8; 32], IdentityError> {
    let decoded = decode_hex(control, field, raw)?;
    let arr: [u8; 32] = decoded.try_into().map_err(|_| {
        fail_closed(
            control,
            format!("identificador/hash deve ter exatamente 32 bytes: {field}"),
        )
    })?;
    if arr.iter().all(|&b| b == 0) {
        return Err(fail_closed(
            control,
            format!("identificador/hash zero proibido: {field}"),
        ));
    }
    Ok(arr)
}

fn validate_arkhe_did(control: &'static str, field: &str, did: &str) -> Result<(), IdentityError> {
    let suffix = did.strip_prefix("did:arkhe:").ok_or_else(|| {
        fail_closed(
            control,
            format!("{field} deve usar o esquema canônico did:arkhe:"),
        )
    })?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
    {
        return Err(fail_closed(
            control,
            format!("identificador DID inválido em {field}"),
        ));
    }
    Ok(())
}

fn validate_https_url(control: &'static str, field: &str, url: &str) -> Result<(), IdentityError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        fail_closed(
            control,
            format!("{field} deve usar HTTPS obrigatório (https://)"),
        )
    })?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(fail_closed(
            control,
            format!("host HTTPS inválido em {field}"),
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_ml_dsa_65_hex_signature(
    control: &'static str,
    pk_hex: &str,
    sig_hex: &str,
    digest: &[u8; 32],
) -> Result<(), IdentityError> {
    let pk = decode_hex(control, "ml_dsa_65_pk_hex", pk_hex)?;
    let sig = decode_hex(control, "ml_dsa_65_signature_hex", sig_hex)?;
    let valid = pqc::ml_dsa_65_verify(&pk, digest, &sig)
        .map_err(|e| fail_closed(control, format!("falha criptográfica ML-DSA-65: {e}")))?;
    if !valid {
        return Err(fail_closed(
            control,
            "assinatura ML-DSA-65 inválida ou payload adulterado",
        ));
    }
    Ok(())
}

/// Módulo `P-01`: vínculo portátil `W3C DID` + `ERC-4337` com recuperação social.
pub mod erc4337_binding {
    use super::*;

    /// Assinatura canônica de domínio compartilhada com `FederatedIdentityVerifier.sol`.
    pub const ERC4337_BINDING_TYPEHASH_STR: &str = "ArkheErc4337Binding(uint256 chainId,address verifier,bytes32 didHash,address smartAccount,address entryPoint,uint256 nonce,uint256 recoveryThreshold,uint256 timelockSecs,uint256 expiresAt)";

    /// Timelock mínimo obrigatório (1 hora) para mitigação de captura instantânea de conta.
    pub const MIN_RECOVERY_TIMELOCK_SECS: u64 = 3_600;

    /// Número mínimo de guardiões distintos para recuperação social.
    pub const MIN_RECOVERY_GUARDIANS: usize = 2;

    /// Quórum mínimo de recuperação social.
    pub const MIN_RECOVERY_THRESHOLD: u32 = 2;

    /// Guardião autorizado na política de recuperação social `P-01`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SocialRecoveryGuardian {
        pub guardian_did: String,
        pub guardian_address: String,
        pub weight: u32,
    }

    /// Política de recuperação social associada a uma conta inteligente `ERC-4337`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SocialRecoveryPolicy {
        pub threshold: u32,
        pub timelock_secs: u64,
        pub guardians: Vec<SocialRecoveryGuardian>,
    }

    /// Payload de vínculo `W3C DID` + `ERC-4337` verificado sob controle `P-01`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Erc4337AccountBinding {
        pub did: String,
        pub smart_account: String,
        pub entry_point: String,
        pub chain_id: u64,
        pub nonce: u64,
        pub ml_dsa_65_pk_hex: String,
        pub ml_dsa_65_signature_hex: String,
        pub recovery_policy: SocialRecoveryPolicy,
        pub expires_at_unix_secs: u64,
    }

    /// Recibo emitido após validação integral do controle `P-01`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Erc4337BindingReceipt {
        pub control: String,
        pub binding_hash_hex: String,
        pub did: String,
        pub smart_account: String,
        pub chain_id: u64,
        pub guardian_count: usize,
        pub recovery_threshold: u32,
    }

    /// Calcula o digest canônico de vínculo `ERC-4337` (separação de domínio `P-01`).
    pub fn compute_binding_digest(binding: &Erc4337AccountBinding) -> [u8; 32] {
        let typehash = Keccak256::digest(ERC4337_BINDING_TYPEHASH_STR.as_bytes());
        let mut hasher = Keccak256::new();
        hasher.update(typehash);
        hasher.update(binding.chain_id.to_be_bytes());
        update_len_prefixed(&mut hasher, binding.did.as_bytes());
        update_len_prefixed(
            &mut hasher,
            binding.smart_account.to_ascii_lowercase().as_bytes(),
        );
        update_len_prefixed(
            &mut hasher,
            binding.entry_point.to_ascii_lowercase().as_bytes(),
        );
        hasher.update(binding.nonce.to_be_bytes());
        hasher.update(binding.recovery_policy.threshold.to_be_bytes());
        hasher.update(binding.recovery_policy.timelock_secs.to_be_bytes());
        hasher.update(binding.expires_at_unix_secs.to_be_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Verificador nativo fail-closed para o controle `P-01`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Erc4337BindingVerifier;

    impl SovereigntyVerifier for Erc4337BindingVerifier {
        type Input = Erc4337AccountBinding;
        type Receipt = Erc4337BindingReceipt;

        fn verify(
            &self,
            input: &Self::Input,
            now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            const CTRL: &str = "P-01";
            validate_arkhe_did(CTRL, "did", &input.did)?;
            let smart_account =
                parse_nonzero_evm_address(CTRL, "smart_account", &input.smart_account)?;
            let entry_point = parse_nonzero_evm_address(CTRL, "entry_point", &input.entry_point)?;
            if smart_account == entry_point {
                return Err(fail_closed(
                    CTRL,
                    "smart_account não pode coincidir com entry_point",
                ));
            }
            if input.chain_id == 0 {
                return Err(fail_closed(CTRL, "chain_id deve ser maior que zero"));
            }
            if input.expires_at_unix_secs <= now_unix_secs {
                return Err(fail_closed(CTRL, "vínculo ERC-4337 expirado"));
            }

            let policy = &input.recovery_policy;
            if policy.timelock_secs < MIN_RECOVERY_TIMELOCK_SECS {
                return Err(fail_closed(
                    CTRL,
                    format!(
                        "timelock de recuperação ({}) abaixo do mínimo ({MIN_RECOVERY_TIMELOCK_SECS}s)",
                        policy.timelock_secs
                    ),
                ));
            }
            if policy.guardians.len() < MIN_RECOVERY_GUARDIANS {
                return Err(fail_closed(
                    CTRL,
                    format!("política exige ao menos {MIN_RECOVERY_GUARDIANS} guardiões distintos"),
                ));
            }
            if policy.threshold < MIN_RECOVERY_THRESHOLD {
                return Err(fail_closed(
                    CTRL,
                    format!("quórum de recuperação deve ser >= {MIN_RECOVERY_THRESHOLD}"),
                ));
            }

            let mut seen_addrs: HashSet<[u8; 20]> = HashSet::with_capacity(policy.guardians.len());
            let mut seen_dids: HashSet<&str> = HashSet::with_capacity(policy.guardians.len());
            let mut total_weight: u64 = 0;

            for guardian in &policy.guardians {
                validate_arkhe_did(CTRL, "guardian_did", &guardian.guardian_did)?;
                if guardian.guardian_did == input.did {
                    return Err(fail_closed(
                        CTRL,
                        "titular não pode atuar como próprio guardião de recuperação",
                    ));
                }
                if !seen_dids.insert(guardian.guardian_did.as_str()) {
                    return Err(fail_closed(CTRL, "guardian_did duplicado na política"));
                }
                let g_addr = parse_nonzero_evm_address(
                    CTRL,
                    "guardian_address",
                    &guardian.guardian_address,
                )?;
                if g_addr == smart_account {
                    return Err(fail_closed(
                        CTRL,
                        "guardian_address não pode coincidir com smart_account",
                    ));
                }
                if !seen_addrs.insert(g_addr) {
                    return Err(fail_closed(CTRL, "guardian_address duplicado na política"));
                }
                if guardian.weight == 0 {
                    return Err(fail_closed(CTRL, "peso do guardião deve ser >= 1"));
                }
                total_weight = total_weight.saturating_add(u64::from(guardian.weight));
            }

            if total_weight < u64::from(policy.threshold) {
                return Err(fail_closed(
                    CTRL,
                    "soma dos pesos dos guardiões é inferior ao threshold configurado",
                ));
            }

            let digest = compute_binding_digest(input);
            verify_ml_dsa_65_hex_signature(
                CTRL,
                &input.ml_dsa_65_pk_hex,
                &input.ml_dsa_65_signature_hex,
                &digest,
            )?;

            Ok(Erc4337BindingReceipt {
                control: CTRL.into(),
                binding_hash_hex: format!("0x{}", encode_hex_lower(&digest)),
                did: input.did.clone(),
                smart_account: format!("0x{}", encode_hex_lower(&smart_account)),
                chain_id: input.chain_id,
                guardian_count: policy.guardians.len(),
                recovery_threshold: policy.threshold,
            })
        }
    }
}

/// Módulo `P-02`: saída crível de identidade e dados via `PDS + CAR`.
pub mod car_pds_exit {
    use super::*;

    /// Versão canônica suportada do formato CAR (CARv1).
    pub const CAR_VERSION_V1: u8 = 1;

    /// Registro de bloco endereçado por conteúdo dentro de um arquivo CARv1.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CarBlockRecord {
        pub cid: String,
        pub sha3_256_hex: String,
        pub payload_bytes: Vec<u8>,
    }

    /// Pacote de saída portátil `PDS + CAR` verificado sob controle `P-02`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CarPdsExitBundle {
        pub did: String,
        pub source_pds_url: String,
        pub target_pds_url: String,
        pub car_version: u8,
        pub root_cid: String,
        pub blocks: Vec<CarBlockRecord>,
        pub exported_at_unix_secs: u64,
        pub max_export_age_secs: u64,
        pub ml_dsa_65_pk_hex: String,
        pub ml_dsa_65_signature_hex: String,
    }

    /// Recibo emitido após validação integral do controle `P-02`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CarPdsExitReceipt {
        pub control: String,
        pub exit_digest_hex: String,
        pub did: String,
        pub root_cid: String,
        pub verified_blocks: usize,
        pub total_bytes: usize,
    }

    /// Calcula o digest canônico do manifesto de saída `PDS + CAR`.
    pub fn compute_exit_digest(bundle: &CarPdsExitBundle) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"arkhe-car-pds-exit-v1");
        update_len_prefixed(&mut hasher, bundle.did.as_bytes());
        update_len_prefixed(&mut hasher, bundle.source_pds_url.as_bytes());
        update_len_prefixed(&mut hasher, bundle.target_pds_url.as_bytes());
        hasher.update([bundle.car_version]);
        update_len_prefixed(&mut hasher, bundle.root_cid.as_bytes());
        hasher.update(bundle.exported_at_unix_secs.to_be_bytes());
        hasher.update((bundle.blocks.len() as u64).to_be_bytes());
        for block in &bundle.blocks {
            update_len_prefixed(&mut hasher, block.cid.as_bytes());
            update_len_prefixed(
                &mut hasher,
                block.sha3_256_hex.to_ascii_lowercase().as_bytes(),
            );
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Verificador nativo fail-closed para o controle `P-02`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct CarPdsExitVerifier;

    impl SovereigntyVerifier for CarPdsExitVerifier {
        type Input = CarPdsExitBundle;
        type Receipt = CarPdsExitReceipt;

        fn verify(
            &self,
            input: &Self::Input,
            now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            const CTRL: &str = "P-02";
            validate_arkhe_did(CTRL, "did", &input.did)?;
            validate_https_url(CTRL, "source_pds_url", &input.source_pds_url)?;
            validate_https_url(CTRL, "target_pds_url", &input.target_pds_url)?;
            if input
                .source_pds_url
                .eq_ignore_ascii_case(&input.target_pds_url)
            {
                return Err(fail_closed(
                    CTRL,
                    "target_pds_url deve ser distinto de source_pds_url para comprovar saída crível",
                ));
            }
            if input.car_version != CAR_VERSION_V1 {
                return Err(fail_closed(
                    CTRL,
                    format!(
                        "versão CAR não suportada: {} (esperado {CAR_VERSION_V1})",
                        input.car_version
                    ),
                ));
            }
            if input.max_export_age_secs == 0 {
                return Err(fail_closed(
                    CTRL,
                    "max_export_age_secs deve ser maior que zero",
                ));
            }
            if input.exported_at_unix_secs > now_unix_secs {
                return Err(fail_closed(
                    CTRL,
                    "exported_at_unix_secs no futuro não é aceito",
                ));
            }
            if now_unix_secs - input.exported_at_unix_secs > input.max_export_age_secs {
                return Err(fail_closed(
                    CTRL,
                    "pacote CAR/PDS expirado fora da janela max_export_age_secs",
                ));
            }
            if input.root_cid.trim().is_empty() {
                return Err(fail_closed(CTRL, "root_cid vazio"));
            }
            if input.blocks.is_empty() {
                return Err(fail_closed(CTRL, "pacote CAR sem blocos"));
            }

            let mut seen_cids: HashSet<&str> = HashSet::with_capacity(input.blocks.len());
            let mut root_found = false;
            let mut total_bytes = 0usize;

            for block in &input.blocks {
                if block.cid.trim().is_empty() {
                    return Err(fail_closed(CTRL, "bloco CAR com CID vazio"));
                }
                if !seen_cids.insert(block.cid.as_str()) {
                    return Err(fail_closed(CTRL, "CID duplicado no pacote CAR"));
                }
                if block.payload_bytes.is_empty() {
                    return Err(fail_closed(CTRL, "bloco CAR com payload vazio"));
                }
                let expected_hash =
                    parse_nonzero_bytes32(CTRL, "sha3_256_hex", &block.sha3_256_hex)?;
                let actual_hash = Sha3_256::digest(&block.payload_bytes);
                if !constant_time_eq(&expected_hash, &actual_hash) {
                    return Err(fail_closed(
                        CTRL,
                        format!("integridade SHA3-256 violada no bloco CID {}", block.cid),
                    ));
                }
                if block.cid == input.root_cid {
                    root_found = true;
                }
                total_bytes = total_bytes.saturating_add(block.payload_bytes.len());
            }

            if !root_found {
                return Err(fail_closed(
                    CTRL,
                    "root_cid não encontrado entre os blocos verificados do CAR",
                ));
            }

            let digest = compute_exit_digest(input);
            verify_ml_dsa_65_hex_signature(
                CTRL,
                &input.ml_dsa_65_pk_hex,
                &input.ml_dsa_65_signature_hex,
                &digest,
            )?;

            Ok(CarPdsExitReceipt {
                control: CTRL.into(),
                exit_digest_hex: encode_hex_lower(&digest),
                did: input.did.clone(),
                root_cid: input.root_cid.clone(),
                verified_blocks: input.blocks.len(),
                total_bytes,
            })
        }
    }
}

/// Módulo `P-03`: reputação portátil verificável via `EAS` (Ethereum Attestation Service).
pub mod eas_attestation {
    use super::*;

    /// Assinatura canônica de domínio compartilhada com `FederatedIdentityVerifier.sol`.
    pub const EAS_ATTESTATION_TYPEHASH_STR: &str = "ArkheEasAttestation(uint256 chainId,address verifier,bytes32 uid,bytes32 schemaUid,address easContract,address attester,address recipient,bytes32 subjectDidHash,bytes32 dataHash,uint256 issuedAt,uint256 expirationTime)";

    /// Payload de atestação portátil `EAS` verificado sob controle `P-03`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct EasAttestationPayload {
        pub uid_hex: String,
        pub schema_uid_hex: String,
        pub chain_id: u64,
        pub eas_contract: String,
        pub attester: String,
        pub recipient: String,
        pub subject_did: String,
        pub data_hash_hex: String,
        pub issued_at_unix_secs: u64,
        pub expiration_unix_secs: u64,
        pub revocable: bool,
        pub revoked: bool,
        pub attester_ml_dsa_65_pk_hex: String,
        pub attester_ml_dsa_65_signature_hex: String,
    }

    /// Recibo emitido após validação integral do controle `P-03`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct EasAttestationReceipt {
        pub control: String,
        pub attestation_digest_hex: String,
        pub uid_hex: String,
        pub schema_uid_hex: String,
        pub subject_did: String,
        pub chain_id: u64,
    }

    /// Calcula o digest canônico da atestação `EAS` (separação de domínio `P-03`).
    pub fn compute_attestation_digest(payload: &EasAttestationPayload) -> [u8; 32] {
        let typehash = Keccak256::digest(EAS_ATTESTATION_TYPEHASH_STR.as_bytes());
        let mut hasher = Keccak256::new();
        hasher.update(typehash);
        hasher.update(payload.chain_id.to_be_bytes());
        update_len_prefixed(&mut hasher, payload.uid_hex.to_ascii_lowercase().as_bytes());
        update_len_prefixed(
            &mut hasher,
            payload.schema_uid_hex.to_ascii_lowercase().as_bytes(),
        );
        update_len_prefixed(
            &mut hasher,
            payload.eas_contract.to_ascii_lowercase().as_bytes(),
        );
        update_len_prefixed(
            &mut hasher,
            payload.attester.to_ascii_lowercase().as_bytes(),
        );
        update_len_prefixed(
            &mut hasher,
            payload.recipient.to_ascii_lowercase().as_bytes(),
        );
        update_len_prefixed(&mut hasher, payload.subject_did.as_bytes());
        update_len_prefixed(
            &mut hasher,
            payload.data_hash_hex.to_ascii_lowercase().as_bytes(),
        );
        hasher.update(payload.issued_at_unix_secs.to_be_bytes());
        hasher.update(payload.expiration_unix_secs.to_be_bytes());
        hasher.update([u8::from(payload.revocable)]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Verificador nativo fail-closed para o controle `P-03`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct EasAttestationVerifier;

    impl SovereigntyVerifier for EasAttestationVerifier {
        type Input = EasAttestationPayload;
        type Receipt = EasAttestationReceipt;

        fn verify(
            &self,
            input: &Self::Input,
            now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            const CTRL: &str = "P-03";
            let uid = parse_nonzero_bytes32(CTRL, "uid_hex", &input.uid_hex)?;
            let schema_uid = parse_nonzero_bytes32(CTRL, "schema_uid_hex", &input.schema_uid_hex)?;
            let _data_hash = parse_nonzero_bytes32(CTRL, "data_hash_hex", &input.data_hash_hex)?;
            let _eas = parse_nonzero_evm_address(CTRL, "eas_contract", &input.eas_contract)?;
            let attester = parse_nonzero_evm_address(CTRL, "attester", &input.attester)?;
            let recipient = parse_nonzero_evm_address(CTRL, "recipient", &input.recipient)?;
            if attester == recipient {
                return Err(fail_closed(
                    CTRL,
                    "auto-atestação proibida (attester == recipient)",
                ));
            }
            if input.chain_id == 0 {
                return Err(fail_closed(CTRL, "chain_id deve ser maior que zero"));
            }
            validate_arkhe_did(CTRL, "subject_did", &input.subject_did)?;
            if input.revoked {
                return Err(fail_closed(CTRL, "atestação EAS revogada"));
            }
            if input.issued_at_unix_secs > now_unix_secs {
                return Err(fail_closed(
                    CTRL,
                    "issued_at_unix_secs no futuro não é aceito",
                ));
            }
            if input.expiration_unix_secs != 0 {
                if input.expiration_unix_secs <= input.issued_at_unix_secs {
                    return Err(fail_closed(
                        CTRL,
                        "expiration_unix_secs deve ser posterior a issued_at_unix_secs",
                    ));
                }
                if input.expiration_unix_secs <= now_unix_secs {
                    return Err(fail_closed(CTRL, "atestação EAS expirada"));
                }
            }

            let digest = compute_attestation_digest(input);
            verify_ml_dsa_65_hex_signature(
                CTRL,
                &input.attester_ml_dsa_65_pk_hex,
                &input.attester_ml_dsa_65_signature_hex,
                &digest,
            )?;

            Ok(EasAttestationReceipt {
                control: CTRL.into(),
                attestation_digest_hex: format!("0x{}", encode_hex_lower(&digest)),
                uid_hex: format!("0x{}", encode_hex_lower(&uid)),
                schema_uid_hex: format!("0x{}", encode_hex_lower(&schema_uid)),
                subject_did: input.subject_did.clone(),
                chain_id: input.chain_id,
            })
        }
    }
}

/// Módulo `P-05`: *context binding* social não correlacionável (`Plural Public`).
pub mod plural_public_binding {
    use super::*;

    /// Comprimento mínimo de entropia do sal contextual (16 bytes = 32 caracteres hex).
    pub const MIN_SALT_BYTES: usize = 16;

    /// Payload de vínculo contextual `Plural Public` verificado sob controle `P-05`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PluralPublicContextBinding {
        pub did: String,
        pub community_id: String,
        pub scope_id: String,
        pub context_epoch: u64,
        pub cross_context_linkable: bool,
        pub pseudonym_commitment_hex: String,
        pub salt_hex: String,
        pub expires_at_unix_secs: u64,
        pub ml_dsa_65_pk_hex: String,
        pub ml_dsa_65_signature_hex: String,
    }

    /// Recibo emitido após validação integral do controle `P-05`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PluralPublicBindingReceipt {
        pub control: String,
        pub binding_digest_hex: String,
        pub did: String,
        pub community_id: String,
        pub scope_id: String,
        pub context_epoch: u64,
    }

    /// Deriva o compromisso determinístico de pseudônimo isolado por contexto.
    pub fn compute_pseudonym_commitment(
        did: &str,
        community_id: &str,
        scope_id: &str,
        context_epoch: u64,
        salt_hex: &str,
    ) -> String {
        let mut hasher = Sha3_256::new();
        hasher.update(b"arkhe-plural-public-pseudonym-v1");
        update_len_prefixed(&mut hasher, did.as_bytes());
        update_len_prefixed(&mut hasher, community_id.as_bytes());
        update_len_prefixed(&mut hasher, scope_id.as_bytes());
        hasher.update(context_epoch.to_be_bytes());
        update_len_prefixed(&mut hasher, salt_hex.to_ascii_lowercase().as_bytes());
        encode_hex_lower(&hasher.finalize())
    }

    /// Calcula o digest canônico do vínculo contextual `Plural Public`.
    pub fn compute_context_binding_digest(binding: &PluralPublicContextBinding) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"arkhe-plural-public-binding-v1");
        update_len_prefixed(&mut hasher, binding.did.as_bytes());
        update_len_prefixed(&mut hasher, binding.community_id.as_bytes());
        update_len_prefixed(&mut hasher, binding.scope_id.as_bytes());
        hasher.update(binding.context_epoch.to_be_bytes());
        hasher.update([u8::from(binding.cross_context_linkable)]);
        update_len_prefixed(
            &mut hasher,
            binding
                .pseudonym_commitment_hex
                .to_ascii_lowercase()
                .as_bytes(),
        );
        update_len_prefixed(
            &mut hasher,
            binding.salt_hex.to_ascii_lowercase().as_bytes(),
        );
        hasher.update(binding.expires_at_unix_secs.to_be_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Verificador nativo fail-closed para o controle `P-05`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct PluralPublicBindingVerifier;

    impl SovereigntyVerifier for PluralPublicBindingVerifier {
        type Input = PluralPublicContextBinding;
        type Receipt = PluralPublicBindingReceipt;

        fn verify(
            &self,
            input: &Self::Input,
            now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            const CTRL: &str = "P-05";
            validate_arkhe_did(CTRL, "did", &input.did)?;
            if input.community_id.trim().is_empty() || input.scope_id.trim().is_empty() {
                return Err(fail_closed(
                    CTRL,
                    "community_id e scope_id devem ser não vazios",
                ));
            }
            if input.community_id == input.scope_id {
                return Err(fail_closed(
                    CTRL,
                    "community_id e scope_id devem ser distintos para separação de contexto",
                ));
            }
            if input.context_epoch == 0 {
                return Err(fail_closed(CTRL, "context_epoch deve ser >= 1"));
            }
            if input.cross_context_linkable {
                return Err(fail_closed(
                    CTRL,
                    "vínculo correlacionável entre contextos é proibido pelo controle P-05",
                ));
            }
            if input.expires_at_unix_secs <= now_unix_secs {
                return Err(fail_closed(
                    CTRL,
                    "vínculo contextual Plural Public expirado",
                ));
            }

            let salt_bytes = decode_hex(CTRL, "salt_hex", &input.salt_hex)?;
            if salt_bytes.len() < MIN_SALT_BYTES {
                return Err(fail_closed(
                    CTRL,
                    format!("salt_hex exige ao menos {MIN_SALT_BYTES} bytes de entropia"),
                ));
            }

            let provided_commitment = parse_nonzero_bytes32(
                CTRL,
                "pseudonym_commitment_hex",
                &input.pseudonym_commitment_hex,
            )?;
            let expected_hex = compute_pseudonym_commitment(
                &input.did,
                &input.community_id,
                &input.scope_id,
                input.context_epoch,
                &input.salt_hex,
            );
            let expected_bytes = decode_hex(CTRL, "pseudonym_commitment_hex", &expected_hex)?;
            if !constant_time_eq(&provided_commitment, &expected_bytes) {
                return Err(fail_closed(
                    CTRL,
                    "pseudonym_commitment_hex divergente do contexto informado",
                ));
            }

            let digest = compute_context_binding_digest(input);
            verify_ml_dsa_65_hex_signature(
                CTRL,
                &input.ml_dsa_65_pk_hex,
                &input.ml_dsa_65_signature_hex,
                &digest,
            )?;

            Ok(PluralPublicBindingReceipt {
                control: CTRL.into(),
                binding_digest_hex: encode_hex_lower(&digest),
                did: input.did.clone(),
                community_id: input.community_id.clone(),
                scope_id: input.scope_id.clone(),
                context_epoch: input.context_epoch,
            })
        }
    }
}

/// Contrato verificável de transição pós-2027 para `arkhe-t0..t4/allowed_signers`
/// (`ssh-ed25519` + co-assinatura `ML-DSA-65` via `arkhe-pqc-core`/`arkhe-pqc-identity`).
pub mod allowed_signers_pqc {
    use super::*;

    /// Identificador do controle normativo de transição `allowed_signers`.
    pub const CTRL: &str = "PQC-LOTE-3B-ALLOWED-SIGNERS";

    /// Contexto FIPS 204 obrigatório para co-assinatura `ML-DSA-65` de artefatos `arkhe-t0..t4`.
    pub const ALLOWED_SIGNERS_ML_DSA_65_CTX: &[u8] = b"arkhe-t0-t4-allowed-signers-v1";

    /// Timestamp Unix UTC do prazo-limite de transição (`2028-01-01T00:00:00Z`).
    pub const ALLOWED_SIGNERS_CUTOFF_UNIX_SECS: u64 = 1_830_297_600;

    /// Repositórios cobertos pela política de transição `allowed_signers`.
    pub const EXPECTED_REPOSITORIES: [&str; 5] =
        ["arkhe-t0", "arkhe-t1", "arkhe-t2", "arkhe-t3", "arkhe-t4"];

    /// Modo de verificação de assinaturas para artefatos `arkhe-t0..t4`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum AllowedSignersVerificationMode {
        /// Janela de transição até `2028-01-01T00:00:00Z`: exige co-assinatura `ML-DSA-65`
        /// junto ao vínculo de principal `ssh-ed25519` registrado em `allowed_signers`.
        DualSignatureTransition,
        /// Modo estrito pós-2027 (`pqc_strict`): exige `ML-DSA-65` e rejeita qualquer
        /// artefato baseado exclusivamente em `ssh-ed25519`.
        PqcStrict,
    }

    /// Entrada individual de signatário autorizado para um repositório `arkhe-t0..t4`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct AllowedSignerEntry {
        /// Repositório alvo (`arkhe-t0`..`arkhe-t4`).
        pub repository: String,
        /// Identificador do principal listado em `allowed_signers` (ex.: e-mail ou DID).
        pub principal: String,
        /// Tipo de chave SSH legada (`ssh-ed25519`).
        pub ssh_key_type: String,
        /// Chave pública SSH legada codificada (não vazia).
        pub ssh_public_key: String,
        /// Chave pública `ML-DSA-65` (FIPS 204, 1952 bytes em hex) vinculada ao principal.
        pub ml_dsa_65_pk_hex: String,
    }

    /// Política carregada de signatários autorizados e prazo de corte pós-2027.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct AllowedSignersTransitionPolicy {
        /// Modo de verificação ativo (`dual_signature_transition` ou `pqc_strict`).
        pub mode: AllowedSignersVerificationMode,
        /// Timestamp Unix UTC do prazo-limite (`2028-01-01T00:00:00Z`).
        pub cutoff_unix_secs: u64,
        /// Lista de signatários autorizados com chave `ssh-ed25519` e `ML-DSA-65`.
        pub signers: Vec<AllowedSignerEntry>,
    }

    /// Artefato submetido à verificação de dupla assinatura `ssh-ed25519` + `ML-DSA-65`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct DualSignedArtifact {
        /// Repositório de origem (`arkhe-t0`..`arkhe-t4`).
        pub repository: String,
        /// Principal que assinou o artefato.
        pub principal: String,
        /// Digest SHA3-256 (32 bytes em hex) do artefato assinado.
        pub artifact_sha3_256_hex: String,
        /// Algoritmo SSH legado declarado (`ssh-ed25519`), se presente.
        pub legacy_ssh_algorithm: Option<String>,
        /// Assinatura SSH legada (metadado de trilha de transição), se presente.
        pub legacy_ssh_signature_present: bool,
        /// Assinatura `ML-DSA-65` (FIPS 204, 3309 bytes em hex) sobre o digest canônico.
        pub ml_dsa_65_signature_hex: Option<String>,
    }

    /// Recibo determinístico emitido após verificação bem-sucedida de dupla assinatura.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AllowedSignersReceipt {
        /// Identificador do controle normativo.
        pub control: String,
        /// Repositório verificado (`arkhe-t0`..`arkhe-t4`).
        pub repository: String,
        /// Principal autorizado.
        pub principal: String,
        /// Digest canônico verificado sob o contexto `arkhe-t0-t4-allowed-signers-v1`.
        pub binding_digest_hex: String,
        /// Indica se a co-assinatura `ML-DSA-65` foi validada criptograficamente.
        pub pqc_verified: bool,
    }

    /// Calcula o digest canônico SHA3-256 assinado por `ML-DSA-65` para artefatos `arkhe-t0..t4`.
    pub fn compute_dual_sign_digest(
        repository: &str,
        principal: &str,
        artifact_sha3_256_hex: &str,
    ) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        update_len_prefixed(&mut hasher, b"arkhe-t0-t4/allowed-signers/dual-sign/v1");
        update_len_prefixed(&mut hasher, repository.as_bytes());
        update_len_prefixed(&mut hasher, principal.as_bytes());
        update_len_prefixed(&mut hasher, artifact_sha3_256_hex.as_bytes());
        let out = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    /// Verificador fail-closed da política de transição `allowed_signers` (`t0..t4`).
    #[derive(Debug, Clone)]
    pub struct AllowedSignersPolicyVerifier {
        /// Política de transição e chaves autorizadas.
        pub policy: AllowedSignersTransitionPolicy,
    }

    impl AllowedSignersPolicyVerifier {
        /// Cria um verificador fail-closed validando imediatamente a política.
        pub fn new(policy: AllowedSignersTransitionPolicy) -> Result<Self, IdentityError> {
            if policy.signers.is_empty() {
                return Err(fail_closed(
                    CTRL,
                    "política allowed_signers não pode estar vazia",
                ));
            }
            if policy.cutoff_unix_secs == 0 {
                return Err(fail_closed(
                    CTRL,
                    "cutoff_unix_secs deve ser um carimbo UTC válido (> 0)",
                ));
            }
            for entry in &policy.signers {
                if !EXPECTED_REPOSITORIES.contains(&entry.repository.as_str()) {
                    return Err(fail_closed(
                        CTRL,
                        format!(
                            "repositório não reconhecido na política allowed_signers: {}",
                            entry.repository
                        ),
                    ));
                }
                if entry.principal.trim().is_empty() {
                    return Err(fail_closed(
                        CTRL,
                        "principal em allowed_signers não pode ser vazio",
                    ));
                }
                if entry.ssh_key_type != "ssh-ed25519" {
                    return Err(fail_closed(
                        CTRL,
                        format!(
                            "tipo de chave SSH legado inválido `{}` (esperado `ssh-ed25519`)",
                            entry.ssh_key_type
                        ),
                    ));
                }
                if entry.ssh_public_key.trim().is_empty() {
                    return Err(fail_closed(
                        CTRL,
                        "chave pública ssh-ed25519 em allowed_signers não pode ser vazia",
                    ));
                }
                let pk_bytes = decode_hex(CTRL, "ml_dsa_65_pk_hex", &entry.ml_dsa_65_pk_hex)?;
                if pk_bytes.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
                    return Err(fail_closed(
                        CTRL,
                        format!(
                            "ml_dsa_65_pk_hex deve ter {} bytes, recebido {}",
                            arkhe_pqc_core::ML_DSA_65_PK_LEN,
                            pk_bytes.len()
                        ),
                    ));
                }
            }
            Ok(Self { policy })
        }
    }

    impl SovereigntyVerifier for AllowedSignersPolicyVerifier {
        type Input = DualSignedArtifact;
        type Receipt = AllowedSignersReceipt;

        fn verify(
            &self,
            input: &Self::Input,
            now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            if !EXPECTED_REPOSITORIES.contains(&input.repository.as_str()) {
                return Err(fail_closed(
                    CTRL,
                    format!(
                        "repositório `{}` fora do escopo arkhe-t0..t4",
                        input.repository
                    ),
                ));
            }
            let _ =
                parse_nonzero_bytes32(CTRL, "artifact_sha3_256_hex", &input.artifact_sha3_256_hex)?;

            let signer = self
                .policy
                .signers
                .iter()
                .find(|s| s.repository == input.repository && s.principal == input.principal)
                .ok_or_else(|| {
                    fail_closed(
                        CTRL,
                        format!(
                            "principal `{}` não autorizado em `{}/allowed_signers`",
                            input.principal, input.repository
                        ),
                    )
                })?;

            let after_cutoff = now_unix_secs >= self.policy.cutoff_unix_secs;
            let pqc_sig_hex = match input.ml_dsa_65_signature_hex.as_deref() {
                Some(sig) if !sig.trim().is_empty() => sig,
                _ => {
                    if self.policy.mode == AllowedSignersVerificationMode::PqcStrict {
                        return Err(fail_closed(
                            CTRL,
                            "FAIL_CLOSED: assinatura ssh-ed25519 isolada proibida em modo pqc_strict (co-assinatura ML-DSA-65 obrigatória)",
                        ));
                    }
                    if after_cutoff {
                        return Err(fail_closed(
                            CTRL,
                            "FAIL_CLOSED: janela de transição encerrada em 2028-01-01T00:00:00Z (co-assinatura ML-DSA-65 obrigatória)",
                        ));
                    }
                    return Err(fail_closed(
                        CTRL,
                        "FAIL_CLOSED: co-assinatura ML-DSA-65 ausente para artefato arkhe-t0..t4",
                    ));
                }
            };

            if self.policy.mode == AllowedSignersVerificationMode::DualSignatureTransition
                && !after_cutoff
                && (input.legacy_ssh_algorithm.as_deref() != Some("ssh-ed25519")
                    || !input.legacy_ssh_signature_present)
            {
                return Err(fail_closed(
                    CTRL,
                    "modo dual_signature_transition exige trilha ssh-ed25519 + co-assinatura ML-DSA-65",
                ));
            }

            let pk_bytes = decode_hex(CTRL, "ml_dsa_65_pk_hex", &signer.ml_dsa_65_pk_hex)?;
            let sig_bytes = decode_hex(CTRL, "ml_dsa_65_signature_hex", pqc_sig_hex)?;
            let digest = compute_dual_sign_digest(
                &input.repository,
                &input.principal,
                &input.artifact_sha3_256_hex,
            );
            arkhe_pqc_core::verify_ml_dsa_65(
                &pk_bytes,
                &digest,
                &sig_bytes,
                ALLOWED_SIGNERS_ML_DSA_65_CTX,
            )
            .map_err(|e| {
                fail_closed(
                    CTRL,
                    format!("falha na verificação ML-DSA-65 (FIPS 204): {e}"),
                )
            })?;

            Ok(AllowedSignersReceipt {
                control: CTRL.into(),
                repository: input.repository.clone(),
                principal: input.principal.clone(),
                binding_digest_hex: encode_hex_lower(&digest),
                pqc_verified: true,
            })
        }
    }
}
