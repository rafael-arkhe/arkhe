//! Contratos públicos de Soberania Federada (`P-01`, `P-02`, `P-03` e `P-05`).
//!
//! Todos os payloads desserializáveis aplicam `#[serde(deny_unknown_fields)]` e a crate
//! impõe `#![deny(unsafe_code)]`.

use crate::error::IdentityError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256, Sha3_256};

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

/// Módulo `P-01`: vínculo portátil `W3C DID` + `ERC-4337` com recuperação social.
pub mod erc4337_binding {
    use super::*;

    /// Assinatura canônica de domínio compartilhada com `FederatedIdentityVerifier.sol`.
    pub const ERC4337_BINDING_TYPEHASH_STR: &str = "ArkheErc4337Binding(uint256 chainId,address verifier,bytes32 didHash,address smartAccount,address entryPoint,uint256 nonce,uint256 recoveryThreshold,uint256 timelockSecs,uint256 expiresAt)";

    /// Timelock mínimo obrigatório (1 hora) para mitigação de captura instantânea de conta.
    pub const MIN_RECOVERY_TIMELOCK_SECS: u64 = 3_600;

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
            _input: &Self::Input,
            _now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            Err(IdentityError::Sovereignty {
                control: "P-01",
                reason: "verificador P-01 ainda não implementado (commit de contrato fail-first)"
                    .into(),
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
            _input: &Self::Input,
            _now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            Err(IdentityError::Sovereignty {
                control: "P-02",
                reason: "verificador P-02 ainda não implementado (commit de contrato fail-first)"
                    .into(),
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
            _input: &Self::Input,
            _now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            Err(IdentityError::Sovereignty {
                control: "P-03",
                reason: "verificador P-03 ainda não implementado (commit de contrato fail-first)"
                    .into(),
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
            _input: &Self::Input,
            _now_unix_secs: u64,
        ) -> Result<Self::Receipt, IdentityError> {
            Err(IdentityError::Sovereignty {
                control: "P-05",
                reason: "verificador P-05 ainda não implementado (commit de contrato fail-first)"
                    .into(),
            })
        }
    }
}
