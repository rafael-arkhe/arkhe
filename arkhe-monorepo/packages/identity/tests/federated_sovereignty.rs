use arkhe_pqc_identity::car_pds_exit::{
    compute_exit_digest, CarBlockRecord, CarPdsExitBundle, CarPdsExitVerifier, CAR_VERSION_V1,
};
use arkhe_pqc_identity::eas_attestation::{
    compute_attestation_digest, EasAttestationPayload, EasAttestationVerifier,
    EAS_ATTESTATION_TYPEHASH_STR,
};
use arkhe_pqc_identity::erc4337_binding::{
    compute_binding_digest, Erc4337AccountBinding, Erc4337BindingVerifier, SocialRecoveryGuardian,
    SocialRecoveryPolicy, ERC4337_BINDING_TYPEHASH_STR, MIN_RECOVERY_TIMELOCK_SECS,
};
use arkhe_pqc_identity::error::IdentityError;
use arkhe_pqc_identity::plural_public_binding::{
    compute_context_binding_digest, compute_pseudonym_commitment, PluralPublicBindingVerifier,
    PluralPublicContextBinding,
};
use arkhe_pqc_identity::{derive_master_identity, did, pqc, SovereigntyVerifier};
use sha3::{Digest, Sha3_256};

const NOW_UNIX_SECS: u64 = 1_780_000_000;

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn fixture_identity(agent: &str) -> (String, Vec<u8>, Vec<u8>) {
    let seed = [0x42u8; 64];
    let master = derive_master_identity(&seed, agent).expect("derivação determinística");
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&master.ml_dsa_65_seed).expect("keypair");
    (did::build_did(&master.fingerprint), pk, sk)
}

fn valid_p01_binding() -> Erc4337AccountBinding {
    let (subject_did, pk, sk) = fixture_identity("p01-account");
    let mut binding = Erc4337AccountBinding {
        did: subject_did,
        smart_account: "0x1111111111111111111111111111111111111111".into(),
        entry_point: "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789".into(),
        chain_id: 421614,
        nonce: 1,
        ml_dsa_65_pk_hex: hex_lower(&pk),
        ml_dsa_65_signature_hex: String::new(),
        recovery_policy: SocialRecoveryPolicy {
            threshold: 2,
            timelock_secs: MIN_RECOVERY_TIMELOCK_SECS,
            guardians: vec![
                SocialRecoveryGuardian {
                    guardian_did: "did:arkhe:guardian01".into(),
                    guardian_address: "0x2222222222222222222222222222222222222222".into(),
                    weight: 1,
                },
                SocialRecoveryGuardian {
                    guardian_did: "did:arkhe:guardian02".into(),
                    guardian_address: "0x3333333333333333333333333333333333333333".into(),
                    weight: 1,
                },
            ],
        },
        expires_at_unix_secs: NOW_UNIX_SECS + 86_400,
    };
    let digest = compute_binding_digest(&binding);
    let sig = pqc::ml_dsa_65_sign(&sk, &digest).expect("assinatura P-01");
    binding.ml_dsa_65_signature_hex = hex_lower(&sig);
    binding
}

fn valid_p02_bundle() -> CarPdsExitBundle {
    let (subject_did, pk, sk) = fixture_identity("p02-exit");
    let root_payload = b"arkhe-car-root-block-v1".to_vec();
    let root_hash = hex_lower(&Sha3_256::digest(&root_payload));
    let leaf_payload = b"arkhe-car-profile-record-v1".to_vec();
    let leaf_hash = hex_lower(&Sha3_256::digest(&leaf_payload));

    let mut bundle = CarPdsExitBundle {
        did: subject_did,
        source_pds_url: "https://pds-a.arkhe.example".into(),
        target_pds_url: "https://pds-b.sovereign.example".into(),
        car_version: CAR_VERSION_V1,
        root_cid: "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
        blocks: vec![
            CarBlockRecord {
                cid: "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
                sha3_256_hex: root_hash,
                payload_bytes: root_payload,
            },
            CarBlockRecord {
                cid: "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".into(),
                sha3_256_hex: leaf_hash,
                payload_bytes: leaf_payload,
            },
        ],
        exported_at_unix_secs: NOW_UNIX_SECS - 120,
        max_export_age_secs: 3_600,
        ml_dsa_65_pk_hex: hex_lower(&pk),
        ml_dsa_65_signature_hex: String::new(),
    };
    let digest = compute_exit_digest(&bundle);
    let sig = pqc::ml_dsa_65_sign(&sk, &digest).expect("assinatura P-02");
    bundle.ml_dsa_65_signature_hex = hex_lower(&sig);
    bundle
}

fn valid_p03_attestation() -> EasAttestationPayload {
    let (subject_did, pk, sk) = fixture_identity("p03-attester");
    let mut payload = EasAttestationPayload {
        uid_hex: format!("0x{}", "aa".repeat(32)),
        schema_uid_hex: format!("0x{}", "bb".repeat(32)),
        chain_id: 421614,
        eas_contract: "0x4200000000000000000000000000000000000021".into(),
        attester: "0x4444444444444444444444444444444444444444".into(),
        recipient: "0x5555555555555555555555555555555555555555".into(),
        subject_did,
        data_hash_hex: format!("0x{}", "cc".repeat(32)),
        issued_at_unix_secs: NOW_UNIX_SECS - 60,
        expiration_unix_secs: NOW_UNIX_SECS + 86_400,
        revocable: true,
        revoked: false,
        attester_ml_dsa_65_pk_hex: hex_lower(&pk),
        attester_ml_dsa_65_signature_hex: String::new(),
    };
    let digest = compute_attestation_digest(&payload);
    let sig = pqc::ml_dsa_65_sign(&sk, &digest).expect("assinatura P-03");
    payload.attester_ml_dsa_65_signature_hex = hex_lower(&sig);
    payload
}

fn valid_p05_binding() -> PluralPublicContextBinding {
    let (subject_did, pk, sk) = fixture_identity("p05-plural");
    let salt_hex = "0123456789abcdef0123456789abcdef".to_string();
    let commitment = compute_pseudonym_commitment(
        &subject_did,
        "comunidade-sul",
        "deliberacao-orcamento",
        7,
        &salt_hex,
    );
    let mut binding = PluralPublicContextBinding {
        did: subject_did,
        community_id: "comunidade-sul".into(),
        scope_id: "deliberacao-orcamento".into(),
        context_epoch: 7,
        cross_context_linkable: false,
        pseudonym_commitment_hex: commitment,
        salt_hex,
        expires_at_unix_secs: NOW_UNIX_SECS + 86_400,
        ml_dsa_65_pk_hex: hex_lower(&pk),
        ml_dsa_65_signature_hex: String::new(),
    };
    let digest = compute_context_binding_digest(&binding);
    let sig = pqc::ml_dsa_65_sign(&sk, &digest).expect("assinatura P-05");
    binding.ml_dsa_65_signature_hex = hex_lower(&sig);
    binding
}

#[test]
fn p01_erc4337_binding_accepts_valid_and_rejects_tampered_or_weak_recovery() {
    let verifier = Erc4337BindingVerifier;
    let valid = valid_p01_binding();
    let receipt = verifier
        .verify(&valid, NOW_UNIX_SECS)
        .expect("P-01 válido deve emitir recibo");
    assert_eq!(receipt.control, "P-01");
    assert_eq!(receipt.guardian_count, 2);
    assert_eq!(receipt.recovery_threshold, 2);

    // Falha fechada: timelock abaixo do mínimo.
    let mut short_timelock = valid.clone();
    short_timelock.recovery_policy.timelock_secs = MIN_RECOVERY_TIMELOCK_SECS - 1;
    assert!(matches!(
        verifier.verify(&short_timelock, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-01",
            ..
        })
    ));

    // Falha fechada: vínculo expirado.
    assert!(matches!(
        verifier.verify(&valid, valid.expires_at_unix_secs),
        Err(IdentityError::Sovereignty {
            control: "P-01",
            ..
        })
    ));

    // Falha fechada: assinatura ML-DSA-65 adulterada.
    let mut bad_sig = valid.clone();
    bad_sig.nonce += 1;
    assert!(matches!(
        verifier.verify(&bad_sig, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-01",
            ..
        })
    ));

    // Falha fechada: guardião duplicado com variação de caixa hex.
    let mut dup_guardian = valid;
    dup_guardian.recovery_policy.guardians[1].guardian_address =
        "0x2222222222222222222222222222222222222222".to_uppercase();
    assert!(matches!(
        verifier.verify(&dup_guardian, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-01",
            ..
        })
    ));
}

#[test]
fn p02_car_pds_exit_accepts_valid_and_rejects_corrupted_car_or_same_pds() {
    let verifier = CarPdsExitVerifier;
    let valid = valid_p02_bundle();
    let receipt = verifier
        .verify(&valid, NOW_UNIX_SECS)
        .expect("P-02 válido deve emitir recibo");
    assert_eq!(receipt.control, "P-02");
    assert_eq!(receipt.verified_blocks, 2);
    assert!(receipt.total_bytes > 0);

    // Falha fechada: bloco CAR adulterado (hash SHA3-256 divergente).
    let mut corrupted = valid.clone();
    corrupted.blocks[1].payload_bytes.push(0xff);
    assert!(matches!(
        verifier.verify(&corrupted, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-02",
            ..
        })
    ));

    // Falha fechada: destino igual à origem (não comprova saída crível).
    let mut same_pds = valid.clone();
    same_pds.target_pds_url = same_pds.source_pds_url.clone();
    assert!(matches!(
        verifier.verify(&same_pds, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-02",
            ..
        })
    ));

    // Falha fechada: exportação vencida fora da janela max_export_age_secs.
    assert!(matches!(
        verifier.verify(
            &valid,
            valid.exported_at_unix_secs + valid.max_export_age_secs + 1
        ),
        Err(IdentityError::Sovereignty {
            control: "P-02",
            ..
        })
    ));
}

#[test]
fn p03_eas_attestation_accepts_valid_and_rejects_revoked_expired_or_self_attested() {
    let verifier = EasAttestationVerifier;
    let valid = valid_p03_attestation();
    let receipt = verifier
        .verify(&valid, NOW_UNIX_SECS)
        .expect("P-03 válido deve emitir recibo");
    assert_eq!(receipt.control, "P-03");
    assert_eq!(receipt.chain_id, 421614);

    // Falha fechada: atestação revogada.
    let mut revoked = valid.clone();
    revoked.revoked = true;
    assert!(matches!(
        verifier.verify(&revoked, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-03",
            ..
        })
    ));

    // Falha fechada: auto-atestação (attester == recipient ignorando caixa).
    let mut self_attested = valid.clone();
    self_attested.recipient = self_attested.attester.to_uppercase();
    assert!(matches!(
        verifier.verify(&self_attested, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-03",
            ..
        })
    ));

    // Falha fechada: atestação expirada.
    assert!(matches!(
        verifier.verify(&valid, valid.expiration_unix_secs),
        Err(IdentityError::Sovereignty {
            control: "P-03",
            ..
        })
    ));
}

#[test]
fn p05_plural_public_binding_accepts_valid_and_rejects_linkable_or_mismatched_pseudonym() {
    let verifier = PluralPublicBindingVerifier;
    let valid = valid_p05_binding();
    let receipt = verifier
        .verify(&valid, NOW_UNIX_SECS)
        .expect("P-05 válido deve emitir recibo");
    assert_eq!(receipt.control, "P-05");
    assert_eq!(receipt.context_epoch, 7);

    // Falha fechada: vínculo correlacionável entre contextos é proibido.
    let mut linkable = valid.clone();
    linkable.cross_context_linkable = true;
    assert!(matches!(
        verifier.verify(&linkable, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-05",
            ..
        })
    ));

    // Falha fechada: compromisso de pseudônimo adulterado.
    let mut tampered = valid.clone();
    tampered.pseudonym_commitment_hex = "00".repeat(32);
    assert!(matches!(
        verifier.verify(&tampered, NOW_UNIX_SECS),
        Err(IdentityError::Sovereignty {
            control: "P-05",
            ..
        })
    ));

    // Falha fechada: expirado.
    assert!(matches!(
        verifier.verify(&valid, valid.expires_at_unix_secs),
        Err(IdentityError::Sovereignty {
            control: "P-05",
            ..
        })
    ));
}

#[test]
fn all_sovereignty_payloads_deny_unknown_json_fields() {
    let p01_json = serde_json::to_string(&valid_p01_binding()).unwrap();
    let mut p01_val: serde_json::Value = serde_json::from_str(&p01_json).unwrap();
    p01_val["campo_oculto"] = serde_json::json!(true);
    assert!(serde_json::from_value::<Erc4337AccountBinding>(p01_val).is_err());

    let p02_json = serde_json::to_string(&valid_p02_bundle()).unwrap();
    let mut p02_val: serde_json::Value = serde_json::from_str(&p02_json).unwrap();
    p02_val["campo_oculto"] = serde_json::json!(true);
    assert!(serde_json::from_value::<CarPdsExitBundle>(p02_val).is_err());

    let p03_json = serde_json::to_string(&valid_p03_attestation()).unwrap();
    let mut p03_val: serde_json::Value = serde_json::from_str(&p03_json).unwrap();
    p03_val["campo_oculto"] = serde_json::json!(true);
    assert!(serde_json::from_value::<EasAttestationPayload>(p03_val).is_err());

    let p05_json = serde_json::to_string(&valid_p05_binding()).unwrap();
    let mut p05_val: serde_json::Value = serde_json::from_str(&p05_json).unwrap();
    p05_val["campo_oculto"] = serde_json::json!(true);
    assert!(serde_json::from_value::<PluralPublicContextBinding>(p05_val).is_err());
}

#[test]
fn rust_and_solidity_share_identical_domain_typehashes() {
    let sol_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol");
    let sol_src = std::fs::read_to_string(&sol_path)
        .expect("FederatedIdentityVerifier.sol deve existir para paridade Rust/Solidity");
    assert!(
        sol_src.contains(ERC4337_BINDING_TYPEHASH_STR),
        "ERC4337_BINDING_TYPEHASH_STR divergente do contrato Solidity"
    );
    assert!(
        sol_src.contains(EAS_ATTESTATION_TYPEHASH_STR),
        "EAS_ATTESTATION_TYPEHASH_STR divergente do contrato Solidity"
    );
}

#[test]
fn allowed_signers_t0_t4_ml_dsa_65_cosign_and_fail_closed_cutoff() {
    use arkhe_pqc_identity::allowed_signers_pqc::{
        compute_dual_sign_digest, AllowedSignerEntry, AllowedSignersPolicyVerifier,
        AllowedSignersTransitionPolicy, AllowedSignersVerificationMode, DualSignedArtifact,
        ALLOWED_SIGNERS_CUTOFF_UNIX_SECS, ALLOWED_SIGNERS_ML_DSA_65_CTX,
    };
    use arkhe_pqc_identity::SovereigntyVerifier;

    // Verifica existência e integridade básica do contrato canônico em governance/.
    let policy_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../governance/allowed-signers-pqc-transition.v1.json");
    let policy_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&policy_path)
            .expect("governance/allowed-signers-pqc-transition.v1.json deve existir"),
    )
    .expect("política allowed_signers deve ser JSON válido");
    assert_eq!(
        policy_json["transition_window"]["cutoff_unix_secs"].as_u64(),
        Some(ALLOWED_SIGNERS_CUTOFF_UNIX_SECS)
    );
    assert_eq!(
        policy_json["signature_policy"]["fips204_domain_context"].as_str(),
        Some(std::str::from_utf8(ALLOWED_SIGNERS_ML_DSA_65_CTX).unwrap())
    );

    let (_, pk, _) = fixture_identity("allowed-signers-t0");
    let seed32 = [0x3bu8; 32];
    let (pqc_pk, pqc_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&seed32);
    let _ = pk;
    let pk_hex = hex_lower(&pqc_pk.to_bytes());

    let signer_entry = AllowedSignerEntry {
        repository: "arkhe-t0".to_string(),
        principal: "release-signer@arkhe.org".to_string(),
        ssh_key_type: "ssh-ed25519".to_string(),
        ssh_public_key: "AAAAC3NzaC1lZDI1NTE5AAAAIArkheTransitionKeyExample".to_string(),
        ml_dsa_65_pk_hex: pk_hex,
    };

    let transition_verifier = AllowedSignersPolicyVerifier::new(AllowedSignersTransitionPolicy {
        mode: AllowedSignersVerificationMode::DualSignatureTransition,
        cutoff_unix_secs: ALLOWED_SIGNERS_CUTOFF_UNIX_SECS,
        signers: vec![signer_entry.clone()],
    })
    .expect("verificador de transição deve construir");

    let strict_verifier = AllowedSignersPolicyVerifier::new(AllowedSignersTransitionPolicy {
        mode: AllowedSignersVerificationMode::PqcStrict,
        cutoff_unix_secs: ALLOWED_SIGNERS_CUTOFF_UNIX_SECS,
        signers: vec![signer_entry],
    })
    .expect("verificador pqc_strict deve construir");

    let artifact_hash = "ab".repeat(32);
    let digest = compute_dual_sign_digest("arkhe-t0", "release-signer@arkhe.org", &artifact_hash);
    let pqc_sig = pqc_sk
        .sign_deterministic(&digest, ALLOWED_SIGNERS_ML_DSA_65_CTX)
        .expect("assinatura ML-DSA-65");
    let pqc_sig_hex = hex_lower(&pqc_sig);

    let valid_dual = DualSignedArtifact {
        repository: "arkhe-t0".to_string(),
        principal: "release-signer@arkhe.org".to_string(),
        artifact_sha3_256_hex: artifact_hash.clone(),
        legacy_ssh_algorithm: Some("ssh-ed25519".to_string()),
        legacy_ssh_signature_present: true,
        ml_dsa_65_signature_hex: Some(pqc_sig_hex.clone()),
    };

    // 1. Dupla assinatura válida (ssh-ed25519 + ML-DSA-65) é aceita antes do cutoff e em pqc_strict.
    let before_cutoff = ALLOWED_SIGNERS_CUTOFF_UNIX_SECS - 86_400;
    let receipt = transition_verifier
        .verify(&valid_dual, before_cutoff)
        .expect("dupla assinatura válida deve ser aceita na transição");
    assert!(receipt.pqc_verified);
    assert_eq!(receipt.repository, "arkhe-t0");

    let strict_receipt = strict_verifier
        .verify(&valid_dual, ALLOWED_SIGNERS_CUTOFF_UNIX_SECS + 3_600)
        .expect("assinatura ML-DSA-65 válida deve ser aceita em pqc_strict");
    assert!(strict_receipt.pqc_verified);

    // 2. Artefato apenas com ssh-ed25519 (sem co-assinatura ML-DSA-65) é rejeitado em pqc_strict e após 2028-01-01.
    let legacy_only = DualSignedArtifact {
        ml_dsa_65_signature_hex: None,
        ..valid_dual.clone()
    };
    assert!(
        strict_verifier.verify(&legacy_only, before_cutoff).is_err(),
        "pqc_strict deve rejeitar artefato apenas ssh-ed25519"
    );
    assert!(
        transition_verifier
            .verify(&legacy_only, ALLOWED_SIGNERS_CUTOFF_UNIX_SECS)
            .is_err(),
        "após 2028-01-01 artefato apenas ssh-ed25519 deve falhar fechado"
    );

    // 3. Artefato adulterado falha na verificação ML-DSA-65 (FIPS 204).
    let tampered = DualSignedArtifact {
        artifact_sha3_256_hex: "cd".repeat(32),
        ..valid_dual
    };
    assert!(
        transition_verifier
            .verify(&tampered, before_cutoff)
            .is_err(),
        "hash adulterado deve invalidar co-assinatura ML-DSA-65"
    );
}
