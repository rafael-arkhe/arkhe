//! Teste consumidor fail-closed para validação determinística do
//! `FormalToolchainManifest` (`lean-toolchain` + `lake-manifest.json`) no
//! verificador `arkhe-verify-wasm`.

use arkhe_verify_wasm::encoding::{encode_hex, TrustRoot};
use arkhe_verify_wasm::pqc::{
    deterministic_mldsa65_keypair, deterministic_mldsa65_sign_with_context,
    formal_toolchain_signing_payload, verify_mldsa65_formal_toolchain_receipt,
    FormalToolchainError, FormalToolchainManifest, FormalToolchainReceipt, AFIR_RECEIPT_CONTEXT,
};
#[cfg(feature = "extended-wasm-api")]
use arkhe_verify_wasm::wasm::{
    formal_toolchain_canonical_digest, verify_formal_toolchain_manifest,
    verify_formal_toolchain_receipt,
};

const REAL_LEAN_TOOLCHAIN: &[u8] = include_bytes!("../../../../lean-llm-agi/lean-toolchain");
const REAL_LAKE_MANIFEST: &[u8] = include_bytes!("../../../../lean-llm-agi/lake-manifest.json");

fn build_signed_receipt(
    seed: u64,
    message: &[u8],
    manifest: FormalToolchainManifest,
) -> (FormalToolchainReceipt, TrustRoot, String) {
    let (pk_bytes, sk) = deterministic_mldsa65_keypair(seed);
    let pk_hex = encode_hex(&pk_bytes);
    let trust_root_json = format!("[\"{pk_hex}\"]");
    let trust_root = TrustRoot::parse(&trust_root_json).expect("trust root ML-DSA-65 válido");

    let toolchain_digest_hex = manifest
        .canonical_digest_hex()
        .expect("digest canônico determinístico");
    let signing_payload =
        formal_toolchain_signing_payload(message, &manifest).expect("payload de assinatura");
    let sig = deterministic_mldsa65_sign_with_context(&sk, &signing_payload, AFIR_RECEIPT_CONTEXT)
        .expect("assinatura ML-DSA-65 determinística");

    let receipt = FormalToolchainReceipt {
        message_hex: encode_hex(message),
        formal_toolchain: manifest,
        toolchain_digest_hex,
        signer_public_key_hex: pk_hex,
        signature_hex: encode_hex(&sig),
    };
    (receipt, trust_root, trust_root_json)
}

#[test]
fn wasm_verifier_validates_lean_toolchain_digest() {
    // 1. Construção determinística a partir dos artefatos reais do repositório.
    let expected = FormalToolchainManifest::from_artifacts(REAL_LEAN_TOOLCHAIN, REAL_LAKE_MANIFEST)
        .expect("manifesto formal derivado dos artefatos reais");
    assert_eq!(expected.lean_toolchain, "leanprover/lean4:v4.32.0");
    assert_eq!(expected.lean_toolchain_sha256.len(), 64);
    assert_eq!(expected.lake_manifest_sha256.len(), 64);

    let digest_a = expected.canonical_digest().expect("canonical_digest");
    let digest_hex = expected
        .canonical_digest_hex()
        .expect("canonical_digest_hex");
    assert_eq!(digest_hex, encode_hex(&digest_a));

    // Normalização canônica: maiúsculas e prefixo `0x` produzem o mesmo digest.
    let normalized_equivalent = FormalToolchainManifest {
        lean_toolchain: format!("  {}\n", expected.lean_toolchain),
        lean_toolchain_sha256: format!("0x{}", expected.lean_toolchain_sha256.to_uppercase()),
        lake_manifest_sha256: expected.lake_manifest_sha256.to_uppercase(),
    };
    assert_eq!(
        normalized_equivalent
            .canonical_digest()
            .expect("digest normalizado"),
        digest_a
    );
    assert_eq!(
        normalized_equivalent
            .verify_against(&expected)
            .expect("equivalente normalizado aceito"),
        digest_a
    );
    assert_eq!(
        expected
            .verify_against_artifacts(REAL_LEAN_TOOLCHAIN, REAL_LAKE_MANIFEST)
            .expect("artefatos reais conferem"),
        digest_a
    );

    // 2. Recibo ML-DSA-65 (FIPS 204) válido vinculado ao manifesto formal.
    let message = b"arkhe-formal-proof-receipt/v1:INV-ARKHE-01";
    let (valid_receipt, trust_root, trust_root_json) =
        build_signed_receipt(2026, message, expected.clone());
    assert_eq!(
        verify_mldsa65_formal_toolchain_receipt(&valid_receipt, &expected, &trust_root),
        Ok(digest_a)
    );

    // Superfície WASM aceita o manifesto e o recibo válidos.
    let expected_json = serde_json::to_string(&expected).expect("serializa manifesto");
    let receipt_json = serde_json::to_string(&valid_receipt).expect("serializa recibo");
    #[cfg(feature = "extended-wasm-api")]
    {
        assert_eq!(
            formal_toolchain_canonical_digest(&expected_json),
            digest_hex
        );
        assert!(verify_formal_toolchain_manifest(
            &expected_json,
            &expected_json
        ));
        assert!(verify_formal_toolchain_receipt(
            &receipt_json,
            &expected_json,
            &trust_root_json
        ));
    }
    #[cfg(not(feature = "extended-wasm-api"))]
    let _ = (&expected_json, &receipt_json, &trust_root_json);

    // 3. Rejeição fail-closed: `lean_toolchain_sha256` ausente/vazio.
    let mut missing_lean_sha = valid_receipt.clone();
    missing_lean_sha.formal_toolchain.lean_toolchain_sha256 = String::new();
    assert_eq!(
        verify_mldsa65_formal_toolchain_receipt(&missing_lean_sha, &expected, &trust_root),
        Err(FormalToolchainError::MissingLeanToolchainSha256)
    );
    #[cfg(feature = "extended-wasm-api")]
    {
        let missing_lean_json = serde_json::to_string(&missing_lean_sha).expect("serializa");
        assert!(!verify_formal_toolchain_receipt(
            &missing_lean_json,
            &expected_json,
            &trust_root_json
        ));
    }

    // 4. Rejeição fail-closed: `lake_manifest_sha256` ausente/vazio.
    let mut missing_lake_sha = valid_receipt.clone();
    missing_lake_sha.formal_toolchain.lake_manifest_sha256 = "   ".to_string();
    assert_eq!(
        verify_mldsa65_formal_toolchain_receipt(&missing_lake_sha, &expected, &trust_root),
        Err(FormalToolchainError::MissingLakeManifestSha256)
    );

    // 5. Rejeição fail-closed: `lean_toolchain_sha256` divergente (mesmo com nova assinatura válida).
    let mut mutated_lean_manifest = expected.clone();
    mutated_lean_manifest.lean_toolchain_sha256 = "00".repeat(32);
    let (divergent_lean_receipt, _, _) =
        build_signed_receipt(2026, message, mutated_lean_manifest.clone());
    assert!(matches!(
        verify_mldsa65_formal_toolchain_receipt(&divergent_lean_receipt, &expected, &trust_root),
        Err(FormalToolchainError::LeanToolchainDigestMismatch { .. })
    ));
    #[cfg(feature = "extended-wasm-api")]
    {
        let divergent_lean_json =
            serde_json::to_string(&divergent_lean_receipt).expect("serializa");
        assert!(!verify_formal_toolchain_receipt(
            &divergent_lean_json,
            &expected_json,
            &trust_root_json
        ));
    }
    assert_ne!(
        mutated_lean_manifest
            .canonical_digest()
            .expect("digest mutado"),
        digest_a
    );

    // 6. Rejeição fail-closed: `lake_manifest_sha256` divergente (1 byte adulterado no lake-manifest.json).
    let mut tampered_lake_bytes = REAL_LAKE_MANIFEST.to_vec();
    tampered_lake_bytes[0] ^= 0x01;
    let mutated_lake_manifest =
        FormalToolchainManifest::from_artifacts(REAL_LEAN_TOOLCHAIN, &tampered_lake_bytes)
            .expect("manifesto adulterado sintaticamente válido");
    let (divergent_lake_receipt, _, _) =
        build_signed_receipt(2026, message, mutated_lake_manifest.clone());
    assert!(matches!(
        verify_mldsa65_formal_toolchain_receipt(&divergent_lake_receipt, &expected, &trust_root),
        Err(FormalToolchainError::LakeManifestDigestMismatch { .. })
    ));
    #[cfg(feature = "extended-wasm-api")]
    {
        let divergent_lake_json =
            serde_json::to_string(&divergent_lake_receipt).expect("serializa");
        assert!(!verify_formal_toolchain_receipt(
            &divergent_lake_json,
            &expected_json,
            &trust_root_json
        ));
    }
    assert_ne!(
        mutated_lake_manifest
            .canonical_digest()
            .expect("digest mutado"),
        digest_a
    );

    // 7. Rejeição fail-closed: digest SHA-256 malformado (não-hex ou comprimento inválido).
    let bad_hex_manifest = FormalToolchainManifest {
        lean_toolchain: expected.lean_toolchain.clone(),
        lean_toolchain_sha256: "nao-e-hex".to_string(),
        lake_manifest_sha256: expected.lake_manifest_sha256.clone(),
    };
    assert!(matches!(
        bad_hex_manifest.canonical_digest(),
        Err(FormalToolchainError::InvalidDigest {
            field: "lean_toolchain_sha256",
            ..
        })
    ));
    #[cfg(feature = "extended-wasm-api")]
    {
        let bad_hex_json = serde_json::to_string(&bad_hex_manifest).expect("serializa");
        assert_eq!(formal_toolchain_canonical_digest(&bad_hex_json), "");
        assert!(!verify_formal_toolchain_manifest(
            &bad_hex_json,
            &expected_json
        ));
    }

    // 8. Rejeição fail-closed: `toolchain_digest_hex` adulterado no recibo.
    let mut bad_digest_receipt = valid_receipt.clone();
    bad_digest_receipt.toolchain_digest_hex = "ff".repeat(32);
    assert!(matches!(
        verify_mldsa65_formal_toolchain_receipt(&bad_digest_receipt, &expected, &trust_root),
        Err(FormalToolchainError::CanonicalDigestMismatch { .. })
    ));

    // 9. Rejeição fail-closed: assinatura ML-DSA-65 adulterada ou chave fora do trust root.
    let mut bad_sig_receipt = valid_receipt.clone();
    let mut sig_bytes = hex::decode(&bad_sig_receipt.signature_hex).expect("hex");
    sig_bytes[0] ^= 0x01;
    bad_sig_receipt.signature_hex = encode_hex(&sig_bytes);
    assert!(matches!(
        verify_mldsa65_formal_toolchain_receipt(&bad_sig_receipt, &expected, &trust_root),
        Err(FormalToolchainError::InvalidSignature(_))
    ));

    let empty_trust_root = TrustRoot::parse("[]").expect("trust root vazio");
    assert!(matches!(
        verify_mldsa65_formal_toolchain_receipt(&valid_receipt, &expected, &empty_trust_root),
        Err(FormalToolchainError::InvalidSignature(_))
    ));
    #[cfg(feature = "extended-wasm-api")]
    assert!(!verify_formal_toolchain_receipt(
        &receipt_json,
        &expected_json,
        "[]"
    ));
}

#[test]
fn rejects_unknown_fields_in_formal_toolchain_manifest_and_receipt() {
    let expected = FormalToolchainManifest::from_artifacts(REAL_LEAN_TOOLCHAIN, REAL_LAKE_MANIFEST)
        .expect("manifesto formal derivado dos artefatos reais");
    let message = b"arkhe-formal-proof-receipt/v1:INV-ARKHE-01";
    let (valid_receipt, _trust_root, trust_root_json) =
        build_signed_receipt(2026, message, expected.clone());

    let expected_json = serde_json::to_string(&expected).expect("serializa manifesto");
    let receipt_json = serde_json::to_string(&valid_receipt).expect("serializa recibo");

    // 1. Chave desconhecida em `FormalToolchainManifest` deve falhar em modo fail-closed.
    let mut manifest_val =
        serde_json::to_value(&expected).expect("converte manifesto para serde_json::Value");
    manifest_val
        .as_object_mut()
        .expect("manifesto deve ser objeto JSON")
        .insert("unexpected_field".to_string(), serde_json::json!(1));
    let manifest_with_unknown_json =
        serde_json::to_string(&manifest_val).expect("serializa manifesto adulterado");
    assert!(
        serde_json::from_str::<FormalToolchainManifest>(&manifest_with_unknown_json).is_err(),
        "FormalToolchainManifest deve rejeitar chave desconhecida"
    );

    // 2. Chave desconhecida no nível raiz de `FormalToolchainReceipt` deve falhar em modo fail-closed.
    let mut receipt_val =
        serde_json::to_value(&valid_receipt).expect("converte recibo para serde_json::Value");
    receipt_val
        .as_object_mut()
        .expect("recibo deve ser objeto JSON")
        .insert("kill_switch".to_string(), serde_json::json!(true));
    let receipt_with_unknown_json =
        serde_json::to_string(&receipt_val).expect("serializa recibo adulterado");
    assert!(
        serde_json::from_str::<FormalToolchainReceipt>(&receipt_with_unknown_json).is_err(),
        "FormalToolchainReceipt deve rejeitar chave desconhecida no nível raiz"
    );

    // 3. Chave desconhecida no `formal_toolchain` aninhado dentro de `FormalToolchainReceipt`.
    let mut nested_receipt_val =
        serde_json::to_value(&valid_receipt).expect("converte recibo para serde_json::Value");
    nested_receipt_val["formal_toolchain"]
        .as_object_mut()
        .expect("formal_toolchain deve ser objeto JSON")
        .insert("unexpected_field".to_string(), serde_json::json!(1));
    let receipt_with_nested_unknown_json =
        serde_json::to_string(&nested_receipt_val).expect("serializa recibo aninhado adulterado");
    assert!(
        serde_json::from_str::<FormalToolchainReceipt>(&receipt_with_nested_unknown_json).is_err(),
        "FormalToolchainReceipt deve rejeitar chave desconhecida em formal_toolchain aninhado"
    );

    #[cfg(feature = "extended-wasm-api")]
    {
        assert_eq!(
            formal_toolchain_canonical_digest(&manifest_with_unknown_json),
            ""
        );
        assert!(!verify_formal_toolchain_manifest(
            &manifest_with_unknown_json,
            &expected_json
        ));
        assert!(!verify_formal_toolchain_manifest(
            &expected_json,
            &manifest_with_unknown_json
        ));
        assert!(!verify_formal_toolchain_receipt(
            &receipt_json,
            &manifest_with_unknown_json,
            &trust_root_json
        ));
        assert!(!verify_formal_toolchain_receipt(
            &receipt_with_unknown_json,
            &expected_json,
            &trust_root_json
        ));
        assert!(!verify_formal_toolchain_receipt(
            &receipt_with_nested_unknown_json,
            &expected_json,
            &trust_root_json
        ));
    }
    #[cfg(not(feature = "extended-wasm-api"))]
    let _ = (&expected_json, &receipt_json, &trust_root_json);
}
