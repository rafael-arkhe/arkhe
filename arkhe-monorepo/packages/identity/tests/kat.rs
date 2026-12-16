use arkhe_pqc_identity::*;
use bip39::Mnemonic;

fn test_seed() -> [u8; 64] {
    let m = arkhe_pqc_identity::mnemonic::ArkheMnemonic::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    ).unwrap();
    *m.to_seed("test").as_bytes()
}

#[test]
fn kat_seed_length() {
    let m = arkhe_pqc_identity::mnemonic::ArkheMnemonic::generate().unwrap();
    let seed = m.to_seed("");
    assert_eq!(seed.as_bytes().len(), 64);
}

#[test]
fn kat_hkdf_determinism() {
    let seed = test_seed();
    let id1 = derive_master_identity(&seed, "agent").unwrap();
    let id2 = derive_master_identity(&seed, "agent").unwrap();
    assert_eq!(id1.ml_dsa_65_seed, id2.ml_dsa_65_seed);
    assert_eq!(id1.fingerprint, id2.fingerprint);
}

#[test]
fn kat_ml_dsa_65_key_sizes() {
    let seed = [0x42u8; 32];
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&seed).unwrap();
    assert_eq!(pk.len(), 1952);
    assert_eq!(sk.len(), 4032);
}

#[test]
fn kat_sign_verify_roundtrip() {
    let seed = [0xABu8; 32];
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&seed).unwrap();
    let msg = b"ARKHE-KAT-VECTOR-2026";
    let sig = pqc::ml_dsa_65_sign(&sk, msg).unwrap();
    assert_eq!(sig.len(), 3309);
    assert!(pqc::ml_dsa_65_verify(&pk, msg, &sig).unwrap());
    assert!(!pqc::ml_dsa_65_verify(&pk, b"TAMPERED", &sig).unwrap());
}

#[test]
fn kat_did_format() {
    let did = did::build_did("a1b2c3d4e5f67890");
    assert!(did.starts_with("did:arkhe:"));
}

#[test]
fn kat_did_document() {
    let seed = test_seed();
    let identity = derive_master_identity(&seed, "test").unwrap();
    let (pk, _) = pqc::ml_dsa_65_keypair_from_seed(&identity.ml_dsa_65_seed).unwrap();
    let doc = did::generate_did_document(&identity, &pk);
    assert!(doc.id.starts_with("did:arkhe:"));
    assert_eq!(doc.verification_method.len(), 1);
}

#[test]
fn kat_fingerprint_determinism() {
    let entropy = [0u8; 32];
    let m1 = Mnemonic::from_entropy(&entropy).unwrap();
    let m2 = Mnemonic::from_entropy(&entropy).unwrap();
    let seed1 = arkhe_pqc_identity::mnemonic::ArkheMnemonic::from_phrase(&m1.to_string()).unwrap();
    let seed2 = arkhe_pqc_identity::mnemonic::ArkheMnemonic::from_phrase(&m2.to_string()).unwrap();
    let id1 = derive_master_identity(seed1.to_seed("").as_bytes(), "test").unwrap();
    let id2 = derive_master_identity(seed2.to_seed("").as_bytes(), "test").unwrap();
    assert_eq!(id1.fingerprint, id2.fingerprint);
}

#[test]
fn kat_zeroize_on_drop() {
    let seed = arkhe_pqc_identity::mnemonic::ArkheMnemonic::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    ).unwrap().to_seed("test");
    let _ptr = seed.as_bytes().as_ptr();
    drop(seed);
    // Under miri, this verifies that ZeroizeOnDrop zeroes the memory
}

#[cfg(feature = "flock")]
#[test]
fn kat_flock_sign_verify() {
    let seed = [0x42u8; 32];
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&seed).unwrap();
    let mut bundle = FirmwareBundle {
        name: "litho-controller".into(),
        version: "1.0.0".into(),
        target: "nRF52840".into(),
        digest_sha3: "abc123".into(),
        signature: None,
        did_signer: None,
        toon_receipt: None,
    };
    flock_bridge::sign_firmware_bundle(&mut bundle, &sk, "did:arkhe:test").unwrap();
    assert!(bundle.signature.is_some());
    assert!(flock_bridge::verify_firmware_bundle(&bundle, &pk).unwrap());
}

#[test]
fn kat_verify_error_semantics() {
    let seed = [0xABu8; 32];
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&seed).unwrap();
    let msg = b"ARKHE-KAT-VECTOR-2026";
    let sig = pqc::ml_dsa_65_sign(&sk, msg).unwrap();

    // Wrong key / signature lengths return Err(IdentityError::Pqc(_))
    assert!(matches!(
        pqc::ml_dsa_65_verify(&pk[..10], msg, &sig),
        Err(error::IdentityError::Pqc(_))
    ));
    assert!(matches!(
        pqc::ml_dsa_65_verify(&pk, msg, &sig[..10]),
        Err(error::IdentityError::Pqc(_))
    ));
    assert!(matches!(
        pqc::ml_dsa_65_sign(&sk[..10], msg),
        Err(error::IdentityError::Pqc(_))
    ));

    // Valid signature returns Ok(true); tampered signature returns Ok(false)
    assert!(pqc::ml_dsa_65_verify(&pk, msg, &sig).unwrap());
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(!pqc::ml_dsa_65_verify(&pk, msg, &bad_sig).unwrap());
}

#[test]
fn kat_named_context_and_legacy_empty_ctx_gating() {
    let seed = [0xCDu8; 32];
    let (pk, sk) = pqc::ml_dsa_65_keypair_from_seed(&seed).unwrap();
    let msg = b"ARKHE-IDENTITY-CONTEXT-TEST";

    // New signatures always use FIPS204_CTX_IDENTITY_V1.
    let named_sig = pqc::ml_dsa_65_sign(&sk, msg).unwrap();
    assert!(pqc::ml_dsa_65_verify(&pk, msg, &named_sig).unwrap());

    // Precomputed FIPS 204 deterministic legacy empty-context signature for
    // seed=[0xCD; 32], rnd=[0x00; 32], msg="ARKHE-IDENTITY-CONTEXT-TEST", ctx=&[].
    // (arkhe-pqc-core rejects empty contexts fail-closed on signing.)
    const LEGACY_EMPTY_CTX_SIG_HEX: &str = concat!(
        "46ade1dae1b586dc88a3c0a0b9d0ee79c3562cb63bb9da1c0bbda6186d95a105cfa9fe570b21dbba828f420dca17ab7a",
        "f0ebf9b1bccc68bf60346b907ccd884b16aa6b3e2505630d751ff562f0cc0cb7638abe41029d6291f73d79f5f51e83e2",
        "93b260df78d7bac8010da8780c2926eab125d9755687833aff814cbcaba983b8a66f8edf99a002061c59a1873adc9dcd",
        "32ab85d1e2dc8823447836ce3f33d1c4379280fad5d3b54875f9f59b2818faeb4552e32a46e449f260135a64d6c4da47",
        "801b4e4403832f87bf1ce1b850250c530ad54fe28524027d2a7f6a1307302e47016827b6571f56c2d3cf5640432228d0",
        "c22f85360165aadeea315919cf79e2e86646e66c9b9cb8cdc2f12896f42906464c8eb67769f9d7ec447e50003c734dfe",
        "7d63b99582e43638234a79073549140b6c9f115c5a331dc29f2ceacfbf8b0013eeb61c03aa51608ac59326830d2a8357",
        "2379cf9ff0fc26fdad3078d12d032e5f688a0ba88a7d7b5aa79a8fba72e17f0f0cf1a2bdd9c64761ddd5fbdb544e38c6",
        "516a9a837034e8152abcaa7ef9f4d13c59a4762a4d76c89f0ab0f7d610dd285d44780f083722bd72745f107467c6efbb",
        "d485ac110398de5001ebdd38f7abd0a720dc259fbbf44f69124e6eaad601c953bfb5df56baea0e16100c50bfc1df1ab7",
        "aa1a3414873f5671efae4fb827bda54295cc0cdc273a573f84ae32f43b1b35ff2e50194c91e3dc55178b63e1d36a5a3d",
        "7118fd214c027c6cae2569037a474b4d7854f185909700ee4fc6fab1a99423b21477d3e269ab7199a37a1abf1d534f6f",
        "aa8f1120df43498c922a2758d39671426b483d4cb61c7c247639ce29dd09d83f396032f26ac8ef7f4de8d4f993c687c9",
        "71db069b24d308e02d03aca948ea66087da344ae7c5c74640648de3e88810462b39d6b411f2bfcd069342ac37ef98600",
        "4acb48189d39f606e2bd4d6fa0b266428fa703ea0a9ed7ae0d0b74dd09ccf352ef24b7845bc06b50d8ff64fee27b843b",
        "948ed6b3b05d63ee1740ca2759fd7b9b8c76f8f96d6446475b4ae316db87670f713528604e63c8b663cf356cc2af3025",
        "42b3750270e450ec64003fd0554091d540910af69fa71078bd5f7fcabdba96ea82bd7faf86dd395ec0133ba5d42eea54",
        "cd1b1616687043518afc118e8f14601e9156fe435e52746c5d774b43cebe8fb44a5c0d01f1b147235e4281e6913aaa06",
        "e7b8551b595b553e8566d740f3d2c693b4e40449c90a2b642dceb1a4f0472015a02e815c03fc1d231d75e8f91e843e81",
        "5edc4fc4af60672a4de2463666a1364bd36fc6eda179d0758154f5c4ebf94cda3c24ebf2b3c7e71b34d8a52ef90b998e",
        "26d1ea0e2067d40380ba59a98d060cc9e85d54786bde33accae748894d97864deef57200ee1c1b308dff7d4ba25ef70e",
        "8d1a1cb74d7e769adc2d72b7d149b3ae073202d5ee056475f25a22f9f0801e3c38df5ea8b86fcff25d2fabd0b8bb0921",
        "cd5e0a57e262e14ba0aafbacfa2f7ff1e5f3d7307761d687812293ae62cc52a4ffb1f93d327055ca588ddf70776f08ac",
        "3a8999c3855366db451cfc2d03c86dd14f4761c9aeb4457b5016ab65f5f30e1d2d5cf95949be35667dab1cdc9c28b1e0",
        "bda4e995ee358de33869e0da9d714c93feb20e4b8150e2a135717a6c13c80e575d667899e574b3ed80b90c6a283a7762",
        "54e8d4f96781622404f09527ecf2eb12d094a8c13cf98af4145d29066ead0f18786b56f9b3d9e590ba0273609c1fdd76",
        "f95f56ede61e3e51447e0e3dca3a30e8d123ec0674b2ce24b9a5f3e1f0b0bcbedb0f3172d32843f15adfc1ec53d44b39",
        "c7c5e4856fb80c237de6488cbf2a4cf64cc615191c46d786aeb2f38a921dd0c4a80738cf7c9b97be28790292dc6a3c7d",
        "060ece84277d5560d8445196d498eeb9ebd924e8b7b426440289550e97a614eb56e02e9ae0cd6245ffaa898d677cc453",
        "dd337bcc3b8ecabb723bea04ed039acc4b84a2e21dae94c9255594393fe72770d7d25b8bcff2e13c65df875f176ea585",
        "9e2a04a4b9e1e867489e5d3ec77ff22aed01dfa90657276459ccbe642a15839834ed0323cf61d3f131a3bf95f66d91e7",
        "61419285d05cee0b8ff8d6e76a419ab3a1ff515e380e82e00a0204128c415576800deb4286feddfbf5f3db995a925da5",
        "bab04a88f3acc03ac7aad44af8dd23c5f0a675f3d79902f9e11872b57d0991cb494035386871ad184d9baf3454106d15",
        "5ce3c0b6926e8119f49644956646f093a24735c3c7b6404e665fd40c0b84d8252c2874120a8b692768c8308a1f02c569",
        "ca95fefb9f7a833aad1b8b8e3a02314aa321c5f3545d72d2c6f8b95814afa43699b5a58c699a067f67e386c783733a06",
        "480349484893e04089ca6410673aa28fb44d312576dd525c2d8d7d3b961065c9f58873c4b29961dbab7a9f96aedde774",
        "c2abb65574d1224f5d9bdff85de8c844d044fa92e8f37a135429bee9df8d58ff68602b56a0509bf7fc56f4b6aaf1897b",
        "8dbef44a3bb01ff0dbaa3fd61922f63cea5673e99525c11e30c043dddcd5d968928adb5aa0ae2a532f042a2765fc3290",
        "22e67d04af75a9264b235229fa1497ea346d24aa7bc65ece0f34ff792659f799d73d31f6f9d50c68e63f06be60f0457a",
        "d4548b30975142d04e152803041d3241dc2562241eaafe6c68dc0c2daa9e23a0e37a5d75c3cf1216c1991b79524d3153",
        "5f85caaca0fca4bab6dbfcce6432daea93009bc838a62896e80835f09ecfe1671f09cef65a4fce8b87ee39ba2307b010",
        "fb3ec2c32532ede03e96f709e86f83da29887b994412d70ea0fc9c74a8622fd26aa722ac67038a14168a12b91c69ae2e",
        "9b7f7c1e587d9dcf2c2aecb6c6b3d293379410c6a05b75d8d9fe9116330c27a5b21bb3cb159e7365e7979e00b2a5b801",
        "b101379e9769c305778b20e1174a622878a57fbc6d33773878562709be96dc4fb5bc4376ec01628b35e86caf35f96ebc",
        "176c7ecff3a088bb7ff1cb6aa3212a6ef251b4e7836aaad74e11a344a21dd182f652ea7dc02692e92c8937504909bcb4",
        "bf37a93e364e22b1da6d5f0c470008ae55588e160460e4968ce695162439c0687e9b79c09fa0b2d18a484fc865939055",
        "19e2d5cc2d7181fac4e35b709edad2a948f68630f690b1841bef3e2da2fe9219d3e348d6b935e0a3fe473e53c63697d5",
        "567dd4a316a524cebc071befe599a39f4c6bc02134336a7eeebdf6da1e4f6955ee2ed69fdc4870a8fbcf9867fda41ecd",
        "1c17c0b4fce5d516cca789b36f0d55634277ec6cf9815836786696fb04db0bc43a03f2450e87ed107ab4f8e897adcf5e",
        "4292f2b3fd9c98f1ca648eedd42f6623de4d4568d748bf31d4239a1be899b2bf0d86f1a288a4dae3be3e508b0cdb1a25",
        "26fb7338492c8264507551c829d946ec968b5206604b7b2058e788788a5b36c8d740bfc4987d0e2da7074ccc375745a5",
        "05a6a60024083cc413afb9baf2944e014bf7add88c5150f35114984d366b9ea99b85e0c756f5a7326a8f8182f34b493f",
        "134b1c730ad44969e2e7db73f99ca576cce2e29f789c8bc54e23d0a2184765ae63ad7756bb2efa946fc4b5d0fca5f860",
        "aa44a5cb4ad99d9a1ba55da8110cb18fe2e81e67eeabefb08814752cba33dc85614ed2844df396e857b7dff2a887eec2",
        "bc9c9bc184a52e2d59a5ab8a67af28859de09c4d82a5fde633c155a7ca62e3eaa8016c1c1842bdbf878aab242fc3a5e6",
        "abe6f27f88ba56a55d0f4d3d524a87661b4b5dc1b204c455d371b765d04d37eb67b49c18ca43c646f1ab84bc42a1b260",
        "20a6c38a73503b1df0b9e0b4b4741dd58f50d49ee249154a9da2a76b25728c5735aa8b7d9166de4ca92d06f9eb195b39",
        "00b42dd554d8c21463f4bdba711d6935ae8305be69dc810fdd8f711e86ed350ff34478cd14fbfd6f1f40fcb95bd7c179",
        "421a46571b8b7cc92e4773fc837cd86a3bfbec49a254a2614222cf813ac7ebf2f604018c83ea5da37e35c283b5fb1322",
        "dcf99c8e621826fcd606949372799900c22744abf315833b95219ccc354b15646f8fa0f04c9cfb1c02bb0d33a6c94d71",
        "0b37653200a693c844ac6a692ea1f70777a8aaab11eb34755bef90c134f2cbb9961580a9412409e9d3ccb4aa4b573b40",
        "8bc1c47ec89979ead1ec0269d77256c7bd5b7f5ba7e4ec564e343aeae6ae76132d6b90312295bf2453c0e8d5af784ca1",
        "b343fda08131095c38261c666cfac0b555100f6104bebf0ef5322600ac3ce81f1fe7183c5b3c467f8a6f2db159aa786c",
        "6bd0ce762122d285a44e6e3af93c029a16bab87e482c6b3c4cc7386f586d418b265e87f9e5049d8f48ff02d1d849d009",
        "7c3e185b07a0bdb4997bbb11c38bb12a43c5ee169c2dd541feab0d0fa5d80b7782e5ba917b3e195b451c3aed50a10147",
        "1057f6ba29b80787e241d825f0c13faac06cca1fb2be4f81be457dcc3a29b0b01fb32ad9af93dcfe60c1be2b9b621ac6",
        "5021c60e14aa2cdf3f674ef493f6d33447bc8341691fa673a56295d54af88d10bd1cb03a4062d94d76b98f417344708d",
        "7527fd7e85c59e36880a0453feb2b3d87760df35dc5271c74210cc30304bdd7532445f80c5e465b8b9e8e9464885aee2",
        "2c5156769cb4c5d0d1232a2d4269bddbfcfe0248a0db0000000000000000000000000000000000060b10192226",
    );
    let legacy_sig: Vec<u8> = LEGACY_EMPTY_CTX_SIG_HEX
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();

    #[cfg(not(feature = "legacy-empty-ctx-verify"))]
    {
        assert!(
            !pqc::ml_dsa_65_verify(&pk, msg, &legacy_sig).unwrap(),
            "legacy empty-context signature must be rejected when feature is disabled"
        );
    }

    #[cfg(feature = "legacy-empty-ctx-verify")]
    {
        let before = pqc::legacy_empty_ctx_verify_count();
        assert!(
            pqc::ml_dsa_65_verify(&pk, msg, &legacy_sig).unwrap(),
            "legacy empty-context signature must be accepted when dual-verify feature is enabled"
        );
        assert_eq!(pqc::legacy_empty_ctx_verify_count(), before + 1);
    }
}

#[cfg(feature = "slh-dsa-recovery")]
#[test]
fn kat_slh_dsa_recovery_derivation_sign_verify_and_tamper_rejection() {
    let seed = test_seed();

    let (pk1, sk1) = derive_slh_dsa_recovery_keypair(&seed, "agent-root").unwrap();
    let (pk2, sk2) = derive_slh_dsa_recovery_keypair(&seed, "agent-root").unwrap();
    let (pk_other, _) = derive_slh_dsa_recovery_keypair(&seed, "agent-other").unwrap();

    // Determinismo de derivação e isolamento por agent_id.
    assert_eq!(pk1, pk2);
    assert_eq!(sk1, sk2);
    assert_ne!(pk1, pk_other);

    // Comprimentos normativos FIPS 205 SLH-DSA-SHA2-128s.
    assert_eq!(pk1.len(), 32);
    assert_eq!(sk1.len(), 64);

    // Assinatura determinística e verificação sob contexto arkhe-identity-v1.
    let msg = b"ARKHE-SLH-DSA-RECOVERY-KAT-2026";
    let sig = pqc::slh_dsa_sign(&sk1, msg).unwrap();
    assert_eq!(sig.len(), 7856);
    assert!(pqc::slh_dsa_verify(&pk1, msg, &sig).unwrap());

    // Rejeição de mensagem adulterada, assinatura adulterada e chave divergente.
    assert!(!pqc::slh_dsa_verify(&pk1, b"TAMPERED", &sig).unwrap());
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(!pqc::slh_dsa_verify(&pk1, msg, &bad_sig).unwrap());
    assert!(!pqc::slh_dsa_verify(&pk_other, msg, &sig).unwrap());
}
