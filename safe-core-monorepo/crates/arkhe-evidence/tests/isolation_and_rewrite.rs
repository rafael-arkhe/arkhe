//! Integration tests for Constitutional Invariant `I-WG-01` and `AKG-MMR-v2` profile
//! enforcement with controlled `legacy-mmr-v1` read-only compatibility.

use std::sync::Arc;

use arkhe_evidence::{
    generate_and_save_keypair, spawn_isolated_daemon, verify_records_against_anchor,
    EvidenceClientError, EvidenceRecord, EvidentialAnchor, EvidentialClient, FileWitnessAnchor,
    PeerCredPolicy, SignedCheckpoint, UnixEvidentialClient, GENESIS_HASH, LEGACY_MMR_V1_PROFILE_ID,
    PROFILE_ID,
};

#[tokio::test]
async fn rewritten_chain_from_genesis_is_rejected_against_external_anchor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("daemon.wal.jsonl");
    let key_path = dir.path().join("daemon.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("daemon.sock");
    let anchor_path = dir.path().join("external-witness-anchor.jsonl");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate persistent keypair");
    let anchor = Arc::new(FileWitnessAnchor::new(
        anchor_path.clone(),
        pinned_pk_hex.clone(),
    ));
    let policy = PeerCredPolicy::current_uid().expect("current uid policy");

    // Phase 1: Start isolated evidential daemon and append operational records.
    let handle = spawn_isolated_daemon(
        wal_path.clone(),
        key_path.clone(),
        socket_path.clone(),
        anchor.clone(),
        1,
        policy,
    )
    .expect("spawn daemon");
    let client = handle.client();

    let r0 = client
        .append(b"turn-0: authorize model inference".to_vec(), 1_700_000_001)
        .await
        .expect("append 0");
    let r1 = client
        .append(b"turn-1: execute tool call".to_vec(), 1_700_000_002)
        .await
        .expect("append 1");
    assert_eq!(r0.profile, PROFILE_ID);
    assert_eq!(r1.profile, PROFILE_ID);
    assert_eq!(r0.checkpoint.profile, PROFILE_ID);
    assert_eq!(r1.checkpoint.profile, PROFILE_ID);
    assert_eq!(r0.inclusion_proof.profile, PROFILE_ID);
    assert_eq!(r1.inclusion_proof.profile, PROFILE_ID);
    assert_eq!(r0.tree_size, 1);
    assert_eq!(r1.tree_size, 2);

    // Verify AKG-MMR-v2 inclusion proof directly against the receipt root.
    let root_1: [u8; 32] = hex::decode(&r1.mmr_root_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    arkhe_evidence::mmr::verify_inclusion_proof_bytes_checked(
        &r1.record.mmr_leaf_bytes(),
        &r1.inclusion_proof,
        &root_1,
    )
    .expect("AKG-MMR-v2 inclusion proof must verify");

    // Confirm external anchor recorded the signed ML-DSA-65 checkpoint with AKG-MMR-v2.
    let anchored_cp = anchor
        .latest_checkpoint()
        .await
        .expect("read anchor")
        .expect("checkpoint present");
    assert_eq!(anchored_cp.profile, PROFILE_ID);
    assert_eq!(anchored_cp.tree_size, 2);
    anchored_cp
        .verify_signature(&pinned_pk_hex)
        .expect("anchored ML-DSA-65 signature must verify against pinned key");

    // Append one more record and verify consistency proof against the anchored checkpoint.
    let _r2 = client
        .append(b"turn-2: finalize response".to_vec(), 1_700_000_003)
        .await
        .expect("append 2");

    let honest_records = client.all_records().await.expect("all_records");
    let consistency = client
        .consistency_proof(anchored_cp.tree_size, honest_records.len() as u64)
        .await
        .expect("consistency proof");
    assert_eq!(consistency.profile, PROFILE_ID);

    verify_records_against_anchor(
        &honest_records,
        &anchored_cp,
        Some(&consistency),
        &pinned_pk_hex,
    )
    .expect("honest chain + consistency proof must verify against external anchor");

    // Strict mode MUST reject AKG-MMR-v1, empty profile, and tampered consistency profile.
    let mut v1_tagged_cp = anchored_cp.clone();
    v1_tagged_cp.profile = "AKG-MMR-v1".to_string();
    assert!(matches!(
        verify_records_against_anchor(&honest_records, &v1_tagged_cp, None, &pinned_pk_hex),
        Err(EvidenceClientError::Rejected(_))
    ));

    let mut empty_profile_cp = anchored_cp.clone();
    empty_profile_cp.profile.clear();
    assert!(matches!(
        verify_records_against_anchor(&honest_records, &empty_profile_cp, None, &pinned_pk_hex),
        Err(EvidenceClientError::Rejected(_))
    ));

    let mut v1_consistency = consistency.clone();
    v1_consistency.profile = "AKG-MMR-v1".to_string();
    assert!(matches!(
        verify_records_against_anchor(
            &honest_records,
            &anchored_cp,
            Some(&v1_consistency),
            &pinned_pk_hex
        ),
        Err(EvidenceClientError::Rejected(_))
    ));

    // Phase 2: Kill operational runtime & daemon; verify client fails closed when daemon is down.
    drop(client);
    handle.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let dead_client = UnixEvidentialClient::new(socket_path.clone());
    let fail_res = dead_client
        .append(b"unlogged-action".to_vec(), 1_700_000_004)
        .await;
    assert!(
        matches!(fail_res, Err(EvidenceClientError::Unavailable(_))),
        "client must fail closed when daemon is unreachable, got {fail_res:?}"
    );

    // Phase 3: Compromised operational runtime restarts and rewrites a fresh,
    // internally valid chain from GENESIS_HASH with forged payloads.
    let f0 = EvidenceRecord::build(
        0,
        b"turn-0: FORGED benign action".to_vec(),
        1_700_000_001,
        GENESIS_HASH,
    );
    let f1 = EvidenceRecord::build(
        1,
        b"turn-1: FORGED benign tool".to_vec(),
        1_700_000_002,
        f0.hash,
    );
    let f2 = EvidenceRecord::build(
        2,
        b"turn-2: FORGED response".to_vec(),
        1_700_000_003,
        f1.hash,
    );
    let forged_records = vec![f0, f1, f2];

    // The forged chain is internally self-consistent...
    EvidenceRecord::verify_slice(&forged_records)
        .expect("forged chain is internally valid from GENESIS_HASH");

    // ...but verification against the externally anchored checkpoint REJECTS it.
    let err = verify_records_against_anchor(&forged_records, &anchored_cp, None, &pinned_pk_hex)
        .expect_err("forged chain rewritten from GENESIS_HASH must be rejected");
    assert!(
        matches!(err, EvidenceClientError::AnchorMismatch(_)),
        "expected AnchorMismatch, got {err:?}"
    );
}

#[cfg(not(feature = "legacy-mmr-v1"))]
#[tokio::test]
async fn strict_mode_rejects_legacy_root_v1_checkpoint() {
    let rec = EvidenceRecord::build(
        0,
        b"historical-record".to_vec(),
        1_700_000_010,
        GENESIS_HASH,
    );
    let fake_legacy_cp = SignedCheckpoint {
        profile: LEGACY_MMR_V1_PROFILE_ID.to_string(),
        tree_size: 1,
        mmr_root_hex: "00".repeat(32),
        latest_record_hash_hex: hex::encode(rec.hash),
        timestamp: 1_700_000_010,
        public_key_hex: "00".repeat(32),
        signature_hex: "00".repeat(32),
    };
    let err = verify_records_against_anchor(
        &[rec],
        &fake_legacy_cp,
        None,
        &fake_legacy_cp.public_key_hex,
    )
    .expect_err("strict mode must reject arkhe-mmr/root/v1");
    assert!(matches!(err, EvidenceClientError::Rejected(_)));
}

#[cfg(feature = "legacy-mmr-v1")]
#[tokio::test]
#[allow(deprecated)]
async fn legacy_mmr_v1_feature_allows_readonly_historical_verification_only() {
    use arkhe_evidence::MemoryWitnessAnchor;
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Signer};

    let r0 = EvidenceRecord::build(0, b"legacy-0".to_vec(), 1_700_000_100, GENESIS_HASH);
    let r1 = EvidenceRecord::build(1, b"legacy-1".to_vec(), 1_700_000_101, r0.hash);
    let r2 = EvidenceRecord::build(2, b"legacy-2".to_vec(), 1_700_000_102, r1.hash);
    let records = vec![r0.clone(), r1.clone(), r2.clone()];

    let leaves: Vec<Vec<u8>> = records.iter().map(|r| r.mmr_leaf_bytes()).collect();
    let legacy_root =
        arkhe_evidence::mmr::legacy_v1::root_at_v1(&leaves, 2).expect("legacy v1 root");

    let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
    let msg = SignedCheckpoint::legacy_v1_signing_bytes(2, &legacy_root, &r1.hash, 1_700_000_101);
    let sig = sk.try_sign(&msg, b"arkhe-evidential-v2").expect("sign");

    let historical_cp = SignedCheckpoint {
        profile: LEGACY_MMR_V1_PROFILE_ID.to_string(),
        tree_size: 2,
        mmr_root_hex: hex::encode(legacy_root),
        latest_record_hash_hex: hex::encode(r1.hash),
        timestamp: 1_700_000_101,
        public_key_hex: hex::encode(pk.into_bytes()),
        signature_hex: hex::encode(sig),
    };

    // 1. Read-only verification succeeds for historical arkhe-mmr/root/v1 checkpoint.
    verify_records_against_anchor(
        &records,
        &historical_cp,
        None,
        &historical_cp.public_key_hex,
    )
    .expect("historical v1 checkpoint must verify in read-only mode");

    // 2. Writing/anchoring a new legacy v1 checkpoint MUST still be rejected.
    let mem_anchor = MemoryWitnessAnchor::new(historical_cp.public_key_hex.clone());
    let write_err = mem_anchor
        .anchor_checkpoint(&historical_cp)
        .await
        .expect_err("anchors must refuse new writes in legacy v1 format");
    assert!(matches!(write_err, EvidenceClientError::Rejected(_)));

    // 3. Mixing a v1 checkpoint with a v2 consistency proof MUST be rejected.
    let mut v2_mmr = arkhe_evidence::Mmr::new();
    for leaf in &leaves {
        v2_mmr.append_bytes(leaf);
    }
    let v2_consistency = v2_mmr.generate_consistency_proof(2).expect("v2 proof");
    let mix_err = verify_records_against_anchor(
        &records,
        &historical_cp,
        Some(&v2_consistency),
        &historical_cp.public_key_hex,
    )
    .expect_err("mixing v1 checkpoint with v2 consistency proof must be rejected");
    assert!(matches!(mix_err, EvidenceClientError::Rejected(_)));
}
