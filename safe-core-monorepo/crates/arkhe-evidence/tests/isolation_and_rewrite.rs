//! Integration test for Constitutional Invariant `I-WG-01`:
//!
//! Runs an operational runtime against an isolated `EvidentialDaemon`
//! with a persistent `ML-DSA-65` keypair, `SO_PEERCRED` policy, and external
//! `FileWitnessAnchor` pinned to the daemon's public key, kills the daemon,
//! rewrites local operational state from `GENESIS_HASH`, and confirms the
//! verifier rejects the forged chain against the external checkpoint anchor.

use std::sync::Arc;

use arkhe_evidence::{
    generate_and_save_keypair, spawn_isolated_daemon, verify_records_against_anchor,
    EvidenceClientError, EvidenceRecord, EvidentialAnchor, EvidentialClient, FileWitnessAnchor,
    PeerCredPolicy, UnixEvidentialClient, GENESIS_HASH, PROFILE_ID,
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
    assert_eq!(r0.tree_size, 1);
    assert_eq!(r1.tree_size, 2);
    assert_eq!(r0.mmr_profile, PROFILE_ID);
    assert_eq!(r1.mmr_profile, PROFILE_ID);
    assert_eq!(r0.inclusion_proof.profile, PROFILE_ID);
    assert_eq!(r1.inclusion_proof.profile, PROFILE_ID);

    // Verify inclusion proofs using the exact JSON round-trip contract of
    // `arkhe-verify-wasm::mmr::verify_mmr_inclusion_v2_inner`.
    for receipt in [&r0, &r1] {
        let leaf: [u8; 32] = hex::decode(&receipt.leaf_digest_hex)
            .expect("leaf hex")
            .try_into()
            .expect("32-byte leaf");
        let root: [u8; 32] = hex::decode(&receipt.mmr_root_hex)
            .expect("root hex")
            .try_into()
            .expect("32-byte root");
        let proof_json = serde_json::to_string(&receipt.inclusion_proof).expect("serialize proof");
        let decoded_proof: arkhe_evidence::InclusionProof =
            serde_json::from_str(&proof_json).expect("deserialize AKG-MMR-v2 inclusion proof");
        arkhe_evidence::mmr::verify_inclusion_proof_checked(&leaf, &decoded_proof, &root)
            .expect("EvidentialDaemon inclusion proof must verify as AKG-MMR-v2");
    }

    // Confirm external anchor recorded the signed ML-DSA-65 checkpoint.
    let anchored_cp = anchor
        .latest_checkpoint()
        .await
        .expect("read anchor")
        .expect("checkpoint present");
    assert_eq!(anchored_cp.tree_size, 2);
    anchored_cp
        .verify_signature(&pinned_pk_hex)
        .expect("anchored ML-DSA-65 signature must verify against pinned key");

    // Append one more record and verify consistency proof against the anchored checkpoint.
    let r2 = client
        .append(b"turn-2: finalize response".to_vec(), 1_700_000_003)
        .await
        .expect("append 2");

    let honest_records = client.all_records().await.expect("all_records");
    let consistency = client
        .consistency_proof(anchored_cp.tree_size, honest_records.len() as u64)
        .await
        .expect("consistency proof");
    assert_eq!(consistency.profile, PROFILE_ID);

    // Verify consistency proof using the exact JSON round-trip contract of
    // `arkhe-verify-wasm::mmr::verify_mmr_consistency_v2_inner`.
    let old_root: [u8; 32] = hex::decode(&anchored_cp.mmr_root_hex)
        .expect("old root hex")
        .try_into()
        .expect("32-byte old root");
    let new_root: [u8; 32] = hex::decode(&r2.mmr_root_hex)
        .expect("new root hex")
        .try_into()
        .expect("32-byte new root");
    let cons_json = serde_json::to_string(&consistency).expect("serialize consistency proof");
    let decoded_cons: arkhe_evidence::ConsistencyProof =
        serde_json::from_str(&cons_json).expect("deserialize AKG-MMR-v2 consistency proof");
    arkhe_evidence::mmr::verify_consistency_proof_checked(&old_root, &new_root, &decoded_cons)
        .expect("EvidentialDaemon consistency proof must verify as AKG-MMR-v2");

    verify_records_against_anchor(
        &honest_records,
        &anchored_cp,
        Some(&consistency),
        &pinned_pk_hex,
    )
    .expect("honest chain + consistency proof must verify against external anchor");

    // Legacy AKG-MMR-v1 consistency proof must be rejected deterministically.
    let mut legacy_consistency = consistency.clone();
    legacy_consistency.profile = "AKG-MMR-v1".to_string();
    let legacy_err = verify_records_against_anchor(
        &honest_records,
        &anchored_cp,
        Some(&legacy_consistency),
        &pinned_pk_hex,
    )
    .expect_err("AKG-MMR-v1 consistency proof must be rejected");
    assert!(matches!(legacy_err, EvidenceClientError::AnchorMismatch(_)));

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
