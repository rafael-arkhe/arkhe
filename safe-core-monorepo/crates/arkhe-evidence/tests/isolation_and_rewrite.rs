//! Integration test for Constitutional Invariant `I-WG-01`:
//!
//! Runs an operational runtime against an out-of-process `EvidentialDaemon`
//! with an external `FileWitnessAnchor`, kills and restarts the operational
//! runtime, rewrites local operational state from `GENESIS_HASH`, and confirms
//! the verifier rejects the forged chain against the external checkpoint anchor.

use std::sync::Arc;

use arkhe_evidence::{
    spawn_isolated_daemon, verify_records_against_anchor, EvidenceChain, EvidenceClientError,
    EvidentialAnchor, EvidentialClient, FileWitnessAnchor, UnixEvidentialClient, PROFILE_ID,
};

#[tokio::test]
async fn rewritten_chain_from_genesis_is_rejected_against_external_anchor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("daemon.wal.jsonl");
    let socket_path = dir.path().join("daemon.sock");
    let anchor_path = dir.path().join("external-witness-anchor.jsonl");

    let anchor = Arc::new(FileWitnessAnchor::new(anchor_path.clone()));

    // Phase 1: Start isolated evidential daemon and append operational records.
    let handle = spawn_isolated_daemon(wal_path.clone(), socket_path.clone(), anchor.clone(), 1)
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
        .verify_signature()
        .expect("anchored ML-DSA-65 signature must verify");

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

    verify_records_against_anchor(&honest_records, &anchored_cp, Some(&consistency))
        .expect("honest chain + consistency proof must verify against external anchor");

    // Legacy AKG-MMR-v1 consistency proof must be rejected deterministically.
    let mut legacy_consistency = consistency.clone();
    legacy_consistency.profile = "AKG-MMR-v1".to_string();
    let legacy_err =
        verify_records_against_anchor(&honest_records, &anchored_cp, Some(&legacy_consistency))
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
    let forged_chain = EvidenceChain::new();
    forged_chain
        .append(b"turn-0: FORGED benign action".to_vec(), 1_700_000_001)
        .await;
    forged_chain
        .append(b"turn-1: FORGED benign tool".to_vec(), 1_700_000_002)
        .await;
    forged_chain
        .append(b"turn-2: FORGED response".to_vec(), 1_700_000_003)
        .await;

    // The forged chain is internally self-consistent...
    forged_chain
        .verify_chain()
        .await
        .expect("forged chain is internally valid from GENESIS_HASH");

    let mut forged_records = Vec::new();
    for i in 0..forged_chain.len().await {
        forged_records.push(forged_chain.record_at(i as u64).await.unwrap());
    }

    // ...but verification against the externally anchored checkpoint REJECTS it.
    let err = verify_records_against_anchor(&forged_records, &anchored_cp, None)
        .expect_err("forged chain rewritten from GENESIS_HASH must be rejected");
    assert!(
        matches!(err, EvidenceClientError::AnchorMismatch(_)),
        "expected AnchorMismatch, got {err:?}"
    );
}

struct SlowGateAnchor {
    block_on_tree_size: u64,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    checkpoints: tokio::sync::Mutex<Vec<arkhe_evidence::SignedCheckpoint>>,
}

#[async_trait::async_trait]
impl EvidentialAnchor for SlowGateAnchor {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &arkhe_evidence::SignedCheckpoint,
    ) -> Result<(), EvidenceClientError> {
        checkpoint.verify_signature()?;
        if checkpoint.tree_size == self.block_on_tree_size {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.checkpoints.lock().await.push(checkpoint.clone());
        Ok(())
    }

    async fn latest_checkpoint(
        &self,
    ) -> Result<Option<arkhe_evidence::SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.last().cloned())
    }

    async fn all_checkpoints(
        &self,
    ) -> Result<Vec<arkhe_evidence::SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.clone())
    }
}

#[tokio::test]
async fn concurrent_reads_do_not_stall_during_slow_anchor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("slow_anchor.wal.jsonl");
    let socket_path = dir.path().join("slow_anchor.sock");

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let anchor = Arc::new(SlowGateAnchor {
        block_on_tree_size: 2,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        checkpoints: tokio::sync::Mutex::new(Vec::new()),
    });

    let handle =
        spawn_isolated_daemon(wal_path, socket_path, anchor, 1).expect("spawn isolated daemon");
    let writer_client = handle.client();
    let reader_client = handle.client();

    // First append completes immediately (tree_size = 1).
    let r0 = writer_client
        .append(b"initial-record".to_vec(), 1_700_000_010)
        .await
        .expect("append 0");
    assert_eq!(r0.tree_size, 1);

    // Start second append (tree_size = 2) which blocks inside SlowGateAnchor.
    let append_task = tokio::spawn(async move {
        writer_client
            .append(b"slow-anchored-record".to_vec(), 1_700_000_011)
            .await
    });

    // Wait until the slow anchor is actively holding the append in flight.
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("append should reach slow anchor");

    // Concurrent read RPCs (`len` and `latest_checkpoint`) must resolve promptly without stalling.
    let len = tokio::time::timeout(std::time::Duration::from_millis(500), reader_client.len())
        .await
        .expect("len RPC must not stall while slow anchor is in flight")
        .expect("len RPC should succeed");
    assert_eq!(len, 2);

    let cp = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        reader_client.latest_checkpoint(),
    )
    .await
    .expect("latest_checkpoint RPC must not stall while slow anchor is in flight")
    .expect("latest_checkpoint RPC should succeed")
    .expect("checkpoint should be present");
    assert_eq!(cp.tree_size, 2);

    // Release the slow anchor and confirm the in-flight append finishes cleanly.
    release.notify_one();
    let r1 = append_task
        .await
        .expect("append task join")
        .expect("append 1 should succeed");
    assert_eq!(r1.tree_size, 2);

    handle.shutdown();
}

#[tokio::test]
async fn file_witness_anchor_restart_recovers_tail_and_enforces_monotonicity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("restart.wal.jsonl");
    let socket_path = dir.path().join("restart.sock");
    let anchor_path = dir.path().join("restart.anchor.jsonl");

    // Phase 1: Anchor two checkpoints (tree_size 1 and 2) and drop the anchor instance.
    let (cp1, cp2) = {
        let anchor = Arc::new(FileWitnessAnchor::new(anchor_path.clone()));
        let handle =
            spawn_isolated_daemon(wal_path.clone(), socket_path.clone(), anchor.clone(), 1)
                .expect("spawn daemon");
        let client = handle.client();

        let r1 = client
            .append(b"record-1".to_vec(), 1_700_000_101)
            .await
            .expect("append 1");
        let r2 = client
            .append(b"record-2".to_vec(), 1_700_000_102)
            .await
            .expect("append 2");
        handle.shutdown();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        (r1.checkpoint, r2.checkpoint)
    };

    // Produce a validly signed equivocating checkpoint at tree_size = 2 with a different MMR root.
    let cp2_equivocating = {
        let alt_wal = dir.path().join("alt.wal.jsonl");
        let alt_sock = dir.path().join("alt.sock");
        let alt_anchor = Arc::new(arkhe_evidence::MemoryWitnessAnchor::new());
        let handle =
            spawn_isolated_daemon(alt_wal, alt_sock, alt_anchor, 1).expect("spawn alt daemon");
        let client = handle.client();
        let _ = client
            .append(b"forged-1".to_vec(), 1_700_000_101)
            .await
            .expect("alt append 1");
        let r2 = client
            .append(b"forged-2".to_vec(), 1_700_000_102)
            .await
            .expect("alt append 2");
        handle.shutdown();
        assert_eq!(r2.checkpoint.tree_size, cp2.tree_size);
        assert_ne!(r2.checkpoint.mmr_root_hex, cp2.mmr_root_hex);
        r2.checkpoint
    };

    // Phase 2a: Restart FileWitnessAnchor and call anchor_checkpoint first (lazy init on write).
    let restarted_write_first = FileWitnessAnchor::new(anchor_path.clone());
    let regressed_err = restarted_write_first
        .anchor_checkpoint(&cp1)
        .await
        .expect_err("restarted anchor must reject regressed tree_size");
    assert!(matches!(
        regressed_err,
        EvidenceClientError::AnchorMismatch(_)
    ));

    let equiv_err = restarted_write_first
        .anchor_checkpoint(&cp2_equivocating)
        .await
        .expect_err("restarted anchor must reject equivocation");
    assert!(matches!(equiv_err, EvidenceClientError::AnchorMismatch(_)));

    // Phase 2b: Restart FileWitnessAnchor and verify latest_checkpoint lazily matches disk state.
    let restarted_anchor = Arc::new(FileWitnessAnchor::new(anchor_path.clone()));
    let recovered = restarted_anchor
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint")
        .expect("checkpoint should be recovered from disk");
    assert_eq!(recovered, cp2);

    // Continuing with a restarted daemon on the same WAL appends tree_size = 3 cleanly.
    let socket_path_2 = dir.path().join("restart2.sock");
    let handle2 = spawn_isolated_daemon(wal_path, socket_path_2, restarted_anchor.clone(), 1)
        .expect("respawn daemon");
    let client2 = handle2.client();
    let r3 = client2
        .append(b"record-3".to_vec(), 1_700_000_103)
        .await
        .expect("append 3");
    assert_eq!(r3.tree_size, 3);

    let latest = restarted_anchor
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint after append 3")
        .expect("checkpoint present");
    assert_eq!(latest, r3.checkpoint);

    let all = restarted_anchor
        .all_checkpoints()
        .await
        .expect("all_checkpoints");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0], cp1);
    assert_eq!(all[1], cp2);
    assert_eq!(all[2], r3.checkpoint);

    handle2.shutdown();
}
