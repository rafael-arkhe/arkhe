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

struct SlowGateAnchor {
    pinned_public_key_hex: String,
    block_on_tree_size: u64,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    checkpoints: tokio::sync::Mutex<Vec<SignedCheckpoint>>,
}

#[async_trait::async_trait]
impl EvidentialAnchor for SlowGateAnchor {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceClientError> {
        let cp = checkpoint.clone();
        let pk = self.pinned_public_key_hex.clone();
        tokio::task::spawn_blocking(move || cp.verify_signature(&pk))
            .await
            .map_err(|e| EvidenceClientError::Io(e.to_string()))??;
        if checkpoint.tree_size == self.block_on_tree_size {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.checkpoints.lock().await.push(checkpoint.clone());
        Ok(())
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.last().cloned())
    }

    async fn all_checkpoints(&self) -> Result<Vec<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.clone())
    }
}

#[tokio::test]
async fn concurrent_reads_do_not_stall_during_slow_anchor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("slow_anchor.wal.jsonl");
    let key_path = dir.path().join("slow_anchor.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("slow_anchor.sock");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let policy = PeerCredPolicy::current_uid().expect("current uid policy");

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let anchor = Arc::new(SlowGateAnchor {
        pinned_public_key_hex: pinned_pk_hex,
        block_on_tree_size: 2,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        checkpoints: tokio::sync::Mutex::new(Vec::new()),
    });

    let handle = spawn_isolated_daemon(wal_path, key_path, socket_path, anchor, 1, policy)
        .expect("spawn isolated daemon");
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
    let key_path = dir.path().join("restart.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("restart.sock");
    let anchor_path = dir.path().join("restart.anchor.jsonl");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let policy = PeerCredPolicy::current_uid().expect("current uid policy");

    // Phase 1: Anchor two checkpoints (tree_size 1 and 2) and drop the anchor instance.
    let (cp1, cp2) = {
        let anchor = Arc::new(FileWitnessAnchor::new(
            anchor_path.clone(),
            pinned_pk_hex.clone(),
        ));
        let handle = spawn_isolated_daemon(
            wal_path.clone(),
            key_path.clone(),
            socket_path.clone(),
            anchor.clone(),
            1,
            policy.clone(),
        )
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
        (r1.checkpoint, r2.checkpoint)
    };

    // Produce a validly signed equivocating checkpoint at tree_size = 2 with a different MMR root
    // signed by the SAME pinned key so signature verification passes and equivocation is caught.
    let cp2_equivocating = {
        let alt_wal = dir.path().join("alt.wal.jsonl");
        let alt_sock = dir.path().join("run").join("alt.sock");
        let alt_anchor = Arc::new(arkhe_evidence::MemoryWitnessAnchor::new(
            pinned_pk_hex.clone(),
        ));
        let handle = spawn_isolated_daemon(
            alt_wal,
            key_path.clone(),
            alt_sock,
            alt_anchor,
            1,
            policy.clone(),
        )
        .expect("spawn alt daemon");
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
    let restarted_write_first = FileWitnessAnchor::new(anchor_path.clone(), pinned_pk_hex.clone());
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
    let restarted_anchor = Arc::new(FileWitnessAnchor::new(
        anchor_path.clone(),
        pinned_pk_hex.clone(),
    ));
    let recovered = restarted_anchor
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint")
        .expect("checkpoint should be recovered from disk");
    assert_eq!(recovered, cp2);

    // Continuing with a restarted daemon on the same WAL appends tree_size = 3 cleanly.
    let socket_path_2 = dir.path().join("run").join("restart2.sock");
    let handle2 = spawn_isolated_daemon(
        wal_path,
        key_path,
        socket_path_2,
        restarted_anchor.clone(),
        1,
        policy,
    )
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

#[tokio::test]
async fn concurrent_32_appends_with_interleaved_reads_preserve_chain_and_monotonicity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("concurrent32.wal.jsonl");
    let key_path = dir.path().join("concurrent32.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("concurrent32.sock");
    let anchor_path = dir.path().join("concurrent32.anchor.jsonl");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let anchor = Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk_hex.clone()));
    let policy = PeerCredPolicy::current_uid().expect("policy");

    let handle = spawn_isolated_daemon(wal_path, key_path, socket_path, anchor.clone(), 1, policy)
        .expect("spawn daemon");
    let client = handle.client();

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_reader = Arc::clone(&done);
    let reader_client = client.clone();

    // Interleaved reader continuously issues `len` and `latest_checkpoint` RPCs with tight timeouts
    // to assert zero executor stalls on the daemon's current_thread runtime.
    let reader_task = tokio::spawn(async move {
        let mut last_len = 0usize;
        let mut last_tree_size = 0u64;
        let mut read_ops = 0usize;
        while !done_reader.load(std::sync::atomic::Ordering::Acquire) {
            let len =
                tokio::time::timeout(std::time::Duration::from_millis(500), reader_client.len())
                    .await
                    .expect("interleaved len RPC must not stall")
                    .expect("len RPC should succeed");
            assert!(
                len >= last_len,
                "len regressed during concurrent appends ({len} < {last_len})"
            );
            last_len = len;

            let cp = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                reader_client.latest_checkpoint(),
            )
            .await
            .expect("interleaved latest_checkpoint RPC must not stall")
            .expect("latest_checkpoint RPC should succeed");
            if let Some(cp) = cp {
                assert!(
                    cp.tree_size >= last_tree_size,
                    "latest_checkpoint tree_size regressed ({} < {})",
                    cp.tree_size,
                    last_tree_size
                );
                last_tree_size = cp.tree_size;
            }
            read_ops += 1;
        }
        read_ops
    });

    // Submit 32 concurrent append calls simultaneously.
    let mut append_tasks = Vec::with_capacity(32);
    for i in 0..32u64 {
        let c = client.clone();
        append_tasks.push(tokio::spawn(async move {
            c.append(
                format!("concurrent-agent-verdict-{i}").into_bytes(),
                1_700_002_000 + i,
            )
            .await
            .expect("concurrent append should succeed")
        }));
    }

    let mut receipts = Vec::with_capacity(32);
    for task in append_tasks {
        receipts.push(task.await.expect("join append task"));
    }
    done.store(true, std::sync::atomic::Ordering::Release);
    let read_ops = reader_task.await.expect("join reader task");
    assert!(read_ops > 0, "interleaved reader should execute reads");

    // Verify all 32 tree sizes 1..=32 are present and unique.
    receipts.sort_by_key(|r| r.tree_size);
    for (idx, receipt) in receipts.iter().enumerate() {
        assert_eq!(receipt.record.index, idx as u64);
        assert_eq!(receipt.tree_size, (idx + 1) as u64);
        assert_eq!(receipt.checkpoint.tree_size, (idx + 1) as u64);
        receipt
            .checkpoint
            .verify_signature(&pinned_pk_hex)
            .expect("receipt checkpoint signature must verify");
        let root: [u8; 32] = hex::decode(&receipt.mmr_root_hex)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        arkhe_evidence::mmr::verify_inclusion_proof_bytes_checked(
            &receipt.record.mmr_leaf_bytes(),
            &receipt.inclusion_proof,
            &root,
        )
        .expect("receipt inclusion proof must verify");
    }

    // Verify strict hash-chain continuity across all 32 persisted records.
    let all_records = client.all_records().await.expect("all_records");
    assert_eq!(all_records.len(), 32);
    EvidenceRecord::verify_slice(&all_records).expect("hash chain must be continuous");

    // Verify external anchor checkpoints are strictly monotonic and end at tree_size = 32.
    let anchored_all = anchor.all_checkpoints().await.expect("all_checkpoints");
    assert!(!anchored_all.is_empty());
    for pair in anchored_all.windows(2) {
        assert!(
            pair[1].tree_size > pair[0].tree_size,
            "anchored checkpoints must be strictly monotonic"
        );
    }
    let latest_anchored = anchored_all.last().expect("latest anchored checkpoint");
    assert_eq!(latest_anchored.tree_size, 32);
    verify_records_against_anchor(&all_records, latest_anchored, None, &pinned_pk_hex)
        .expect("all 32 records must verify against external anchor");

    // Group commit should amortize WAL fsyncs across concurrent writers.
    let fsyncs = handle.wal_fsync_count();
    assert!(
        fsyncs > 0 && fsyncs < 32,
        "expected group commit to amortize WAL fsyncs below 32 for 32 concurrent appends, got {fsyncs}"
    );

    handle.shutdown();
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
