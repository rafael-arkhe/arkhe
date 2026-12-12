//! Integration tests for out-of-process `arkhe-evidential-daemon`, `SO_PEERCRED`
//! peer validation, pinned `ML-DSA-65` public key verification, clean daemon
//! restart preserving WAL and signing identity, and inverted anchor-before-WAL
//! rollback on anchor failure.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence::{
    generate_and_save_keypair, spawn_isolated_daemon, verify_records_against_anchor,
    EvidenceClientError, EvidentialAnchor, EvidentialClient, FileWitnessAnchor,
    MemoryWitnessAnchor, PeerCredPolicy, SignedCheckpoint, UnixEvidentialClient,
};
use async_trait::async_trait;

fn daemon_binary_path() -> PathBuf {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_arkhe-evidential-daemon") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return candidate;
        }
    }
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors().skip(1) {
        let candidate = ancestor.join("arkhe-evidential-daemon");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "arkhe-evidential-daemon binary not found near {}. Run `cargo build -p arkhe-evidence --bin arkhe-evidential-daemon` first.",
        exe.display()
    );
}

fn wait_for_socket(socket_path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if socket_path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "timed out waiting for evidential daemon socket {}",
        socket_path.display()
    );
}

fn spawn_daemon_process(
    wal_path: &Path,
    key_path: &Path,
    socket_path: &Path,
    anchor_path: &Path,
    allowed_uid: u32,
) -> Child {
    let child = Command::new(daemon_binary_path())
        .arg("--wal")
        .arg(wal_path)
        .arg("--key")
        .arg(key_path)
        .arg("--socket")
        .arg(socket_path)
        .arg("--anchor")
        .arg(anchor_path)
        .arg("--anchor-every")
        .arg("1")
        .arg("--allowed-uid")
        .arg(allowed_uid.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arkhe-evidential-daemon");
    wait_for_socket(socket_path, Duration::from_secs(5));
    child
}

fn current_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .expect("/proc/self metadata")
        .uid()
}

struct FlakyAnchor {
    fail_next: AtomicBool,
    inner: MemoryWitnessAnchor,
}

#[async_trait]
impl EvidentialAnchor for FlakyAnchor {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceClientError> {
        if self.fail_next.load(Ordering::SeqCst) {
            return Err(EvidenceClientError::Io(
                "simulated anchor outage".to_string(),
            ));
        }
        self.inner.anchor_checkpoint(checkpoint).await
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        self.inner.latest_checkpoint().await
    }

    async fn all_checkpoints(&self) -> Result<Vec<SignedCheckpoint>, EvidenceClientError> {
        self.inner.all_checkpoints().await
    }
}

#[tokio::test]
async fn out_of_process_daemon_permissions_restart_and_pinned_key_continuity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("state").join("daemon.wal.jsonl");
    let key_path = dir.path().join("keys").join("daemon.ml-dsa-65.key");
    let socket_dir = dir.path().join("run");
    let socket_path = socket_dir.join("evidential.sock");
    let anchor_path = dir.path().join("anchor").join("witness.jsonl");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let uid = current_uid();

    // Launch real out-of-process daemon binary.
    let mut child = spawn_daemon_process(&wal_path, &key_path, &socket_path, &anchor_path, uid);

    // Check filesystem permissions: 0750 socket dir, 0660 socket, 0600 key.
    let dir_mode = std::fs::metadata(&socket_dir)
        .expect("socket dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o750, "socket dir must be 0750");

    let sock_mode = std::fs::metadata(&socket_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o660, "socket must be 0660");

    let key_mode = std::fs::metadata(&key_path)
        .expect("key metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(key_mode, 0o600, "key file must be 0600");

    let client = UnixEvidentialClient::new(socket_path.clone());
    let r0 = client
        .append(b"out-of-proc-record-0".to_vec(), 1_700_000_010)
        .await
        .expect("append 0");
    let r1 = client
        .append(b"out-of-proc-record-1".to_vec(), 1_700_000_011)
        .await
        .expect("append 1");
    assert_eq!(r0.tree_size, 1);
    assert_eq!(r1.tree_size, 2);

    // Check WAL & anchor permissions (0600).
    let wal_mode = std::fs::metadata(&wal_path)
        .expect("wal metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(wal_mode, 0o600, "WAL must be 0600");

    let anchor_mode = std::fs::metadata(&anchor_path)
        .expect("anchor metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(anchor_mode, 0o600, "anchor file must be 0600");

    let cp_before_restart = client
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint")
        .expect("checkpoint present");
    assert_eq!(cp_before_restart.public_key_hex, pinned_pk_hex);
    cp_before_restart
        .verify_signature(&pinned_pk_hex)
        .expect("checkpoint before restart must verify with pinned key");

    // Kill and restart the daemon process using the same WAL and persistent key.
    child.kill().expect("kill daemon");
    let _ = child.wait();
    let _ = std::fs::remove_file(&socket_path);

    let mut restarted = spawn_daemon_process(&wal_path, &key_path, &socket_path, &anchor_path, uid);

    // Append after restart; WAL + ML-DSA-65 identity must be preserved seamlessly.
    let r2 = client
        .append(b"out-of-proc-record-2".to_vec(), 1_700_000_012)
        .await
        .expect("append 2 after restart");
    assert_eq!(r2.tree_size, 3);

    let all = client.all_records().await.expect("all_records");
    assert_eq!(all.len(), 3);

    let cp_after_restart = client
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint after restart")
        .expect("checkpoint present");
    assert_eq!(cp_after_restart.tree_size, 3);
    assert_eq!(cp_after_restart.public_key_hex, pinned_pk_hex);

    let consistency = client
        .consistency_proof(cp_before_restart.tree_size, cp_after_restart.tree_size)
        .await
        .expect("consistency proof across restart");
    verify_records_against_anchor(&all, &cp_before_restart, Some(&consistency), &pinned_pk_hex)
        .expect("records + consistency proof across daemon restart must verify");

    let anchor = FileWitnessAnchor::new(anchor_path, pinned_pk_hex.clone());
    let file_cp = anchor
        .latest_checkpoint()
        .await
        .expect("anchor read")
        .expect("anchor checkpoint");
    assert_eq!(file_cp.tree_size, 3);

    restarted.kill().expect("kill restarted daemon");
    let _ = restarted.wait();
}

#[tokio::test]
async fn peercred_rejects_unauthorized_uid() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("daemon.wal.jsonl");
    let key_path = dir.path().join("daemon.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("daemon.sock");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let anchor = Arc::new(MemoryWitnessAnchor::new(pinned_pk_hex));
    let other_uid = current_uid().saturating_add(1);
    let policy = PeerCredPolicy::allow_uids([other_uid]);

    let handle = spawn_isolated_daemon(wal_path, key_path, socket_path, anchor, 1, policy)
        .expect("spawn daemon");
    let client = handle.client();

    let err = client
        .append(b"unauthorized-caller".to_vec(), 1_700_000_020)
        .await
        .expect_err("unauthorized UID must be rejected via SO_PEERCRED");
    assert!(
        matches!(
            err,
            EvidenceClientError::Rejected(_) | EvidenceClientError::Unavailable(_)
        ),
        "expected Rejected or Unavailable, got {err:?}"
    );
    handle.shutdown();
}

#[tokio::test]
async fn unpinned_public_key_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("daemon.wal.jsonl");
    let key_path = dir.path().join("daemon.ml-dsa-65.key");
    let attacker_key_path = dir.path().join("attacker.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("daemon.sock");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate daemon keypair");
    let attacker_pk_hex =
        generate_and_save_keypair(&attacker_key_path).expect("generate attacker keypair");
    assert_ne!(pinned_pk_hex, attacker_pk_hex);

    let anchor = Arc::new(MemoryWitnessAnchor::new(pinned_pk_hex.clone()));
    let policy = PeerCredPolicy::current_uid().expect("policy");
    let handle = spawn_isolated_daemon(wal_path, key_path, socket_path, anchor, 1, policy)
        .expect("spawn daemon");
    let client = handle.client();

    client
        .append(b"legitimate-record".to_vec(), 1_700_000_030)
        .await
        .expect("append");
    let records = client.all_records().await.expect("all_records");
    let cp = client
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint")
        .expect("checkpoint");

    // Verifying against a different pinned public key MUST fail even though
    // the checkpoint is self-consistently signed by its embedded key.
    let err = cp
        .verify_signature(&attacker_pk_hex)
        .expect_err("checkpoint signed by non-pinned key must be rejected");
    assert!(
        matches!(err, EvidenceClientError::Crypto(_)),
        "expected Crypto, got {err:?}"
    );

    let err2 = verify_records_against_anchor(&records, &cp, None, &attacker_pk_hex)
        .expect_err("verify_records_against_anchor must reject unpinned key");
    assert!(
        matches!(err2, EvidenceClientError::Crypto(_)),
        "expected Crypto, got {err2:?}"
    );
    handle.shutdown();
}

#[tokio::test]
async fn anchor_failure_rolls_back_mmr_and_prevents_unanchored_wal_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("daemon.wal.jsonl");
    let key_path = dir.path().join("daemon.ml-dsa-65.key");
    let socket_path = dir.path().join("run").join("daemon.sock");

    let pinned_pk_hex = generate_and_save_keypair(&key_path).expect("generate keypair");
    let flaky_anchor = Arc::new(FlakyAnchor {
        fail_next: AtomicBool::new(false),
        inner: MemoryWitnessAnchor::new(pinned_pk_hex),
    });
    let policy = PeerCredPolicy::current_uid().expect("policy");
    let handle = spawn_isolated_daemon(
        wal_path.clone(),
        key_path,
        socket_path,
        flaky_anchor.clone(),
        1,
        policy,
    )
    .expect("spawn daemon");
    let client = handle.client();

    // First append succeeds.
    let r0 = client
        .append(b"record-0".to_vec(), 1_700_000_040)
        .await
        .expect("append 0");
    assert_eq!(r0.tree_size, 1);

    // Simulate anchor failure on next append.
    flaky_anchor.fail_next.store(true, Ordering::SeqCst);
    let err = client
        .append(b"record-1-must-rollback".to_vec(), 1_700_000_041)
        .await
        .expect_err("append must fail closed when anchor fails");
    assert!(
        matches!(err, EvidenceClientError::Rejected(_)),
        "expected Rejected on anchor outage, got {err:?}"
    );

    // Confirm nothing was committed to in-memory state or WAL.
    assert_eq!(client.len().await.expect("len"), 1);
    let wal_lines = std::fs::read_to_string(&wal_path)
        .expect("read wal")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        wal_lines, 1,
        "WAL must not contain unanchored record after anchor failure"
    );

    // Restore anchor; subsequent append must cleanly take index 1 and tree_size 2.
    flaky_anchor.fail_next.store(false, Ordering::SeqCst);
    let r1 = client
        .append(b"record-1-after-recovery".to_vec(), 1_700_000_042)
        .await
        .expect("append 1 after recovery");
    assert_eq!(r1.record.index, 1);
    assert_eq!(r1.tree_size, 2);

    handle.shutdown();
}
