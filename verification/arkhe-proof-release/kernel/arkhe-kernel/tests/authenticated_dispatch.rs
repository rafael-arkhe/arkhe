#![cfg(feature = "sqlite-broker")]
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::*,
    worker::*,
    Digest32,
};
use arkhe_governance::{authenticated::AuthenticatedResolver, *};
use arkhe_kernel::{
    authenticated_transport::AuthenticatedEvidence, broker::*, broker_sqlite::*,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_verify_core::{
    action_proof::*,
    mmr::{build_root_and_proof, profile::PROFILE_DIGEST_HEX},
    policy::{self, Action, Context, Intent, Request, SignedIntent, WorkerRecord},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    },
};

struct Allow;
impl PolicyResolver for Allow {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["test".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}
struct Store(EvidenceEnvelope);
#[async_trait]
impl EvidenceReader for Store {
    async fn get(&self, h: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok((self.0.record_hash == h).then(|| self.0.clone()))
    }
}
struct Fixture {
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    policy: PolicyBinding,
    store: Store,
    request: Vec<u8>,
    proof: ActionProof,
    trust: Trust,
    ctx: Context,
}
fn fixture(target: u8) -> Fixture {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    fixture_at(target, now)
}
fn fixture_at(target: u8, now: i64) -> Fixture {
    let pkey = SigningKey::from_bytes(&[7; 32]);
    let wkey = SigningKey::from_bytes(&[8; 32]);
    let rules = policy::Policy {
        policy_id: "legacy-auth-v1".into(),
        max_amount_cents: 100_000,
        allowed: BTreeSet::from([("test".into(), "1".into())]),
    };
    let ctx = Context {
        policy: rules,
        audience: "legacy-host".into(),
        now,
        principal_keys: BTreeMap::from([("operator".into(), pkey.verifying_key().to_bytes())]),
        worker_keys: BTreeMap::from([("worker".into(), wkey.verifying_key().to_bytes())]),
    };
    let policy = PolicyBinding {
        policy_id: "legacy-auth-v1".into(),
        version: 1,
        policy_digest: Digest32(ctx.policy.digest()),
    };
    let mut intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([target; 32]),
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"same-caller-nonce"),
        claimed_created_at: now,
    };
    let action = Action {
        operation_id: intent.operation_id().to_hex(),
        amount_cents: 42,
        module_id: "test".into(),
        module_version: "1".into(),
        payload: br#"{"payee":"vendor-a"}"#.to_vec(),
    };
    intent.parameters_digest = policy::legacy_parameters_digest(&action);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "legacy-1".into(),
    };
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    let signed = Intent {
        principal_id: "operator".into(),
        audience: ctx.audience.clone(),
        policy_digest: ctx.policy.digest(),
        not_before: now - 5,
        expires_at: now + 3600,
        action: action.clone(),
    };
    let mut record = WorkerRecord {
        worker_id: "worker".into(),
        action: action.clone(),
        intent_digest: signed.digest(),
        signature: vec![],
    };
    record.signature = wkey.sign(&record.signed_message()).to_bytes().to_vec();
    let request = Request {
        action,
        parameters_digest: signed.digest(),
        record_hash: record.digest(),
        worker_record: record,
        signed_intent: SignedIntent {
            signature: pkey.sign(&signed.signed_message()).to_bytes().to_vec(),
            intent: signed,
        },
    };
    let m = Mandate {
        profile: PROFILE.into(),
        requested_by: intent.requested_by.clone(),
        intent_type: intent.intent_type.clone(),
        operation_id: intent.operation_id(),
        target: intent.target,
        policy_digest: policy.policy_digest,
        allowed_parameters: vec![intent.parameters_digest],
        issued_at: now - 3,
        expires_at: now + 3600,
    };
    let key = SigningKey::from_bytes(&[11; 32]);
    let log = SigningKey::from_bytes(&[12; 32]);
    let payload = mandate_bytes(&m).unwrap();
    let (root, steps) = build_root_and_proof(std::slice::from_ref(&payload), 0).unwrap();
    let c = Checkpoint {
        profile_digest: PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: now - 1,
    };
    let proof = ActionProof {
        mandate: m,
        mandate_signature: key.sign(&payload).to_bytes().to_vec(),
        checkpoint_signature: log.sign(&checkpoint_bytes(&c).unwrap()).to_bytes().to_vec(),
        checkpoint: c.clone(),
        leaf_index: 0,
        steps,
    };
    let trust = Trust {
        mandate_key: key.verifying_key(),
        log_key: log.verifying_key(),
        policy_digest: policy.policy_digest,
        checkpoint: c,
        now,
        max_checkpoint_age: 100,
    };
    let store = Store(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: worker.input_digest,
        payload_digest: worker.digest(),
        policy_digest: None,
        causal_parents: vec![],
    });
    Fixture {
        intent,
        worker,
        policy,
        store,
        request: serde_json::to_vec(&request).unwrap(),
        proof,
        trust,
        ctx,
    }
}
struct Effect {
    calls: Arc<AtomicUsize>,
    fail: bool,
    panic: bool,
}
impl CapabilityExecutor for Effect {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        panic!("authenticated broker must never use old executor path")
    }
    fn execute_authenticated(&mut self, i: &WorkIntent, a: &Action) -> Result<Vec<u8>, String> {
        assert_eq!(i.parameters_digest, policy::legacy_parameters_digest(a));
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic, "injected process failure after effect");
        if self.fail {
            Err("provider outcome unknown".into())
        } else {
            Ok(b"receipt".to_vec())
        }
    }
}
fn db() -> PathBuf {
    std::env::temp_dir().join(format!("arkhe-auth-{}.sqlite", uuid::Uuid::new_v4()))
}
fn broker(
    f: &Fixture,
    path: &std::path::Path,
    calls: Arc<AtomicUsize>,
    fail: bool,
) -> CapabilityBroker<AuthenticatedResolver<Allow>, AsyncSqliteDispatchJournal, Effect> {
    CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone())),
        AsyncSqliteDispatchJournal::open(path).unwrap(),
        Effect {
            calls,
            fail,
            panic: false,
        },
    )
}
async fn execute(
    b: &mut CapabilityBroker<AuthenticatedResolver<Allow>, AsyncSqliteDispatchJournal, Effect>,
    f: &Fixture,
) -> Result<Vec<u8>, String> {
    let e = AuthenticatedEvidence {
        source: &f.store,
        worker: f.worker.digest(),
        request: &f.request,
    };
    b.execute(&f.intent, &f.worker, &f.policy, &e, &f.proof, &f.trust)
        .await
}

#[tokio::test]
async fn existing_broker_automatically_requires_proof_and_replays_after_restart() {
    let f = fixture(3);
    let path = db();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &path, calls.clone(), false);
    assert!(b
        .execute(&f.intent, &f.worker, &f.policy, &f.store, &f.proof, &f.trust)
        .await
        .is_err());
    assert_eq!(execute(&mut b, &f).await.unwrap(), b"receipt");
    drop(b);
    let mut b = broker(&f, &path, calls.clone(), false);
    assert_eq!(execute(&mut b, &f).await.unwrap(), b"receipt");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let gate = ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone()));
    assert!(matches!(
        gate.authorize(&f.intent, Some(&f.worker), &f.policy),
        AuthorizationDecision::Reject { .. }
    ));
}

#[tokio::test]
async fn valid_signatures_cannot_bind_different_legacy_parameters() {
    let mut f = fixture(3);
    let mut request: Request = serde_json::from_slice(&f.request).unwrap();
    request.action.amount_cents = 43;
    request.signed_intent.intent.action = request.action.clone();
    request.signed_intent.signature = SigningKey::from_bytes(&[7; 32])
        .sign(&request.signed_intent.intent.signed_message())
        .to_bytes()
        .to_vec();
    request.parameters_digest = request.signed_intent.intent.digest();
    request.worker_record.action = request.action.clone();
    request.worker_record.intent_digest = request.parameters_digest;
    request.worker_record.signature = SigningKey::from_bytes(&[8; 32])
        .sign(&request.worker_record.signed_message())
        .to_bytes()
        .to_vec();
    request.record_hash = request.worker_record.digest();
    assert!(policy::evaluate(&request, &f.ctx).is_ok());
    f.request = serde_json::to_vec(&request).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &db(), calls.clone(), false);
    assert!(execute(&mut b, &f)
        .await
        .unwrap_err()
        .contains("does not bind legacy"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn failed_receipt_commit_leaves_external_effect_uncertain() {
    let f = fixture(3);
    let path = db();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &path, calls.clone(), false);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("CREATE TRIGGER fail_completion BEFORE UPDATE OF status ON broker_dispatch WHEN NEW.status='COMPLETED' BEGIN SELECT RAISE(ABORT,'injected completion failure'); END;").unwrap();
    assert!(execute(&mut b, &f)
        .await
        .unwrap_err()
        .contains("injected completion failure"));
    drop(b);
    let mut b = broker(&f, &path, calls.clone(), false);
    assert!(execute(&mut b, &f)
        .await
        .unwrap_err()
        .contains("manual reconciliation"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn panic_after_external_effect_cannot_redispatch() {
    let f = fixture(3);
    let path = db();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone())),
        AsyncSqliteDispatchJournal::open(&path).unwrap(),
        Effect {
            calls: calls.clone(),
            fail: false,
            panic: true,
        },
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || rt.block_on(execute(&mut b, &f))
    ))
    .is_err());
    drop(b);
    let mut b = broker(&f, &path, calls.clone(), false);
    assert!(rt
        .block_on(execute(&mut b, &f))
        .unwrap_err()
        .contains("manual reconciliation"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn local_transaction_panic_rolls_back_effect_and_consumption() {
    let path = db();
    let mut j = SqliteDispatchJournal::open(&path).unwrap();
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("CREATE TABLE effects(value INTEGER)")
        .unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = j.transact_authenticated(
            "actor",
            Digest32([1; 32]),
            Digest32([2; 32]),
            Digest32([3; 32]),
            |tx| -> Result<Vec<u8>, String> {
                tx.execute("INSERT INTO effects VALUES(1)", []).unwrap();
                panic!("injected local crash")
            },
        );
    }))
    .is_err());
    drop(j);
    assert_eq!(
        c.query_row::<i64, _, _>("SELECT count(*) FROM effects", [], |r| r.get(0))
            .unwrap(),
        0
    );
    assert_eq!(
        c.query_row::<i64, _, _>("SELECT count(*) FROM broker_dispatch", [], |r| r.get(0))
            .unwrap(),
        0
    );
    let mut j = SqliteDispatchJournal::open(&path).unwrap();
    assert_eq!(
        j.transact_authenticated(
            "actor",
            Digest32([1; 32]),
            Digest32([2; 32]),
            Digest32([3; 32]),
            |tx| {
                tx.execute("INSERT INTO effects VALUES(1)", []).unwrap();
                Ok(vec![1])
            }
        )
        .unwrap(),
        TransactionalResult::Executed(vec![1])
    );
}

#[tokio::test]
async fn nonce_cannot_be_reused_for_another_signed_target() {
    let f = fixture(3);
    let other = fixture(4);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &db(), calls.clone(), false);
    execute(&mut b, &f).await.unwrap();
    assert!(execute(&mut b, &other)
        .await
        .unwrap_err()
        .contains("nonce already consumed"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unknown_external_effect_is_never_retried_after_restart() {
    let f = fixture(3);
    let path = db();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &path, calls.clone(), true);
    assert!(execute(&mut b, &f).await.is_err());
    drop(b);
    let mut b = broker(&f, &path, calls.clone(), false);
    assert!(execute(&mut b, &f)
        .await
        .unwrap_err()
        .contains("manual reconciliation"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_connections_dispatch_at_most_once() {
    let path = db();
    drop(SqliteDispatchJournal::open(&path).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            let calls = calls.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let f = fixture(3);
                let mut b = broker(&f, &path, calls, false);
                barrier.wait();
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(execute(&mut b, &f))
            })
        })
        .collect();
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(outcomes.iter().any(Result::is_ok));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
#[ignore = "subprocess fault-injection helper, invoked by abrupt_process_exit_preserves_uncertainty"]
fn process_crash_child() {
    struct Abort(std::path::PathBuf);
    impl CapabilityExecutor for Abort {
        fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
            panic!("wrong path")
        }
        fn execute_authenticated(&mut self, _: &WorkIntent, _: &Action) -> Result<Vec<u8>, String> {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.0)
                .unwrap();
            file.write_all(b"effect\n").unwrap();
            file.sync_all().unwrap();
            std::process::exit(86); // No unwinding/destructors/receipt completion.
        }
    }
    let path = PathBuf::from(std::env::var_os("ARKHE_CRASH_DB").expect("child database"));
    let now = std::env::var("ARKHE_CRASH_NOW").unwrap().parse().unwrap();
    let f = fixture_at(3, now);
    let marker = path.with_extension("effect");
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone())),
        AsyncSqliteDispatchJournal::open(&path).unwrap(),
        Abort(marker),
    );
    let e = AuthenticatedEvidence {
        source: &f.store,
        worker: f.worker.digest(),
        request: &f.request,
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(broker.execute(&f.intent, &f.worker, &f.policy, &e, &f.proof, &f.trust))
        .unwrap();
    panic!("child did not exit at effect boundary");
}

#[test]
fn abrupt_process_exit_preserves_uncertainty() {
    let f = fixture(3);
    let path = db();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "process_crash_child", "--nocapture"])
        .env("ARKHE_CRASH_DB", &path)
        .env("ARKHE_CRASH_NOW", f.ctx.now.to_string())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(86),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(path.with_extension("effect")).unwrap(),
        b"effect\n"
    );
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        conn.query_row::<String, _, _>("SELECT status FROM broker_dispatch", [], |r| r.get(0))
            .unwrap(),
        "UNCERTAIN"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &path, calls.clone(), false);
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(execute(&mut b, &f));
    assert!(result.unwrap_err().contains("manual reconciliation"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn local_effect_receipt_and_nonce_commit_atomically_and_replay() {
    let f = fixture(3);
    let path = db();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE local_effect(value INTEGER NOT NULL)")
        .unwrap();
    let mut b = broker(&f, &path, Arc::new(AtomicUsize::new(0)), false);
    let e = AuthenticatedEvidence {
        source: &f.store,
        worker: f.worker.digest(),
        request: &f.request,
    };
    let failed = b
        .execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &e,
            &f.proof,
            &f.trust,
            |tx, _| {
                tx.execute("INSERT INTO local_effect VALUES(42)", [])
                    .unwrap();
                Err("rollback".into())
            },
        )
        .await;
    assert!(failed.is_err());
    assert_eq!(
        conn.query_row::<i64, _, _>("SELECT count(*) FROM local_effect", [], |r| r.get(0))
            .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row::<i64, _, _>(
            "SELECT count(*) FROM broker_authenticated_consumption",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        0
    );
    let outcome = b
        .execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &e,
            &f.proof,
            &f.trust,
            |tx, a| {
                tx.execute(
                    "INSERT INTO local_effect VALUES(?1)",
                    [a.amount_cents as i64],
                )
                .map_err(|e| e.to_string())?;
                Ok(b"local-receipt".to_vec())
            },
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        TransactionalResult::Executed(b"local-receipt".to_vec())
    );
    drop(b);
    let mut b = broker(&f, &path, Arc::new(AtomicUsize::new(0)), false);
    assert_eq!(
        b.execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &e,
            &f.proof,
            &f.trust,
            |_, _| panic!("replay callback must not run")
        )
        .await
        .unwrap(),
        TransactionalResult::Replay(b"local-receipt".to_vec())
    );
    assert_eq!(
        conn.query_row::<i64, _, _>("SELECT count(*) FROM local_effect", [], |r| r.get(0))
            .unwrap(),
        1
    );
}

fn fixture_with_nonce(target: u8, nonce_tag: &[u8]) -> Fixture {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let pkey = SigningKey::from_bytes(&[7; 32]);
    let wkey = SigningKey::from_bytes(&[8; 32]);
    let rules = policy::Policy {
        policy_id: "legacy-auth-v1".into(),
        max_amount_cents: 100_000,
        allowed: BTreeSet::from([("test".into(), "1".into())]),
    };
    let ctx = Context {
        policy: rules,
        audience: "legacy-host".into(),
        now,
        principal_keys: BTreeMap::from([("operator".into(), pkey.verifying_key().to_bytes())]),
        worker_keys: BTreeMap::from([("worker".into(), wkey.verifying_key().to_bytes())]),
    };
    let policy = PolicyBinding {
        policy_id: "legacy-auth-v1".into(),
        version: 1,
        policy_digest: Digest32(ctx.policy.digest()),
    };
    let mut intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([target; 32]),
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(nonce_tag),
        claimed_created_at: now,
    };
    let action = Action {
        operation_id: intent.operation_id().to_hex(),
        amount_cents: 42,
        module_id: "test".into(),
        module_version: "1".into(),
        payload: br#"{"payee":"vendor-a"}"#.to_vec(),
    };
    intent.parameters_digest = policy::legacy_parameters_digest(&action);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "legacy-1".into(),
    };
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    let signed = Intent {
        principal_id: "operator".into(),
        audience: ctx.audience.clone(),
        policy_digest: ctx.policy.digest(),
        not_before: now - 5,
        expires_at: now + 3600,
        action: action.clone(),
    };
    let mut record = WorkerRecord {
        worker_id: "worker".into(),
        action: action.clone(),
        intent_digest: signed.digest(),
        signature: vec![],
    };
    record.signature = wkey.sign(&record.signed_message()).to_bytes().to_vec();
    let request = Request {
        action,
        parameters_digest: signed.digest(),
        record_hash: record.digest(),
        worker_record: record,
        signed_intent: SignedIntent {
            signature: pkey.sign(&signed.signed_message()).to_bytes().to_vec(),
            intent: signed,
        },
    };
    let m = Mandate {
        profile: PROFILE.into(),
        requested_by: intent.requested_by.clone(),
        intent_type: intent.intent_type.clone(),
        operation_id: intent.operation_id(),
        target: intent.target,
        policy_digest: policy.policy_digest,
        allowed_parameters: vec![intent.parameters_digest],
        issued_at: now - 3,
        expires_at: now + 3600,
    };
    let key = SigningKey::from_bytes(&[11; 32]);
    let log = SigningKey::from_bytes(&[12; 32]);
    let payload = mandate_bytes(&m).unwrap();
    let (root, steps) = build_root_and_proof(std::slice::from_ref(&payload), 0).unwrap();
    let c = Checkpoint {
        profile_digest: PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: now - 1,
    };
    let proof = ActionProof {
        mandate: m,
        mandate_signature: key.sign(&payload).to_bytes().to_vec(),
        checkpoint_signature: log.sign(&checkpoint_bytes(&c).unwrap()).to_bytes().to_vec(),
        checkpoint: c.clone(),
        leaf_index: 0,
        steps,
    };
    let trust = Trust {
        mandate_key: key.verifying_key(),
        log_key: log.verifying_key(),
        policy_digest: policy.policy_digest,
        checkpoint: c,
        now,
        max_checkpoint_age: 100,
    };
    let store = Store(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: worker.input_digest,
        payload_digest: worker.digest(),
        policy_digest: None,
        causal_parents: vec![],
    });
    Fixture {
        intent,
        worker,
        policy,
        store,
        request: serde_json::to_vec(&request).unwrap(),
        proof,
        trust,
        ctx,
    }
}

fn percentile_duration(samples: &mut [std::time::Duration], pct: f64) -> std::time::Duration {
    assert!(!samples.is_empty(), "expected non-empty latency samples");
    samples.sort_unstable();
    let idx = (((samples.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len() - 1);
    samples[idx]
}

#[test]
fn external_write_lock_does_not_stall_single_threaded_tokio_runtime() {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    let f = fixture(3);
    let path = db();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b = broker(&f, &path, calls.clone(), false);

    // Hold an external SQLite write lock for 500ms on a separate OS thread.
    let (lock_tx, lock_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let lock_path = path.clone();
    let lock_holder = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&lock_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        lock_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        conn.execute_batch("COMMIT;").unwrap();
    });
    lock_rx.recv().unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    struct YieldingStore<'a>(&'a Store);
    #[async_trait]
    impl EvidenceReader for YieldingStore<'_> {
        async fn get(&self, h: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            // Yield once after synchronous signature verification so the ticker
            // is armed strictly before the SQLite journal reservation call.
            tokio::task::yield_now().await;
            self.0.get(h).await
        }
    }

    let (mut jitters, dispatch_elapsed) = rt.block_on(async {
        let done = Arc::new(AtomicBool::new(false));
        let ticker_done = done.clone();
        let ticker = tokio::spawn(async move {
            let period = Duration::from_millis(10);
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let mut last = Instant::now();
            let mut jitters = Vec::new();
            loop {
                interval.tick().await;
                let now = Instant::now();
                let delta = now.saturating_duration_since(last);
                last = now;
                jitters.push(delta.abs_diff(period));
                if ticker_done.load(Ordering::Acquire) {
                    break;
                }
            }
            jitters
        });

        let yielding_store = YieldingStore(&f.store);
        let e = AuthenticatedEvidence {
            source: &yielding_store,
            worker: f.worker.digest(),
            request: &f.request,
        };
        let start = Instant::now();
        let receipt = b
            .execute(&f.intent, &f.worker, &f.policy, &e, &f.proof, &f.trust)
            .await
            .unwrap();
        let dispatch_elapsed = start.elapsed();
        assert_eq!(receipt, b"receipt");

        done.store(true, Ordering::Release);
        let jitters = ticker.await.unwrap();
        (jitters, dispatch_elapsed)
    });

    lock_holder.join().unwrap();
    drop(b);

    assert!(
        dispatch_elapsed >= Duration::from_millis(400),
        "expected dispatch to wait for external 500ms write lock, elapsed={dispatch_elapsed:?}"
    );
    assert!(
        jitters.len() >= 25,
        "expected concurrent 10ms ticker to keep running during 500ms lock hold, got {} ticks",
        jitters.len()
    );
    let p99 = percentile_duration(&mut jitters, 0.99);
    assert!(
        p99 < Duration::from_millis(20),
        "single-threaded Tokio ticker p99 jitter {p99:?} exceeded 20ms during 500ms SQLite lock hold"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn async_local_transaction_panic_rolls_back_without_poisoning_worker() {
    let f = fixture(3);
    let path = db();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE local_effect(value INTEGER NOT NULL)")
        .unwrap();
    let mut b = broker(&f, &path, Arc::new(AtomicUsize::new(0)), false);
    let e = AuthenticatedEvidence {
        source: &f.store,
        worker: f.worker.digest(),
        request: &f.request,
    };

    let err = b
        .execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &e,
            &f.proof,
            &f.trust,
            |tx, _| -> Result<Vec<u8>, String> {
                tx.execute("INSERT INTO local_effect VALUES(99)", [])
                    .unwrap();
                panic!("injected async local panic")
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("local transaction callback panicked")
            && err.contains("injected async local panic"),
        "unexpected panic error: {err}"
    );
    assert_eq!(
        conn.query_row::<i64, _, _>("SELECT count(*) FROM local_effect", [], |r| r.get(0))
            .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row::<i64, _, _>("SELECT count(*) FROM broker_dispatch", [], |r| r.get(0))
            .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row::<i64, _, _>(
            "SELECT count(*) FROM broker_authenticated_consumption",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        0
    );

    // Worker thread must remain healthy and process subsequent transactions cleanly.
    let outcome = b
        .execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &e,
            &f.proof,
            &f.trust,
            |tx, a| {
                tx.execute(
                    "INSERT INTO local_effect VALUES(?1)",
                    [a.amount_cents as i64],
                )
                .map_err(|e| e.to_string())?;
                Ok(b"recovered-receipt".to_vec())
            },
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        TransactionalResult::Executed(b"recovered-receipt".to_vec())
    );
    assert_eq!(
        conn.query_row::<i64, _, _>("SELECT count(*) FROM local_effect", [], |r| r.get(0))
            .unwrap(),
        1
    );
    drop(b);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn dropping_broker_shuts_down_worker_thread_cleanly() {
    assert!(AsyncSqliteDispatchJournal::open(std::path::Path::new(":memory:")).is_err());

    let path = db();
    for i in 0..8u8 {
        let f = fixture_with_nonce(i, format!("shutdown-nonce-{i}").as_bytes());
        let journal = AsyncSqliteDispatchJournal::open(&path).unwrap();
        let cloned = journal.clone();

        #[cfg(target_os = "linux")]
        let worker_proc_path = {
            let tid_slot = Arc::new(std::sync::Mutex::new(None));
            let tid_writer = tid_slot.clone();
            let op = Digest32([200 + i; 32]);
            let binding = Digest32([210 + i; 32]);
            let nonce = Digest32([220 + i; 32]);
            let res = journal
                .transact_authenticated("probe", op, binding, nonce, move |_| {
                    let link = std::fs::read_link("/proc/thread-self").unwrap();
                    *tid_writer.lock().unwrap() = Some(link);
                    Ok(vec![1])
                })
                .await
                .unwrap();
            assert_eq!(res, TransactionalResult::Executed(vec![1]));
            let link = tid_slot.lock().unwrap().take().unwrap();
            std::path::PathBuf::from("/proc").join(link)
        };

        #[cfg(target_os = "linux")]
        assert!(
            worker_proc_path.exists(),
            "expected worker thread {worker_proc_path:?} to be alive"
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let mut b = CapabilityBroker::new(
            ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone())),
            journal,
            Effect {
                calls: calls.clone(),
                fail: false,
                panic: false,
            },
        );
        assert_eq!(execute(&mut b, &f).await.unwrap(), b"receipt");
        drop(b);

        #[cfg(target_os = "linux")]
        assert!(
            worker_proc_path.exists(),
            "worker thread should stay alive while cloned handle exists"
        );

        if i % 2 == 0 {
            let drop_start = std::time::Instant::now();
            drop(cloned);
            assert!(
                drop_start.elapsed() < std::time::Duration::from_millis(50),
                "dropping final journal handle should be non-blocking"
            );
        } else {
            cloned.shutdown().await;
        }

        #[cfg(target_os = "linux")]
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while worker_proc_path.exists() && std::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(
                !worker_proc_path.exists(),
                "worker thread {worker_proc_path:?} leaked after closing final journal handle"
            );
        }
    }

    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn batched_commands_isolate_errors_and_panics_via_savepoints() {
    let path = db();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE local_effect(value INTEGER NOT NULL)")
        .unwrap();

    let journal = AsyncSqliteDispatchJournal::open(&path).unwrap();

    // Hold an external write lock so the worker blocks on the gate command while
    // we enqueue all test commands into the channel for a single batched commit.
    let (lock_tx, lock_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let lock_path = path.clone();
    let lock_holder = std::thread::spawn(move || {
        let lock_conn = rusqlite::Connection::open(&lock_path).unwrap();
        lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        lock_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        lock_conn.execute_batch("COMMIT;").unwrap();
    });
    lock_rx.recv().unwrap();

    // 0. Gate command that causes the worker to block on BEGIN IMMEDIATE.
    let mut j_gate = journal.clone();
    let gate_task = tokio::spawn(async move {
        j_gate
            .reserve("gate", Digest32([1; 32]), Digest32([1; 32]))
            .await
    });
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Enqueue commands in deterministic FIFO order while the worker is blocked on the gate.
    // 1. Valid ReserveAuthenticated
    let mut j1 = journal.clone();
    let op1 = Digest32([10; 32]);
    let bind1 = Digest32([11; 32]);
    let nonce1 = Digest32([12; 32]);
    let t1 =
        tokio::spawn(async move { j1.reserve_authenticated("alice", op1, bind1, nonce1).await });

    // 2. TransactAuthenticated returning an error after writing to local_effect
    let j2 = journal.clone();
    let op2 = Digest32([20; 32]);
    let bind2 = Digest32([21; 32]);
    let nonce2 = Digest32([22; 32]);
    let t2 = tokio::spawn(async move {
        j2.transact_authenticated("alice", op2, bind2, nonce2, |tx| {
            tx.execute("INSERT INTO local_effect VALUES(200)", [])
                .map_err(|e| e.to_string())?;
            Err("injected command error".into())
        })
        .await
    });

    // 3. TransactAuthenticated panicking after writing to local_effect
    let j3 = journal.clone();
    let op3 = Digest32([30; 32]);
    let bind3 = Digest32([31; 32]);
    let nonce3 = Digest32([32; 32]);
    let t3 = tokio::spawn(async move {
        j3.transact_authenticated("alice", op3, bind3, nonce3, |tx| {
            tx.execute("INSERT INTO local_effect VALUES(300)", [])
                .map_err(|e| e.to_string())?;
            panic!("injected batch panic")
        })
        .await
    });

    // 4. Valid TransactAuthenticated after error + panic in the same batch
    let j4 = journal.clone();
    let op4 = Digest32([40; 32]);
    let bind4 = Digest32([41; 32]);
    let nonce4 = Digest32([42; 32]);
    let t4 = tokio::spawn(async move {
        j4.transact_authenticated("alice", op4, bind4, nonce4, |tx| {
            tx.execute("INSERT INTO local_effect VALUES(400)", [])
                .map_err(|e| e.to_string())?;
            Ok(b"ok-4".to_vec())
        })
        .await
    });

    // 5 & 6. Reserve followed by Complete for the same slot inside the same batch
    let mut j5 = journal.clone();
    let mut j6 = journal.clone();
    let op5 = Digest32([50; 32]);
    let bind5 = Digest32([51; 32]);
    let t5 = tokio::spawn(async move { j5.reserve("alice", op5, bind5).await });
    let t6 = tokio::spawn(async move { j6.complete("alice", op5, bind5, b"receipt-5").await });

    // Yield so every spawned task pushes its command into the bounded channel.
    tokio::task::yield_now().await;

    // Release external write lock so the gate finishes and commands 1..=6 execute in one batch.
    release_tx.send(()).unwrap();
    lock_holder.join().unwrap();

    assert!(matches!(
        gate_task.await.unwrap().unwrap(),
        Reservation::Acquired
    ));
    assert!(matches!(t1.await.unwrap().unwrap(), Reservation::Acquired));
    let err2 = t2.await.unwrap().unwrap_err();
    assert_eq!(err2, "injected command error");
    let err3 = t3.await.unwrap().unwrap_err();
    assert!(
        err3.contains("local transaction callback panicked")
            && err3.contains("injected batch panic"),
        "unexpected panic error: {err3}"
    );
    assert_eq!(
        t4.await.unwrap().unwrap(),
        TransactionalResult::Executed(b"ok-4".to_vec())
    );
    assert!(matches!(t5.await.unwrap().unwrap(), Reservation::Acquired));
    t6.await.unwrap().unwrap();

    // Only command 4's local_effect row should exist (commands 2 and 3 rolled back).
    let effect_values: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT value FROM local_effect ORDER BY value")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(effect_values, vec![400]);

    // Nonces from failed/panicked commands 2 and 3 must not be consumed.
    let consumed_nonces: i64 = conn
        .query_row(
            "SELECT count(*) FROM broker_authenticated_consumption",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(consumed_nonces, 2); // only command 1 and command 4

    // Command 5+6 should be persisted as COMPLETED with receipt-5.
    let (status5, receipt5): (String, Option<Vec<u8>>) = conn
        .query_row(
            "SELECT status, receipt FROM broker_dispatch WHERE caller='alice' AND operation=?1",
            [&op5.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status5, "COMPLETED");
    assert_eq!(receipt5.as_deref(), Some(&b"receipt-5"[..]));

    journal.shutdown().await;
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn dropping_journal_under_write_lock_does_not_block_async_runtime() {
    let path = db();
    let journal = AsyncSqliteDispatchJournal::open(&path).unwrap();

    #[cfg(target_os = "linux")]
    let worker_proc_path = {
        let tid_slot = Arc::new(std::sync::Mutex::new(None));
        let tid_writer = tid_slot.clone();
        let res = journal
            .transact_authenticated(
                "probe",
                Digest32([190; 32]),
                Digest32([191; 32]),
                Digest32([192; 32]),
                move |_| {
                    let link = std::fs::read_link("/proc/thread-self").unwrap();
                    *tid_writer.lock().unwrap() = Some(link);
                    Ok(vec![1])
                },
            )
            .await
            .unwrap();
        assert_eq!(res, TransactionalResult::Executed(vec![1]));
        let link = tid_slot.lock().unwrap().take().unwrap();
        std::path::PathBuf::from("/proc").join(link)
    };

    // Hold an external SQLite write lock for 200ms.
    let (lock_tx, lock_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let lock_path = path.clone();
    let lock_holder = std::thread::spawn(move || {
        let lock_conn = rusqlite::Connection::open(&lock_path).unwrap();
        lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        lock_tx.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        lock_conn.execute_batch("COMMIT;").unwrap();
    });
    lock_rx.recv().unwrap();

    // Enqueue a write so the worker thread blocks inside SQLite BEGIN IMMEDIATE,
    // then cancel the waiting task so `journal` is the final handle.
    let mut blocked_handle = journal.clone();
    let blocked_task = tokio::spawn(async move {
        let _ = blocked_handle
            .reserve_authenticated(
                "operator",
                Digest32([193; 32]),
                Digest32([194; 32]),
                Digest32([195; 32]),
            )
            .await;
    });
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    blocked_task.abort();
    let _ = blocked_task.await;

    // Dropping the final handle must not block on the 200ms write lock.
    let drop_start = std::time::Instant::now();
    drop(journal);
    let drop_elapsed = drop_start.elapsed();
    assert!(
        drop_elapsed < std::time::Duration::from_millis(50),
        "dropping final journal handle blocked for {drop_elapsed:?} under 200ms write lock"
    );

    lock_holder.join().unwrap();

    #[cfg(target_os = "linux")]
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while worker_proc_path.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !worker_proc_path.exists(),
            "worker thread {worker_proc_path:?} did not exit after lock release"
        );
    }

    let _ = std::fs::remove_file(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_in_process_dispatches_on_shared_journal_succeed_without_contention() {
    let path = db();
    let shared_journal = AsyncSqliteDispatchJournal::open(&path).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..16u8 {
        let f = fixture_with_nonce(i, format!("shared-nonce-{i}").as_bytes());
        let journal = shared_journal.clone();
        let calls = calls.clone();
        handles.push(tokio::spawn(async move {
            let mut b = CapabilityBroker::new(
                ContainmentGate::new(AuthenticatedResolver::new(Allow, f.ctx.clone())),
                journal,
                Effect {
                    calls,
                    fail: false,
                    panic: false,
                },
            );
            execute(&mut b, &f).await
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap().unwrap(), b"receipt");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 16);
    drop(shared_journal);
    let _ = std::fs::remove_file(path);
}

#[test]
#[ignore = "before-and-after benchmark comparing sync SqliteDispatchJournal vs AsyncSqliteDispatchJournal"]
fn benchmark_sync_baseline_vs_async_worker() {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    // 1. Concurrent dispatch throughput + co-scheduled 10ms timer p99 jitter on shared runtime
    let total_ops = 40usize;
    let concurrency = 8usize;

    // --- Baseline: synchronous SqliteDispatchJournal directly on Tokio worker threads ---
    let sync_path = db();
    drop(SqliteDispatchJournal::open(&sync_path).unwrap());
    let sync_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (sync_elapsed, mut sync_jitters) = sync_rt.block_on(async {
        let done = Arc::new(AtomicBool::new(false));
        let t_done = done.clone();
        let ticker = tokio::spawn(async move {
            let period = Duration::from_millis(10);
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let mut last = Instant::now();
            let mut samples = Vec::new();
            while !t_done.load(Ordering::Acquire) {
                interval.tick().await;
                let now = Instant::now();
                samples.push(now.saturating_duration_since(last).abs_diff(period));
                last = now;
            }
            samples
        });
        let start = Instant::now();
        let mut tasks = Vec::new();
        for worker_idx in 0..concurrency {
            let path = sync_path.clone();
            tasks.push(tokio::spawn(async move {
                let mut journal = SqliteDispatchJournal::open(&path).unwrap();
                for j in 0..(total_ops / concurrency) {
                    let id = (worker_idx * 100 + j) as u8;
                    let op = Digest32([id; 32]);
                    let binding = Digest32([id.wrapping_add(1); 32]);
                    let nonce = Digest32([id.wrapping_add(2); 32]);
                    let res = journal
                        .reserve_authenticated("operator", op, binding, nonce)
                        .unwrap();
                    assert!(matches!(res, Reservation::Acquired));
                    journal
                        .complete("operator", op, binding, b"receipt")
                        .unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let elapsed = start.elapsed();
        done.store(true, Ordering::Release);
        let jitters = ticker.await.unwrap();
        (elapsed, jitters)
    });
    let _ = std::fs::remove_file(&sync_path);

    // --- Offloaded: AsyncSqliteDispatchJournal on dedicated OS worker thread ---
    let async_path = db();
    let async_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (async_elapsed, mut async_jitters) = async_rt.block_on(async {
        let shared = AsyncSqliteDispatchJournal::open(&async_path).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let t_done = done.clone();
        let ticker = tokio::spawn(async move {
            let period = Duration::from_millis(10);
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let mut last = Instant::now();
            let mut samples = Vec::new();
            while !t_done.load(Ordering::Acquire) {
                interval.tick().await;
                let now = Instant::now();
                samples.push(now.saturating_duration_since(last).abs_diff(period));
                last = now;
            }
            samples
        });
        let start = Instant::now();
        let mut tasks = Vec::new();
        for worker_idx in 0..concurrency {
            let mut journal = shared.clone();
            tasks.push(tokio::spawn(async move {
                for j in 0..(total_ops / concurrency) {
                    let id = (worker_idx * 100 + j) as u8;
                    let op = Digest32([id; 32]);
                    let binding = Digest32([id.wrapping_add(1); 32]);
                    let nonce = Digest32([id.wrapping_add(2); 32]);
                    let res = journal
                        .reserve_authenticated("operator", op, binding, nonce)
                        .await
                        .unwrap();
                    assert!(matches!(res, Reservation::Acquired));
                    journal
                        .complete("operator", op, binding, b"receipt")
                        .await
                        .unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let elapsed = start.elapsed();
        done.store(true, Ordering::Release);
        let jitters = ticker.await.unwrap();
        drop(shared);
        (elapsed, jitters)
    });
    let _ = std::fs::remove_file(&async_path);

    // 2. Single-threaded Tokio runtime under 500ms external SQLite write lock
    let measure_lock_jitter = |use_async: bool| -> (Duration, Duration, usize) {
        let path = db();
        let mut sync_j = (!use_async).then(|| SqliteDispatchJournal::open(&path).unwrap());
        let mut async_j = use_async.then(|| AsyncSqliteDispatchJournal::open(&path).unwrap());
        let (lock_tx, lock_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let lock_path = path.clone();
        let holder = std::thread::spawn(move || {
            let conn = rusqlite::Connection::open(&lock_path).unwrap();
            conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
            lock_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            conn.execute_batch("COMMIT;").unwrap();
        });
        lock_rx.recv().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut jitters = rt.block_on(async {
            let done = Arc::new(AtomicBool::new(false));
            let t_done = done.clone();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let ticker = tokio::spawn(async move {
                let period = Duration::from_millis(10);
                let mut interval = tokio::time::interval(period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await;
                let mut last = Instant::now();
                let _ = ready_tx.send(());
                let mut samples = Vec::new();
                loop {
                    interval.tick().await;
                    let now = Instant::now();
                    samples.push(now.saturating_duration_since(last).abs_diff(period));
                    last = now;
                    if t_done.load(Ordering::Acquire) {
                        break;
                    }
                }
                samples
            });
            ready_rx.await.unwrap();
            let op = Digest32([77; 32]);
            let binding = Digest32([78; 32]);
            let nonce = Digest32([79; 32]);
            if let Some(j) = async_j.as_mut() {
                let res = j
                    .reserve_authenticated("operator", op, binding, nonce)
                    .await
                    .unwrap();
                assert!(matches!(res, Reservation::Acquired));
                j.complete("operator", op, binding, b"receipt")
                    .await
                    .unwrap();
            } else if let Some(j) = sync_j.as_mut() {
                let res = j
                    .reserve_authenticated("operator", op, binding, nonce)
                    .unwrap();
                assert!(matches!(res, Reservation::Acquired));
                j.complete("operator", op, binding, b"receipt").unwrap();
            }
            done.store(true, Ordering::Release);
            ticker.await.unwrap()
        });
        holder.join().unwrap();
        drop(async_j);
        drop(sync_j);
        let _ = std::fs::remove_file(&path);
        let ticks = jitters.len();
        let p99 = percentile_duration(&mut jitters, 0.99);
        let max = *jitters.last().unwrap();
        (p99, max, ticks)
    };

    let (lock_sync_p99, lock_sync_max, lock_sync_ticks) = measure_lock_jitter(false);
    let (lock_async_p99, lock_async_max, lock_async_ticks) = measure_lock_jitter(true);

    let sync_throughput = (total_ops as f64) / sync_elapsed.as_secs_f64();
    let async_throughput = (total_ops as f64) / async_elapsed.as_secs_f64();
    let sync_p99 = if sync_jitters.is_empty() {
        Duration::ZERO
    } else {
        percentile_duration(&mut sync_jitters, 0.99)
    };
    let async_p99 = if async_jitters.is_empty() {
        Duration::ZERO
    } else {
        percentile_duration(&mut async_jitters, 0.99)
    };

    println!("\n=== Benchmark: Sync SqliteDispatchJournal vs AsyncSqliteDispatchJournal ===");
    println!(
        "Concurrent ({total_ops} ops, {concurrency} tasks, 2 Tokio workers): \
         SYNC={sync_throughput:.1} ops/s (elapsed={sync_elapsed:?}, timer p99={sync_p99:?}) | \
         ASYNC={async_throughput:.1} ops/s (elapsed={async_elapsed:?}, timer p99={async_p99:?})"
    );
    println!(
        "500ms external write-lock (1 Tokio worker, 10ms ticker): \
         SYNC p99={lock_sync_p99:?} max={lock_sync_max:?} ticks={lock_sync_ticks} | \
         ASYNC p99={lock_async_p99:?} max={lock_async_max:?} ticks={lock_async_ticks}"
    );
}
