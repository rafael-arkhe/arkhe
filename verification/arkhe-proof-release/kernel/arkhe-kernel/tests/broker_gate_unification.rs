#![cfg(feature = "sqlite-broker")]
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::{
        Ap2Flow, Ap2RoleAttestation, FormalPredicate, PaymentCheckpoint, PaymentExecution,
        PaymentPolicy, PaymentProof, PaymentStep, ProofCarryingOutput,
    },
    output_proof::{BudgetInput, BudgetOutput, BudgetProof, BudgetSpec, BUDGET_CHECKER},
    review::{HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewVerdict},
    work::*,
    worker::*,
    Digest32,
};
use arkhe_governance::{authenticated::AuthenticatedResolver, *};
use arkhe_kernel::{broker::*, broker_sqlite::*, AuthorizationDecision, ContainmentGate};
use arkhe_verify_core::{
    action_proof::*,
    hash::sha256,
    mmr::{build_root_and_proof, profile::PROFILE_DIGEST_HEX},
    payment::{closed_digest, BRIDGE},
    policy::{self, Action, Context, Intent, Request, SignedIntent, WorkerRecord},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct ReaderMetrics {
    get_calls: AtomicUsize,
    auth_calls: AtomicUsize,
    budget_calls: AtomicUsize,
    formal_calls: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

impl ReaderMetrics {
    fn total_calls(&self) -> usize {
        self.get_calls.load(Ordering::SeqCst)
            + self.auth_calls.load(Ordering::SeqCst)
            + self.budget_calls.load(Ordering::SeqCst)
            + self.formal_calls.load(Ordering::SeqCst)
    }

    fn enter(&self) {
        let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.max_in_flight.load(Ordering::SeqCst);
        while current > prev {
            match self.max_in_flight.compare_exchange_weak(
                prev,
                current,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    fn exit(&self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

struct MockEvidence {
    envelopes: HashMap<Digest32, EvidenceEnvelope>,
    auth_request: Option<(Digest32, Vec<u8>)>,
    budget_proof: Option<(Digest32, BudgetProof)>,
    formal_proof: Option<(Digest32, ProofCarryingOutput)>,
    delay: Duration,
    metrics: Arc<ReaderMetrics>,
}

impl MockEvidence {
    fn new(delay: Duration) -> Self {
        Self {
            envelopes: HashMap::new(),
            auth_request: None,
            budget_proof: None,
            formal_proof: None,
            delay,
            metrics: Arc::new(ReaderMetrics::default()),
        }
    }

    async fn maybe_delay(&self) {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }
}

#[async_trait]
impl EvidenceReader for MockEvidence {
    async fn authenticated_policy_request(
        &self,
        worker: Digest32,
    ) -> Result<Option<Vec<u8>>, String> {
        self.metrics.auth_calls.fetch_add(1, Ordering::SeqCst);
        self.metrics.enter();
        self.maybe_delay().await;
        self.metrics.exit();
        Ok(self
            .auth_request
            .as_ref()
            .filter(|(w, _)| *w == worker)
            .map(|(_, bytes)| bytes.clone()))
    }

    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        self.metrics.get_calls.fetch_add(1, Ordering::SeqCst);
        self.metrics.enter();
        self.maybe_delay().await;
        self.metrics.exit();
        Ok(self.envelopes.get(&record_hash).cloned())
    }

    async fn formal_proof(
        &self,
        worker_digest: Digest32,
    ) -> Result<Option<ProofCarryingOutput>, String> {
        self.metrics.formal_calls.fetch_add(1, Ordering::SeqCst);
        self.metrics.enter();
        self.maybe_delay().await;
        self.metrics.exit();
        Ok(self
            .formal_proof
            .as_ref()
            .filter(|(w, _)| *w == worker_digest)
            .map(|(_, p)| p.clone()))
    }

    async fn budget_proof(&self, worker_digest: Digest32) -> Result<Option<BudgetProof>, String> {
        self.metrics.budget_calls.fetch_add(1, Ordering::SeqCst);
        self.metrics.enter();
        self.maybe_delay().await;
        self.metrics.exit();
        Ok(self
            .budget_proof
            .as_ref()
            .filter(|(w, _)| *w == worker_digest)
            .map(|(_, p)| p.clone()))
    }
}

struct AllowResolver;
impl PolicyResolver for AllowResolver {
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

struct PaymentResolver {
    predicate: FormalPredicate,
}
impl PolicyResolver for PaymentResolver {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["ap2-worker".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
    fn required_formal_predicate(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        Some(self.predicate.clone())
    }
}

struct RoutedResolver {
    budget: Option<BudgetSpec>,
    formal: Option<FormalPredicate>,
    auth_ctx: Option<Context>,
}
impl PolicyResolver for RoutedResolver {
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
    fn required_budget_proof(&self, _: &WorkIntent, _: &PolicyBinding) -> Option<BudgetSpec> {
        self.budget.clone()
    }
    fn required_formal_predicate(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        self.formal.clone()
    }
    fn review_routing_required(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        true
    }
    fn human_review_modules(&self, _: &WorkIntent, _: &PolicyBinding) -> Vec<String> {
        vec!["human-reviewer".into()]
    }
    fn authenticated_context(&self, _: &WorkIntent, _: &PolicyBinding) -> Option<Context> {
        self.auth_ctx.clone()
    }
}

struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}
impl CapabilityExecutor for CountingExecutor {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"payment-receipt".to_vec())
    }
    fn execute_authenticated(&mut self, _: &WorkIntent, _: &Action) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"auth-receipt".to_vec())
    }
}

fn temp_db(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("arkhe-{prefix}-{}.sqlite", uuid::Uuid::new_v4()))
}

struct AuthFixture {
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    policy: PolicyBinding,
    evidence: MockEvidence,
    proof: ActionProof,
    trust: Trust,
    ctx: Context,
}

fn auth_fixture(delay: Duration) -> AuthFixture {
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
        target: Digest32([3; 32]),
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"auth-unify-nonce"),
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
    let mut evidence = MockEvidence::new(delay);
    evidence.envelopes.insert(
        worker.digest(),
        EvidenceEnvelope {
            record_hash: worker.digest(),
            kind: "WorkerExecutionRecord".into(),
            subject: worker.input_digest,
            payload_digest: worker.digest(),
            policy_digest: None,
            causal_parents: vec![],
        },
    );
    evidence.auth_request = Some((worker.digest(), serde_json::to_vec(&request).unwrap()));
    AuthFixture {
        intent,
        worker,
        policy,
        evidence,
        proof,
        trust,
        ctx,
    }
}

struct PaymentFixture {
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    policy: PolicyBinding,
    predicate: FormalPredicate,
    evidence: MockEvidence,
}

fn payment_fixture(delay: Duration) -> PaymentFixture {
    let now = 1_750_000_000i64;
    let role_key = SigningKey::from_bytes(&[21; 32]);
    let log_key = SigningKey::from_bytes(&[22; 32]);
    let closed_sd_jwt = "eyJhbGciOiJFZERTQSJ9.closed-mandate-payload.sig".to_string();
    let checkout_jwt = "eyJhbGciOiJFZERTQSJ9.checkout-payload.sig".to_string();
    let execution = PaymentExecution {
        network: "ap2-card".into(),
        payee: "merchant-1".into(),
        currency: "USD".into(),
        amount_minor: 5000,
        instrument_digest: Digest32([31; 32]),
        checkout_sha256: sha256(checkout_jwt.as_bytes()),
    };
    let policy = PolicyBinding {
        policy_id: "ap2-pay-v1".into(),
        version: 1,
        policy_digest: Digest32([32; 32]),
    };
    let mut intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: closed_digest(&closed_sd_jwt),
        parameters_digest: execution.digest(),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"ap2-pay-op-1"),
        claimed_created_at: now,
    };
    let role = Ap2RoleAttestation {
        bridge_profile: BRIDGE.into(),
        ap2_version: "0.2".into(),
        role_id: "ap2-verifier-1".into(),
        flow: Ap2Flow::Direct,
        principal: intent.requested_by.clone(),
        operation_id: intent.operation_id(),
        policy_digest: policy.policy_digest,
        closed_sha256: sha256(closed_sd_jwt.as_bytes()),
        closed_mandate_id: Digest32([44; 32]),
        open_sha256: None,
        execution,
        signatures_validated: true,
        constraints_validated: true,
        checkout_binding_validated: true,
        open_issued_at: None,
        closed_issued_at: now - 20,
        validated_at: now - 5,
        expires_at: now + 3600,
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "ap2-worker".into(),
        module_version: "1".into(),
        input_digest: role.digest(),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "ap2-exec-1".into(),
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
    let (root, mmr_steps) = build_root_and_proof(&[closed_sd_jwt.as_bytes().to_vec()], 0).unwrap();
    let checkpoint = PaymentCheckpoint {
        profile_digest: PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: now - 10,
    };
    let payment_policy = PaymentPolicy {
        version: 1,
        role_id: "ap2-verifier-1".into(),
        role_public_key: role_key.verifying_key().to_bytes(),
        log_public_key: log_key.verifying_key().to_bytes(),
        retained_checkpoint: checkpoint.clone(),
        now,
        max_role_age: 60,
        max_checkpoint_age: 60,
    };
    let proof = PaymentProof {
        role_signature: role_key.sign(&role.digest().0).to_bytes().to_vec(),
        role,
        closed_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt,
        checkpoint_signature: log_key.sign(&checkpoint.digest().0).to_bytes().to_vec(),
        leaf_index: 0,
        steps: mmr_steps
            .into_iter()
            .map(|s| PaymentStep {
                kind: s.kind,
                direction: s.direction,
                hash: s.hash,
            })
            .collect(),
    };
    let pco = ProofCarryingOutput::PaymentMandate(Box::new(proof));
    let pco_digest = pco.digest();
    let mut evidence = MockEvidence::new(delay);
    evidence.envelopes.insert(
        worker.digest(),
        EvidenceEnvelope {
            record_hash: worker.digest(),
            kind: "WorkerExecutionRecord".into(),
            subject: worker.input_digest,
            payload_digest: worker.digest(),
            policy_digest: None,
            causal_parents: vec![],
        },
    );
    evidence.envelopes.insert(
        pco_digest,
        EvidenceEnvelope {
            record_hash: pco_digest,
            kind: "FormalProof".into(),
            subject: worker.digest(),
            payload_digest: pco_digest,
            policy_digest: Some(policy.policy_digest),
            causal_parents: vec![worker.digest(), worker.input_digest],
        },
    );
    evidence.formal_proof = Some((worker.digest(), pco));
    PaymentFixture {
        intent,
        worker,
        policy,
        predicate: FormalPredicate::PaymentMandate(payment_policy),
        evidence,
    }
}

struct RoutedBudgetFixture {
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    policy: PolicyBinding,
    budget_spec: BudgetSpec,
    decision: ReviewDecision,
    human: HumanReviewEvidence,
    evidence: MockEvidence,
    now: i64,
}

fn routed_budget_fixture(delay: Duration) -> RoutedBudgetFixture {
    let now = 1_750_000_000i64;
    let budget_spec = BudgetSpec {
        version: 1,
        limit: 1000,
        max_items: 8,
    };
    let budget_input = BudgetInput {
        costs: vec![100, 250, 150],
    };
    let budget_output = BudgetOutput { total: 500 };
    let policy = PolicyBinding {
        policy_id: "routed-budget-v1".into(),
        version: 1,
        policy_digest: Digest32([51; 32]),
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: budget_input.digest(),
        output_digest: budget_output.digest(),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "budget-exec-1".into(),
    };
    let decision = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![],
        review_policy_digest: Digest32([52; 32]),
    };
    let mut intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([53; 32]),
        parameters_digest: budget_output.digest(),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"routed-budget-1"),
        claimed_created_at: now,
    };
    let review = HumanReviewRecord {
        requested_by: intent.requested_by.clone(),
        operation_id: intent.operation_id(),
        parameters_digest: intent.parameters_digest,
        analysis_digest: worker.digest(),
        policy_digest: policy.policy_digest,
        routing_digest: decision.digest(),
        reviewer: "alice".into(),
        verdict: HumanVerdict::Approve,
        reviewed_at: now - 5,
        expires_at: now + 3600,
    };
    let attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-reviewer".into(),
        module_version: "1".into(),
        input_digest: worker.digest(),
        output_digest: review.digest(),
        evidence_refs: vec![worker.digest()],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "human-exec-1".into(),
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
        ContextEntry {
            kind: ContextKind::ReviewDecision,
            hash: decision.digest(),
        },
        ContextEntry {
            kind: ContextKind::HumanReview,
            hash: attestation.digest(),
        },
    ];
    let budget_proof = BudgetProof {
        checker: BUDGET_CHECKER.into(),
        spec_digest: budget_spec.digest(),
        policy_digest: policy.policy_digest,
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input: budget_input,
        output: budget_output,
        prefix_totals: vec![0, 100, 350, 500],
    };
    let budget_digest = budget_proof.digest();
    let mut evidence = MockEvidence::new(delay);
    evidence.envelopes.insert(
        worker.digest(),
        EvidenceEnvelope {
            record_hash: worker.digest(),
            kind: "WorkerExecutionRecord".into(),
            subject: worker.input_digest,
            payload_digest: worker.digest(),
            policy_digest: None,
            causal_parents: vec![],
        },
    );
    evidence.envelopes.insert(
        attestation.digest(),
        EvidenceEnvelope {
            record_hash: attestation.digest(),
            kind: "WorkerExecutionRecord".into(),
            subject: worker.digest(),
            payload_digest: attestation.digest(),
            policy_digest: None,
            causal_parents: vec![],
        },
    );
    evidence.envelopes.insert(
        budget_digest,
        EvidenceEnvelope {
            record_hash: budget_digest,
            kind: "BudgetProof".into(),
            subject: worker.digest(),
            payload_digest: budget_digest,
            policy_digest: Some(policy.policy_digest),
            causal_parents: vec![worker.digest(), worker.input_digest],
        },
    );
    evidence.budget_proof = Some((worker.digest(), budget_proof));
    RoutedBudgetFixture {
        intent,
        worker,
        policy,
        budget_spec,
        decision,
        human: HumanReviewEvidence {
            review,
            attestation,
        },
        evidence,
        now,
    }
}

#[tokio::test]
async fn execute_invokes_authenticated_policy_request_once() {
    let f = auth_fixture(Duration::ZERO);
    let path = temp_db("exec-count");
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(AllowResolver, f.ctx.clone())),
        AsyncSqliteDispatchJournal::open(&path).unwrap(),
        CountingExecutor {
            calls: exec_calls.clone(),
        },
    );
    let receipt = broker
        .execute(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.proof,
            &f.trust,
        )
        .await
        .unwrap();
    assert_eq!(receipt, b"auth-receipt");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.evidence.metrics.auth_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.evidence.metrics.get_calls.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn execute_authenticated_local_invokes_authenticated_policy_request_once() {
    let f = auth_fixture(Duration::ZERO);
    let path = temp_db("local-count");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE local_count_effect(amount INTEGER NOT NULL)")
        .unwrap();
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(AllowResolver, f.ctx.clone())),
        AsyncSqliteDispatchJournal::open(&path).unwrap(),
        CountingExecutor {
            calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    let outcome = broker
        .execute_authenticated_local(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.proof,
            &f.trust,
            |tx, action| {
                tx.execute(
                    "INSERT INTO local_count_effect VALUES(?1)",
                    [action.amount_cents as i64],
                )
                .map_err(|e| e.to_string())?;
                Ok(b"local-ok".to_vec())
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome, TransactionalResult::Executed(b"local-ok".to_vec()));
    assert_eq!(f.evidence.metrics.auth_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.evidence.metrics.get_calls.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn execute_payment_invokes_formal_proof_once() {
    let f = payment_fixture(Duration::ZERO);
    let path = temp_db("pay-count");
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(PaymentResolver {
            predicate: f.predicate.clone(),
        }),
        AsyncSqliteDispatchJournal::open(&path).unwrap(),
        CountingExecutor {
            calls: exec_calls.clone(),
        },
    );
    let receipt = broker
        .execute_payment(&f.intent, &f.worker, &f.policy, &f.evidence)
        .await
        .unwrap();
    assert_eq!(receipt, b"payment-receipt");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.evidence.metrics.formal_calls.load(Ordering::SeqCst), 1);
    // One get for analysis envelope, one get for formal proof provenance envelope.
    assert_eq!(f.evidence.metrics.get_calls.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn routed_admitted_stage1_lookups_overlap_in_time() {
    let delay = Duration::from_millis(40);
    let f = routed_budget_fixture(delay);
    let gate = ContainmentGate::new(RoutedResolver {
        budget: Some(f.budget_spec.clone()),
        formal: None,
        auth_ctx: None,
    });
    let start = Instant::now();
    let decision = gate
        .authorize_routed_admitted(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.decision,
            Some(&f.human),
            f.now,
        )
        .await;
    let elapsed = start.elapsed();
    assert!(matches!(decision, AuthorizationDecision::Allow { .. }));
    // Stage 1 joins human attestation get + analysis get + budget_proof => 3 concurrent in-flight calls.
    assert_eq!(
        f.evidence.metrics.max_in_flight.load(Ordering::SeqCst),
        3,
        "Stage 1 lookups must overlap concurrently (sequential awaits would observe max_in_flight == 1)"
    );
    // 3 Stage 1 calls (40ms) + 1 Stage 2 call (40ms) ~= 80ms; sequential would be >= 160ms.
    assert!(
        elapsed < Duration::from_millis(140),
        "expected joined stages (~80ms) to complete faster than sequential awaits (>=160ms), took {:?}",
        elapsed
    );

    // Also verify 5-way Stage 1 overlap when human review, authenticated context, analysis,
    // budget proof, and formal predicate are all required simultaneously.
    let auth_f = auth_fixture(Duration::ZERO);
    let pay_f = payment_fixture(Duration::ZERO);
    let f5 = routed_budget_fixture(delay);
    let gate5 = ContainmentGate::new(RoutedResolver {
        budget: Some(f5.budget_spec.clone()),
        formal: Some(pay_f.predicate.clone()),
        auth_ctx: Some(auth_f.ctx.clone()),
    });
    let _ = gate5
        .authorize_routed_admitted(
            &f5.intent,
            &f5.worker,
            &f5.policy,
            &f5.evidence,
            &f5.decision,
            Some(&f5.human),
            f5.now,
        )
        .await;
    assert_eq!(
        f5.evidence.metrics.max_in_flight.load(Ordering::SeqCst),
        5,
        "all 5 Stage 1 lookups (human, auth, analysis, budget, formal) must overlap concurrently"
    );
}

#[tokio::test]
async fn routed_admitted_preserves_exact_rejection_reasons() {
    // Missing human attestation must reject with exact reason even when analysis is also missing.
    let mut f = routed_budget_fixture(Duration::ZERO);
    f.evidence.envelopes.clear();
    let gate = ContainmentGate::new(RoutedResolver {
        budget: Some(f.budget_spec.clone()),
        formal: None,
        auth_ctx: None,
    });
    match gate
        .authorize_routed_admitted(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.decision,
            Some(&f.human),
            f.now,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert_eq!(reason, "human review attestation not admitted");
        }
        AuthorizationDecision::Allow { .. } => panic!("expected rejection"),
    }

    // Present human attestation, missing analysis envelope -> exact analysis error.
    let mut f = routed_budget_fixture(Duration::ZERO);
    f.evidence.envelopes.remove(&f.worker.digest());
    match gate
        .authorize_routed_admitted(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.decision,
            Some(&f.human),
            f.now,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert_eq!(reason, "missing admitted analysis evidence");
        }
        AuthorizationDecision::Allow { .. } => panic!("expected rejection"),
    }

    // Missing budget provenance envelope -> exact Stage 2 error.
    let mut f = routed_budget_fixture(Duration::ZERO);
    let budget_digest = f.evidence.budget_proof.as_ref().unwrap().1.digest();
    f.evidence.envelopes.remove(&budget_digest);
    match gate
        .authorize_routed_admitted(
            &f.intent,
            &f.worker,
            &f.policy,
            &f.evidence,
            &f.decision,
            Some(&f.human),
            f.now,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert_eq!(reason, "budget proof not admitted with expected provenance");
        }
        AuthorizationDecision::Allow { .. } => panic!("expected rejection"),
    }
}

#[tokio::test]
async fn benchmark_broker_entrypoints_with_simulated_io_delay() {
    let delay = Duration::from_millis(25);

    // 1. CapabilityBroker::execute (authenticated)
    let f_exec = auth_fixture(delay);
    let path_exec = temp_db("bench-exec");
    let mut b_exec = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(
            AllowResolver,
            f_exec.ctx.clone(),
        )),
        AsyncSqliteDispatchJournal::open(&path_exec).unwrap(),
        CountingExecutor {
            calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    let t0 = Instant::now();
    b_exec
        .execute(
            &f_exec.intent,
            &f_exec.worker,
            &f_exec.policy,
            &f_exec.evidence,
            &f_exec.proof,
            &f_exec.trust,
        )
        .await
        .unwrap();
    let exec_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let exec_calls = f_exec.evidence.metrics.total_calls();
    let exec_auth = f_exec.evidence.metrics.auth_calls.load(Ordering::SeqCst);
    let _ = std::fs::remove_file(path_exec);

    // 2. CapabilityBroker::execute_authenticated_local
    let f_local = auth_fixture(delay);
    let path_local = temp_db("bench-local");
    let mut b_local = CapabilityBroker::new(
        ContainmentGate::new(AuthenticatedResolver::new(
            AllowResolver,
            f_local.ctx.clone(),
        )),
        AsyncSqliteDispatchJournal::open(&path_local).unwrap(),
        CountingExecutor {
            calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    let t1 = Instant::now();
    b_local
        .execute_authenticated_local(
            &f_local.intent,
            &f_local.worker,
            &f_local.policy,
            &f_local.evidence,
            &f_local.proof,
            &f_local.trust,
            |_tx, _action| Ok(b"local".to_vec()),
        )
        .await
        .unwrap();
    let local_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let local_calls = f_local.evidence.metrics.total_calls();
    let local_auth = f_local.evidence.metrics.auth_calls.load(Ordering::SeqCst);
    let _ = std::fs::remove_file(path_local);

    // 3. CapabilityBroker::execute_payment
    let f_pay = payment_fixture(delay);
    let path_pay = temp_db("bench-pay");
    let mut b_pay = CapabilityBroker::new(
        ContainmentGate::new(PaymentResolver {
            predicate: f_pay.predicate.clone(),
        }),
        AsyncSqliteDispatchJournal::open(&path_pay).unwrap(),
        CountingExecutor {
            calls: Arc::new(AtomicUsize::new(0)),
        },
    );
    let t2 = Instant::now();
    b_pay
        .execute_payment(&f_pay.intent, &f_pay.worker, &f_pay.policy, &f_pay.evidence)
        .await
        .unwrap();
    let pay_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let pay_calls = f_pay.evidence.metrics.total_calls();
    let pay_formal = f_pay.evidence.metrics.formal_calls.load(Ordering::SeqCst);
    let _ = std::fs::remove_file(path_pay);

    // 4. ContainmentGate::authorize_routed_admitted (human review + analysis + budget proof)
    let f_routed = routed_budget_fixture(delay);
    let gate_routed = ContainmentGate::new(RoutedResolver {
        budget: Some(f_routed.budget_spec.clone()),
        formal: None,
        auth_ctx: None,
    });
    let t3 = Instant::now();
    let decision = gate_routed
        .authorize_routed_admitted(
            &f_routed.intent,
            &f_routed.worker,
            &f_routed.policy,
            &f_routed.evidence,
            &f_routed.decision,
            Some(&f_routed.human),
            f_routed.now,
        )
        .await;
    assert!(matches!(decision, AuthorizationDecision::Allow { .. }));
    let routed_ms = t3.elapsed().as_secs_f64() * 1000.0;
    let routed_calls = f_routed.evidence.metrics.total_calls();
    let routed_max_in_flight = f_routed
        .evidence
        .metrics
        .max_in_flight
        .load(Ordering::SeqCst);

    println!("=== Simulated 25ms per-call EvidenceReader Benchmark ===");
    println!(
        "execute:                     {exec_ms:.1} ms | total_calls={exec_calls} | auth_calls={exec_auth}"
    );
    println!(
        "execute_authenticated_local: {local_ms:.1} ms | total_calls={local_calls} | auth_calls={local_auth}"
    );
    println!(
        "execute_payment:             {pay_ms:.1} ms | total_calls={pay_calls} | formal_calls={pay_formal}"
    );
    println!(
        "authorize_routed_admitted:   {routed_ms:.1} ms | total_calls={routed_calls} | max_in_flight={routed_max_in_flight}"
    );
}
