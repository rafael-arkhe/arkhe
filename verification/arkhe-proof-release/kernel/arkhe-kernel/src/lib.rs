use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Protected,
    Unprotected,
}

pub fn classify(t: &WorkIntentType) -> Classification {
    use WorkIntentType::*;
    match t {
        DraftDocument | QueryKnowledgeBase | Simulate => Classification::Unprotected,
        _ => Classification::Protected,
    }
}

#[derive(Debug, Clone)]
pub enum AuthorizationDecision {
    Allow { authorization_ref: Digest32 },
    Reject { reason: String },
}

pub(crate) struct AdmittedAuthorization {
    pub(crate) authorization_ref: Digest32,
    pub(crate) authenticated_request: Option<arkhe_verify_core::policy::Request>,
    pub(crate) closed_mandate_id: Option<Digest32>,
}

fn verify_authenticated_request_bytes(
    bytes: Vec<u8>,
    ctx: &arkhe_verify_core::policy::Context,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    policy: &PolicyBinding,
) -> Result<arkhe_verify_core::policy::Request, String> {
    if bytes.len() > 1_048_576 {
        return Err("authenticated proof too large".into());
    }
    let request =
        serde_json::from_slice(&bytes).map_err(|_| "invalid authenticated policy JSON")?;
    arkhe_verify_core::policy::verify_legacy(&request, ctx, intent, worker, policy.policy_digest)?;
    Ok(request)
}

pub struct ContainmentGate<R: PolicyResolver> {
    resolver: R,
    emergency_stop: bool,
}

impl<R: PolicyResolver> ContainmentGate<R> {
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            emergency_stop: false,
        }
    }

    pub fn set_emergency_stop(&mut self, enabled: bool) {
        self.emergency_stop = enabled;
    }

    /// Read-only governance signal for escalation; it never grants authorization.
    pub fn policy_verdict(&self, intent: &WorkIntent, policy: &PolicyBinding) -> PolicyVerdict {
        self.resolver.resolve(intent, policy)
    }

    pub fn authorize(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        if self
            .resolver
            .authenticated_context(intent, policy)
            .is_some()
        {
            return AuthorizationDecision::Reject {
                reason: "authenticated policy requires admitted proof transport".into(),
            };
        }
        if self.emergency_stop {
            return AuthorizationDecision::Reject {
                reason: "emergency stop".into(),
            };
        }
        // A caller-supplied record is not proof of admission. All protected
        // intent types must use the evidence-reader path, including future types.
        if classify(&intent.intent_type) == Classification::Protected {
            if worker_record.is_none() {
                return AuthorizationDecision::Reject {
                    reason: "protected intent missing WorkerExecutionRecord".into(),
                };
            }
            return AuthorizationDecision::Reject {
                reason: "integration requires admitted evidence lookup".into(),
            };
        }
        self.authorize_checked(intent, worker_record, policy)
    }

    pub(crate) async fn authorize_admitted_for_broker<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> Result<AdmittedAuthorization, String> {
        if self.resolver.review_routing_required(intent, policy) {
            return Err("policy requires review routing".into());
        }
        self.authorize_admitted_inner(intent, worker, policy, evidence, None)
            .await
    }

    pub async fn authorize_admitted<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> AuthorizationDecision {
        match self
            .authorize_admitted_for_broker(intent, worker, policy, evidence)
            .await
        {
            Ok(admitted) => AuthorizationDecision::Allow {
                authorization_ref: admitted.authorization_ref,
            },
            Err(reason) => AuthorizationDecision::Reject { reason },
        }
    }

    /// Routing never overrides the existing admission and governance checks.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_routed_admitted<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        decision: &arkhe_core::review::ReviewDecision,
        human: Option<&arkhe_core::review::HumanReviewEvidence>,
        now: i64,
    ) -> AuthorizationDecision {
        use arkhe_core::{
            review::{HumanVerdict, ReviewVerdict},
            worker::CognitiveOperation,
        };
        let reject = |reason: &str| AuthorizationDecision::Reject {
            reason: reason.into(),
        };
        if decision.verdict == ReviewVerdict::AutoReject {
            return reject("review router rejected proposal");
        }
        if decision.verdict == ReviewVerdict::AutoAccept
            && self.resolver.review_routing_required(intent, policy)
            && !self.resolver.automatic_review_approved(intent, policy)
        {
            return reject("automatic review routing not approved by governance");
        }
        let mut routes = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::ReviewDecision);
        if routes.next().map(|e| e.hash) != Some(decision.digest()) || routes.next().is_some() {
            return reject("missing or ambiguous review route binding");
        }
        let human_attestation = if decision.verdict == ReviewVerdict::ReviewRequired {
            let Some(human) = human else {
                return reject("human review required");
            };
            let r = &human.review;
            let w = &human.attestation;
            let h = w.digest();
            if now < 0
                || r.verdict != HumanVerdict::Approve
                || r.reviewed_at < 0
                || r.reviewed_at > now
                || r.expires_at <= now
                || r.reviewer.trim().is_empty()
                || r.requested_by != intent.requested_by
                || r.operation_id != intent.operation_id()
                || r.parameters_digest != intent.parameters_digest
                || r.analysis_digest != worker.digest()
                || r.policy_digest != policy.policy_digest
                || r.routing_digest != decision.digest()
                || w.input_digest != worker.digest()
                || w.output_digest != r.digest()
                || !w.evidence_refs.contains(&worker.digest())
                || w.operation != Some(CognitiveOperation::Decide)
                || !self
                    .resolver
                    .human_review_modules(intent, policy)
                    .contains(&w.module_id)
            {
                return reject("invalid, stale or unauthorized human review");
            }
            let mut refs = intent
                .context
                .iter()
                .filter(|e| e.kind == arkhe_core::work::ContextKind::HumanReview);
            if refs.next().map(|e| e.hash) != Some(h) || refs.next().is_some() {
                return reject("missing or ambiguous human review context");
            }
            Some(h)
        } else {
            None
        };
        match self
            .authorize_admitted_inner(intent, worker, policy, evidence, human_attestation)
            .await
        {
            Ok(admitted) => AuthorizationDecision::Allow {
                authorization_ref: admitted.authorization_ref,
            },
            Err(reason) => AuthorizationDecision::Reject { reason },
        }
    }

    async fn authorize_admitted_inner<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        human_attestation: Option<Digest32>,
    ) -> Result<AdmittedAuthorization, String> {
        // Cheap synchronous checks run before any async evidence lookups.
        if self.emergency_stop {
            return Err("emergency stop".into());
        }
        let hash = intent.analysis_record().map_err(str::to_owned)?;
        let mut sources = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::SourceReport);
        let source = match sources.next() {
            Some(e) => e.hash,
            None => return Err("missing source report".into()),
        };
        if sources.next().is_some() {
            return Err("ambiguous source report".into());
        }
        if worker.digest() != hash
            || worker.input_digest != source
            || worker.output_digest != intent.parameters_digest
        {
            return Err("analysis evidence does not bind this proposal".into());
        }
        let requirement = match self.resolver.required_worker_evidence(intent, policy) {
            Some(r) => r,
            None => return Err("missing worker evidence policy".into()),
        };
        if !requirement.allowed_modules.contains(&worker.module_id) {
            return Err("module not allowed".into());
        }
        if !worker
            .operation
            .is_some_and(|op| requirement.allowed_operations.contains(&op))
        {
            return Err("operation not allowed".into());
        }
        if let Some(expected_policy) = self.resolver.required_classification_policy(intent, policy)
        {
            let Some(binding) = worker.classification else {
                return Err("missing typed classification binding".into());
            };
            if binding.policy_digest != expected_policy
                || binding.classification_digest == Digest32::ZERO
            {
                return Err("classification policy mismatch".into());
            }
            for (kind, expected) in [
                (
                    arkhe_core::work::ContextKind::SeverityClassification,
                    binding.classification_digest,
                ),
                (
                    arkhe_core::work::ContextKind::ClassificationPolicy,
                    expected_policy,
                ),
            ] {
                let mut entries = intent.context.iter().filter(|entry| entry.kind == kind);
                if entries.next().map(|entry| entry.hash) != Some(expected)
                    || entries.next().is_some()
                {
                    return Err("missing, ambiguous or mismatched classification context".into());
                }
            }
        }

        let auth_ctx = self.resolver.authenticated_context(intent, policy);
        let budget_spec = self.resolver.required_budget_proof(intent, policy);
        let formal_spec = self.resolver.required_formal_predicate(intent, policy);

        // Stage 1: join all independent evidence lookups concurrently.
        let (human_env, auth_bytes, analysis_env, budget_proof_res, formal_proof_res) =
            join::join5(
                join::opt(human_attestation.map(|h| evidence.get(h))),
                join::opt(
                    auth_ctx
                        .as_ref()
                        .map(|_| evidence.authenticated_policy_request(worker.digest())),
                ),
                evidence.get(hash),
                join::opt(
                    budget_spec
                        .as_ref()
                        .map(|_| evidence.budget_proof(worker.digest())),
                ),
                join::opt(
                    formal_spec
                        .as_ref()
                        .map(|_| evidence.formal_proof(worker.digest())),
                ),
            )
            .await;

        // Evaluate Stage 1 results in original check order to preserve exact rejection reasons.
        if let Some(h) = human_attestation {
            match human_env {
                Some(Ok(Some(e)))
                    if e.record_hash == h
                        && e.payload_digest == h
                        && e.kind == "WorkerExecutionRecord"
                        && e.subject == worker.digest() => {}
                _ => return Err("human review attestation not admitted".into()),
            }
        }

        let authenticated_request = if let Some(ctx) = auth_ctx {
            let bytes = auth_bytes
                .ok_or("required authenticated policy proof unavailable")??
                .ok_or("required authenticated policy proof unavailable")?;
            Some(verify_authenticated_request_bytes(
                bytes, &ctx, intent, worker, policy,
            )?)
        } else {
            None
        };

        let envelope = match analysis_env {
            Ok(Some(e)) => e,
            _ => return Err("missing admitted analysis evidence".into()),
        };
        if envelope.record_hash != hash
            || envelope.kind != "WorkerExecutionRecord"
            || envelope.payload_digest != hash
            || envelope.subject != source
        {
            return Err("analysis evidence does not bind this proposal".into());
        }

        let proof_digest = if let Some(spec) = budget_spec {
            let proof = match budget_proof_res {
                Some(Ok(Some(p))) => p,
                _ => return Err("required budget proof unavailable".into()),
            };
            let digest = arkhe_verify_core::output_proof::verify_budget_proof(
                &proof,
                &spec,
                policy.policy_digest,
                intent,
                worker,
            )
            .map_err(str::to_owned)?;
            Some((spec.digest(), digest))
        } else {
            None
        };

        let (formal_digest, closed_mandate_id) = if let Some(spec) = formal_spec {
            use arkhe_core::formal_proof::{FormalPredicate, ProofCarryingOutput};
            let proof = match formal_proof_res {
                Some(Ok(Some(p))) => p,
                _ => return Err("required formal proof unavailable".into()),
            };
            let (digest, closed_mandate_id) = match (&spec, &proof) {
                (FormalPredicate::License(spec), ProofCarryingOutput::License(proof)) => {
                    let digest = arkhe_verify_core::license::verify_with_digest(
                        proof,
                        spec,
                        policy.policy_digest,
                        intent,
                        worker,
                    )
                    .map_err(str::to_owned)?;
                    (digest, None)
                }
                (
                    FormalPredicate::PaymentMandate(spec),
                    ProofCarryingOutput::PaymentMandate(p),
                ) => {
                    arkhe_verify_core::payment::verify(
                        p,
                        spec,
                        policy.policy_digest,
                        intent,
                        worker,
                    )
                    .map_err(str::to_owned)?;
                    let closed_mandate_id = if p.role.digest() == worker.input_digest {
                        Some(p.role.closed_mandate_id)
                    } else {
                        None
                    };
                    (proof.digest(), closed_mandate_id)
                }
                _ => return Err("formal proof kind does not match required predicate".into()),
            };
            (Some((spec.digest(), digest)), closed_mandate_id)
        } else {
            (None, None)
        };

        // Stage 2: join dependent provenance envelope lookups concurrently.
        let (budget_env, formal_env) = join::join2(
            join::opt(proof_digest.map(|(_, digest)| evidence.get(digest))),
            join::opt(formal_digest.map(|(_, digest)| evidence.get(digest))),
        )
        .await;

        // Evaluate Stage 2 results in original check order.
        if let Some((_, digest)) = proof_digest {
            match budget_env {
                Some(Ok(Some(e)))
                    if e.record_hash == digest
                        && e.payload_digest == digest
                        && e.kind == "BudgetProof"
                        && e.subject == worker.digest()
                        && e.policy_digest == Some(policy.policy_digest)
                        && e.causal_parents == vec![worker.digest(), worker.input_digest] => {}
                _ => return Err("budget proof not admitted with expected provenance".into()),
            }
        }
        if let Some((_, digest)) = formal_digest {
            match formal_env {
                Some(Ok(Some(e)))
                    if e.record_hash == digest
                        && e.payload_digest == digest
                        && e.kind == "FormalProof"
                        && e.subject == worker.digest()
                        && e.policy_digest == Some(policy.policy_digest)
                        && e.causal_parents == vec![worker.digest(), worker.input_digest] => {}
                _ => return Err("formal proof not admitted with expected provenance".into()),
            }
        }

        match self.authorize_checked_with_proof(
            intent,
            Some(worker),
            policy,
            proof_digest,
            formal_digest,
        ) {
            AuthorizationDecision::Allow { authorization_ref } => Ok(AdmittedAuthorization {
                authorization_ref,
                authenticated_request,
                closed_mandate_id,
            }),
            AuthorizationDecision::Reject { reason } => Err(reason),
        }
    }

    fn authorize_checked(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        self.authorize_checked_with_proof(intent, worker_record, policy, None, None)
    }

    fn authorize_checked_with_proof(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        checked_proof: Option<(Digest32, Digest32)>,
        checked_formal: Option<(Digest32, Digest32)>,
    ) -> AuthorizationDecision {
        let required_formal = self
            .resolver
            .required_formal_predicate(intent, policy)
            .map(|spec| spec.digest());
        if required_formal != checked_formal.map(|(spec, _)| spec) {
            return AuthorizationDecision::Reject {
                reason: "required formal proof not checked or specification changed".into(),
            };
        }
        let required_spec = self
            .resolver
            .required_budget_proof(intent, policy)
            .map(|spec| spec.digest());
        if required_spec != checked_proof.map(|(spec, _)| spec) {
            return AuthorizationDecision::Reject {
                reason: "required budget proof not checked or specification changed".into(),
            };
        }
        let proof_digest = checked_proof.map(|(_, proof)| proof);
        if self.emergency_stop {
            return AuthorizationDecision::Reject {
                reason: "emergency stop".into(),
            };
        }

        if classify(&intent.intent_type) == Classification::Protected && worker_record.is_none() {
            return AuthorizationDecision::Reject {
                reason: "protected intent missing WorkerExecutionRecord".into(),
            };
        }

        match self.resolver.resolve(intent, policy) {
            PolicyVerdict::Allow => {
                let mut bytes = intent.digest().0.to_vec();
                bytes.extend_from_slice(&policy.policy_digest.0);
                if let Some(w) = worker_record {
                    bytes.extend_from_slice(&w.digest().0);
                }
                if let Some(proof) = proof_digest {
                    bytes.extend_from_slice(&proof.0);
                }
                if let Some((_, proof)) = checked_formal {
                    bytes.extend_from_slice(&proof.0);
                }
                AuthorizationDecision::Allow {
                    authorization_ref: Digest32::blake3(
                        if checked_formal.is_some() {
                            b"AKG:AUTHZ:FORMAL:v1\0"
                        } else if proof_digest.is_some() {
                            b"AKG:AUTHZ:PCO:v1\0"
                        } else {
                            b"AKG:AUTHZ:v0-REF\0"
                        },
                        &bytes,
                    ),
                }
            }
            PolicyVerdict::Deny(r) | PolicyVerdict::Inconclusive(r) => {
                AuthorizationDecision::Reject { reason: r }
            }
        }
    }
}
pub mod authenticated_transport;
#[cfg(feature = "sqlite-broker")]
pub mod authorized_action_executor;
pub mod broker;
#[cfg(feature = "sqlite-broker")]
pub mod broker_sqlite;
mod join;
