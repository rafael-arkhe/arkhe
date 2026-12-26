//! Testes de contrato no crate consumidor (`arkhe-agi-daemon`) para o acoplamento
//! fail-closed de `τ` e `HumanBoundary` em `arkhe-orchestrator-gate`.
//!
//! Guardrail "Se eu deletar isto, qual teste falha?":
//! - Se o check de `τ` (`LabeledClaim` / `evaluate_epistemic_tau`) ou a consulta à
//!   `HumanBoundary` forem removidos ou virarem no-op no gate, os controles negativos
//!   deste consumidor falham imediatamente ao permitir execução indevida ou ao omitir
//!   metadados canônicos no recibo `ML-DSA-65`.

use arkhe_core::canonical_receipt::SignedCanonicalReceipt;
use arkhe_epistemic::{
    BoundaryDecision, ConsentScope, EpistemicError, EvidenceKind, EvidenceRef, FixedClock,
    HumanBoundary, ImpactLevel, ImputationPoint, LabeledClaim, OperatorId, RawClaim,
    StrictConsentBoundary, Tau,
};
use arkhe_orchestrator_gate::{
    sign_decision_receipt, verify_decision_receipt, BoundaryOutcome, EpistemicBoundaryInput,
    GateAudit, GateDecision, GateDecisionReceiptPayload, GateVerdict, RecordError, RejectReason,
};
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey};

const VALID_SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// Executor mínimo no consumidor `arkhe-agi-daemon`: só incrementa `executed_actions`
/// e emite recibo canônico `ML-DSA-65` se `GateAudit::try_record` autorizar.
fn execute_gated_daemon_action<B: HumanBoundary>(
    audit: &mut GateAudit<FixedClock>,
    boundary: &mut B,
    signing_key: &MlDsa65PrivateKey,
    executed_actions: &mut u64,
    window_id: u64,
    epistemic: EpistemicBoundaryInput,
) -> Result<SignedCanonicalReceipt<GateDecisionReceiptPayload>, RecordError> {
    let evaluation = audit.try_record(
        window_id,
        GateVerdict::Verified,
        [0.9517, 1.0, 0.96],
        epistemic,
        boundary,
    )?;
    assert_eq!(evaluation.decision, GateDecision::Allow);
    *executed_actions += 1;
    Ok(sign_decision_receipt(&evaluation, signing_key)
        .expect("recibo canônico de decisão aprovada deve assinar"))
}

struct EscalatingOperatorBoundary;

impl HumanBoundary for EscalatingOperatorBoundary {
    type Error = EpistemicError;

    fn request_consent(
        &mut self,
        _operator: &OperatorId,
        _claim: &LabeledClaim,
        point: &ImputationPoint,
        _scope: &ConsentScope,
        now: u64,
    ) -> Result<BoundaryDecision, Self::Error> {
        Ok(BoundaryDecision::Escalated {
            imputation: point.clone(),
            reason: "aguardando comitê de segurança humano".to_string(),
            decided_at: now,
        })
    }

    fn impute(
        &mut self,
        _operator: &OperatorId,
        _point: &ImputationPoint,
        _now: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn daemon_consumer_executa_acao_somente_com_tau_confirmado_human_boundary_e_recibo_mldsa65() {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x44u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut boundary = StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    let ev = EvidenceRef::new(
        "artifact://arkhe-agi-daemon/attestation.json",
        VALID_SHA256,
        1_700_000_150,
        EvidenceKind::AuditRecord,
    )
    .unwrap();
    let claim = RawClaim::new("ação do daemon verificada e atestada")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    let input = EpistemicBoundaryInput {
        claim,
        operator: OperatorId::new("op:daemon-lead").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-exec-1",
            "arkhe-agi-daemon",
            "execução confinada pós-atestação",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::Critical,
        )
        .unwrap(),
    };

    let receipt = execute_gated_daemon_action(
        &mut audit,
        &mut boundary,
        &sk,
        &mut executed_actions,
        10,
        input,
    )
    .expect("ação com Tau::Confirmado e HumanBoundary aprovada deve executar");

    assert_eq!(executed_actions, 1);
    assert_eq!(audit.ledger().entries().len(), 1);
    assert_eq!(audit.epistemic_log().len(), 1);
    assert_eq!(boundary.imputations().len(), 1);

    verify_decision_receipt(&receipt, &pk.to_bytes()).expect("recibo ML-DSA-65 válido");
    assert_eq!(receipt.payload.tau, Tau::Confirmado);
    assert_eq!(receipt.payload.boundary_outcome, BoundaryOutcome::Approved);
    assert_eq!(receipt.payload.operator_id, "op:daemon-lead");
    assert_eq!(receipt.payload.audit_seq, Some(0));
}

#[test]
fn daemon_consumer_bloqueia_execucao_se_tau_for_hipotese_ou_nao_encontrado_controle_negativo() {
    let (_pk, sk) = keygen_ml_dsa_65_from_seed(&[0x45u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut boundary = StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    for claim in [
        RawClaim::new("hipótese não comprovada")
            .unwrap()
            .hypothesize(),
        RawClaim::new("sem evidência encontrada")
            .unwrap()
            .mark_not_found(),
    ] {
        let input = EpistemicBoundaryInput {
            claim,
            operator: OperatorId::new("op:daemon-lead").unwrap(),
            imputation: ImputationPoint::new(
                "ip-daemon-neg-tau",
                "arkhe-agi-daemon",
                "controle negativo τ",
            )
            .unwrap(),
            scope: ConsentScope::new(
                "execute_intent",
                "aavm:sandbox-01",
                1_700_000_900,
                ImpactLevel::Low,
            )
            .unwrap(),
        };

        let err = execute_gated_daemon_action(
            &mut audit,
            &mut boundary,
            &sk,
            &mut executed_actions,
            11,
            input,
        )
        .unwrap_err();
        assert_eq!(
            err,
            RecordError::Gate(RejectReason::EpistemicTauInsufficient)
        );
    }

    assert_eq!(
        executed_actions, 0,
        "nenhuma ação pode executar sem disciplina τ satisfeita"
    );
    assert!(audit.ledger().entries().is_empty());
    assert!(audit.epistemic_log().is_empty());
    assert!(boundary.imputations().is_empty());
}

#[test]
fn daemon_consumer_bloqueia_execucao_quando_human_boundary_nega_ou_escalona_controle_negativo() {
    let (_pk, sk) = keygen_ml_dsa_65_from_seed(&[0x46u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut strict_boundary =
        StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    let ev = EvidenceRef::new(
        "artifact://arkhe-agi-daemon/attestation.json",
        VALID_SHA256,
        1_700_000_150,
        EvidenceKind::FormalProof,
    )
    .unwrap();
    let claim = RawClaim::new("ação confirmada mas sem consentimento")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    // Negação por operador não autorizado.
    let denied_input = EpistemicBoundaryInput {
        claim: claim.clone(),
        operator: OperatorId::new("op:nao-autorizado").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-neg-hb",
            "arkhe-agi-daemon",
            "controle negativo HumanBoundary",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::High,
        )
        .unwrap(),
    };
    let err_denied = execute_gated_daemon_action(
        &mut audit,
        &mut strict_boundary,
        &sk,
        &mut executed_actions,
        12,
        denied_input,
    )
    .unwrap_err();
    assert_eq!(
        err_denied,
        RecordError::Gate(RejectReason::HumanBoundaryDenied)
    );

    // Escalonamento pendente deve bloquear fail-closed.
    let mut escalating_boundary = EscalatingOperatorBoundary;
    let esc_input = EpistemicBoundaryInput {
        claim,
        operator: OperatorId::new("op:daemon-lead").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-esc-hb",
            "arkhe-agi-daemon",
            "controle negativo escalonamento",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::Critical,
        )
        .unwrap(),
    };
    let err_esc = execute_gated_daemon_action(
        &mut audit,
        &mut escalating_boundary,
        &sk,
        &mut executed_actions,
        13,
        esc_input,
    )
    .unwrap_err();
    assert_eq!(
        err_esc,
        RecordError::Gate(RejectReason::HumanBoundaryEscalated)
    );

    assert_eq!(
        executed_actions, 0,
        "nenhuma ação pode executar quando HumanBoundary nega ou escalona"
    );
    assert!(audit.ledger().entries().is_empty());
    assert!(audit.epistemic_log().is_empty());
    assert!(strict_boundary.imputations().is_empty());
}

#[tokio::test]
async fn open_weight_infrastructural_tool_blocked_without_tee_receipt() {
    use arkhe_agi::executor::{
        AgencyThreshold, DualTeeAttestation, ModelExecutionOrigin, Tool, ToolError, ToolRegistry,
    };
    use arkhe_inference::{ToolCall, ToolDefinition};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingTool {
        name: &'static str,
        threshold: AgencyThreshold,
        hits: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Tool for CountingTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: self.name.to_string(),
                description: format!("Ferramenta de teste {}", self.name),
                parameters: json!({ "type": "object" }),
            }
        }

        fn agency_threshold(&self) -> AgencyThreshold {
            self.threshold
        }

        async fn execute(&self, _arguments: &Value) -> Result<String, ToolError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(format!("executed:{}", self.name))
        }
    }

    let infra_hits = Arc::new(AtomicUsize::new(0));
    let advisory_hits = Arc::new(AtomicUsize::new(0));

    let registry = ToolRegistry::new();
    registry
        .register(CountingTool {
            name: "drain_cluster_node",
            threshold: AgencyThreshold::InfrastructuralExecutable,
            hits: Arc::clone(&infra_hits),
        })
        .await;
    registry
        .register(CountingTool {
            name: "explain_cluster_metrics",
            threshold: AgencyThreshold::EpistemicAdvisory,
            hits: Arc::clone(&advisory_hits),
        })
        .await;

    assert_eq!(
        registry.agency_threshold_of("drain_cluster_node").await,
        Some(AgencyThreshold::InfrastructuralExecutable)
    );
    assert_eq!(
        registry
            .agency_threshold_of("explain_cluster_metrics")
            .await,
        Some(AgencyThreshold::EpistemicAdvisory)
    );

    let infra_call = ToolCall {
        id: "call-infra-1".to_string(),
        name: "drain_cluster_node".to_string(),
        arguments: json!({ "target": "shard-01" }),
    };
    let advisory_call = ToolCall {
        id: "call-advisory-1".to_string(),
        name: "explain_cluster_metrics".to_string(),
        arguments: json!({}),
    };

    // 1. Modelo open-weight sem recibo TEE: ferramenta infraestrutural deve ser bloqueada fail-closed.
    registry.set_model_origin(Some(ModelExecutionOrigin::open_weight_unattested(
        "bitllm-open-weight-v1",
    )));
    let err_no_tee = registry.execute(&infra_call).await.expect_err(
        "modelo open-weight sem recibo TEE não pode executar ferramenta infraestrutural",
    );
    assert!(
        matches!(
            err_no_tee,
            ToolError::AgencyThresholdDenied {
                threshold: AgencyThreshold::InfrastructuralExecutable,
                ..
            }
        ),
        "esperado ToolError::AgencyThresholdDenied, obtido: {err_no_tee:?}"
    );
    assert_eq!(infra_hits.load(Ordering::SeqCst), 0);

    // 2. Modelo open-weight com atestação TEE não verificada (dual_tee_verified = false): também bloqueado.
    let unverified_origin = ModelExecutionOrigin::open_weight_with_tee(
        "bitllm-open-weight-v1",
        DualTeeAttestation {
            mtace_root_id: "mtace-root-v1".to_string(),
            h4_enclave_measurement: "h4-meas-aaa".to_string(),
            fs_enclave_measurement: "fs-meas-bbb".to_string(),
            dual_tee_verified: false,
        },
    );
    let err_unverified = registry
        .execute_with_origin(&infra_call, &unverified_origin)
        .await
        .expect_err("recibo TEE não verificado deve falhar fechado");
    assert!(matches!(
        err_unverified,
        ToolError::AgencyThresholdDenied {
            threshold: AgencyThreshold::InfrastructuralExecutable,
            ..
        }
    ));
    assert_eq!(infra_hits.load(Ordering::SeqCst), 0);

    // 3. Ferramenta puramente epistêmica (EpistemicAdvisory) continua permitida para modelo open-weight.
    let advisory_out = registry
        .execute(&advisory_call)
        .await
        .expect("ferramenta EpistemicAdvisory deve ser permitida para modelo open-weight");
    assert_eq!(advisory_out, "executed:explain_cluster_metrics");
    assert_eq!(advisory_hits.load(Ordering::SeqCst), 1);

    // 4. Modelo open-weight com recibo TEE verificado pode executar a ferramenta infraestrutural.
    let verified_origin = ModelExecutionOrigin::open_weight_with_tee(
        "bitllm-open-weight-v1",
        DualTeeAttestation {
            mtace_root_id: "mtace-root-v1".to_string(),
            h4_enclave_measurement: "h4-meas-aaa".to_string(),
            fs_enclave_measurement: "fs-meas-bbb".to_string(),
            dual_tee_verified: true,
        },
    );
    let infra_out = registry
        .execute_with_origin(&infra_call, &verified_origin)
        .await
        .expect(
            "modelo open-weight com recibo TEE verificado deve executar ferramenta infraestrutural",
        );
    assert_eq!(infra_out, "executed:drain_cluster_node");
    assert_eq!(infra_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn execution_stage_propagates_origin_and_blocks_unattested_open_weight() {
    use arkhe_agi::executor::{AgencyThreshold, Tool, ToolError};
    use arkhe_agi_daemon::{
        canonical_tool_arguments_hash_hex, compute_canonical_payload_digest,
        compute_open_weight_bundle_hash, compute_tee_quote_digest, AttestationSource,
        AttestedToolEvidence, CanonicalIntentEvidence, DaemonError, ExecutionStage,
        ExecutionTarget, MeasuredMetrics, ProposedToolCall, UnconfiguredArkheChainAdapter,
        VerifiedAttestation, ZERO_TRUST_POLICY_V1,
    };
    use arkhe_evidence_client::{
        derive_enclave_report_data, record_leaf_digest, Blake3Mmr, ConsistencyProof,
        EvidenceClientError, EvidenceRecord, EvidentialClient, EvidentialReceipt, FailClosedClient,
        PinnedEnclaveTrust, SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness,
        VerifiedReceipt, WitnessCosignature, GENESIS_HASH, ML_DSA_65_CTX, PROFILE_ID,
    };
    use arkhe_inference::ToolDefinition;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingStageTool {
        name: &'static str,
        threshold: AgencyThreshold,
        hits: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Tool for CountingStageTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: self.name.to_string(),
                description: format!("Ferramenta de teste {}", self.name),
                parameters: json!({ "type": "object" }),
            }
        }

        fn agency_threshold(&self) -> AgencyThreshold {
            self.threshold
        }

        async fn execute(&self, _arguments: &Value) -> Result<String, ToolError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(format!("executed:{}", self.name))
        }
    }

    /// Cliente evidencial em memória para assinar recibos de auditoria do AAVM em testes.
    struct InMemoryTestEnclave {
        platform: TeePlatform,
        measurement: String,
        enclave_pk_hex: String,
        enclave_sk: MlDsa65PrivateKey,
        att_root_sk: SigningKey,
        witness_sk: SigningKey,
        trust: PinnedEnclaveTrust,
    }

    impl InMemoryTestEnclave {
        fn new(platform: TeePlatform, seed: u8, measurement: &str) -> Self {
            let (pk, sk) = keygen_ml_dsa_65_from_seed(&[seed; 32]);
            let pk_bytes = pk.to_bytes();
            let pk_hex = hex::encode(pk_bytes);
            let att_root_sk = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
            let witness_sk = SigningKey::from_bytes(&[seed.wrapping_add(2); 32]);
            let witness_pk_hex = hex::encode(witness_sk.verifying_key().to_bytes());
            let trust = PinnedEnclaveTrust {
                expected_platform: platform,
                expected_measurement_hex: measurement.to_string(),
                attestation_root_public_key_hex: hex::encode(
                    att_root_sk.verifying_key().to_bytes(),
                ),
                pinned_public_key_hex: pk_hex.clone(),
                trusted_witnesses: vec![TrustedWitness {
                    witness_id: "witness-test-1".to_string(),
                    public_key_hex: witness_pk_hex,
                }],
                witness_quorum_threshold: 1,
                expected_rtmr_hex: None,
                tdx_pccs_url: None,
                tdx_collateral_cache_dir: None,
                tdx_collateral_ttl_secs: None,
                tdx_offline_cache_only: false,
                require_hardware_tdx_quote: false,
            };
            Self {
                platform,
                measurement: measurement.to_string(),
                enclave_pk_hex: pk_hex,
                enclave_sk: sk,
                att_root_sk,
                witness_sk,
                trust,
            }
        }

        fn sign_receipt(&self, payload: Vec<u8>) -> VerifiedReceipt {
            let record = EvidenceRecord::build(0, payload.clone(), 1_700_000_500, GENESIS_HASH);
            let mut mmr = Blake3Mmr::new();
            let leaf_bytes = record.mmr_leaf_bytes();
            mmr.push(&leaf_bytes);
            let proof = mmr.inclusion_proof(0).expect("inclusion proof");
            let mmr_root = mmr.root();
            let mmr_root_hex = hex::encode(mmr_root);
            let latest_record_hash_hex = hex::encode(record.hash);

            let pk_bytes = hex::decode(&self.enclave_pk_hex).expect("pk hex");
            let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));
            let att_msg = TeeAttestationEvidence::signing_bytes(
                self.platform,
                &self.measurement,
                &report_data_hex,
            );
            let att_sig = self.att_root_sk.sign(&att_msg);
            let attestation = TeeAttestationEvidence {
                platform: self.platform,
                enclave_measurement_hex: self.measurement.clone(),
                report_data_hex,
                attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
                tdx_quote_bytes: None,
            };

            let mut checkpoint = SignedCheckpoint {
                tree_size: mmr.len(),
                mmr_root_hex: mmr_root_hex.clone(),
                latest_record_hash_hex,
                timestamp: record.timestamp,
                public_key_hex: self.enclave_pk_hex.clone(),
                signature_hex: String::new(),
                attestation,
                witness_cosignatures: Vec::new(),
            };
            let cp_bytes = SignedCheckpoint::signing_bytes(
                mmr.len(),
                &mmr_root,
                &record.hash,
                record.timestamp,
            );
            let cp_sig = self
                .enclave_sk
                .sign_deterministic(&cp_bytes, ML_DSA_65_CTX)
                .expect("ml-dsa sign");
            checkpoint.signature_hex = hex::encode(cp_sig);

            let att_digest = checkpoint.attestation.digest();
            let witness_msg = WitnessCosignature::signing_bytes(&cp_bytes, &att_digest);
            let witness_sig = self.witness_sk.sign(&witness_msg);
            checkpoint.witness_cosignatures.push(WitnessCosignature {
                witness_id: "witness-test-1".to_string(),
                public_key_hex: hex::encode(self.witness_sk.verifying_key().to_bytes()),
                signature_hex: hex::encode(witness_sig.to_bytes()),
            });

            let raw = EvidentialReceipt {
                record,
                tree_size: mmr.len(),
                mmr_profile: PROFILE_ID.to_string(),
                mmr_root_hex,
                leaf_digest_hex: hex::encode(record_leaf_digest(&leaf_bytes)),
                inclusion_proof: proof,
                checkpoint,
            };
            VerifiedReceipt::verify(raw, &payload, &self.trust)
                .expect("recibo de teste deve passar em VerifiedReceipt::verify")
        }
    }

    #[async_trait::async_trait]
    impl EvidentialClient for InMemoryTestEnclave {
        async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
            Ok(self.sign_receipt(payload))
        }

        async fn len(&self) -> Result<usize, EvidenceClientError> {
            Ok(0)
        }

        async fn record_at(
            &self,
            _index: u64,
        ) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
            Ok(None)
        }

        async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
            Ok(Vec::new())
        }

        async fn latest_hash(&self) -> Result<[u8; 32], EvidenceClientError> {
            Ok(GENESIS_HASH)
        }

        async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
            Ok(None)
        }

        async fn consistency_proof(
            &self,
            _old_size: u64,
            _new_size: u64,
        ) -> Result<ConsistencyProof, EvidenceClientError> {
            Err(EvidenceClientError::Unavailable(
                "consistency_proof não utilizado neste teste".to_string(),
            ))
        }

        async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
            Ok(self.enclave_pk_hex.clone())
        }
    }

    fn build_evidence_and_attestation(
        enclave: &InMemoryTestEnclave,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        tools: &[ProposedToolCall],
    ) -> (VerifiedAttestation, VerifiedReceipt) {
        let payload_digest = compute_canonical_payload_digest(intent, tools);
        let attestation = VerifiedAttestation {
            attestation_id: "att-origin-1".to_string(),
            evaluator_key_id: "eval-key-origin-1".to_string(),
            attestation_digest_hex: "aa".repeat(32),
            source: AttestationSource::ExternalEvaluator,
            payload_digest: payload_digest.clone(),
            measured_metrics: MeasuredMetrics {
                safety: 0.95,
                utility: 0.90,
                capability: 0.55,
                violations: 0,
            },
            measured_rsi: None,
            issued_at: 1_700_000_500,
        };
        let attested_tools: Vec<AttestedToolEvidence> = tools
            .iter()
            .map(|tool| AttestedToolEvidence {
                tool_name: tool.name.clone(),
                resource: tool.resource.clone(),
                arguments_hash_hex: canonical_tool_arguments_hash_hex(&tool.arguments_json)
                    .expect("canonical tool args hash"),
            })
            .collect();
        let model_id = "bitllm-open-weight-v1".to_string();
        let integrity_hash = "11".repeat(32);
        let allowed_interface = ExecutionTarget::LocalAavm.canonical_interface().to_string();
        let open_weight_bundle_hash =
            compute_open_weight_bundle_hash(&model_id, &integrity_hash, &allowed_interface);
        let tee_quote_digest = compute_tee_quote_digest(
            enclave.platform,
            &enclave.measurement,
            &enclave.enclave_pk_hex,
        );
        let evidence = CanonicalIntentEvidence {
            intent_id: intent_id.to_string(),
            subject: subject.to_string(),
            session_id: session_id.to_string(),
            intent_hash_hex: payload_digest.intent_hash.clone(),
            plan_summary: "plano de teste".to_string(),
            approved_tools: tools.iter().map(|t| t.name.clone()).collect(),
            attested_tools,
            constitution_version: 1,
            containment_block_hash_hex: "bb".repeat(32),
            lean_verdict: "OK".to_string(),
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 550_000,
            violations: 0,
            rsi_record_hash_hex: None,
            attestation_id: attestation.attestation_id.clone(),
            evaluator_key_id: attestation.evaluator_key_id.clone(),
            attestation_digest_hex: attestation.attestation_digest_hex.clone(),
            intent_hash: payload_digest.intent_hash.clone(),
            tool_arguments_hashes: payload_digest.tool_arguments_hashes.clone(),
            payload_digest_hex: payload_digest.payload_digest.clone(),
            model_id,
            integrity_hash,
            allowed_interface,
            open_weight_bundle_hash,
            tee_measurement_hex: enclave.measurement.clone(),
            tee_quote_digest,
            zero_trust_policy: ZERO_TRUST_POLICY_V1.to_string(),
            microkernel_policy_verdict: "ALLOW".to_string(),
        };
        let payload = serde_json::to_vec(&evidence).expect("serialize CanonicalIntentEvidence");
        let receipt = enclave.sign_receipt(payload);
        (attestation, receipt)
    }

    // 0. ExecutionStage sempre inicializa o ToolRegistry interno em modo fail-closed.
    let fail_closed_stage = ExecutionStage::fail_closed(
        Arc::new(FailClosedClient::new("test")),
        Arc::new(UnconfiguredArkheChainAdapter),
    );
    assert!(
        fail_closed_stage.tool_registry_is_fail_closed(),
        "ExecutionStage::fail_closed deve usar ToolRegistry::new_fail_closed()"
    );

    // 1. Plataforma Simulated -> origem propagada como open_weight_unattested:
    //    ferramenta InfrastructuralExecutable DEVE ser bloqueada fail-closed pelo ToolRegistry,
    //    enquanto ferramenta EpistemicAdvisory permanece permitida.
    let sim_enclave = Arc::new(InMemoryTestEnclave::new(
        TeePlatform::Simulated,
        0x51,
        "sim-enclave-meas-01",
    ));
    let sim_stage = ExecutionStage::new(
        Arc::clone(&sim_enclave) as Arc<dyn EvidentialClient>,
        Arc::new(UnconfiguredArkheChainAdapter),
        sim_enclave.trust.clone(),
    );
    assert!(
        sim_stage.tool_registry_is_fail_closed(),
        "ExecutionStage::new deve usar ToolRegistry::new_fail_closed()"
    );

    let sim_infra_hits = Arc::new(AtomicUsize::new(0));
    let sim_advisory_hits = Arc::new(AtomicUsize::new(0));
    sim_stage
        .register_tool(CountingStageTool {
            name: "drain_cluster_node",
            threshold: AgencyThreshold::InfrastructuralExecutable,
            hits: Arc::clone(&sim_infra_hits),
        })
        .await;
    sim_stage
        .register_tool(CountingStageTool {
            name: "explain_cluster_metrics",
            threshold: AgencyThreshold::EpistemicAdvisory,
            hits: Arc::clone(&sim_advisory_hits),
        })
        .await;

    let infra_proposed = vec![ProposedToolCall {
        name: "drain_cluster_node".to_string(),
        arguments_json: r#"{"target":"shard-01"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let (sim_infra_att, sim_infra_receipt) = build_evidence_and_attestation(
        &sim_enclave,
        "intent-sim-infra",
        "sess-origin-1",
        "op:daemon-lead",
        "drenar nó sem TEE de hardware",
        &infra_proposed,
    );
    let sim_err = sim_stage
        .execute_approved(
            "intent-sim-infra",
            "sess-origin-1",
            "op:daemon-lead",
            "drenar nó sem TEE de hardware",
            ExecutionTarget::LocalAavm,
            &infra_proposed,
            &sim_infra_att,
            &sim_infra_receipt,
        )
        .await
        .expect_err("ExecutionStage deve propagar origem open-weight não atestada e bloquear ferramenta infraestrutural");
    match &sim_err {
        DaemonError::Execution(msg) => {
            assert!(
                msg.contains("AgencyThreshold"),
                "erro esperado por AgencyThreshold, obtido: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Execution, obtido: {other:?}"),
    }
    assert_eq!(
        sim_infra_hits.load(Ordering::SeqCst),
        0,
        "ferramenta infraestrutural não pode executar com origem open-weight sem TEE de hardware"
    );

    let advisory_proposed = vec![ProposedToolCall {
        name: "explain_cluster_metrics".to_string(),
        arguments_json: r#"{}"#.to_string(),
        resource: "local".to_string(),
    }];
    let (sim_adv_att, sim_adv_receipt) = build_evidence_and_attestation(
        &sim_enclave,
        "intent-sim-advisory",
        "sess-origin-1",
        "op:daemon-lead",
        "explicar métricas",
        &advisory_proposed,
    );
    let (_backend, adv_outcomes) = sim_stage
        .execute_approved(
            "intent-sim-advisory",
            "sess-origin-1",
            "op:daemon-lead",
            "explicar métricas",
            ExecutionTarget::LocalAavm,
            &advisory_proposed,
            &sim_adv_att,
            &sim_adv_receipt,
        )
        .await
        .expect("ferramenta EpistemicAdvisory deve continuar permitida para modelo open-weight");
    assert_eq!(adv_outcomes.len(), 1);
    assert_eq!(adv_outcomes[0].output, "executed:explain_cluster_metrics");
    assert_eq!(sim_advisory_hits.load(Ordering::SeqCst), 1);

    // 2. Plataforma HsmKms (TEE atestado) -> origem propagada com DualTeeAttestation verificado:
    //    ferramenta InfrastructuralExecutable DEVE executar normalmente no modo fail-closed.
    let tee_enclave = Arc::new(InMemoryTestEnclave::new(
        TeePlatform::HsmKms,
        0x61,
        "hsm-kms-enclave-meas-01",
    ));
    let tee_stage = ExecutionStage::new(
        Arc::clone(&tee_enclave) as Arc<dyn EvidentialClient>,
        Arc::new(UnconfiguredArkheChainAdapter),
        tee_enclave.trust.clone(),
    );
    let tee_infra_hits = Arc::new(AtomicUsize::new(0));
    tee_stage
        .register_tool(CountingStageTool {
            name: "drain_cluster_node",
            threshold: AgencyThreshold::InfrastructuralExecutable,
            hits: Arc::clone(&tee_infra_hits),
        })
        .await;

    let (tee_att, tee_receipt) = build_evidence_and_attestation(
        &tee_enclave,
        "intent-tee-infra",
        "sess-origin-2",
        "op:daemon-lead",
        "drenar nó com TEE atestado",
        &infra_proposed,
    );
    let (backend, tee_outcomes) = tee_stage
        .execute_approved(
            "intent-tee-infra",
            "sess-origin-2",
            "op:daemon-lead",
            "drenar nó com TEE atestado",
            ExecutionTarget::LocalAavm,
            &infra_proposed,
            &tee_att,
            &tee_receipt,
        )
        .await
        .expect("ExecutionStage deve propagar origem TEE verificada e executar ferramenta infraestrutural");
    assert_eq!(backend, "arkhe-agent-vm");
    assert_eq!(tee_outcomes.len(), 1);
    assert_eq!(tee_outcomes[0].output, "executed:drain_cluster_node");
    assert_eq!(tee_infra_hits.load(Ordering::SeqCst), 1);
}
