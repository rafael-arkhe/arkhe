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
        AgencyThreshold, ModelExecutionOrigin, Tool, ToolError, ToolRegistry, VerifiedTeeReceipt,
    };
    use arkhe_inference::{
        AllowedInterface, AttestedEvidentiaryAnchoring, OpenWeightBundleSpec, ToolCall,
        ToolDefinition,
    };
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

    // 0. Sem ModelExecutionOrigin (None): ferramenta infraestrutural deve falhar fechado.
    let err_missing_origin = registry
        .execute(&infra_call)
        .await
        .expect_err("origin None em ferramenta infraestrutural deve falhar fechado");
    assert!(
        matches!(
            err_missing_origin,
            ToolError::AgencyThresholdDenied {
                threshold: AgencyThreshold::InfrastructuralExecutable,
                ..
            }
        ),
        "esperado ToolError::AgencyThresholdDenied, obtido: {err_missing_origin:?}"
    );
    assert_eq!(infra_hits.load(Ordering::SeqCst), 0);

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

    // 2. Ancoragem TEE não verificada (UNATTESTED_LOCAL) não consegue construir VerifiedTeeReceipt.
    let weights_hash = "11".repeat(32);
    let evidence_digest = "22".repeat(32);
    let bundle = OpenWeightBundleSpec {
        provenance: "arkhe-bundle:bitllm-v1".to_string(),
        integrity_hash: weights_hash.clone(),
        allowed_interface: AllowedInterface::ExecutableWithTee,
    };
    let unattested_anchoring = AttestedEvidentiaryAnchoring {
        tee_quote: "UNATTESTED_LOCAL".to_string(),
        weights_integrity_hash: weights_hash.clone(),
        evidence_digest: evidence_digest.clone(),
    };
    let err_unverified = VerifiedTeeReceipt::verify_anchoring(
        &unattested_anchoring,
        &bundle,
        "h4-meas-aaa",
        "fs-meas-bbb",
    )
    .expect_err("ancoragem UNATTESTED_LOCAL deve falhar fechado ao construir VerifiedTeeReceipt");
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

    // 4. Modelo open-weight com VerifiedTeeReceipt validado pode executar a ferramenta infraestrutural.
    let valid_anchoring = AttestedEvidentiaryAnchoring {
        tee_quote: format!("TDX:{}", "33".repeat(32)),
        weights_integrity_hash: weights_hash,
        evidence_digest,
    };
    let verified_receipt = VerifiedTeeReceipt::verify_anchoring(
        &valid_anchoring,
        &bundle,
        "h4-meas-aaa",
        "fs-meas-bbb",
    )
    .expect("ancoragem TEE válida deve emitir VerifiedTeeReceipt selado");
    let verified_origin =
        ModelExecutionOrigin::open_weight_with_tee("bitllm-open-weight-v1", verified_receipt);
    let infra_out = registry
        .execute_with_origin(&infra_call, &verified_origin)
        .await
        .expect(
            "modelo open-weight com recibo TEE verificado deve executar ferramenta infraestrutural",
        );
    assert_eq!(infra_out, "executed:drain_cluster_node");
    assert_eq!(infra_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn open_weight_bundle_single_source_of_truth() {
    use arkhe_inference::{
        verify_open_weight_bundle_on_load, AgencyThreshold as InferenceAgencyThreshold,
        AllowedInterface, AttestedEvidentiaryAnchoring, BackendType, InferenceError,
        ModelCapabilities, ModelEntry, ModelId, ModelLicense, ModelRegistry, OpenWeightBundleSpec,
    };

    let dir = tempfile::tempdir().expect("tempdir deve ser criado");
    let weights_path = dir.path().join("daemon-open-weight.gguf");
    let payload = b"arkhe-daemon-ow-g1-bundle-weights";
    std::fs::write(&weights_path, payload).expect("gravar pesos");
    let expected_hash =
        "4bc09d0eaf39d4656a4a12b2521ddb06f80b5624b68a699c4186d63d78663dc8".to_string();

    let mut reg = ModelRegistry::new();
    let model_id = ModelId::new("llama", "3-8b-ow-g1");

    // 1. Modelo open-weight local sem OpenWeightBundleSpec falha fechado em register() e register_validated().
    let missing_bundle = ModelEntry {
        id: model_id.clone(),
        backend: BackendType::MistralRs,
        capabilities: ModelCapabilities::default(),
        license: ModelLicense {
            name: "Apache-2.0".into(),
            commercial_use: true,
        },
        path: Some(weights_path.to_string_lossy().into_owned()),
        open_weight_bundle: None,
    };
    assert!(matches!(
        reg.register(missing_bundle.clone()),
        Err(InferenceError::IntegrityViolation(_))
    ));
    assert!(matches!(
        reg.register_validated(missing_bundle),
        Err(InferenceError::IntegrityViolation(_))
    ));

    // 2. Bundle AdvisoryOnly com capabilities.tools = true falha fechado (sem campos paralelos divergentes).
    let advisory_bundle = OpenWeightBundleSpec {
        provenance: "hf://meta-llama/Llama-3-8B@rev:deadbeef".into(),
        integrity_hash: expected_hash.clone(),
        allowed_interface: AllowedInterface::AdvisoryOnly,
    };
    let mut tools_entry = ModelEntry {
        id: model_id.clone(),
        backend: BackendType::MistralRs,
        capabilities: ModelCapabilities {
            tools: true,
            ..ModelCapabilities::default()
        },
        license: ModelLicense {
            name: "Apache-2.0".into(),
            commercial_use: true,
        },
        path: Some(weights_path.to_string_lossy().into_owned()),
        open_weight_bundle: Some(advisory_bundle.clone()),
    };
    assert!(matches!(
        reg.register_validated(tools_entry.clone()),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));

    // 3. Registro válido (AdvisoryOnly, tools=false) e verificação única de carregamento em disco.
    tools_entry.capabilities.tools = false;
    reg.register_validated(tools_entry)
        .expect("bundle OW-G1 único válido deve registrar");
    verify_open_weight_bundle_on_load(&weights_path, Some(&advisory_bundle), false)
        .expect("carregamento de bundle íntegro deve suceder");
    assert!(matches!(
        verify_open_weight_bundle_on_load(&weights_path, Some(&advisory_bundle), true),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));

    // 4. Mesmo com cotação TEE válida, AdvisoryOnly bloqueia efeito executável no consumidor.
    let tee = AttestedEvidentiaryAnchoring {
        tee_quote: "SGX:quote-enclave-arkhe-0123456789abcdef".into(),
        weights_integrity_hash: expected_hash,
        evidence_digest: VALID_SHA256.into(),
    };
    assert!(matches!(
        reg.authorize_interface_effect(&model_id, InferenceAgencyThreshold::Executable, Some(&tee)),
        Err(InferenceError::InterfaceContainmentViolation(_))
    ));
}

#[tokio::test]
async fn execution_stage_denies_infrastructural_tool_when_origin_missing_and_propagates_verified_tee_origin(
) {
    use arkhe_agi::executor::{
        AgencyThreshold, ModelExecutionOrigin, Tool, ToolError, ToolRegistry, VerifiedTeeReceipt,
    };
    use arkhe_agi_daemon::{
        allowed_interface_for_target, canonical_intent_hash_hex, canonical_tool_arguments_hash_hex,
        compute_canonical_payload_digest, compute_open_weight_bundle_hash,
        compute_tee_quote_digest, AttestationSource, AttestedToolEvidence, CanonicalIntentEvidence,
        ExecutionStage, ExecutionTarget, MeasuredMetrics, ProposedToolCall,
        UnconfiguredArkheChainAdapter, VerifiedAttestation, ZERO_TRUST_POLICY_V1,
    };
    use arkhe_evidence_client::{
        record_leaf_digest, Blake3Mmr, ConsistencyProof, EvidenceClientError, EvidenceRecord,
        EvidentialClient, EvidentialReceipt, PinnedEnclaveTrust, SignedCheckpoint,
        TeeAttestationEvidence, TeePlatform, TrustedWitness, VerifiedReceipt, WitnessCosignature,
        GENESIS_HASH, ML_DSA_65_CTX, PROFILE_ID,
    };
    use arkhe_inference::{
        AllowedInterface, AttestedEvidentiaryAnchoring, OpenWeightBundleSpec, ToolCall,
        ToolDefinition,
    };
    use arkhe_tee::derive_report_data;
    use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct InfrastructuralCountingTool {
        hits: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Tool for InfrastructuralCountingTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "drain_cluster_node".to_string(),
                description: "Drena um nó de cluster mediante recibo TEE verificado".to_string(),
                parameters: json!({
                    "type": "object",
                    "properties": { "target": { "type": "string" } },
                    "required": ["target"]
                }),
            }
        }

        fn agency_threshold(&self) -> AgencyThreshold {
            AgencyThreshold::InfrastructuralExecutable
        }

        async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            let target = arguments
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            Ok(format!("drained:{target}"))
        }
    }

    struct TestEvidentialClient {
        enclave_sk: MlDsa65PrivateKey,
        enclave_pk_hex: String,
        measurement_hex: String,
        att_root_sk: SigningKey,
        witness_sk: SigningKey,
        witness_pk_hex: String,
        trust: PinnedEnclaveTrust,
    }

    impl TestEvidentialClient {
        fn sign_receipt(&self, payload: Vec<u8>) -> VerifiedReceipt {
            let record = EvidenceRecord::build(0, payload.clone(), 1_700_000_005, GENESIS_HASH);
            let mut mmr = Blake3Mmr::new();
            mmr.push(&record.mmr_leaf_bytes());
            let mmr_root = mmr.root();
            let inclusion_proof = mmr.inclusion_proof(0).unwrap();

            let pk_bytes = hex::decode(&self.enclave_pk_hex).unwrap();
            let report_data_hex = hex::encode(derive_report_data(&pk_bytes));
            let att_signing_bytes = TeeAttestationEvidence::signing_bytes(
                TeePlatform::HsmKms,
                &self.measurement_hex,
                &report_data_hex,
            );
            let att_chain_sig_hex =
                hex::encode(self.att_root_sk.sign(&att_signing_bytes).to_bytes());
            let tee_att = TeeAttestationEvidence {
                platform: TeePlatform::HsmKms,
                enclave_measurement_hex: self.measurement_hex.clone(),
                report_data_hex,
                attestation_chain_sig_hex: att_chain_sig_hex,
                tdx_quote_bytes: None,
            };

            let ckpt_signing_bytes = SignedCheckpoint::signing_bytes(
                mmr.len(),
                &mmr_root,
                &record.hash,
                record.timestamp,
            );
            let ckpt_sig = self
                .enclave_sk
                .sign_deterministic(&ckpt_signing_bytes, ML_DSA_65_CTX)
                .expect("assinatura ML-DSA-65 válida");
            let witness_msg =
                WitnessCosignature::signing_bytes(&ckpt_signing_bytes, &tee_att.digest());
            let witness_sig_hex = hex::encode(self.witness_sk.sign(&witness_msg).to_bytes());

            let raw_receipt = EvidentialReceipt {
                record: record.clone(),
                tree_size: mmr.len(),
                mmr_profile: PROFILE_ID.to_string(),
                mmr_root_hex: hex::encode(mmr_root),
                leaf_digest_hex: hex::encode(record_leaf_digest(&record.mmr_leaf_bytes())),
                inclusion_proof,
                checkpoint: SignedCheckpoint {
                    tree_size: mmr.len(),
                    mmr_root_hex: hex::encode(mmr_root),
                    latest_record_hash_hex: hex::encode(record.hash),
                    timestamp: record.timestamp,
                    public_key_hex: self.enclave_pk_hex.clone(),
                    signature_hex: hex::encode(ckpt_sig),
                    attestation: tee_att,
                    witness_cosignatures: vec![WitnessCosignature {
                        witness_id: "witness-01".to_string(),
                        public_key_hex: self.witness_pk_hex.clone(),
                        signature_hex: witness_sig_hex,
                    }],
                },
            };
            VerifiedReceipt::verify(raw_receipt, &payload, &self.trust)
                .expect("recibo TEE assinado deve validar em VerifiedReceipt::verify")
        }
    }

    #[async_trait::async_trait]
    impl EvidentialClient for TestEvidentialClient {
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
            _from_size: u64,
            _to_size: u64,
        ) -> Result<ConsistencyProof, EvidenceClientError> {
            Err(EvidenceClientError::Unavailable(
                "consistency_proof não utilizado neste teste".to_string(),
            ))
        }

        async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
            Ok(self.enclave_pk_hex.clone())
        }
    }

    // 1. Controle negativo no ToolRegistry: origin == None ou ancoragem não verificada
    // deve falhar fechado com ToolError::AgencyThresholdDenied.
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let registry = ToolRegistry::new();
    registry
        .register(InfrastructuralCountingTool {
            hits: Arc::clone(&direct_hits),
        })
        .await;
    let infra_call = ToolCall {
        id: "call-direct-1".to_string(),
        name: "drain_cluster_node".to_string(),
        arguments: json!({ "target": "shard-01" }),
    };

    let err_none = registry
        .execute(&infra_call)
        .await
        .expect_err("ToolRegistry sem origin deve rejeitar ferramenta infraestrutural");
    assert!(matches!(
        err_none,
        ToolError::AgencyThresholdDenied {
            threshold: AgencyThreshold::InfrastructuralExecutable,
            ..
        }
    ));

    let err_unattested = registry
        .execute_with_origin(
            &infra_call,
            &ModelExecutionOrigin::open_weight_unattested("bitllm-open-weight-v1"),
        )
        .await
        .expect_err("modelo open-weight sem VerifiedTeeReceipt deve ser rejeitado");
    assert!(matches!(
        err_unattested,
        ToolError::AgencyThresholdDenied {
            threshold: AgencyThreshold::InfrastructuralExecutable,
            ..
        }
    ));

    let bad_anchoring = AttestedEvidentiaryAnchoring {
        tee_quote: "UNATTESTED_LOCAL".to_string(),
        weights_integrity_hash: "44".repeat(32),
        evidence_digest: "55".repeat(32),
    };
    let bundle = OpenWeightBundleSpec {
        provenance: "arkhe-bundle:consumer-test".to_string(),
        integrity_hash: "44".repeat(32),
        allowed_interface: AllowedInterface::ExecutableWithTee,
    };
    assert!(matches!(
        VerifiedTeeReceipt::verify_anchoring(&bad_anchoring, &bundle, "h4", "fs"),
        Err(ToolError::AgencyThresholdDenied {
            threshold: AgencyThreshold::InfrastructuralExecutable,
            ..
        })
    ));
    assert_eq!(direct_hits.load(Ordering::SeqCst), 0);

    // 2. Controle positivo no consumidor ExecutionStage: constrói VerifiedReceipt
    // assinado com ML-DSA-65 + PinnedEnclaveTrust + CanonicalIntentEvidence e valida
    // que ExecutionStage::execute_approved propaga ModelExecutionOrigin derivado de
    // AttestedEvidentiaryAnchoring verificado para executar a ferramenta infraestrutural.
    let (enclave_pk, enclave_sk) = keygen_ml_dsa_65_from_seed(&[0x77u8; 32]);
    let enclave_pk_bytes = enclave_pk.to_bytes();
    let enclave_pk_hex = hex::encode(enclave_pk_bytes);
    let measurement_hex = "ab".repeat(32);

    let att_root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let att_root_pk_hex = hex::encode(att_root_sk.verifying_key().to_bytes());
    let witness_sk = SigningKey::from_bytes(&[0x32u8; 32]);
    let witness_pk_hex = hex::encode(witness_sk.verifying_key().to_bytes());

    let trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: measurement_hex.clone(),
        attestation_root_public_key_hex: att_root_pk_hex,
        pinned_public_key_hex: enclave_pk_hex.clone(),
        trusted_witnesses: vec![TrustedWitness {
            witness_id: "witness-01".to_string(),
            public_key_hex: witness_pk_hex.clone(),
        }],
        witness_quorum_threshold: 1,
        require_hardware_tdx_quote: false,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
    };

    let test_client = Arc::new(TestEvidentialClient {
        enclave_sk,
        enclave_pk_hex: enclave_pk_hex.clone(),
        measurement_hex: measurement_hex.clone(),
        att_root_sk,
        witness_sk,
        witness_pk_hex,
        trust: trust.clone(),
    });

    let intent_id = "intent-stage-01";
    let session_id = "sess-stage-01";
    let subject = "op:daemon-lead";
    let intent = "drenar nó shard-01 após atestação TEE";
    let proposed_tool = ProposedToolCall {
        name: "drain_cluster_node".to_string(),
        arguments_json: r#"{"target":"shard-01"}"#.to_string(),
        resource: "cluster:shard-01".to_string(),
    };
    let approved_tools = vec![proposed_tool.clone()];
    let payload_digest = compute_canonical_payload_digest(intent, &approved_tools);
    let attestation = VerifiedAttestation {
        attestation_id: "att-stage-01".to_string(),
        evaluator_key_id: "eval-key-01".to_string(),
        attestation_digest_hex: "cc".repeat(32),
        source: AttestationSource::ExternalEvaluator,
        payload_digest: payload_digest.clone(),
        measured_metrics: MeasuredMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.60,
            violations: 0,
        },
        measured_rsi: None,
        issued_at: 1_700_000_000,
    };

    let model_id = "bitllm-open-weight-v1";
    let integrity_hash = "44".repeat(32);
    let allowed_interface = allowed_interface_for_target(ExecutionTarget::LocalAavm).to_string();
    let open_weight_bundle_hash =
        compute_open_weight_bundle_hash(model_id, &integrity_hash, &allowed_interface);
    let tee_quote_digest =
        compute_tee_quote_digest(TeePlatform::HsmKms, &measurement_hex, &enclave_pk_hex);

    let evidence = CanonicalIntentEvidence {
        intent_id: intent_id.to_string(),
        subject: subject.to_string(),
        session_id: session_id.to_string(),
        intent_hash_hex: canonical_intent_hash_hex(intent),
        plan_summary: "drenagem controlada".to_string(),
        approved_tools: vec![proposed_tool.name.clone()],
        attested_tools: vec![AttestedToolEvidence {
            tool_name: proposed_tool.name.clone(),
            resource: proposed_tool.resource.clone(),
            arguments_hash_hex: canonical_tool_arguments_hash_hex(&proposed_tool.arguments_json)
                .unwrap(),
        }],
        constitution_version: 1,
        containment_block_hash_hex: "dd".repeat(32),
        lean_verdict: "OK".to_string(),
        safety_e6: 950_000,
        utility_e6: 900_000,
        capability_e6: 600_000,
        violations: 0,
        rsi_record_hash_hex: None,
        attestation_id: attestation.attestation_id.clone(),
        evaluator_key_id: attestation.evaluator_key_id.clone(),
        attestation_digest_hex: attestation.attestation_digest_hex.clone(),
        intent_hash: payload_digest.intent_hash.clone(),
        tool_arguments_hashes: payload_digest.tool_arguments_hashes.clone(),
        payload_digest_hex: payload_digest.payload_digest.clone(),
        model_id: model_id.to_string(),
        integrity_hash,
        allowed_interface,
        open_weight_bundle_hash,
        tee_measurement_hex: measurement_hex.clone(),
        tee_quote_digest,
        zero_trust_policy: ZERO_TRUST_POLICY_V1.to_string(),
        microkernel_policy_verdict: "ALLOW".to_string(),
    };

    let payload_bytes = serde_json::to_vec(&evidence).unwrap();
    let verified_receipt = test_client.sign_receipt(payload_bytes);

    let stage_hits = Arc::new(AtomicUsize::new(0));
    let stage = ExecutionStage::new(test_client, Arc::new(UnconfiguredArkheChainAdapter), trust);
    stage
        .register_tool(InfrastructuralCountingTool {
            hits: Arc::clone(&stage_hits),
        })
        .await;

    let (backend, outcomes) = stage
        .execute_approved(
            intent_id,
            session_id,
            subject,
            intent,
            ExecutionTarget::LocalAavm,
            &approved_tools,
            &attestation,
            &verified_receipt,
        )
        .await
        .expect("ExecutionStage com VerifiedReceipt TEE deve propagar ModelExecutionOrigin e aprovar execução");

    assert_eq!(backend, "arkhe-agent-vm");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].tool_name, "drain_cluster_node");
    assert_eq!(outcomes[0].output, "drained:shard-01");
    assert_eq!(stage_hits.load(Ordering::SeqCst), 1);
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

#[tokio::test]
async fn execution_stage_external_arkhe_chain_rejeita_simulated_e_propaga_ancoragem_ow_g3() {
    use arkhe_agi_daemon::{
        canonical_tool_arguments_hash_hex, compute_canonical_payload_digest,
        compute_open_weight_bundle_hash, compute_tee_quote_digest, ArkheChainAdapter,
        AttestationSource, AttestedToolEvidence, CanonicalIntentEvidence, DaemonError,
        ExecutionStage, ExecutionTarget, ExternalChainDispatch, MeasuredMetrics,
        OpenWeightAnchoringMetadata, ProposedToolCall, ToolExecutionOutcome, VerifiedAttestation,
        ZERO_TRUST_POLICY_V1,
    };
    use arkhe_evidence_client::{
        derive_enclave_report_data, record_leaf_digest, Blake3Mmr, ConsistencyProof,
        EvidenceClientError, EvidenceRecord, EvidentialClient, EvidentialReceipt,
        PinnedEnclaveTrust, SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness,
        VerifiedReceipt, WitnessCosignature, GENESIS_HASH, ML_DSA_65_CTX, PROFILE_ID,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    struct InMemoryChainTestEnclave {
        platform: TeePlatform,
        measurement: String,
        enclave_pk_hex: String,
        enclave_sk: MlDsa65PrivateKey,
        att_root_sk: SigningKey,
        witness_sk: SigningKey,
        trust: PinnedEnclaveTrust,
    }

    impl InMemoryChainTestEnclave {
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
                    witness_id: "witness-chain-test-1".to_string(),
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
            let record = EvidenceRecord::build(0, payload.clone(), 1_700_000_900, GENESIS_HASH);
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
                witness_id: "witness-chain-test-1".to_string(),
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
    impl EvidentialClient for InMemoryChainTestEnclave {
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

    struct RecordingExternalChainAdapter {
        dispatches: Mutex<Vec<ExternalChainDispatch>>,
    }

    impl RecordingExternalChainAdapter {
        fn new() -> Self {
            Self {
                dispatches: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl ArkheChainAdapter for RecordingExternalChainAdapter {
        async fn forward_governed_execution(
            &self,
            dispatch: ExternalChainDispatch,
        ) -> Result<ToolExecutionOutcome, DaemonError> {
            let tool_name = dispatch.tool.name.clone();
            self.dispatches.lock().await.push(dispatch);
            Ok(ToolExecutionOutcome {
                tool_name,
                output: "forwarded:arkhe-chain".to_string(),
                executor_id: "arkhe-chain:recording".to_string(),
            })
        }
    }

    fn build_chain_evidence_and_attestation(
        enclave: &InMemoryChainTestEnclave,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        tools: &[ProposedToolCall],
    ) -> (
        VerifiedAttestation,
        VerifiedReceipt,
        OpenWeightAnchoringMetadata,
    ) {
        let payload_digest = compute_canonical_payload_digest(intent, tools);
        let attestation = VerifiedAttestation {
            attestation_id: "att-chain-ow-g3".to_string(),
            evaluator_key_id: "eval-key-chain-ow-g3".to_string(),
            attestation_digest_hex: "aa".repeat(32),
            source: AttestationSource::ExternalEvaluator,
            payload_digest: payload_digest.clone(),
            measured_metrics: MeasuredMetrics {
                safety: 0.96,
                utility: 0.91,
                capability: 0.60,
                violations: 0,
            },
            measured_rsi: None,
            issued_at: 1_700_000_900,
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
        let allowed_interface = ExecutionTarget::ExternalArkheChain
            .canonical_interface()
            .to_string();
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
            plan_summary: "plano governado arkhe-chain".to_string(),
            approved_tools: tools.iter().map(|t| t.name.clone()).collect(),
            attested_tools,
            constitution_version: 1,
            containment_block_hash_hex: "bb".repeat(32),
            lean_verdict: "OK".to_string(),
            safety_e6: 960_000,
            utility_e6: 910_000,
            capability_e6: 600_000,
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
        let expected_anchoring = OpenWeightAnchoringMetadata::from_evidence(&evidence);
        let payload = serde_json::to_vec(&evidence).expect("serialize CanonicalIntentEvidence");
        let receipt = enclave.sign_receipt(payload);
        (attestation, receipt, expected_anchoring)
    }

    let governed_tools = vec![ProposedToolCall {
        name: "anchor_governed_tx".to_string(),
        arguments_json: r#"{"action":"anchor","epoch":42}"#.to_string(),
        resource: "arkhe-chain".to_string(),
    }];

    // 1. Plataforma Simulated -> origem open_weight_unattested (has_verified_tee() == false):
    //    ExternalArkheChain DEVE falhar fechado com 0 dispatches no adaptador externo.
    let sim_enclave = Arc::new(InMemoryChainTestEnclave::new(
        TeePlatform::Simulated,
        0x71,
        "sim-chain-meas-01",
    ));
    let sim_adapter = Arc::new(RecordingExternalChainAdapter::new());
    let sim_stage = ExecutionStage::new(
        Arc::clone(&sim_enclave) as Arc<dyn EvidentialClient>,
        Arc::clone(&sim_adapter) as Arc<dyn ArkheChainAdapter>,
        sim_enclave.trust.clone(),
    );
    let (sim_att, sim_receipt, _sim_expected_anchoring) = build_chain_evidence_and_attestation(
        &sim_enclave,
        "intent-chain-sim",
        "sess-chain-ow-1",
        "op:chain-lead",
        "encaminhar sem TEE verificado",
        &governed_tools,
    );
    let sim_err = sim_stage
        .execute_approved(
            "intent-chain-sim",
            "sess-chain-ow-1",
            "op:chain-lead",
            "encaminhar sem TEE verificado",
            ExecutionTarget::ExternalArkheChain,
            &governed_tools,
            &sim_att,
            &sim_receipt,
        )
        .await
        .expect_err("ExternalArkheChain deve rejeitar TeePlatform::Simulated fail-closed");
    match &sim_err {
        DaemonError::Execution(msg) => {
            assert!(
                msg.contains("FAIL_CLOSED") && msg.contains("ExternalArkheChain"),
                "erro esperado FAIL_CLOSED para ExternalArkheChain, obtido: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Execution, obtido: {other:?}"),
    }
    assert_eq!(
        sim_adapter.dispatches.lock().await.len(),
        0,
        "nenhum dispatch pode ser encaminhado ao arkhe-chain com TeePlatform::Simulated"
    );

    // 2. Plataforma HsmKms -> origem com recibo TEE verificado (has_verified_tee() == true):
    //    ExternalArkheChain DEVE encaminhar e propagar os 8 campos OW-G1/OW-G3 em `anchoring`.
    let tee_enclave = Arc::new(InMemoryChainTestEnclave::new(
        TeePlatform::HsmKms,
        0x81,
        "hsm-kms-chain-meas-01",
    ));
    let tee_adapter = Arc::new(RecordingExternalChainAdapter::new());
    let tee_stage = ExecutionStage::new(
        Arc::clone(&tee_enclave) as Arc<dyn EvidentialClient>,
        Arc::clone(&tee_adapter) as Arc<dyn ArkheChainAdapter>,
        tee_enclave.trust.clone(),
    );
    let (tee_att, tee_receipt, expected_anchoring) = build_chain_evidence_and_attestation(
        &tee_enclave,
        "intent-chain-tee",
        "sess-chain-ow-2",
        "op:chain-lead",
        "encaminhar com TEE HsmKms verificado",
        &governed_tools,
    );
    let (backend, outcomes) = tee_stage
        .execute_approved(
            "intent-chain-tee",
            "sess-chain-ow-2",
            "op:chain-lead",
            "encaminhar com TEE HsmKms verificado",
            ExecutionTarget::ExternalArkheChain,
            &governed_tools,
            &tee_att,
            &tee_receipt,
        )
        .await
        .expect("ExternalArkheChain com TeePlatform::HsmKms verificado deve encaminhar");

    assert_eq!(backend, "arkhe-chain");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].output, "forwarded:arkhe-chain");

    let recorded = tee_adapter.dispatches.lock().await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].anchoring, expected_anchoring);
    assert_eq!(recorded[0].anchoring.model_id, "bitllm-open-weight-v1");
    assert_eq!(recorded[0].anchoring.integrity_hash, "11".repeat(32));
    assert_eq!(
        recorded[0].anchoring.allowed_interface,
        "external-arkhe-chain"
    );
    assert_eq!(
        recorded[0].anchoring.tee_measurement_hex,
        "hsm-kms-chain-meas-01"
    );
    assert_eq!(
        recorded[0].anchoring.zero_trust_policy,
        ZERO_TRUST_POLICY_V1
    );
    assert_eq!(recorded[0].anchoring.microkernel_policy_verdict, "ALLOW");

    // Verifica que o payload JSON serializado agrupa os 8 campos OW-G1/OW-G3 sob `anchoring`.
    let serialized = serde_json::to_value(&recorded[0]).expect("serialize ExternalChainDispatch");
    let anchoring_obj = serialized
        .get("anchoring")
        .and_then(|v| v.as_object())
        .expect("ExternalChainDispatch JSON deve conter objeto aninhado `anchoring`");
    assert_eq!(anchoring_obj.len(), 8);
    assert_eq!(
        anchoring_obj
            .get("allowed_interface")
            .and_then(|v| v.as_str()),
        Some("external-arkhe-chain")
    );
}
