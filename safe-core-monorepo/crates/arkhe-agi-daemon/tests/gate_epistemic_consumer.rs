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
