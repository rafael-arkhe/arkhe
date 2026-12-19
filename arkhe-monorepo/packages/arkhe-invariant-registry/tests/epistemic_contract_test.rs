//! Testes de contrato consumidor em `arkhe-invariant-registry` para `arkhe-epistemic`.
//!
//! Guardrail "Se eu deletar isto, qual teste falha?":
//! - Se `Tau` (5 rótulos), typestate `RawClaim -> LabeledClaim`, `EvidenceRef`,
//!   `AuditLog<Clock>` ou `HumanBoundary` forem removidos ou virarem no-op,
//!   estes testes no crate consumidor falham imediatamente (em compilação ou
//!   pelos controles negativos fail-closed).

use arkhe_epistemic::{
    AuditLog, BoundaryDecision, Clock, ConsentScope, EpistemicError, EvidenceKind, EvidenceRef,
    FixedClock, HumanBoundary, ImpactLevel, ImputationPoint, LabeledClaim, OperatorId, RawClaim,
    StrictConsentBoundary, Tau,
};
use arkhe_invariant_registry::{
    Dominio, InvariantRegistry, Invariante, ReferenciaSubstrateless, Status,
};

const VALID_SHA256: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// Fluxo consumidor mínimo que exige alegação rotulada (`LabeledClaim`) e
/// aprovação da fronteira humana (`HumanBoundary`) antes de atestar um
/// invariante no `InvariantRegistry` e gravar no `AuditLog` determinístico.
#[allow(clippy::too_many_arguments)]
fn atestar_com_fronteira_humana<B: HumanBoundary>(
    registry: &mut InvariantRegistry,
    boundary: &mut B,
    audit_log: &mut AuditLog<FixedClock>,
    operator: &OperatorId,
    point: &ImputationPoint,
    scope: &ConsentScope,
    claim: LabeledClaim,
    invariante: Invariante,
) -> Result<BoundaryDecision, String>
where
    B::Error: std::fmt::Display,
{
    let now = audit_log.clock().now();
    let decision = boundary
        .request_consent(operator, &claim, point, scope, now)
        .map_err(|e| e.to_string())?;

    if decision.is_approved() {
        registry.atestar(invariante).map_err(|e| e.to_string())?;
        audit_log
            .append_with_imputation(claim, operator.clone(), point.clone())
            .map_err(|e| e.to_string())?;
    }
    Ok(decision)
}

#[test]
fn consumer_atesta_invariante_somente_apos_typestate_confirmado_e_human_boundary_aprovada() {
    let mut registry = InvariantRegistry::new();
    let op = OperatorId::new("op:rafael-auditor").unwrap();
    let point = ImputationPoint::new(
        "ip-i645-ratificacao",
        "arkhe-invariant-registry",
        "ratificacao de invariante com evidencia reproduzivel",
    )
    .unwrap();
    let scope = ConsentScope::new(
        "atestar_invariante",
        "I645",
        1_700_001_000,
        ImpactLevel::High,
    )
    .unwrap();
    let mut boundary = StrictConsentBoundary::new(vec![op.clone()]);
    let mut audit_log = AuditLog::new(FixedClock::new(1_700_000_500));

    let ev = EvidenceRef::new(
        "artifact://arkhe-epistemic/test.log",
        VALID_SHA256,
        1_700_000_400,
        EvidenceKind::TestLog,
    )
    .unwrap();
    let claim = RawClaim::new("I645 barreira epistêmica ativa")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    let inv = Invariante {
        id: "I645".into(),
        nome: "Disciplina Epistêmica Tau".into(),
        descricao: "Typestate RawClaim -> LabeledClaim com EvidenceRef verificada".into(),
        dominio: Dominio::Kernel,
        bloco: Some(1076),
        status: Status::Ratificado,
        evidencia: vec!["arkhe-epistemic/src/status.rs".into()],
    };

    let decision = atestar_com_fronteira_humana(
        &mut registry,
        &mut boundary,
        &mut audit_log,
        &op,
        &point,
        &scope,
        claim,
        inv,
    )
    .expect("fluxo consumidor válido deve concluir");

    assert!(decision.is_approved());
    assert!(registry.resolver("I645").is_some());
    assert_eq!(audit_log.len(), 1);
    assert_eq!(audit_log.entries()[0].recorded_at, 1_700_000_500);
    assert_eq!(audit_log.entries()[0].claim.tau(), Tau::Confirmado);
    assert_eq!(audit_log.entries()[0].operator.as_ref(), Some(&op));
    assert_eq!(audit_log.entries()[0].imputation.as_ref(), Some(&point));
    assert_eq!(boundary.imputations().len(), 1);
}

#[test]
fn consumer_bloqueia_atestacao_quando_human_boundary_nega_ou_escalona_controle_negativo() {
    let mut registry = InvariantRegistry::new();
    let op_autorizado = OperatorId::new("op:autorizado").unwrap();
    let op_estranho = OperatorId::new("op:nao-autorizado").unwrap();
    let point =
        ImputationPoint::new("ip-neg-01", "arkhe-invariant-registry", "controle negativo").unwrap();
    let mut boundary = StrictConsentBoundary::new(vec![op_autorizado.clone()]);
    let mut audit_log = AuditLog::new(FixedClock::new(2_000));

    let ev = EvidenceRef::new(
        "artifact://arkhe/test.log",
        VALID_SHA256,
        1_900,
        EvidenceKind::TestLog,
    )
    .unwrap();
    let confirmed_claim = RawClaim::new("I646 confirmado")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    let make_inv = |id: &str| Invariante {
        id: id.into(),
        nome: "Teste Controle Negativo".into(),
        descricao: "Não deve ser atestado sem aprovação válida".into(),
        dominio: Dominio::Kernel,
        bloco: Some(1076),
        status: Status::Testado,
        evidencia: vec!["test.rs".into()],
    };

    // 1) Operador não autorizado -> Denied (falharia se HumanBoundary virasse no-op).
    let scope_ok = ConsentScope::new("atestar", "I646", 3_000, ImpactLevel::High).unwrap();
    let d1 = atestar_com_fronteira_humana(
        &mut registry,
        &mut boundary,
        &mut audit_log,
        &op_estranho,
        &point,
        &scope_ok,
        confirmed_claim.clone(),
        make_inv("I646"),
    )
    .unwrap();
    assert!(matches!(d1, BoundaryDecision::Denied { .. }));
    assert!(registry.resolver("I646").is_none());

    // 2) Escopo expirado -> Denied.
    let scope_expirado = ConsentScope::new("atestar", "I647", 1_999, ImpactLevel::Low).unwrap();
    let d2 = atestar_com_fronteira_humana(
        &mut registry,
        &mut boundary,
        &mut audit_log,
        &op_autorizado,
        &point,
        &scope_expirado,
        confirmed_claim,
        make_inv("I647"),
    )
    .unwrap();
    assert!(matches!(d2, BoundaryDecision::Denied { .. }));
    assert!(registry.resolver("I647").is_none());

    // 3) Hipótese em impacto alto -> Escalated (nunca aprovada silenciosamente).
    let hyp_claim = RawClaim::new("I648 apenas hipotese").unwrap().hypothesize();
    let scope_high = ConsentScope::new("atestar", "I648", 3_000, ImpactLevel::High).unwrap();
    let d3 = atestar_com_fronteira_humana(
        &mut registry,
        &mut boundary,
        &mut audit_log,
        &op_autorizado,
        &point,
        &scope_high,
        hyp_claim,
        make_inv("I648"),
    )
    .unwrap();
    assert!(matches!(d3, BoundaryDecision::Escalated { .. }));
    assert!(registry.resolver("I648").is_none());
    assert!(audit_log.is_empty());
    assert!(boundary.imputations().is_empty());
}

#[test]
fn consumer_rejeita_evidencia_invalida_e_exige_todos_os_cinco_rotulos_tau() {
    let mut registry = InvariantRegistry::new();

    // Evidência com SHA-256 inválido falha fechado antes de criar LabeledClaim.
    assert!(matches!(
        EvidenceRef::new("artifact://bad", "xyz", 10, EvidenceKind::AuditRecord),
        Err(EpistemicError::InvalidSha256(_))
    ));

    // Os 5 rótulos τ existem e mapeiam sem ambiguidade para o domínio consumidor.
    let ev = EvidenceRef::new("artifact://doc", VALID_SHA256, 10, EvidenceKind::Document).unwrap();
    let claims = [
        RawClaim::new("c1")
            .unwrap()
            .confirm(vec![ev.clone()])
            .unwrap(),
        RawClaim::new("c2")
            .unwrap()
            .report(vec![ev.clone()])
            .unwrap(),
        RawClaim::new("c3").unwrap().derive(vec![ev]).unwrap(),
        RawClaim::new("c4").unwrap().hypothesize(),
        RawClaim::new("c5").unwrap().mark_not_found(),
    ];
    let taus: Vec<Tau> = claims.iter().map(LabeledClaim::tau).collect();
    assert_eq!(
        taus,
        vec![
            Tau::Confirmado,
            Tau::Reportado,
            Tau::Derivado,
            Tau::Hipotese,
            Tau::NaoEncontrado,
        ]
    );

    // Alegação `NaoEncontrado` gera registro de referência sem substrato no registry.
    let not_found = &claims[4];
    if not_found.tau() == Tau::NaoEncontrado {
        registry.rejeitar_referencia(ReferenciaSubstrateless {
            id: "I999".into(),
            origem: not_found.proposition().into(),
            motivo_rejeicao: format!("τ={}", not_found.tau()),
        });
    }
    assert_eq!(registry.referencias_rejeitadas().len(), 1);
    assert_eq!(
        registry.referencias_rejeitadas()[0].motivo_rejeicao,
        "τ=NÃO ENCONTRADO"
    );
}

#[test]
fn consumer_audit_log_append_only_deterministico_sem_system_time() {
    let mut log_1 = AuditLog::new(FixedClock::new(10_000));
    let mut log_2 = AuditLog::new(FixedClock::new(10_000));

    let c1 = RawClaim::new("passo 1").unwrap().hypothesize();
    let c2 = RawClaim::new("passo 2").unwrap().mark_not_found();

    log_1.append(c1.clone()).unwrap();
    log_1.clock_mut().advance(60);
    log_1.append(c2.clone()).unwrap();

    log_2.append(c1).unwrap();
    log_2.clock_mut().advance(60);
    log_2.append(c2).unwrap();

    assert_eq!(log_1.entries(), log_2.entries());
    assert_eq!(log_1.entries()[0].recorded_at, 10_000);
    assert_eq!(log_1.entries()[1].recorded_at, 10_060);

    // Regressão de relógio falha fechado.
    log_1.clock_mut().set(10_059);
    assert_eq!(
        log_1
            .append(RawClaim::new("regressao").unwrap().hypothesize())
            .unwrap_err(),
        EpistemicError::NonMonotonicClock {
            previous: 10_060,
            observed: 10_059,
        }
    );
    assert_eq!(log_1.len(), 2);
}
