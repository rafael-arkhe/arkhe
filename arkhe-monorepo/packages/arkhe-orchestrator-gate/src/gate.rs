//! Gate mínimo real de orquestração — invariantes I534/I535 (bloco 1010, v390.1).
//!
//! Espelho Rust do núcleo [crate] `OrchestratorGateNucleus.lean` (core Lean
//! 4.33.1, sem Mathlib, sem `sorry`), sobre as **âncoras reais** do workspace:
//!
//! * `KernelVerdict::is_sound()` de `arkhe-lean-bridge` é o único caminho para
//!   o veredito `verified` (digest SHA3-256 da fonte + kernel exit 0 +
//!   `#check` elaborado);
//! * banda Gap-1 conservadora `(5774, 9999]` ×10⁴ — os mesmos vértices provados
//!   em `I534A..E`;
//! * `decay_scaled` de `arkhe-field-stability` (I530) para a composição da
//!   retenção (I534-E);
//! * `CoherenceLedger` (SHA3-256, Gravity-1) como trilha auditável: a entrada
//!   só é gravada quando o gate autoriza (I534 no nível do ledger).

use arkhe_epistemic::{
    AuditLog, BoundaryDecision, Clock, ConsentScope, EpistemicError, FixedClock, HumanBoundary,
    ImpactLevel, ImputationPoint, LabeledClaim, OperatorId, Tau,
};
use arkhe_field_stability::coherence::phi_default;
use arkhe_field_stability::decay::decay_scaled;
use arkhe_field_stability::ledger::{CoherenceEntry, CoherenceLedger};
use arkhe_field_stability::phi::gap1_satisfied;
use arkhe_pqc_core::MlDsa65PrivateKey;
use arkhe_safe_core::canonical_receipt::{
    BasisPoints, CanonicalReceiptError, CanonicalReceiptPayload, SignedCanonicalReceipt,
};
use serde::{Deserialize, Serialize};

/// Escala fixa ×10⁴ da quantização inteira (1.0) — idem núcleo do gate I534.
pub const SCALE_X1E4: u64 = 10_000;

/// Piso estrito Gap-1 ×10⁴ (0.5774 — arredondado para cima de 1/√3). Exclusivo.
pub const FLOOR_GAP1_X1E4: u64 = 5_774;

/// Teto inclusivo Gap-1 ×10⁴ (0.9999). Inclusivo.
pub const CEILING_GAP1_X1E4: u64 = 9_999;

/// Veredito do kernel Lean (espelho de `KernelVerdict::is_sound()` da ponte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateVerdict {
    /// Kernel digeriu a fonte íntegra com exit 0 e todas as `#check` elaboradas.
    Verified,
    /// Qualquer falha (digest alterado, exit ≠ 0, elaboração incompleta).
    Rejected,
}

impl GateVerdict {
    /// Traduz o veredito consolidado real da ponte [`KernelVerdict::is_sound`].
    #[must_use]
    pub fn from_kernel_sound(sound: bool) -> Self {
        if sound {
            Self::Verified
        } else {
            Self::Rejected
        }
    }
}

/// Causa de recusa tipada do gate (espelho de I534-A/B/C + disciplina `τ` e `HumanBoundary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    /// Sem veredito `verified` — recompensa/avanço nunca (I534-A).
    NoVerifiedProof,
    /// Φ ≤ piso conservador — fora da banda por baixo (I534-B).
    BelowFloor,
    /// Φ > teto — fora da banda por cima (I534-C).
    AboveCeiling,
    /// Rótulo epistêmico `τ` insuficiente ou evidência ausente/inválida para o nível de impacto.
    EpistemicTauInsufficient,
    /// Fronteira humana (`HumanBoundary`) negou explicitamente o consentimento.
    HumanBoundaryDenied,
    /// Fronteira humana (`HumanBoundary`) escalonou a decisão (pendente → fail-closed).
    HumanBoundaryEscalated,
    /// Fronteira humana (`HumanBoundary`) retornou erro operacional (fail-closed).
    HumanBoundaryError,
}

/// Resultado canônico da consulta à fronteira humana ([`HumanBoundary`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundaryOutcome {
    /// Consentimento aprovado com imputação explícita registrada.
    Approved,
    /// Consentimento negado pela fronteira humana.
    Denied,
    /// Decisão escalonada aguardando deliberação humana adicional (bloqueada).
    Escalated,
    /// Fronteira humana não foi consultada porque o gate bloqueou em estágio anterior (I534 ou `τ`).
    NotEvaluated,
    /// Fronteira humana retornou erro (bloqueada em modo fail-closed).
    BoundaryError,
}

/// Contexto obrigatório de disciplina epistêmica `τ` e fronteira humana para o gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpistemicBoundaryInput {
    /// Alegação rotulada (`RawClaim -> LabeledClaim`, eliminando `Option<Tau>`).
    pub claim: LabeledClaim,
    /// Operador humano responsável pela imputação/consentimento.
    pub operator: OperatorId,
    /// Ponto explícito de imputação de responsabilidade humana.
    pub imputation: ImputationPoint,
    /// Escopo delimitado de consentimento com expiração determinística e [`ImpactLevel`].
    pub scope: ConsentScope,
}

/// Proposta/ação completa submetida ao gate de orquestração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateProposal {
    /// Identificador da janela avaliada.
    pub window_id: u64,
    /// Veredito do kernel Lean 4.
    pub verdict: GateVerdict,
    /// Coerência Φ quantizada em *basis points* (`0..=10_000`).
    pub phi_x1e4: u64,
    /// Contexto epistêmico `τ` e de fronteira humana obrigatório.
    pub epistemic: EpistemicBoundaryInput,
}

/// Resultado completo da avaliação fail-closed de uma [`GateProposal`] pelo gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvaluation {
    /// Identificador da janela avaliada.
    pub window_id: u64,
    /// Instante determinístico fornecido pelo [`Clock`] injetado (zero `SystemTime::now()`).
    pub evaluated_at: u64,
    /// Veredito do kernel Lean 4.
    pub verdict: GateVerdict,
    /// Coerência Φ quantizada em *basis points* (`0..=10_000`).
    pub phi_x1e4: u64,
    /// Decisão final do gate (I534 + `τ` + `HumanBoundary`).
    pub decision: GateDecision,
    /// Rótulo epistêmico `τ` avaliado.
    pub tau: Tau,
    /// Quantidade de referências de evidência presentes na [`LabeledClaim`].
    pub evidence_count: u32,
    /// Nível de impacto declarado no [`ConsentScope`].
    pub impact_level: ImpactLevel,
    /// Operador humano submetido à fronteira.
    pub operator: OperatorId,
    /// Ponto de imputação submetido à fronteira.
    pub imputation: ImputationPoint,
    /// Escopo de consentimento submetido à fronteira.
    pub scope: ConsentScope,
    /// Resumo canônico do desfecho da fronteira humana.
    pub boundary_outcome: BoundaryOutcome,
    /// Decisão bruta da fronteira humana quando consultada.
    pub boundary_decision: Option<BoundaryDecision>,
    /// Número sequencial gravado no [`AuditLog`], quando persistido via [`GateAudit`].
    pub audit_seq: Option<u64>,
}

/// Decisão do gate para um par (veredito, Φ×10⁴).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateDecision {
    /// Passo autorizado: `verified` e Φ dentro de `(FLOOR, CEILING]`.
    Allow,
    /// Passo recusado, com a causa honesta.
    Reject(RejectReason),
}

impl GateDecision {
    /// `true` quando o passo é autorizado.
    #[must_use]
    pub fn allowed(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Causa da recusa (ou `None` quando autorizado).
    #[must_use]
    pub fn reject_reason(self) -> Option<RejectReason> {
        match self {
            Self::Allow => None,
            Self::Reject(r) => Some(r),
        }
    }
}

/// Escala Φ f64 (canônico quadrático) para ×10⁴ inteiro, por arredondamento.
///
/// Retorna `None` quando `phi` não é finito ou sai da banda unitária [0,1]
/// (pré-condição das provas I534/I530; o Φ canônico nunca sai).
#[must_use]
pub fn phi_to_x1e4(phi: f64) -> Option<u64> {
    if !phi.is_finite() || !(0.0..=1.0).contains(&phi) {
        return None;
    }
    Some((phi * SCALE_X1E4 as f64).round() as u64)
}

/// I534: autorização de passo = `verified` E `FLOOR < Φ ≤ CEILING`.
#[must_use]
pub fn allowed(verdict: GateVerdict, phi_x1e4: u64) -> bool {
    verdict == GateVerdict::Verified && FLOOR_GAP1_X1E4 < phi_x1e4 && phi_x1e4 <= CEILING_GAP1_X1E4
}

/// Decisão tipada do gate (I534-A/B/C): nunca autoriza sem `verified`, abaixo
/// do piso ou acima do teto.
#[must_use]
pub fn evaluate(verdict: GateVerdict, phi_x1e4: u64) -> GateDecision {
    if verdict != GateVerdict::Verified {
        return GateDecision::Reject(RejectReason::NoVerifiedProof);
    }
    if phi_x1e4 <= FLOOR_GAP1_X1E4 {
        return GateDecision::Reject(RejectReason::BelowFloor);
    }
    if phi_x1e4 > CEILING_GAP1_X1E4 {
        return GateDecision::Reject(RejectReason::AboveCeiling);
    }
    GateDecision::Allow
}

/// Valida a disciplina epistêmica `τ` em modo fail-closed conforme o [`ImpactLevel`].
///
/// Regras fail-closed:
/// - [`Tau::Hipotese`] e [`Tau::NaoEncontrado`] são sempre rejeitados para execução.
/// - Toda alegação submetida ao gate deve portar ao menos uma [`arkhe_epistemic::EvidenceRef`]
///   estruturalmente válida (`uri` não vazia e `sha256` com 64 hex).
/// - Ações de impacto [`ImpactLevel::High`] ou [`ImpactLevel::Critical`] exigem
///   estritamente [`Tau::Confirmado`].
pub fn evaluate_epistemic_tau(
    claim: &LabeledClaim,
    impact: ImpactLevel,
) -> Result<(), RejectReason> {
    match claim.tau() {
        Tau::Hipotese | Tau::NaoEncontrado => return Err(RejectReason::EpistemicTauInsufficient),
        Tau::Reportado | Tau::Derivado if impact >= ImpactLevel::High => {
            return Err(RejectReason::EpistemicTauInsufficient);
        }
        Tau::Confirmado | Tau::Reportado | Tau::Derivado => {}
    }

    if claim.evidence().is_empty() {
        return Err(RejectReason::EpistemicTauInsufficient);
    }

    for ev in claim.evidence() {
        if ev.validate().is_err() {
            return Err(RejectReason::EpistemicTauInsufficient);
        }
    }

    Ok(())
}

/// Avalia uma [`GateProposal`] aplicando em ordem fail-closed:
/// I534 (`verdict` + banda Gap-1), disciplina epistêmica `τ` e [`HumanBoundary`]
/// com tempo determinístico do [`Clock`] injetado.
pub fn evaluate_proposal<C: Clock, B: HumanBoundary>(
    proposal: &GateProposal,
    clock: &C,
    boundary: &mut B,
) -> GateEvaluation {
    let evaluated_at = clock.now();
    let tau = proposal.epistemic.claim.tau();
    let evidence_count =
        u32::try_from(proposal.epistemic.claim.evidence().len()).unwrap_or(u32::MAX);
    let impact_level = proposal.epistemic.scope.max_impact();

    let build_eval =
        |decision: GateDecision,
         boundary_outcome: BoundaryOutcome,
         boundary_decision: Option<BoundaryDecision>| GateEvaluation {
            window_id: proposal.window_id,
            evaluated_at,
            verdict: proposal.verdict,
            phi_x1e4: proposal.phi_x1e4,
            decision,
            tau,
            evidence_count,
            impact_level,
            operator: proposal.epistemic.operator.clone(),
            imputation: proposal.epistemic.imputation.clone(),
            scope: proposal.epistemic.scope.clone(),
            boundary_outcome,
            boundary_decision,
            audit_seq: None,
        };

    // Estágio 1: núcleo formal I534 (veredito verified + banda Gap-1 conservadora).
    if let GateDecision::Reject(reason) = evaluate(proposal.verdict, proposal.phi_x1e4) {
        return build_eval(
            GateDecision::Reject(reason),
            BoundaryOutcome::NotEvaluated,
            None,
        );
    }

    // Estágio 2: disciplina epistêmica τ (fail-closed contra Hipotese/NaoEncontrado/sem evidência/impacto).
    if let Err(reason) = evaluate_epistemic_tau(&proposal.epistemic.claim, impact_level) {
        return build_eval(
            GateDecision::Reject(reason),
            BoundaryOutcome::NotEvaluated,
            None,
        );
    }

    // Estágio 3: fronteira humana (HumanBoundary sem método verify(), tempo determinístico).
    match boundary.request_consent(
        &proposal.epistemic.operator,
        &proposal.epistemic.claim,
        &proposal.epistemic.imputation,
        &proposal.epistemic.scope,
        evaluated_at,
    ) {
        Ok(dec @ BoundaryDecision::Approved { .. }) => {
            build_eval(GateDecision::Allow, BoundaryOutcome::Approved, Some(dec))
        }
        Ok(dec @ BoundaryDecision::Denied { .. }) => build_eval(
            GateDecision::Reject(RejectReason::HumanBoundaryDenied),
            BoundaryOutcome::Denied,
            Some(dec),
        ),
        Ok(dec @ BoundaryDecision::Escalated { .. }) => build_eval(
            GateDecision::Reject(RejectReason::HumanBoundaryEscalated),
            BoundaryOutcome::Escalated,
            Some(dec),
        ),
        Err(_) => build_eval(
            GateDecision::Reject(RejectReason::HumanBoundaryError),
            BoundaryOutcome::BoundaryError,
            None,
        ),
    }
}

/// I534-E: valor aceite, após retenção `k ≤ teto`, permanece ≤ teto.
///
/// Composição real com o decaimento I530 (`decay_scaled` de
/// `arkhe-field-stability`): `(Φ×k)/10⁴`. Sob `allowed(Verified, Φ)` e `k ≤
/// CEILING_GAP1_X1E4` o resultado fica ≤ teto (fecho da banda por cima).
#[must_use]
#[inline]
pub fn retained_after(phi_x1e4: u64, k_x1e4: u64) -> u64 {
    decay_scaled(phi_x1e4, k_x1e4)
}

/// Um passo do transcripto de orquestração (espelho I535): veredito × flag de
/// commit (recompensa/avanço efetivamente emitido).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptStep {
    /// Veredito do kernel no passo.
    pub verdict: GateVerdict,
    /// `true` quando o passo emite commit/recompensa.
    pub commit: bool,
}

/// N.º de commits no transcripto (passos que emitem recompensa/avanço).
#[must_use]
pub fn commitments(steps: &[TranscriptStep]) -> u64 {
    steps.iter().filter(|s| s.commit).count() as u64
}

/// N.º de provas verificadas (veredito `verified`, com ou sem commit).
#[must_use]
pub fn proofs(steps: &[TranscriptStep]) -> u64 {
    steps
        .iter()
        .filter(|s| s.verdict == GateVerdict::Verified)
        .count() as u64
}

/// Restrição do gate (espelho I535 `well_formed`): todo commit exige `verified`.
#[must_use]
pub fn is_well_formed(steps: &[TranscriptStep]) -> bool {
    steps
        .iter()
        .all(|s| !s.commit || s.verdict == GateVerdict::Verified)
}

/// I535-A: num transcripto bem-formado, commits nunca excedem provas.
///
/// A implicação é a propriedade inteira (`não-bem-formado` é vacuamente
/// verdade); a prova formal é `I535A_commits_le_proofs` no núcleo Lean.
#[must_use]
#[inline]
pub fn i535a_commits_le_proofs(steps: &[TranscriptStep]) -> bool {
    !is_well_formed(steps) || commitments(steps) <= proofs(steps)
}

/// Erro de registro no audit do gate — recusa (I534 / `τ` / `HumanBoundary`), coerência inválida,
/// violação epistêmica (`AuditLog<Clock>`) ou violação do ledger real.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// Passo não autorizado pelo gate (I534, `τ` ou `HumanBoundary`), com a causa.
    Gate(RejectReason),
    /// Coerência Φ não finita ou fora do domínio unitário `[0, 1]`.
    InvalidCoherence,
    /// Falha fail-closed do núcleo epistêmico / `AuditLog<Clock>` (ex.: relógio não-monotônico).
    Epistemic(EpistemicError),
    /// O ledger real rejeitou (Gravity-1 monotonia, Loopseal-2 encadeamento).
    Ledger(String),
}

/// Gate sobre o ledger real e o [`AuditLog`] epistêmico determinístico:
/// só grava no `CoherenceLedger` (SHA3-256/Gravity-1) e no `AuditLog<Clock>`
/// quando I534, disciplina `τ` e [`HumanBoundary`] autorizam.
#[derive(Debug, Clone)]
pub struct GateAudit<C: Clock = FixedClock> {
    ledger: CoherenceLedger,
    epistemic_log: AuditLog<C>,
}

impl GateAudit<FixedClock> {
    /// Cria um audit vazio ancorado em `GENESIS` com [`FixedClock`] inicializado em `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(FixedClock::new(0))
    }
}

impl Default for GateAudit<FixedClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Clock> GateAudit<C> {
    /// Cria um audit vazio ancorado em `GENESIS` com relógio determinístico injetado.
    #[must_use]
    pub fn with_clock(clock: C) -> Self {
        Self {
            ledger: CoherenceLedger::new(),
            epistemic_log: AuditLog::new(clock),
        }
    }

    /// Acesso de leitura ao ledger subjacente.
    #[must_use]
    pub fn ledger(&self) -> &CoherenceLedger {
        &self.ledger
    }

    /// Acesso de leitura ao [`AuditLog`] epistêmico determinístico.
    #[must_use]
    pub fn epistemic_log(&self) -> &AuditLog<C> {
        &self.epistemic_log
    }

    /// Acesso mutável ao [`Clock`] determinístico injetado (ex.: para avançar [`FixedClock`]).
    pub fn clock_mut(&mut self) -> &mut C {
        self.epistemic_log.clock_mut()
    }

    /// Consome o audit e devolve o ledger (para inspeção/verificação final).
    #[must_use]
    pub fn into_ledger(self) -> CoherenceLedger {
        self.ledger
    }

    /// Consome o audit e devolve o par `(CoherenceLedger, AuditLog<C>)`.
    #[must_use]
    pub fn into_parts(self) -> (CoherenceLedger, AuditLog<C>) {
        (self.ledger, self.epistemic_log)
    }

    /// Avalia e registra um passo usando o [`Clock`] determinístico injetado:
    /// computa `phi_default(metrics)`, aplica I534 + disciplina `τ` + [`HumanBoundary`]
    /// e **só quando autorizado** grava atomicamente no `CoherenceLedger` e no `AuditLog<C>`.
    ///
    /// # Errors
    ///
    /// * [`RecordError::Gate`] — passo recusado por I534, disciplina `τ` ou `HumanBoundary`;
    ///   **nada é gravado** no `CoherenceLedger` nem no `AuditLog<C>`.
    /// * [`RecordError::InvalidCoherence`] — Φ não finito ou fora de `[0, 1]`.
    /// * [`RecordError::Epistemic`] — violação monotônica do [`Clock`] injetado no `AuditLog<C>`.
    /// * [`RecordError::Ledger`] — o ledger real recusou (Gravity-1/Loopseal-2).
    pub fn try_record<B: HumanBoundary>(
        &mut self,
        window_id: u64,
        verdict: GateVerdict,
        metrics: [f64; 3],
        epistemic: EpistemicBoundaryInput,
        boundary: &mut B,
    ) -> Result<GateEvaluation, RecordError> {
        if verdict != GateVerdict::Verified {
            return Err(RecordError::Gate(RejectReason::NoVerifiedProof));
        }
        let phi = phi_default(metrics);
        debug_assert!(!gap1_satisfied(phi) || phi_to_x1e4(phi).is_some());
        let Some(phi_x1e4) = phi_to_x1e4(phi) else {
            return Err(RecordError::InvalidCoherence);
        };

        let now = self.epistemic_log.clock().now();
        if let Some(last) = self.epistemic_log.entries().last() {
            if now < last.recorded_at {
                return Err(RecordError::Epistemic(EpistemicError::NonMonotonicClock {
                    previous: last.recorded_at,
                    observed: now,
                }));
            }
        }

        let proposal = GateProposal {
            window_id,
            verdict,
            phi_x1e4,
            epistemic,
        };
        let mut evaluation = evaluate_proposal(&proposal, self.epistemic_log.clock(), boundary);
        match evaluation.decision {
            GateDecision::Reject(reason) => Err(RecordError::Gate(reason)),
            GateDecision::Allow => {
                let entry = CoherenceEntry::from_parts(
                    window_id,
                    evaluation.evaluated_at,
                    phi,
                    metrics[0],
                    metrics[1],
                    metrics[2],
                    self.ledger.last_hash(),
                );
                self.ledger.push(entry).map_err(RecordError::Ledger)?;
                let seq = self
                    .epistemic_log
                    .append_with_imputation(
                        proposal.epistemic.claim,
                        proposal.epistemic.operator,
                        proposal.epistemic.imputation,
                    )
                    .map_err(RecordError::Epistemic)?
                    .seq;
                evaluation.audit_seq = Some(seq);
                Ok(evaluation)
            }
        }
    }
}

/// Contexto FIPS 204 canônico para recibos de decisão do `arkhe-orchestrator-gate`.
pub const GATE_RECEIPT_FIPS204_CONTEXT: &[u8] = b"arkhe-orchestrator-gate-v1";

/// Payload canônico em ponto fixo (*basis points* ×10⁴) de uma decisão do gate de orquestração
/// acoplado a `τ` e `HumanBoundary`, serializado em RFC 8785 (`serde_jcs`) e assinado com
/// `ML-DSA-65` (`fips204`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecisionReceiptPayload {
    /// Versão explícita do esquema do recibo do gate (`2` com metadados `τ` + `HumanBoundary`).
    pub schema_version: u16,
    /// Identificador da janela avaliada.
    pub window_id: u64,
    /// Carimbo temporal monotônico fornecido pelo [`Clock`] injetado.
    pub ts: u64,
    /// Veredito do kernel Lean 4.
    pub verdict: GateVerdict,
    /// Coerência Φ quantizada em *basis points* (`0..=10_000`).
    pub phi_bps: BasisPoints,
    /// Decisão resultante do gate (I534 + `τ` + `HumanBoundary`).
    pub decision: GateDecision,
    /// Rótulo epistêmico `τ` da alegação avaliada.
    pub tau: Tau,
    /// Quantidade de referências de evidência válidas na alegação.
    pub evidence_count: u32,
    /// Nível de impacto operacional declarado no [`ConsentScope`].
    pub impact_level: ImpactLevel,
    /// Identificador canônico do operador humano submetido à fronteira.
    pub operator_id: String,
    /// Identificador estável do ponto de imputação humana.
    pub imputation_point_id: String,
    /// Ação delimitada pelo escopo de consentimento.
    pub consent_action: String,
    /// Recurso delimitado pelo escopo de consentimento.
    pub consent_resource: String,
    /// Expiração determinística do escopo de consentimento.
    pub consent_expires_at: u64,
    /// Desfecho canônico da fronteira humana ([`HumanBoundary`]).
    pub boundary_outcome: BoundaryOutcome,
    /// Sequência gravada no [`AuditLog`], quando o passo foi persistido.
    pub audit_seq: Option<u64>,
}

impl CanonicalReceiptPayload for GateDecisionReceiptPayload {
    const SCHEMA_VERSION: u16 = 2;
    const DOMAIN_CONTEXT: &'static [u8] = GATE_RECEIPT_FIPS204_CONTEXT;
}

/// Emite um recibo canônico `ML-DSA-65` (`fips204`) para a [`GateEvaluation`] emitida pelo gate.
pub fn sign_decision_receipt(
    evaluation: &GateEvaluation,
    signing_key: &MlDsa65PrivateKey,
) -> Result<SignedCanonicalReceipt<GateDecisionReceiptPayload>, CanonicalReceiptError> {
    let raw_bps = u32::try_from(evaluation.phi_x1e4)
        .map_err(|_| CanonicalReceiptError::OutOfRange { field: "phi_bps" })?;
    let phi_bps = BasisPoints::from_bps_checked("phi_bps", raw_bps)?;
    let payload = GateDecisionReceiptPayload {
        schema_version: GateDecisionReceiptPayload::SCHEMA_VERSION,
        window_id: evaluation.window_id,
        ts: evaluation.evaluated_at,
        verdict: evaluation.verdict,
        phi_bps,
        decision: evaluation.decision,
        tau: evaluation.tau,
        evidence_count: evaluation.evidence_count,
        impact_level: evaluation.impact_level,
        operator_id: evaluation.operator.as_str().to_owned(),
        imputation_point_id: evaluation.imputation.point_id().to_owned(),
        consent_action: evaluation.scope.action().to_owned(),
        consent_resource: evaluation.scope.resource().to_owned(),
        consent_expires_at: evaluation.scope.expires_at(),
        boundary_outcome: evaluation.boundary_outcome,
        audit_seq: evaluation.audit_seq,
    };
    SignedCanonicalReceipt::sign_deterministic(payload, signing_key)
}

/// Verifica *fail-closed* um recibo canônico de decisão do gate contra a chave pública `ML-DSA-65`.
pub fn verify_decision_receipt(
    receipt: &SignedCanonicalReceipt<GateDecisionReceiptPayload>,
    pk_bytes: &[u8],
) -> Result<[u8; 32], CanonicalReceiptError> {
    receipt.verify(pk_bytes)
}

/// Mensagem honesta de recusa do gate (para logs/reports por humano).
#[must_use]
pub fn reject_message(reason: RejectReason, phi_x1e4: u64) -> String {
    match reason {
        RejectReason::NoVerifiedProof => {
            format!("I534-A: sem veredito verified do kernel — sem recompensa/avanço (Φ×10⁴={phi_x1e4})")
        }
        RejectReason::BelowFloor => {
            format!("I534-B: Φ×10⁴={phi_x1e4} ≤ piso {FLOOR_GAP1_X1E4} — fora da banda Gap-1")
        }
        RejectReason::AboveCeiling => {
            format!("I534-C: Φ×10⁴={phi_x1e4} > teto {CEILING_GAP1_X1E4} — fora da banda Gap-1")
        }
        RejectReason::EpistemicTauInsufficient => {
            format!("τ-fail-closed: rótulo epistêmico ou evidência insuficiente para execução (Φ×10⁴={phi_x1e4})")
        }
        RejectReason::HumanBoundaryDenied => {
            format!("HumanBoundary: consentimento negado pela fronteira humana (Φ×10⁴={phi_x1e4})")
        }
        RejectReason::HumanBoundaryEscalated => {
            format!("HumanBoundary: execução bloqueada aguardando escalonamento humano (Φ×10⁴={phi_x1e4})")
        }
        RejectReason::HumanBoundaryError => {
            format!("HumanBoundary: erro operacional na fronteira humana — bloqueio fail-closed (Φ×10⁴={phi_x1e4})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_epistemic::{EvidenceKind, EvidenceRef, RawClaim, StrictConsentBoundary};
    use arkhe_field_stability::ledger::GRAVITY_1;

    const VALID_SHA: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn valid_epistemic_input(impact: ImpactLevel, expires_at: u64) -> EpistemicBoundaryInput {
        let ev = EvidenceRef::new(
            "artifact://arkhe/lean-proof.log",
            VALID_SHA,
            1_700_000_000,
            EvidenceKind::FormalProof,
        )
        .unwrap();
        let claim = RawClaim::new("I534 + I645 satisfeitos")
            .unwrap()
            .confirm(vec![ev])
            .unwrap();
        EpistemicBoundaryInput {
            claim,
            operator: OperatorId::new("op:rafael").unwrap(),
            imputation: ImputationPoint::new(
                "ip-gate-01",
                "arkhe-orchestrator-gate",
                "autorização formal com evidência reproduzível",
            )
            .unwrap(),
            scope: ConsentScope::new("commit_step", "window:orchestrator", expires_at, impact)
                .unwrap(),
        }
    }

    fn authorized_boundary() -> StrictConsentBoundary {
        StrictConsentBoundary::new(vec![OperatorId::new("op:rafael").unwrap()])
    }

    fn steps(len: usize) -> Vec<Vec<TranscriptStep>> {
        if len == 0 {
            return vec![Vec::new()];
        }
        let options = [
            TranscriptStep {
                verdict: GateVerdict::Verified,
                commit: false,
            },
            TranscriptStep {
                verdict: GateVerdict::Verified,
                commit: true,
            },
            TranscriptStep {
                verdict: GateVerdict::Rejected,
                commit: false,
            },
            TranscriptStep {
                verdict: GateVerdict::Rejected,
                commit: true,
            },
        ];
        let mut out = Vec::new();
        for p in steps(len - 1) {
            for s in options {
                let mut q = p.clone();
                q.push(s);
                out.push(q);
            }
        }
        out
    }

    #[test]
    fn i534a_rejected_never_allowed() {
        for phi in [0, 1, 5774, 5775, 8500, 9999, 10_000] {
            assert!(!allowed(GateVerdict::Rejected, phi), "I534-A: Φ={phi}");
            assert_eq!(
                evaluate(GateVerdict::Rejected, phi),
                GateDecision::Reject(RejectReason::NoVerifiedProof)
            );
        }
    }

    #[test]
    fn i534b_below_floor_blocked() {
        for phi in [0, 1, 5773, 5774] {
            assert!(!allowed(GateVerdict::Verified, phi), "I534-B: Φ={phi}");
            assert_eq!(
                evaluate(GateVerdict::Verified, phi),
                GateDecision::Reject(RejectReason::BelowFloor)
            );
        }
    }

    #[test]
    fn i534c_above_ceiling_blocked() {
        for phi in [10_000, 99_999] {
            assert!(!allowed(GateVerdict::Verified, phi), "I534-C: Φ={phi}");
            assert_eq!(
                evaluate(GateVerdict::Verified, phi),
                GateDecision::Reject(RejectReason::AboveCeiling)
            );
        }
    }

    #[test]
    fn i534d_authorized_implies_verified() {
        for phi in [5775, 8500, 9999] {
            assert!(allowed(GateVerdict::Verified, phi));
            assert_eq!(evaluate(GateVerdict::Verified, phi), GateDecision::Allow);
        }
        assert!(!allowed(GateVerdict::Verified, 5774), "piso é exclusivo");
        assert!(allowed(GateVerdict::Verified, 9999), "teto é inclusivo");
    }

    #[test]
    fn i534e_band_closed_under_retention() {
        // Grelha: permitidos (5774, 9999] × retenções k ≤ teto.
        let allowed_phis = [5775, 7000, 8500, 9800, 9999];
        let kk = [0, 1, 5000, 9000, 9999];
        for &phi in &allowed_phis {
            for &k in &kk {
                let retained = retained_after(phi, k);
                assert!(
                    retained <= CEILING_GAP1_X1E4,
                    "I534-E: Φ={phi}, k={k} → {retained} > teto"
                );
            }
        }
        // Pior caso estrito do modelo I530-G: 9998 < 9999.
        assert_eq!(retained_after(9999, 9999), 9998);
    }

    #[test]
    fn int_band_strictly_inside_f64_gap1() {
        // A banda inteira conservadora (5774, 9999] ×10⁻⁴ está estritamente
        // dentro da faixa f64 real `gap1_satisfied` (0.577350…, 0.9999].
        for phi_x1e4 in 5_775..=9_999 {
            assert!(
                gap1_satisfied(phi_x1e4 as f64 / SCALE_X1E4 as f64),
                "Φ={phi_x1e4}"
            );
        }
    }

    #[test]
    fn i535a_commits_never_exceed_proofs_when_wellformed() {
        // Enumeração exaustiva: todos os transcriptos de comprimento 0..=5
        // (4^0+…+4^5 = 1365). O predicado é a implicação material
        // `well_formed ⟹ commits ≤ provas` (bem-formados cumprem I535-A).
        for len in 0..=5 {
            for t in steps(len) {
                assert_eq!(
                    i535a_commits_le_proofs(&t),
                    !is_well_formed(&t) || commitments(&t) <= proofs(&t),
                    "predicado divergiu da implicação para {t:?}"
                );
                if is_well_formed(&t) {
                    assert!(
                        commitments(&t) <= proofs(&t),
                        "I535-A falhou para {t:?} (well-formed)"
                    );
                }
            }
        }
    }

    #[test]
    fn i535a_non_vacuity_rejected_commit_exposes_violation() {
        // Fora da restrição, a violação é alcançável (commit sem verified):
        // `well_formed` denuncia o passo — é a hipótese que faz o trabalho.
        // A implicação material `well_formed ⟹ commits ≤ provas` é vacuamente
        // verdade para mal-formados; a conta expõe a violação.
        let bad = [TranscriptStep {
            verdict: GateVerdict::Rejected,
            commit: true,
        }];
        assert!(
            !is_well_formed(&bad),
            "commit sem verified tem de ser mal-formado"
        );
        assert_eq!(commitments(&bad), 1);
        assert_eq!(proofs(&bad), 0);
        assert!(
            commitments(&bad) > proofs(&bad),
            "conta deve expor commits sem provas"
        );
        assert!(
            i535a_commits_le_proofs(&bad),
            "I535-A é a implicação: mal-formado ⟹ vacuamente satisfeita"
        );
    }

    #[test]
    fn verdict_from_kernel_sound_mapping() {
        assert_eq!(GateVerdict::from_kernel_sound(true), GateVerdict::Verified);
        assert_eq!(GateVerdict::from_kernel_sound(false), GateVerdict::Rejected);
    }

    #[test]
    fn phi_to_x1e4_rounding_and_rejects() {
        assert_eq!(phi_to_x1e4(0.9646), Some(9646));
        assert_eq!(phi_to_x1e4(0.9999), Some(9999));
        assert_eq!(phi_to_x1e4(1.0), Some(10_000));
        assert_eq!(phi_to_x1e4(0.5), Some(5000));
        assert_eq!(phi_to_x1e4(f64::NAN), None);
        assert_eq!(phi_to_x1e4(f64::INFINITY), None);
        assert_eq!(phi_to_x1e4(1.5), None);
        assert_eq!(phi_to_x1e4(-0.1), None);
    }

    #[test]
    fn reject_message_honest_and_typed() {
        assert!(reject_message(RejectReason::NoVerifiedProof, 8500).contains("I534-A"));
        assert!(reject_message(RejectReason::BelowFloor, 5774).contains("I534-B"));
        assert!(reject_message(RejectReason::AboveCeiling, 10_000).contains("I534-C"));
        assert!(
            reject_message(RejectReason::EpistemicTauInsufficient, 8500).contains("τ-fail-closed")
        );
        assert!(reject_message(RejectReason::HumanBoundaryDenied, 8500).contains("HumanBoundary"));
        assert!(
            reject_message(RejectReason::HumanBoundaryEscalated, 8500).contains("escalonamento")
        );
        assert!(reject_message(RejectReason::HumanBoundaryError, 8500).contains("fail-closed"));
    }

    #[test]
    fn audit_rejects_without_verified() {
        let mut audit = GateAudit::with_clock(FixedClock::new(10));
        let mut boundary = authorized_boundary();
        let err = audit.try_record(
            0,
            GateVerdict::Rejected,
            [0.9517, 1.0, 0.96],
            valid_epistemic_input(ImpactLevel::High, 100),
            &mut boundary,
        );
        assert!(matches!(
            err,
            Err(RecordError::Gate(RejectReason::NoVerifiedProof))
        ));
        assert_eq!(audit.ledger().entries().len(), 0);
        assert!(audit.epistemic_log().is_empty());
        assert!(boundary.imputations().is_empty());
    }

    #[test]
    fn audit_rejects_outside_band() {
        let mut audit = GateAudit::with_clock(FixedClock::new(10));
        let mut boundary = authorized_boundary();
        let low = audit.try_record(
            0,
            GateVerdict::Verified,
            [0.5, 0.5, 0.5],
            valid_epistemic_input(ImpactLevel::High, 100),
            &mut boundary,
        );
        assert!(matches!(
            low,
            Err(RecordError::Gate(RejectReason::BelowFloor))
        ));
        let high = audit.try_record(
            1,
            GateVerdict::Verified,
            [1.0, 1.0, 1.0],
            valid_epistemic_input(ImpactLevel::High, 100),
            &mut boundary,
        );
        assert!(matches!(
            high,
            Err(RecordError::Gate(RejectReason::AboveCeiling))
        ));
        assert_eq!(audit.ledger().entries().len(), 0);
        assert!(audit.epistemic_log().is_empty());
    }

    #[test]
    fn audit_records_allowed_with_clock_and_integrity_ok() {
        let mut audit = GateAudit::with_clock(FixedClock::new(100));
        let mut boundary = authorized_boundary();
        let eval_0 = audit
            .try_record(
                0,
                GateVerdict::Verified,
                [0.9517, 1.0, 0.96],
                valid_epistemic_input(ImpactLevel::High, 500),
                &mut boundary,
            )
            .unwrap();
        assert_eq!(eval_0.audit_seq, Some(0));
        assert_eq!(eval_0.evaluated_at, 100);
        assert_eq!(eval_0.boundary_outcome, BoundaryOutcome::Approved);

        audit.clock_mut().advance(50);
        let eval_1 = audit
            .try_record(
                1,
                GateVerdict::Verified,
                [0.9517, 1.0, 0.96],
                valid_epistemic_input(ImpactLevel::Critical, 500),
                &mut boundary,
            )
            .unwrap();
        assert_eq!(eval_1.audit_seq, Some(1));
        assert_eq!(eval_1.evaluated_at, 150);

        let ledger = audit.ledger();
        assert_eq!(ledger.entries().len(), 2);
        assert_eq!(
            ledger.verify_integrity(),
            arkhe_field_stability::IntegrityStatus::Ok
        );
        assert!((ledger.mean_phi() - 0.9646).abs() < 1e-4);
        assert_eq!(audit.epistemic_log().len(), 2);
        assert_eq!(audit.epistemic_log().entries()[0].recorded_at, 100);
        assert_eq!(audit.epistemic_log().entries()[1].recorded_at, 150);
        assert_eq!(boundary.imputations().len(), 2);
    }

    #[test]
    fn audit_gravity1_still_applies_without_mutating_epistemic_log() {
        let mut audit = GateAudit::with_clock(FixedClock::new(5));
        let mut boundary = authorized_boundary();
        audit
            .try_record(
                0,
                GateVerdict::Verified,
                [0.9517, 1.0, 0.96],
                valid_epistemic_input(ImpactLevel::High, 100),
                &mut boundary,
            )
            .unwrap();
        // Mesmo timestamp (5) viola Gravity-1 no CoherenceLedger.
        let err = audit.try_record(
            1,
            GateVerdict::Verified,
            [0.9517, 1.0, 0.96],
            valid_epistemic_input(ImpactLevel::High, 100),
            &mut boundary,
        );
        assert!(matches!(err, Err(RecordError::Ledger(msg)) if msg.contains(GRAVITY_1)));
        assert_eq!(audit.ledger().entries().len(), 1);
        assert_eq!(audit.epistemic_log().len(), 1);
    }

    #[test]
    fn audit_rejects_invalid_coherence_inputs_without_writing_ledger() {
        let mut audit = GateAudit::with_clock(FixedClock::new(10));
        let mut boundary = authorized_boundary();
        let invalid_cases = [
            [f64::NAN, 0.95, 0.96],
            [0.95, f64::INFINITY, 0.96],
            [0.95, 0.96, f64::NEG_INFINITY],
            [-0.1, 0.95, 0.96],
            [1.5, 0.95, 0.96],
            [1.5, 1.5, 1.5],
        ];
        for (idx, metrics) in invalid_cases.into_iter().enumerate() {
            let err = audit.try_record(
                idx as u64,
                GateVerdict::Verified,
                metrics,
                valid_epistemic_input(ImpactLevel::Medium, 100),
                &mut boundary,
            );
            assert_eq!(err, Err(RecordError::InvalidCoherence));
        }
        assert_eq!(audit.ledger().entries().len(), 0);
        assert!(audit.epistemic_log().is_empty());
    }

    #[test]
    fn audit_rejected_verdict_precedes_invalid_coherence() {
        let mut audit = GateAudit::with_clock(FixedClock::new(10));
        let mut boundary = authorized_boundary();
        for metrics in [
            [f64::NAN, 0.95, 0.96],
            [0.95, f64::INFINITY, 0.96],
            [-0.5, 0.95, 0.96],
            [1.5, 1.5, 1.5],
        ] {
            let err = audit.try_record(
                0,
                GateVerdict::Rejected,
                metrics,
                valid_epistemic_input(ImpactLevel::High, 100),
                &mut boundary,
            );
            assert_eq!(err, Err(RecordError::Gate(RejectReason::NoVerifiedProof)));
        }
        assert_eq!(audit.ledger().entries().len(), 0);
        assert!(audit.epistemic_log().is_empty());
    }

    #[test]
    fn canonical_gate_receipt_v2_jcs_determinism_and_mldsa65_tamper_rejection() {
        use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, PqcError};

        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x55u8; 32]);
        let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_000));
        let mut boundary = authorized_boundary();
        let eval = audit
            .try_record(
                42,
                GateVerdict::Verified,
                [0.9517, 1.0, 0.96],
                valid_epistemic_input(ImpactLevel::High, 1_700_001_000),
                &mut boundary,
            )
            .expect("avaliação válida");

        let receipt_a = sign_decision_receipt(&eval, &sk).expect("recibo canônico válido");
        let receipt_b = sign_decision_receipt(&eval, &sk).expect("recibo canônico determinístico");
        assert_eq!(receipt_a, receipt_b);
        assert_eq!(receipt_a.payload.schema_version, 2);
        assert_eq!(receipt_a.payload.tau, Tau::Confirmado);
        assert_eq!(receipt_a.payload.evidence_count, 1);
        assert_eq!(receipt_a.payload.impact_level, ImpactLevel::High);
        assert_eq!(receipt_a.payload.operator_id, "op:rafael");
        assert_eq!(receipt_a.payload.imputation_point_id, "ip-gate-01");
        assert_eq!(
            receipt_a.payload.boundary_outcome,
            BoundaryOutcome::Approved
        );
        assert_eq!(receipt_a.payload.audit_seq, Some(0));

        let jcs = String::from_utf8(receipt_a.payload.canonical_jcs_bytes().unwrap()).unwrap();
        assert!(jcs.contains(r#""boundary_outcome":"Approved""#));
        assert!(jcs.contains(r#""operator_id":"op:rafael""#));
        assert!(jcs.contains(r#""schema_version":2"#));
        assert!(jcs.contains(r#""tau":"Confirmado""#));

        let digest = verify_decision_receipt(&receipt_a, &pk.to_bytes()).unwrap();
        assert_eq!(hex::encode(digest), receipt_a.payload_digest_hex);

        // Controle negativo 1: adulterar tau no payload falha no digest canônico.
        let mut tampered_tau = receipt_a.clone();
        tampered_tau.payload.tau = Tau::Hipotese;
        assert_eq!(
            verify_decision_receipt(&tampered_tau, &pk.to_bytes()),
            Err(CanonicalReceiptError::DigestMismatch)
        );

        // Controle negativo 2: adulterar assinatura ML-DSA-65 (fips204) falha fechado.
        let mut tampered_sig = receipt_a.clone();
        let mut raw_sig = hex::decode(&tampered_sig.signature_hex).unwrap();
        raw_sig[0] ^= 0x80;
        tampered_sig.signature_hex = hex::encode(raw_sig);
        assert!(matches!(
            verify_decision_receipt(&tampered_sig, &pk.to_bytes()),
            Err(CanonicalReceiptError::Pqc(PqcError::InvalidSignature))
        ));

        // Controle negativo 3: phi_x1e4 fora da escala [0, 10_000] falha fechado.
        let mut out_of_range = eval.clone();
        out_of_range.phi_x1e4 = 10_001;
        assert_eq!(
            sign_decision_receipt(&out_of_range, &sk),
            Err(CanonicalReceiptError::OutOfRange { field: "phi_bps" })
        );
    }
}
