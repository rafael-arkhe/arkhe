//! Interface `HumanBoundary` (`no_std` + `alloc`, sem método `verify()`).
//!
//! Define o contrato de imputação e consentimento humano explícito com
//! [`OperatorId`], [`ImputationPoint`] e [`ConsentScope`]. O acoplamento
//! completo ao gate (`arkhe-gate` / `ActionGate`) será entregue no PR 2.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::status::{EpistemicError, LabeledClaim, Tau};

/// Erros fail-closed emitidos por implementações de [`HumanBoundary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundaryError {
    /// Operador não consta na lista de operadores autorizados pela fronteira.
    UnauthorizedOperator,
}

impl fmt::Display for BoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnauthorizedOperator => {
                f.write_str("operador não autorizado na fronteira humana")
            }
        }
    }
}

impl core::error::Error for BoundaryError {}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct OperatorIdWire(String);

/// Identificador canônico de um operador humano responsável por imputação/consentimento.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "OperatorIdWire")]
pub struct OperatorId(String);

impl TryFrom<OperatorIdWire> for OperatorId {
    type Error = EpistemicError;

    fn try_from(wire: OperatorIdWire) -> Result<Self, Self::Error> {
        Self::new(wire.0)
    }
}

impl OperatorId {
    /// Constrói um [`OperatorId`] rejeitando strings vazias ou só com espaços.
    pub fn new(id: impl Into<String>) -> Result<Self, EpistemicError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("operator_id"));
        }
        Ok(Self(id))
    }

    /// Retorna o identificador textual do operador.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ImputationPointWire {
    point_id: String,
    domain: String,
    rationale: String,
}

/// Ponto explícito de imputação de responsabilidade humana.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "ImputationPointWire")]
pub struct ImputationPoint {
    /// Identificador estável do ponto de decisão/imputação.
    point_id: String,
    /// Domínio operacional ou constitucional afetado.
    domain: String,
    /// Justificativa ou contexto normativo da imputação.
    rationale: String,
}

impl TryFrom<ImputationPointWire> for ImputationPoint {
    type Error = EpistemicError;

    fn try_from(wire: ImputationPointWire) -> Result<Self, Self::Error> {
        Self::new(wire.point_id, wire.domain, wire.rationale)
    }
}

impl ImputationPoint {
    /// Constrói um [`ImputationPoint`] validando que todos os campos são não-vazios.
    pub fn new(
        point_id: impl Into<String>,
        domain: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Result<Self, EpistemicError> {
        let point_id = point_id.into();
        let domain = domain.into();
        let rationale = rationale.into();
        if point_id.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("point_id"));
        }
        if domain.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("domain"));
        }
        if rationale.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("rationale"));
        }
        Ok(Self {
            point_id,
            domain,
            rationale,
        })
    }

    /// Retorna o identificador estável do ponto de decisão/imputação.
    pub fn point_id(&self) -> &str {
        &self.point_id
    }

    /// Retorna o domínio operacional ou constitucional afetado.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Retorna a justificativa ou contexto normativo da imputação.
    pub fn rationale(&self) -> &str {
        &self.rationale
    }
}

/// Nível de impacto operacional associado a um [`ConsentScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ImpactLevel {
    /// Impacto baixo (reversível, sem mutação crítica).
    Low,
    /// Impacto moderado (mutação local controlada).
    Medium,
    /// Impacto alto (exige alegação `Tau::Confirmado` para aprovação direta).
    High,
    /// Impacto crítico (exige alegação `Tau::Confirmado` e imputação explícita).
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ConsentScopeWire {
    action: String,
    resource: String,
    expires_at: u64,
    max_impact: ImpactLevel,
}

/// Escopo delimitado de consentimento humano com expiração determinística.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConsentScopeWire")]
pub struct ConsentScope {
    /// Ação autorizada no escopo.
    action: String,
    /// Recurso ou alvo delimitado pelo consentimento.
    resource: String,
    /// Instante determinístico de expiração (mesma unidade do `Clock`).
    expires_at: u64,
    /// Nível máximo de impacto coberto por este consentimento.
    max_impact: ImpactLevel,
}

impl TryFrom<ConsentScopeWire> for ConsentScope {
    type Error = EpistemicError;

    fn try_from(wire: ConsentScopeWire) -> Result<Self, Self::Error> {
        Self::new(wire.action, wire.resource, wire.expires_at, wire.max_impact)
    }
}

impl ConsentScope {
    /// Constrói um [`ConsentScope`] rejeitando `action` ou `resource` vazios.
    pub fn new(
        action: impl Into<String>,
        resource: impl Into<String>,
        expires_at: u64,
        max_impact: ImpactLevel,
    ) -> Result<Self, EpistemicError> {
        let action = action.into();
        let resource = resource.into();
        if action.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("action"));
        }
        if resource.trim().is_empty() {
            return Err(EpistemicError::EmptyBoundaryField("resource"));
        }
        Ok(Self {
            action,
            resource,
            expires_at,
            max_impact,
        })
    }

    /// Retorna a ação autorizada no escopo.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Retorna o recurso ou alvo delimitado pelo consentimento.
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// Retorna o instante determinístico de expiração.
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Retorna o nível máximo de impacto coberto por este consentimento.
    pub const fn max_impact(&self) -> ImpactLevel {
        self.max_impact
    }

    /// Retorna `true` se o escopo ainda estiver vigente no instante determinístico `now`.
    pub const fn is_active_at(&self, now: u64) -> bool {
        now <= self.expires_at
    }
}

/// Decisão emitida pela fronteira humana ([`HumanBoundary`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundaryDecision {
    /// Operador humano autorizou dentro do escopo e assumiu imputação.
    Approved {
        operator: OperatorId,
        imputation: ImputationPoint,
        decided_at: u64,
    },
    /// Passagem negada explicitamente (fail-closed).
    Denied {
        operator: Option<OperatorId>,
        reason: String,
        decided_at: u64,
    },
    /// Passagem bloqueada aguardando escalonamento humano adicional (fail-closed).
    Escalated {
        imputation: ImputationPoint,
        reason: String,
        decided_at: u64,
    },
}

impl BoundaryDecision {
    /// Retorna `true` somente quando a decisão for [`BoundaryDecision::Approved`].
    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }
}

/// Interface de fronteira humana (`no_std`-friendly, explicitamente sem método `verify()`).
///
/// Separa deliberação, consentimento e imputação humana de verificação criptográfica.
pub trait HumanBoundary {
    /// Erro específico da implementação da fronteira.
    type Error;

    /// Solicita decisão de consentimento humano para uma [`LabeledClaim`] em um
    /// [`ImputationPoint`] e [`ConsentScope`] no instante determinístico `now`.
    fn request_consent(
        &mut self,
        operator: &OperatorId,
        claim: &LabeledClaim,
        point: &ImputationPoint,
        scope: &ConsentScope,
        now: u64,
    ) -> Result<BoundaryDecision, Self::Error>;

    /// Registra explicitamente a imputação de um [`OperatorId`] em um [`ImputationPoint`].
    fn impute(
        &mut self,
        operator: &OperatorId,
        point: &ImputationPoint,
        now: u64,
    ) -> Result<(), Self::Error>;
}

/// Registro determinístico de imputação armazenado em memória (`no_std` + `alloc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImputationRecord {
    pub operator: OperatorId,
    pub point: ImputationPoint,
    pub recorded_at: u64,
}

/// Implementação fail-closed de referência de [`HumanBoundary`] (`no_std` + `alloc`).
#[derive(Debug, Clone, Default)]
pub struct StrictConsentBoundary {
    authorized_operators: Vec<OperatorId>,
    imputations: Vec<ImputationRecord>,
}

impl StrictConsentBoundary {
    /// Cria uma fronteira fail-closed com a lista de operadores autorizados.
    pub fn new(authorized_operators: Vec<OperatorId>) -> Self {
        Self {
            authorized_operators,
            imputations: Vec::new(),
        }
    }

    /// Retorna os registros de imputação acumulados (somente leitura).
    pub fn imputations(&self) -> &[ImputationRecord] {
        &self.imputations
    }
}

impl HumanBoundary for StrictConsentBoundary {
    type Error = BoundaryError;

    fn request_consent(
        &mut self,
        operator: &OperatorId,
        claim: &LabeledClaim,
        point: &ImputationPoint,
        scope: &ConsentScope,
        now: u64,
    ) -> Result<BoundaryDecision, Self::Error> {
        if !self.authorized_operators.iter().any(|op| op == operator) {
            return Ok(BoundaryDecision::Denied {
                operator: Some(operator.clone()),
                reason: String::from("operador não autorizado na fronteira humana"),
                decided_at: now,
            });
        }

        if !scope.is_active_at(now) {
            return Ok(BoundaryDecision::Denied {
                operator: Some(operator.clone()),
                reason: String::from("escopo de consentimento expirado"),
                decided_at: now,
            });
        }

        if matches!(claim.tau(), Tau::Hipotese | Tau::NaoEncontrado) || claim.evidence().is_empty()
        {
            return Ok(BoundaryDecision::Escalated {
                imputation: point.clone(),
                reason: String::from(
                    "alegação sem evidência ou em Tau::Hipotese/NaoEncontrado não pode ser aprovada diretamente",
                ),
                decided_at: now,
            });
        }

        if scope.max_impact >= ImpactLevel::High && !claim.tau().is_confirmed() {
            return Ok(BoundaryDecision::Escalated {
                imputation: point.clone(),
                reason: String::from(
                    "impacto alto/crítico exige Tau::Confirmado para aprovação direta",
                ),
                decided_at: now,
            });
        }

        self.impute(operator, point, now)?;
        Ok(BoundaryDecision::Approved {
            operator: operator.clone(),
            imputation: point.clone(),
            decided_at: now,
        })
    }

    fn impute(
        &mut self,
        operator: &OperatorId,
        point: &ImputationPoint,
        now: u64,
    ) -> Result<(), Self::Error> {
        if !self.authorized_operators.contains(operator) {
            return Err(BoundaryError::UnauthorizedOperator);
        }
        self.imputations.push(ImputationRecord {
            operator: operator.clone(),
            point: point.clone(),
            recorded_at: now,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{EvidenceKind, EvidenceRef, RawClaim};
    use alloc::vec;

    const VALID_SHA: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn rejeita_campos_vazios_em_tipos_da_fronteira() {
        assert_eq!(
            OperatorId::new("  ").unwrap_err(),
            EpistemicError::EmptyBoundaryField("operator_id")
        );
        assert_eq!(
            ImputationPoint::new("", "gov", "motivo").unwrap_err(),
            EpistemicError::EmptyBoundaryField("point_id")
        );
        assert_eq!(
            ConsentScope::new("", "res", 100, ImpactLevel::Low).unwrap_err(),
            EpistemicError::EmptyBoundaryField("action")
        );
    }

    #[test]
    fn strict_boundary_nega_operador_nao_autorizado_e_escopo_expirado() {
        let op_ok = OperatorId::new("op:rafael").unwrap();
        let op_bad = OperatorId::new("op:desconhecido").unwrap();
        let point = ImputationPoint::new("pt-1", "epistemic", "ratificacao").unwrap();
        let scope = ConsentScope::new("ratificar", "I645", 500, ImpactLevel::High).unwrap();
        let ev = EvidenceRef::new("artifact://log", VALID_SHA, 100, EvidenceKind::TestLog).unwrap();
        let claim = RawClaim::new("invariante testado")
            .unwrap()
            .confirm(vec![ev])
            .unwrap();

        let mut boundary = StrictConsentBoundary::new(vec![op_ok.clone()]);

        let denied_op = boundary
            .request_consent(&op_bad, &claim, &point, &scope, 200)
            .unwrap();
        assert!(!denied_op.is_approved());
        assert!(matches!(denied_op, BoundaryDecision::Denied { .. }));

        let denied_expired = boundary
            .request_consent(&op_ok, &claim, &point, &scope, 501)
            .unwrap();
        assert!(!denied_expired.is_approved());
        assert!(matches!(denied_expired, BoundaryDecision::Denied { .. }));
        assert!(boundary.imputations().is_empty());
    }

    #[test]
    fn strict_boundary_escalona_hipotese_em_alto_impacto_e_aprova_confirmado() {
        let op = OperatorId::new("op:rafael").unwrap();
        let point = ImputationPoint::new("pt-2", "epistemic", "promocao").unwrap();
        let scope = ConsentScope::new("promover", "I645", 500, ImpactLevel::Critical).unwrap();
        let mut boundary = StrictConsentBoundary::new(vec![op.clone()]);

        let hyp = RawClaim::new("hipotese sem prova").unwrap().hypothesize();
        let escalated = boundary
            .request_consent(&op, &hyp, &point, &scope, 300)
            .unwrap();
        assert!(!escalated.is_approved());
        assert!(matches!(escalated, BoundaryDecision::Escalated { .. }));
        assert!(boundary.imputations().is_empty());

        let ev = EvidenceRef::new(
            "artifact://proof",
            VALID_SHA,
            290,
            EvidenceKind::FormalProof,
        )
        .unwrap();
        let confirmed = hyp.promote_to_confirmed(vec![ev]).unwrap();
        let approved = boundary
            .request_consent(&op, &confirmed, &point, &scope, 300)
            .unwrap();
        assert!(approved.is_approved());
        assert_eq!(boundary.imputations().len(), 1);
        assert_eq!(boundary.imputations()[0].recorded_at, 300);
    }

    #[test]
    fn strict_boundary_impute_rejects_unauthorized_operator() {
        let op_ok = OperatorId::new("op:rafael").unwrap();
        let op_bad = OperatorId::new("op:intruso").unwrap();
        let point = ImputationPoint::new("pt-3", "epistemic", "imputacao direta").unwrap();
        let mut boundary = StrictConsentBoundary::new(vec![op_ok]);

        assert_eq!(
            boundary.impute(&op_bad, &point, 400).unwrap_err(),
            BoundaryError::UnauthorizedOperator
        );
        assert!(boundary.imputations().is_empty());
    }

    #[test]
    fn serde_rejects_blank_operator_id_and_consent_scope() {
        assert!(serde_json::from_str::<OperatorId>(r#""""#).is_err());
        assert!(serde_json::from_str::<OperatorId>(r#""   ""#).is_err());

        let blank_point = r#"{"point_id":"  ","domain":"epistemic","rationale":"motivo"}"#;
        assert!(serde_json::from_str::<ImputationPoint>(blank_point).is_err());

        let blank_domain = r#"{"point_id":"pt-1","domain":"","rationale":"motivo"}"#;
        assert!(serde_json::from_str::<ImputationPoint>(blank_domain).is_err());

        let blank_rationale = r#"{"point_id":"pt-1","domain":"epistemic","rationale":" \t "}"#;
        assert!(serde_json::from_str::<ImputationPoint>(blank_rationale).is_err());

        let blank_action = r#"{"action":"","resource":"I645","expires_at":500,"max_impact":"Low"}"#;
        assert!(serde_json::from_str::<ConsentScope>(blank_action).is_err());

        let blank_resource =
            r#"{"action":"ratificar","resource":"   ","expires_at":500,"max_impact":"Medium"}"#;
        assert!(serde_json::from_str::<ConsentScope>(blank_resource).is_err());

        let valid_op = OperatorId::new("op:rafael").unwrap();
        let op_json = serde_json::to_string(&valid_op).unwrap();
        assert_eq!(
            serde_json::from_str::<OperatorId>(&op_json).unwrap(),
            valid_op
        );

        let valid_point = ImputationPoint::new("pt-ok", "epistemic", "motivo").unwrap();
        let point_json = serde_json::to_string(&valid_point).unwrap();
        assert_eq!(
            serde_json::from_str::<ImputationPoint>(&point_json).unwrap(),
            valid_point
        );

        let valid_scope = ConsentScope::new("ratificar", "I645", 500, ImpactLevel::High).unwrap();
        let scope_json = serde_json::to_string(&valid_scope).unwrap();
        assert_eq!(
            serde_json::from_str::<ConsentScope>(&scope_json).unwrap(),
            valid_scope
        );
    }

    #[test]
    fn strict_boundary_escalona_hipotese_e_nao_encontrado_em_baixo_e_medio_impacto() {
        let op = OperatorId::new("op:rafael").unwrap();
        let point = ImputationPoint::new("pt-4", "epistemic", "alinhamento estagio 2").unwrap();
        let mut boundary = StrictConsentBoundary::new(vec![op.clone()]);

        let hyp = RawClaim::new("hipotese sem prova").unwrap().hypothesize();
        let not_found = RawClaim::new("substrato ausente").unwrap().mark_not_found();

        for impact in [ImpactLevel::Low, ImpactLevel::Medium] {
            let scope = ConsentScope::new("executar", "recurso", 500, impact).unwrap();
            for claim in [&hyp, &not_found] {
                let decision = boundary
                    .request_consent(&op, claim, &point, &scope, 300)
                    .unwrap();
                assert!(!decision.is_approved());
                assert!(matches!(decision, BoundaryDecision::Escalated { .. }));
            }
        }
        assert!(boundary.imputations().is_empty());
    }
}
