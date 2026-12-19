//! Disciplina epistêmica `τ`, typestate `RawClaim -> LabeledClaim`,
//! `EvidenceRef` e `AuditLog` append-only determinístico (`no_std` + `alloc`).
//!
//! Substitui o modelo binário legado (`EpistemicStatus`, `VerifiedStatus`,
//! `UnverifiedStatus`), eliminando `Option<Tau>`, `UnlabeledClaim` e
//! `SystemTime::now()` por construção.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::human_boundary::{ImputationPoint, OperatorId};

/// Os 5 rótulos epistêmicos `τ` canônicos do ARKHE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tau {
    /// Verificado empiricamente ou formalmente com evidência reproduzível.
    #[serde(rename = "CONFIRMADO", alias = "Confirmado")]
    Confirmado,
    /// Relatado por fonte externa ou registro auditável, ainda sem confirmação direta.
    #[serde(rename = "REPORTADO", alias = "Reportado")]
    Reportado,
    /// Inferido deterministicamente a partir de premissas ou transições conhecidas.
    #[serde(rename = "DERIVADO", alias = "Derivado")]
    Derivado,
    /// Conjectura ou limiar ainda não falsificado nem confirmado.
    #[serde(rename = "HIPÓTESE", alias = "HIPOTESE", alias = "Hipotese")]
    Hipotese,
    /// Busca realizada sem substrato ou evidência localizada no escopo consultado.
    #[serde(
        rename = "NÃO ENCONTRADO",
        alias = "NAO_ENCONTRADO",
        alias = "NaoEncontrado"
    )]
    NaoEncontrado,
}

impl Tau {
    /// Retorna a representação textual canônica do rótulo `τ`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }

    /// Indica se este rótulo exige pelo menos uma [`EvidenceRef`] válida.
    pub const fn requires_evidence(&self) -> bool {
        matches!(self, Self::Confirmado | Self::Reportado)
    }

    /// Retorna `true` apenas para [`Tau::Confirmado`].
    pub const fn is_confirmed(&self) -> bool {
        matches!(self, Self::Confirmado)
    }
}

impl fmt::Display for Tau {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Categoria da evidência referenciada por [`EvidenceRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceKind {
    /// Log de execução de teste empírico.
    TestLog,
    /// Prova formal (ex.: Lean 4 / Kani).
    FormalProof,
    /// Documento, especificação, commit ou relato auditável.
    Document,
    /// Medição empírica, telemetria ou benchmark determinístico.
    Measurement,
    /// Registro de auditoria, ledger ou âncora criptográfica.
    AuditRecord,
}

/// Referência verificável a uma evidência epistêmica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// URI ou caminho canônico da evidência.
    pub uri: String,
    /// Digest SHA-256 em hexadecimal (64 caracteres ASCII hex).
    pub sha256: String,
    /// Instante determinístico de coleta (epoch em segundos/ticks, sem `SystemTime::now()`).
    pub retrieved_at: u64,
    /// Tipo da evidência.
    pub kind: EvidenceKind,
}

impl EvidenceRef {
    /// Constrói uma referência de evidência validando `uri` e `sha256`.
    pub fn new(
        uri: impl Into<String>,
        sha256: impl Into<String>,
        retrieved_at: u64,
        kind: EvidenceKind,
    ) -> Result<Self, EpistemicError> {
        let ev = Self {
            uri: uri.into(),
            sha256: sha256.into(),
            retrieved_at,
            kind,
        };
        ev.validate()?;
        Ok(ev)
    }

    /// Valida integridade estrutural de `uri` e `sha256`.
    pub fn validate(&self) -> Result<(), EpistemicError> {
        if self.uri.trim().is_empty() {
            return Err(EpistemicError::EmptyEvidenceUri);
        }
        let valid_sha =
            self.sha256.len() == 64 && self.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid_sha {
            return Err(EpistemicError::InvalidSha256(self.sha256.clone()));
        }
        Ok(())
    }
}

/// Erros fail-closed do núcleo epistêmico.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpistemicError {
    /// Proposição vazia ou contendo apenas espaços.
    EmptyProposition,
    /// URI de evidência vazia ou inválida.
    EmptyEvidenceUri,
    /// Hash SHA-256 inválido (esperados 64 dígitos hexadecimais ASCII).
    InvalidSha256(String),
    /// Rótulo `τ` exige ao menos uma referência de evidência válida.
    MissingEvidenceForTau(Tau),
    /// Alegação já está no estado `Tau::Confirmado` (promoção redundante).
    AlreadyConfirmed,
    /// Relógio determinístico retrocedeu em relação à última entrada do `AuditLog`.
    NonMonotonicClock { previous: u64, observed: u64 },
    /// Identificador ou campo obrigatório vazio em tipos de fronteira humana.
    EmptyBoundaryField(&'static str),
}

impl fmt::Display for EpistemicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProposition => f.write_str("proposição epistêmica vazia"),
            Self::EmptyEvidenceUri => f.write_str("URI de evidência vazia"),
            Self::InvalidSha256(s) => {
                write!(f, "digest SHA-256 inválido (esperados 64 hex): '{s}'")
            }
            Self::MissingEvidenceForTau(tau) => {
                write!(f, "rótulo τ={tau} exige ao menos uma EvidenceRef válida")
            }
            Self::AlreadyConfirmed => f.write_str("alegação já está em Tau::Confirmado"),
            Self::NonMonotonicClock { previous, observed } => write!(
                f,
                "relógio não-monotônico no AuditLog: anterior={previous}, observado={observed}"
            ),
            Self::EmptyBoundaryField(field) => {
                write!(f, "campo obrigatório vazio na fronteira humana: {field}")
            }
        }
    }
}

impl core::error::Error for EpistemicError {}

/// Alegação bruta ainda não rotulada (estado inicial do typestate).
///
/// Não pode ser persistida no [`AuditLog`] nem submetida a [`crate::HumanBoundary`]
/// antes de transitar explicitamente para [`LabeledClaim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawClaim {
    proposition: String,
}

impl RawClaim {
    /// Cria uma alegação bruta rejeitando proposições vazias.
    pub fn new(proposition: impl Into<String>) -> Result<Self, EpistemicError> {
        let proposition = proposition.into();
        if proposition.trim().is_empty() {
            return Err(EpistemicError::EmptyProposition);
        }
        Ok(Self { proposition })
    }

    /// Retorna o texto da proposição bruta.
    pub fn proposition(&self) -> &str {
        &self.proposition
    }

    /// Transição canônica `RawClaim -> LabeledClaim` com validação fail-closed.
    pub fn label(
        self,
        tau: Tau,
        evidence: Vec<EvidenceRef>,
    ) -> Result<LabeledClaim, EpistemicError> {
        if tau.requires_evidence() && evidence.is_empty() {
            return Err(EpistemicError::MissingEvidenceForTau(tau));
        }
        for ev in &evidence {
            ev.validate()?;
        }
        Ok(LabeledClaim {
            proposition: self.proposition,
            tau,
            evidence,
        })
    }

    /// Atalho de transição para [`Tau::Confirmado`].
    pub fn confirm(self, evidence: Vec<EvidenceRef>) -> Result<LabeledClaim, EpistemicError> {
        self.label(Tau::Confirmado, evidence)
    }

    /// Atalho de transição para [`Tau::Reportado`].
    pub fn report(self, evidence: Vec<EvidenceRef>) -> Result<LabeledClaim, EpistemicError> {
        self.label(Tau::Reportado, evidence)
    }

    /// Atalho de transição para [`Tau::Derivado`].
    pub fn derive(self, evidence: Vec<EvidenceRef>) -> Result<LabeledClaim, EpistemicError> {
        self.label(Tau::Derivado, evidence)
    }

    /// Atalho de transição para [`Tau::Hipotese`].
    pub fn hypothesize(self) -> LabeledClaim {
        LabeledClaim {
            proposition: self.proposition,
            tau: Tau::Hipotese,
            evidence: Vec::new(),
        }
    }

    /// Atalho de transição para [`Tau::NaoEncontrado`].
    pub fn mark_not_found(self) -> LabeledClaim {
        LabeledClaim {
            proposition: self.proposition,
            tau: Tau::NaoEncontrado,
            evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct LabeledClaimWire {
    proposition: String,
    tau: Tau,
    evidence: Vec<EvidenceRef>,
}

/// Alegação obrigatoriamente rotulada com `τ` (estado final do typestate).
///
/// Elimina `Option<Tau>` e `UnlabeledClaim` por construção: toda instância
/// válida carrega um [`Tau`] explícito e satisfaz as regras de evidência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LabeledClaimWire")]
pub struct LabeledClaim {
    proposition: String,
    tau: Tau,
    evidence: Vec<EvidenceRef>,
}

impl TryFrom<LabeledClaimWire> for LabeledClaim {
    type Error = EpistemicError;

    fn try_from(wire: LabeledClaimWire) -> Result<Self, Self::Error> {
        RawClaim::new(wire.proposition)?.label(wire.tau, wire.evidence)
    }
}

impl LabeledClaim {
    /// Proposição rotulada.
    pub fn proposition(&self) -> &str {
        &self.proposition
    }

    /// Rótulo epistêmico `τ` garantido por construção (nunca `Option<Tau>`).
    pub const fn tau(&self) -> Tau {
        self.tau
    }

    /// Evidências associadas à alegação.
    pub fn evidence(&self) -> &[EvidenceRef] {
        &self.evidence
    }

    /// Promove uma alegação não confirmada para [`Tau::Confirmado`] com evidência válida.
    pub fn promote_to_confirmed(
        self,
        evidence: Vec<EvidenceRef>,
    ) -> Result<LabeledClaim, EpistemicError> {
        if self.tau.is_confirmed() {
            return Err(EpistemicError::AlreadyConfirmed);
        }
        RawClaim::new(self.proposition)?.confirm(evidence)
    }
}

/// Fonte de tempo determinística injetada explicitamente (compatível com `no_std`).
///
/// Proibido usar `SystemTime::now()` no núcleo epistêmico.
pub trait Clock {
    /// Retorna o instante atual em unidade monotônica determinística.
    fn now(&self) -> u64;
}

/// Relógio determinístico fixo/avançável manualmente para `no_std` e testes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedClock {
    current: u64,
}

impl FixedClock {
    /// Cria um relógio determinístico no instante `initial`.
    pub const fn new(initial: u64) -> Self {
        Self { current: initial }
    }

    /// Avança o relógio por `delta` unidades (saturação em overflow).
    pub fn advance(&mut self, delta: u64) {
        self.current = self.current.saturating_add(delta);
    }

    /// Define explicitamente um novo instante (útil para testar detecção de regressão).
    pub fn set(&mut self, timestamp: u64) {
        self.current = timestamp;
    }
}

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.current
    }
}

/// Entrada imutável registrada no [`AuditLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Número sequencial monotônico (base 0).
    pub seq: u64,
    /// Instante determinístico fornecido pelo [`Clock`] injetado.
    pub recorded_at: u64,
    /// Alegação já rotulada (`LabeledClaim`).
    pub claim: LabeledClaim,
    /// Operador humano associado, quando houver imputação explícita.
    pub operator: Option<OperatorId>,
    /// Ponto de imputação associado, quando houver imputação explícita.
    pub imputation: Option<ImputationPoint>,
}

/// Log de auditoria append-only determinístico com relógio injetado.
///
/// Não expõe operações de remoção, truncamento ou mutação retroativa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLog<C: Clock> {
    clock: C,
    entries: Vec<AuditEntry>,
    last_recorded_at: Option<u64>,
}

impl<C: Clock> AuditLog<C> {
    /// Cria um log de auditoria vazio utilizando o relógio determinístico `clock`.
    pub const fn new(clock: C) -> Self {
        Self {
            clock,
            entries: Vec::new(),
            last_recorded_at: None,
        }
    }

    /// Retorna referência ao relógio injetado.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Retorna referência mutável ao relógio injetado (ex.: para avançar `FixedClock`).
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Anexa uma [`LabeledClaim`] ao log usando o timestamp do [`Clock`] injetado.
    pub fn append(&mut self, claim: LabeledClaim) -> Result<&AuditEntry, EpistemicError> {
        self.append_internal(claim, None, None)
    }

    /// Anexa uma [`LabeledClaim`] vinculada a um [`OperatorId`] e [`ImputationPoint`].
    pub fn append_with_imputation(
        &mut self,
        claim: LabeledClaim,
        operator: OperatorId,
        imputation: ImputationPoint,
    ) -> Result<&AuditEntry, EpistemicError> {
        self.append_internal(claim, Some(operator), Some(imputation))
    }

    fn append_internal(
        &mut self,
        claim: LabeledClaim,
        operator: Option<OperatorId>,
        imputation: Option<ImputationPoint>,
    ) -> Result<&AuditEntry, EpistemicError> {
        let now = self.clock.now();
        if let Some(prev) = self.last_recorded_at {
            if now < prev {
                return Err(EpistemicError::NonMonotonicClock {
                    previous: prev,
                    observed: now,
                });
            }
        }
        let seq = self.entries.len() as u64;
        self.entries.push(AuditEntry {
            seq,
            recorded_at: now,
            claim,
            operator,
            imputation,
        });
        self.last_recorded_at = Some(now);
        Ok(self
            .entries
            .last()
            .expect("AuditLog acabou de inserir uma entrada"))
    }

    /// Visualização imutável de todas as entradas registradas.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Busca entrada pelo número sequencial `seq`.
    pub fn get(&self, seq: u64) -> Option<&AuditEntry> {
        usize::try_from(seq)
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }

    /// Quantidade de entradas no log.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Indica se o log está vazio.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_evidence() -> EvidenceRef {
        EvidenceRef::new(
            "artifact://arkhe/test.log",
            VALID_SHA,
            1_700_000_000,
            EvidenceKind::TestLog,
        )
        .expect("evidência de exemplo deve ser válida")
    }

    #[test]
    fn cinco_rotulos_tau_distintos_e_exibiveis() {
        let all = [
            Tau::Confirmado,
            Tau::Reportado,
            Tau::Derivado,
            Tau::Hipotese,
            Tau::NaoEncontrado,
        ];
        assert_eq!(all.len(), 5);
        assert_eq!(Tau::Confirmado.to_string(), "CONFIRMADO");
        assert_eq!(Tau::Reportado.to_string(), "REPORTADO");
        assert_eq!(Tau::Derivado.to_string(), "DERIVADO");
        assert_eq!(Tau::Hipotese.to_string(), "HIPÓTESE");
        assert_eq!(Tau::NaoEncontrado.to_string(), "NÃO ENCONTRADO");
        assert_eq!(
            serde_json::to_string(&Tau::Confirmado).unwrap(),
            "\"CONFIRMADO\""
        );
        assert_eq!(
            serde_json::to_string(&Tau::Reportado).unwrap(),
            "\"REPORTADO\""
        );
        assert_eq!(
            serde_json::to_string(&Tau::Derivado).unwrap(),
            "\"DERIVADO\""
        );
        assert_eq!(
            serde_json::to_string(&Tau::Hipotese).unwrap(),
            "\"HIPÓTESE\""
        );
        assert_eq!(
            serde_json::to_string(&Tau::NaoEncontrado).unwrap(),
            "\"NÃO ENCONTRADO\""
        );
        assert!(Tau::Confirmado.requires_evidence());
        assert!(Tau::Reportado.requires_evidence());
        assert!(!Tau::Derivado.requires_evidence());
        assert!(!Tau::Hipotese.requires_evidence());
        assert!(!Tau::NaoEncontrado.requires_evidence());
    }

    #[test]
    fn typestate_rejeita_proposicao_vazia_e_confirmado_sem_evidencia() {
        assert_eq!(
            RawClaim::new("   ").unwrap_err(),
            EpistemicError::EmptyProposition
        );
        let raw = RawClaim::new("a(p) ≠ p³ − p²").unwrap();
        assert_eq!(
            raw.confirm(vec![]).unwrap_err(),
            EpistemicError::MissingEvidenceForTau(Tau::Confirmado)
        );
    }

    #[test]
    fn evidence_ref_rejeita_uri_vazia_e_sha256_invalido() {
        assert_eq!(
            EvidenceRef::new("", VALID_SHA, 10, EvidenceKind::Document).unwrap_err(),
            EpistemicError::EmptyEvidenceUri
        );
        assert!(matches!(
            EvidenceRef::new("file://a", "curto", 10, EvidenceKind::Document).unwrap_err(),
            EpistemicError::InvalidSha256(_)
        ));
    }

    #[test]
    fn promote_to_confirmed_impede_dupla_promocao() {
        let hyp = RawClaim::new("limiar inicial").unwrap().hypothesize();
        assert_eq!(hyp.tau(), Tau::Hipotese);
        let confirmed = hyp.promote_to_confirmed(vec![sample_evidence()]).unwrap();
        assert_eq!(confirmed.tau(), Tau::Confirmado);
        assert_eq!(
            confirmed
                .promote_to_confirmed(vec![sample_evidence()])
                .unwrap_err(),
            EpistemicError::AlreadyConfirmed
        );
    }

    #[test]
    fn audit_log_deterministico_e_monotonico() {
        let mut log = AuditLog::new(FixedClock::new(100));
        let c1 = RawClaim::new("p1").unwrap().hypothesize();
        let e1 = log.append(c1).unwrap();
        assert_eq!(e1.seq, 0);
        assert_eq!(e1.recorded_at, 100);

        log.clock_mut().advance(25);
        let c2 = RawClaim::new("p2")
            .unwrap()
            .confirm(vec![sample_evidence()])
            .unwrap();
        let e2 = log.append(c2).unwrap();
        assert_eq!(e2.seq, 1);
        assert_eq!(e2.recorded_at, 125);

        // Retrocesso de relógio falha fechado sem mutar o log.
        log.clock_mut().set(120);
        let c3 = RawClaim::new("p3").unwrap().mark_not_found();
        assert_eq!(
            log.append(c3).unwrap_err(),
            EpistemicError::NonMonotonicClock {
                previous: 125,
                observed: 120
            }
        );
        assert_eq!(log.len(), 2);
        assert_eq!(log.get(1).unwrap().recorded_at, 125);
    }

    #[test]
    fn serializacao_roundtrip_e_desserializacao_fail_closed() {
        let claim = RawClaim::new("teste")
            .unwrap()
            .confirm(vec![sample_evidence()])
            .unwrap();
        let json = serde_json::to_string(&claim).unwrap();
        let back: LabeledClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(claim, back);

        // JSON forjado com Tau::Confirmado sem evidência deve ser rejeitado.
        let forged = r#"{"proposition":"forjado","tau":"CONFIRMADO","evidence":[]}"#;
        assert!(serde_json::from_str::<LabeledClaim>(forged).is_err());
        let forged_legacy = r#"{"proposition":"forjado","tau":"Confirmado","evidence":[]}"#;
        assert!(serde_json::from_str::<LabeledClaim>(forged_legacy).is_err());
    }
}
