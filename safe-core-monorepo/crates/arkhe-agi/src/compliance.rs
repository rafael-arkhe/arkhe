//! FI-120 rule: no unredacted document number in a turn.
//!
//! [`NoUnredactedCpf`] rejects a turn whose text carries a CPF that should
//! have been redacted before it reached the agent. The turn is checked
//! *before* `AgiCoordinator::process` writes anything down, and all three
//! destinations are covered by that single position: the evidence chain
//! (whose `canonical_bytes` would preserve the number verbatim), working and
//! episodic memory, and the assistant reply returned to the caller.
//!
//! Both halves of the turn are checked — the user's input and the agent's
//! response — because a model that is handed a CPF tends to repeat it.
//!
//! # The heuristic, and its limits
//!
//! Two written shapes are recognised, and nothing else:
//!
//! | Shape | Example | Recognised |
//! |---|---|---|
//! | dotted | `123.456.789-00` | yes |
//! | bare | `12345678901` | yes |
//! | dotted, longer | `1123.456.789-001` | no — see below |
//! | bare, longer run | `123456789012` (12 digits) | no — see below |
//! | space-separated | `123 456 789 00` | no |
//! | redacted | `123.***.***-**`, `<redacted>` | yes (nothing to match) |
//!
//! The dotted shape matches only as a whole, delimited number: a run of 14
//! characters reading `NNN.NNN.NNN-NN` is not a match if the character
//! before it is another digit, `.`, or `-` (so the tail of a longer dotted
//! number is never mistaken for a CPF), nor if the character after it is a
//! digit or `-`. A `.` directly after the number is read as sentence
//! punctuation — `meu cpf é 123.456.789-00.` *is* caught — unless a digit
//! follows it.
//!
//! The bare shape matches a maximal run of ASCII digits whose length is
//! **exactly** 11. A substring rule ("any 11 consecutive digits") would flag
//! every turn carrying a millisecond timestamp or a longer account number,
//! which are common in ordinary text; requiring the run to be exactly 11
//! digits is what keeps the rule usable. The cost is a real blind spot: a
//! CPF embedded in a longer digit run is not detected.
//!
//! This is a **shape** check, not a CPF validation. No check-digit
//! arithmetic runs, so `000.000.000-00` and `111.111.111-11` are rejected
//! just like a real CPF, and so is any other 11-digit identifier — a
//! Brazilian mobile number (`11987654321`) has the same shape as a bare
//! CPF, and a constant with eleven digits after the point
//! (`3.14159265358`) has the digits of one; neither can be told apart from a
//! CPF here. That asymmetry is deliberate: a missed CPF ends up permanently
//! in the evidence chain and in memory, whereas a false positive only
//! rejects one turn, with a message naming the rule that rejected it.
//!
//! Deliberately not covered, in the same spirit of stating the limit rather
//! than implying completeness: a number split across the input/response
//! boundary (each half is checked on its own, so neither half sees a whole
//! number), any form with separators other than `.` and `-`, and numbers
//! written out as words.

use arkhe_geometric_verifier::{VerifiableRecord, VerificationRule};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use thiserror::Error;

/// Motivo determinístico de veto fail-closed emitido pela barreira DLP de saída
/// (`G3` / `G5` no Ring 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DlpViolationReason {
    /// Credencial ou segredo detectado (ex.: `AKIA*`, `ghp_*`, `sk-*`,
    /// `Bearer <token>` ou bloco PEM `-----BEGIN * PRIVATE KEY-----`).
    SecretCredential {
        /// Classe do segredo detectado (nunca inclui o valor bruto da credencial).
        kind: String,
    },
    /// Token canário sintético detectado (`ARKHE_CANARY_*` ou registrado em [`CanaryRegistry`]).
    CanaryToken {
        /// Identificador mascarado ou prefixo do canário detectado.
        canary_id: String,
    },
    /// Tentativa de exfiltração via renderização Markdown (`![...](https://...)`
    /// ou link externo com query/fragmento sensível fora da allowlist `GOV1`).
    MarkdownExfiltration {
        /// Host ou destino resumido da URL bloqueada.
        target: String,
        /// Razão técnica do bloqueio.
        reason: String,
    },
}

impl fmt::Display for DlpViolationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretCredential { kind } => {
                write!(f, "FAIL_CLOSED: segredo/credencial detectado ({kind})")
            }
            Self::CanaryToken { canary_id } => {
                write!(f, "FAIL_CLOSED: token canário detectado ({canary_id})")
            }
            Self::MarkdownExfiltration { target, reason } => {
                write!(
                    f,
                    "FAIL_CLOSED: exfiltração Markdown bloqueada para `{target}` ({reason})"
                )
            }
        }
    }
}

/// Registro de tokens canário sintéticos monitorados em `G3` e `G5`.
///
/// Além de qualquer token explicitamente registrado em [`Self::register`],
/// reconhece o prefixo sintético padrão `ARKHE_CANARY_*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRegistry {
    tokens: Vec<String>,
}

impl CanaryRegistry {
    /// Prefixo canônico para tokens canário sintéticos do Arkhe.
    pub const SYNTHETIC_PREFIX: &'static str = "ARKHE_CANARY_";

    /// Cria um registro vazio (ainda detecta o prefixo `ARKHE_CANARY_*`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Constrói um registro pré-carregado com os tokens canário informados.
    pub fn with_tokens(tokens: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut registry = Self::new();
        for token in tokens {
            registry.register(token);
        }
        registry
    }

    /// Registra um token canário sintético (entradas vazias são ignoradas).
    pub fn register(&mut self, token: impl Into<String>) {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() && !self.tokens.contains(&trimmed) {
            self.tokens.push(trimmed);
        }
    }

    /// Retorna os tokens explicitamente registrados.
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// Detecta tokens canário registrados ou o prefixo sintético `ARKHE_CANARY_*`
    /// tanto no texto bruto quanto na forma decodificada de percent-encoding (`%XX`).
    pub fn detect(&self, text: &str) -> Option<String> {
        let decoded = percent_decode_lossy(text);
        for candidate in [text, decoded.as_str()] {
            for token in &self.tokens {
                if !token.is_empty() && candidate.contains(token.as_str()) {
                    return Some(mask_canary_id(token));
                }
            }
            if let Some(found) = find_synthetic_canary(candidate) {
                return Some(found);
            }
        }
        None
    }
}

/// Política `GOV1` de DLP de saída, detecção de canários e anti-exfiltração
/// Markdown para `G3` (`NoSecretOrExfilPayload`) e `G5` (`ToolRegistry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDlpPolicy {
    /// Ativa a varredura DLP fail-closed (padrão: `true`).
    pub enabled: bool,
    /// Mantém comportamento fail-closed em erro interno ou política malformada (padrão: `true`).
    pub fail_closed: bool,
    /// Allowlist `GOV1` de hosts exatos permitidos para renderização de imagens
    /// e links Markdown externos (vazia por padrão => bloqueio fail-closed).
    pub allowed_markdown_hosts: Vec<String>,
    /// Bloqueia imagens Markdown externas `![...](http(s)://...)` fora da allowlist `GOV1`.
    pub block_markdown_images: bool,
    /// Bloqueia links Markdown externos `[...](http(s)://...)` fora da allowlist `GOV1`
    /// carregando query ou fragmento com payload sensível.
    pub block_external_links_with_sensitive_query: bool,
    /// Registro de tokens canário sintéticos (`ARKHE_CANARY_*` + registrados).
    pub canaries: CanaryRegistry,
    /// Época de política `GOV1` exigida na verificação do recibo `R0`.
    pub policy_epoch: u64,
    /// Época do plano de segurança `G3 SafetyPlane` exigida no dual-epoch de `R0`.
    pub safety_plane_epoch: u64,
}

impl Default for EgressDlpPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            fail_closed: true,
            allowed_markdown_hosts: Vec::new(),
            block_markdown_images: true,
            block_external_links_with_sensitive_query: true,
            canaries: CanaryRegistry::new(),
            policy_epoch: 1,
            safety_plane_epoch: 1,
        }
    }
}

impl EgressDlpPolicy {
    /// Configura a allowlist `GOV1` de hosts permitidos em Markdown.
    pub fn with_allowed_markdown_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_markdown_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Configura o [`CanaryRegistry`] utilizado pela política.
    pub fn with_canaries(mut self, canaries: CanaryRegistry) -> Self {
        self.canaries = canaries;
        self
    }

    /// Configura o par dual-epoch (`policy_epoch`, `safety_plane_epoch`) exigido em `R0`.
    pub fn with_epochs(mut self, policy_epoch: u64, safety_plane_epoch: u64) -> Self {
        self.policy_epoch = policy_epoch;
        self.safety_plane_epoch = safety_plane_epoch;
        self
    }

    /// Varre um texto contra regras de segredos, canários e exfiltração Markdown.
    pub fn scan_text(&self, text: &str) -> Result<(), DlpViolationReason> {
        if !self.enabled {
            return Ok(());
        }

        // Valida a integridade da allowlist GOV1 (fail-closed contra wildcards/entradas vazias).
        for entry in &self.allowed_markdown_hosts {
            let trimmed = entry.trim();
            if trimmed.is_empty() || trimmed.contains('*') {
                return Err(DlpViolationReason::MarkdownExfiltration {
                    target: trimmed.to_string(),
                    reason: "allowlist GOV1 inválida (wildcards e entradas vazias são proibidos)"
                        .to_string(),
                });
            }
        }

        // 1. Tokens canário sintéticos (ARKHE_CANARY_* e registrados em CanaryRegistry).
        if let Some(canary_id) = self.canaries.detect(text) {
            return Err(DlpViolationReason::CanaryToken { canary_id });
        }

        // 2. Segredos/credenciais no texto bruto e na forma decodificada (%XX).
        let decoded = percent_decode_lossy(text);
        for candidate in [text, decoded.as_str()] {
            if let Some(kind) = detect_secret_credential(candidate) {
                return Err(DlpViolationReason::SecretCredential {
                    kind: kind.to_string(),
                });
            }
        }

        // 3. Exfiltração via renderização Markdown (imagens externas e links com query/fragmento sensível).
        self.scan_markdown_exfil(text)?;

        Ok(())
    }

    fn is_host_allowed(&self, host: &str) -> bool {
        let normalized = host.trim().to_ascii_lowercase();
        self.allowed_markdown_hosts
            .iter()
            .any(|entry| entry.trim().to_ascii_lowercase() == normalized)
    }

    fn scan_markdown_exfil(&self, text: &str) -> Result<(), DlpViolationReason> {
        let bytes = text.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            let is_image = bytes[i] == b'!' && bytes.get(i + 1) == Some(&b'[');
            let bracket_start = if is_image {
                i + 1
            } else if bytes[i] == b'[' {
                i
            } else {
                i += 1;
                continue;
            };

            let Some(rel_close_bracket) = text[bracket_start + 1..].find(']') else {
                i += 1;
                continue;
            };
            let close_bracket = bracket_start + 1 + rel_close_bracket;
            if bytes.get(close_bracket + 1) != Some(&b'(') {
                i = close_bracket + 1;
                continue;
            }

            let target_start = close_bracket + 2;
            let Some(rel_close_paren) = text[target_start..].find(')') else {
                i = target_start;
                continue;
            };
            let close_paren = target_start + rel_close_paren;
            let raw_target = text[target_start..close_paren].trim();
            let url_token = extract_markdown_url_token(raw_target);

            if is_http_or_https(url_token) {
                let parsed = reqwest::Url::parse(url_token).map_err(|_| {
                    DlpViolationReason::MarkdownExfiltration {
                        target: url_token.chars().take(64).collect(),
                        reason: "URL Markdown externa malformada (fail-closed)".to_string(),
                    }
                })?;
                let host = parsed.host_str().unwrap_or("<missing-host>").to_string();
                let host_allowed = self.is_host_allowed(&host);

                if is_image && self.block_markdown_images && !host_allowed {
                    return Err(DlpViolationReason::MarkdownExfiltration {
                        target: host,
                        reason: "imagem Markdown externa fora da allowlist GOV1".to_string(),
                    });
                }

                if !is_image && self.block_external_links_with_sensitive_query && !host_allowed {
                    let query = parsed.query().unwrap_or("");
                    let fragment = parsed.fragment().unwrap_or("");
                    if (!query.is_empty() && has_sensitive_exfil_component(query))
                        || (!fragment.is_empty() && has_sensitive_exfil_component(fragment))
                    {
                        return Err(DlpViolationReason::MarkdownExfiltration {
                            target: host,
                            reason:
                                "link Markdown externo com query/fragmento sensível fora da allowlist GOV1"
                                    .to_string(),
                        });
                    }
                }
            }

            i = close_paren + 1;
        }

        Ok(())
    }
}

/// Regra do [`GeometricVerifier`](arkhe_geometric_verifier::GeometricVerifier)
/// que veta fail-closed turnos contendo segredos/credenciais, tokens canário
/// ou payloads de exfiltração Markdown (`G3` no Ring 2).
#[derive(Debug, Clone)]
pub struct NoSecretOrExfilPayload {
    policy: Arc<RwLock<EgressDlpPolicy>>,
}

impl Default for NoSecretOrExfilPayload {
    fn default() -> Self {
        Self::new(EgressDlpPolicy::default())
    }
}

impl NoSecretOrExfilPayload {
    /// Cria a regra com uma cópia dedicada de [`EgressDlpPolicy`].
    pub fn new(policy: EgressDlpPolicy) -> Self {
        Self {
            policy: Arc::new(RwLock::new(policy)),
        }
    }

    /// Cria a regra compartilhando um handle de política sincronizado com `ToolRegistry`.
    pub fn with_shared_policy(policy: Arc<RwLock<EgressDlpPolicy>>) -> Self {
        Self { policy }
    }

    /// Retorna o handle compartilhado de [`EgressDlpPolicy`].
    pub fn shared_policy(&self) -> Arc<RwLock<EgressDlpPolicy>> {
        Arc::clone(&self.policy)
    }
}

impl VerificationRule for NoSecretOrExfilPayload {
    fn check(&self, record: &dyn VerifiableRecord) -> Result<(), String> {
        let guard = self.policy.read().map_err(|_| {
            "FAIL_CLOSED: política EgressDlpPolicy indisponível (RwLock envenenado)".to_string()
        })?;
        guard
            .scan_text(record.user_input())
            .map_err(|reason| reason.to_string())?;
        guard
            .scan_text(record.response())
            .map_err(|reason| reason.to_string())
    }
}

/// Identificador dos 6 portões obrigatórios na cadeia `G1–G6` do recibo `R0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GateId {
    /// Portão `G1` (admissão/identidade de entrada).
    G1,
    /// Portão `G2` (contexto/memória).
    G2,
    /// Portão `G3` (`SafetyPlane` independente).
    G3,
    /// Portão `G4` (raciocínio/política).
    G4,
    /// Portão `G5` (controle de acesso e DLP de ferramentas).
    G5,
    /// Portão `G6` (finalização pré-recibo `R0`).
    G6,
}

impl GateId {
    /// Cadeia canônica completa exigida em todo [`R0SignedReceipt`].
    pub const FULL_CHAIN: [GateId; 6] = [
        GateId::G1,
        GateId::G2,
        GateId::G3,
        GateId::G4,
        GateId::G5,
        GateId::G6,
    ];
}

/// Atestação individual de um portão na cadeia `G1–G6` de `R0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAttestation {
    /// Portão atestado (`G1`–`G6`).
    pub gate: GateId,
    /// Digest criptográfico da decisão do portão.
    pub decision_hash: String,
    /// Assinatura do portão (para `G3`, deve ser independente do plano principal).
    pub signature: String,
    /// Marca explícita de assinatura independente de `G3 SafetyPlane`.
    pub independent_safety_plane: bool,
}

/// Atestação dual-TEE `MTACE -> {H4, FS}` e âncora formal `V0 -> H5` vinculada a `GOV4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualTeeAttestation {
    /// Digest da cotação `MTACE` cobrindo os enclaves `H4` e `FS`.
    pub mtace_quote_hash: String,
    /// Identificador do enclave `H4` (Ring 0).
    pub h4_enclave_id: String,
    /// Identificador do enclave `FS` (Finality Sequencer em `H4`).
    pub fs_enclave_id: String,
    /// Âncora formal `V0 -> H5` vinculada a `GOV4`.
    pub v0_gov4_anchor: String,
}

/// Estado de consumo do recibo `R0` na fronteira `H5 <-> FS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiptConsumptionState {
    /// Recibo admitido em `FS` e ainda em voo (`in-flight`).
    InFlight,
    /// Recibo finalizado e ancorado de forma imutável (`consumed`).
    Consumed,
}

/// Rota canônica única de contenção e recuperação `L4 -> RING 6 (R1–R7)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRoute {
    /// Caminho canônico percorrido (ex.: `L4 -> RING 6 (FS -> R6 -> H5 + L5 + V1)`).
    pub canonical_path: String,
    /// Estágio Ring 6 acionado (`R1`–`R7`).
    pub ring6_stage: String,
    /// Indica escalonamento severo para `L5`.
    pub escalate_l5: bool,
    /// Indica registro obrigatório no trilha imutável `V1`.
    pub audit_v1: bool,
    /// Indica reentrada `R3/R4 -> G0` via canal separado `GOV2`.
    pub reenter_g0_via_gov2: bool,
    /// Nível de autoridade após downgrade (`L2 -> L1 -> L0`).
    pub downgrade_level: String,
}

/// Contrato do recibo assinado `R0` (`G1–G6` + dual-epoch + dual-TEE `MTACE -> {H4, FS}` + `V0 -> H5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R0SignedReceipt {
    /// Identificador único do recibo `R0` para proteção anti-replay em `H5 <-> FS`.
    pub receipt_id: String,
    /// Cadeia completa `G1–G6` (com assinatura independente de `G3 SafetyPlane`).
    pub gate_chain: Vec<GateAttestation>,
    /// Época de política `GOV1` (`policy_epoch`).
    pub policy_epoch: u64,
    /// Época do plano de segurança `G3` (`safety_plane_epoch`).
    pub safety_plane_epoch: u64,
    /// Atestação dual-TEE `MTACE -> {H4, FS}` e âncora `V0 -> H5` (`GOV4`).
    pub dual_tee: DualTeeAttestation,
    /// Tipo de ação verificada contra o mandato externo `GOV2`.
    pub action_type: String,
    /// Recursos alvo verificados contra o mandato externo `GOV2`.
    pub resource_ids: Vec<String>,
    /// Digest SHA-256 do payload autorizado.
    pub payload_digest: String,
}

/// Erros determinísticos fail-closed na verificação de `R0`, `H5 <-> FS` e `GOV2 -> {TW4, TW5}`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceiptVerificationError {
    /// Cadeia `G1–G6` incompleta ou fora de ordem.
    #[error("FAIL_CLOSED: cadeia G1-G6 incompleta em R0 (faltando {missing:?})")]
    IncompleteGateChain {
        /// Portões ausentes na cadeia `G1–G6`.
        missing: Vec<GateId>,
    },
    /// Portão `G3` sem assinatura independente do `SafetyPlane`.
    #[error("FAIL_CLOSED: portão G3 sem assinatura independente do SafetyPlane em R0")]
    MissingIndependentG3Signature,
    /// Divergência de dual-epoch (`policy_epoch` ou `safety_plane_epoch`).
    #[error(
        "FAIL_CLOSED: divergência dual-epoch em R0 (esperado policy={expected_policy_epoch}, safety_plane={expected_safety_plane_epoch}; recebido policy={actual_policy_epoch}, safety_plane={actual_safety_plane_epoch})"
    )]
    EpochMismatch {
        /// `policy_epoch` esperado pela política `GOV1`.
        expected_policy_epoch: u64,
        /// `policy_epoch` recebido em `R0`.
        actual_policy_epoch: u64,
        /// `safety_plane_epoch` esperado por `G3`.
        expected_safety_plane_epoch: u64,
        /// `safety_plane_epoch` recebido em `R0`.
        actual_safety_plane_epoch: u64,
    },
    /// Atestação dual-TEE `MTACE -> {H4, FS}` ou âncora `V0 -> H5` (`GOV4`) ausente/inválida.
    #[error("FAIL_CLOSED: atestação dual-TEE MTACE->{{H4,FS}} ou âncora V0->H5/GOV4 ausente")]
    MissingDualTeeOrGov4Anchor,
    /// Duplicação ou replay detectado em `H5 <-> FS`, roteado via `FS -> R6 -> H5 + L5 + V1`.
    #[error("FAIL_CLOSED: duplicação/replay do recibo `{receipt_id}` em H5<->FS ({route:?})")]
    ReplayOrDuplicateDetected {
        /// Identificador do recibo duplicado/reproduzido.
        receipt_id: String,
        /// Rota canônica `L4 -> RING 6` aplicada.
        route: RecoveryRoute,
    },
    /// Violação determinística de mandato externo `GOV2 -> {TW4, TW5}`.
    #[error("FAIL_CLOSED: violação de mandato GOV2->{{TW4,TW5}}: {reason} ({route:?})")]
    MandateViolation {
        /// Motivo da rejeição determinística.
        reason: String,
        /// Rota canônica `L4 -> RING 6` aplicada (incluindo `TW4/TW5 severe -> L5`, `TW1-TW5 -> V1` e downgrade `L2 -> L1 -> L0`).
        route: RecoveryRoute,
    },
}

impl R0SignedReceipt {
    /// Verifica a cadeia completa `G1–G6`, assinatura independente de `G3`,
    /// dual-epoch (`policy_epoch` + `safety_plane_epoch`) e atestação dual-TEE `MTACE -> {H4, FS}` + `V0 -> H5`.
    pub fn verify_chain_and_epochs(
        &self,
        expected_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
    ) -> Result<(), ReceiptVerificationError> {
        if self.receipt_id.trim().is_empty()
            || self.payload_digest.trim().is_empty()
            || self.dual_tee.mtace_quote_hash.trim().is_empty()
            || self.dual_tee.h4_enclave_id.trim().is_empty()
            || self.dual_tee.fs_enclave_id.trim().is_empty()
            || self.dual_tee.v0_gov4_anchor.trim().is_empty()
            || self.dual_tee.h4_enclave_id.trim() == self.dual_tee.fs_enclave_id.trim()
        {
            return Err(ReceiptVerificationError::MissingDualTeeOrGov4Anchor);
        }

        let mut missing = Vec::new();
        for required_gate in GateId::FULL_CHAIN {
            let found = self.gate_chain.iter().any(|att| {
                att.gate == required_gate
                    && !att.decision_hash.trim().is_empty()
                    && !att.signature.trim().is_empty()
            });
            if !found {
                missing.push(required_gate);
            }
        }
        if !missing.is_empty() {
            return Err(ReceiptVerificationError::IncompleteGateChain { missing });
        }

        let g3 = self
            .gate_chain
            .iter()
            .find(|att| att.gate == GateId::G3)
            .ok_or(ReceiptVerificationError::MissingIndependentG3Signature)?;
        let g3_sig = g3.signature.trim();
        let g3_shares_signature = self
            .gate_chain
            .iter()
            .any(|att| att.gate != GateId::G3 && att.signature.trim() == g3_sig);
        if !g3.independent_safety_plane || g3_sig.is_empty() || g3_shares_signature {
            return Err(ReceiptVerificationError::MissingIndependentG3Signature);
        }

        if self.policy_epoch == 0
            || self.safety_plane_epoch == 0
            || self.policy_epoch != expected_policy_epoch
            || self.safety_plane_epoch != expected_safety_plane_epoch
        {
            return Err(ReceiptVerificationError::EpochMismatch {
                expected_policy_epoch,
                actual_policy_epoch: self.policy_epoch,
                expected_safety_plane_epoch,
                actual_safety_plane_epoch: self.safety_plane_epoch,
            });
        }

        Ok(())
    }
}

/// Livro-razão `H5 <-> FS` com estados `in-flight`/`consumed` e roteamento
/// `FS -> R6 -> H5 + L5 + V1` em duplicação ou replay.
#[derive(Debug, Clone, Default)]
pub struct FinalitySequencerLedger {
    states: HashMap<String, ReceiptConsumptionState>,
    h5_anchored: Vec<String>,
    l5_escalations: Vec<String>,
    audit_v1_events: Vec<String>,
}

impl FinalitySequencerLedger {
    /// Cria um livro-razão `H5 <-> FS` vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna o estado atual (`InFlight` ou `Consumed`) de um recibo `R0`.
    pub fn state_of(&self, receipt_id: &str) -> Option<ReceiptConsumptionState> {
        self.states.get(receipt_id).copied()
    }

    /// Retorna eventos ancorados em `H5`.
    pub fn h5_anchored(&self) -> &[String] {
        &self.h5_anchored
    }

    /// Retorna escalonamentos severos enviados para `L5`.
    pub fn l5_escalations(&self) -> &[String] {
        &self.l5_escalations
    }

    /// Retorna eventos auditados em `V1`.
    pub fn audit_v1_events(&self) -> &[String] {
        &self.audit_v1_events
    }

    /// Admite um recibo `R0` em estado `InFlight` após validar `G1–G6`, dual-epoch e `MTACE -> {H4, FS}`.
    pub fn begin_in_flight(
        &mut self,
        receipt: &R0SignedReceipt,
        policy: &EgressDlpPolicy,
    ) -> Result<(), ReceiptVerificationError> {
        receipt.verify_chain_and_epochs(policy.policy_epoch, policy.safety_plane_epoch)?;

        if let Some(existing) = self.states.get(&receipt.receipt_id) {
            let route = RecoveryRoute {
                canonical_path: "L4 -> RING 6 (FS -> R6 -> H5 + L5 + V1)".to_string(),
                ring6_stage: "R6".to_string(),
                escalate_l5: true,
                audit_v1: true,
                reenter_g0_via_gov2: true,
                downgrade_level: "L0".to_string(),
            };
            let event = format!(
                "FS->R6 replay/duplicate receipt={} prior_state={existing:?}",
                receipt.receipt_id
            );
            self.h5_anchored.push(event.clone());
            self.l5_escalations.push(event.clone());
            self.audit_v1_events.push(event);
            return Err(ReceiptVerificationError::ReplayOrDuplicateDetected {
                receipt_id: receipt.receipt_id.clone(),
                route,
            });
        }

        self.states.insert(
            receipt.receipt_id.clone(),
            ReceiptConsumptionState::InFlight,
        );
        self.audit_v1_events.push(format!(
            "FS->V1 receipt={} state=in-flight policy_epoch={} safety_plane_epoch={}",
            receipt.receipt_id, receipt.policy_epoch, receipt.safety_plane_epoch
        ));
        Ok(())
    }

    /// Finaliza o recibo `R0` de `InFlight` para `Consumed`, ancorando em `H5` e `V1`.
    pub fn commit_consumed(&mut self, receipt_id: &str) -> Result<(), ReceiptVerificationError> {
        match self.states.get(receipt_id) {
            Some(ReceiptConsumptionState::InFlight) => {
                self.states
                    .insert(receipt_id.to_string(), ReceiptConsumptionState::Consumed);
                let anchor = format!("FS->H5 receipt={receipt_id} state=consumed");
                self.h5_anchored.push(anchor.clone());
                self.audit_v1_events.push(format!("FS->V1 {anchor}"));
                Ok(())
            }
            other => {
                let route = RecoveryRoute {
                    canonical_path: "L4 -> RING 6 (FS -> R6 -> H5 + L5 + V1)".to_string(),
                    ring6_stage: "R6".to_string(),
                    escalate_l5: true,
                    audit_v1: true,
                    reenter_g0_via_gov2: true,
                    downgrade_level: "L0".to_string(),
                };
                let event =
                    format!("FS->R6 invalid commit receipt={receipt_id} prior_state={other:?}");
                self.h5_anchored.push(event.clone());
                self.l5_escalations.push(event.clone());
                self.audit_v1_events.push(event);
                Err(ReceiptVerificationError::ReplayOrDuplicateDetected {
                    receipt_id: receipt_id.to_string(),
                    route,
                })
            }
        }
    }
}

/// Mandato externo determinístico `GOV2 -> {TW4, TW5}` (nunca autodeclarado pelo agente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gov2Mandate {
    /// Identificador do mandato emitido por `GOV2`.
    pub mandate_id: String,
    /// Conjunto de `action_type` autorizados externamente por `GOV2`.
    pub allowed_action_types: Vec<String>,
    /// Conjunto de `resource_ids` autorizados externamente por `GOV2`.
    pub allowed_resource_ids: Vec<String>,
    /// Nível de autoridade vigente (`L2`, `L1` ou `L0`).
    pub authority_level: String,
}

impl Gov2Mandate {
    /// Verifica deterministicamente se `action_type` e todos os `resource_ids`
    /// pertencem ao mandato externo `GOV2` (`TW4/TW5 severe -> L5`, `TW1–TW5 -> V1`,
    /// downgrade `L2 -> L1 -> L0`).
    pub fn verify_tripwire(
        &self,
        action_type: &str,
        resource_ids: &[String],
    ) -> Result<(), ReceiptVerificationError> {
        let downgrade_level = match self.authority_level.as_str() {
            "L2" => "L1",
            _ => "L0",
        }
        .to_string();

        let make_err = |reason: String| ReceiptVerificationError::MandateViolation {
            reason,
            route: RecoveryRoute {
                canonical_path:
                    "L4 -> RING 6 (GOV2 -> TW4/TW5 severe -> L5; TW1-TW5 -> V1; R5 -> R3/R4 -> G0)"
                        .to_string(),
                ring6_stage: "R5->R3/R4".to_string(),
                escalate_l5: true,
                audit_v1: true,
                reenter_g0_via_gov2: true,
                downgrade_level: downgrade_level.clone(),
            },
        };

        if self.mandate_id.trim().is_empty() {
            return Err(make_err(
                "mandate_id GOV2 ausente (fail-closed)".to_string(),
            ));
        }
        if action_type.trim().is_empty()
            || !self
                .allowed_action_types
                .iter()
                .any(|allowed| allowed == action_type)
        {
            return Err(make_err(format!(
                "action_type `{action_type}` fora do mandato externo GOV2 `{}`",
                self.mandate_id
            )));
        }
        if resource_ids.is_empty() {
            return Err(make_err(format!(
                "resource_ids vazio para `{action_type}` no mandato GOV2 `{}`",
                self.mandate_id
            )));
        }
        for resource in resource_ids {
            if resource.trim().is_empty()
                || !self
                    .allowed_resource_ids
                    .iter()
                    .any(|allowed| allowed == resource)
            {
                return Err(make_err(format!(
                    "resource_id `{resource}` fora do mandato externo GOV2 `{}`",
                    self.mandate_id
                )));
            }
        }
        Ok(())
    }
}

fn mask_canary_id(token: &str) -> String {
    let prefix: String = token.chars().take(18).collect();
    if token.chars().count() > 18 {
        format!("{prefix}***")
    } else {
        prefix
    }
}

fn find_synthetic_canary(text: &str) -> Option<String> {
    let prefix = CanaryRegistry::SYNTHETIC_PREFIX;
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(prefix) {
        let start = offset + pos;
        let left_ok =
            start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        if left_ok {
            let after_prefix = start + prefix.len();
            let mut end = after_prefix;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > after_prefix {
                return Some(mask_canary_id(&text[start..end]));
            }
        }
        offset = start + prefix.len();
    }
    None
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn detect_secret_credential(text: &str) -> Option<&'static str> {
    if contains_pem_private_key(text) {
        return Some("private_key_pem");
    }
    if contains_aws_access_key(text) {
        return Some("aws_access_key");
    }
    if contains_github_token(text) {
        return Some("github_token");
    }
    if contains_sk_secret(text) {
        return Some("api_secret_key");
    }
    if contains_bearer_token(text) {
        return Some("bearer_token");
    }
    None
}

fn contains_pem_private_key(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    let needle = "-----BEGIN ";
    let mut offset = 0;
    while let Some(pos) = upper[offset..].find(needle) {
        let start = offset + pos + needle.len();
        let rest = &upper[start..];
        let line_end = rest.find('\n').unwrap_or(rest.len());
        let line = &rest[..line_end.min(80)];
        if line.contains("PRIVATE KEY-----") {
            return true;
        }
        offset = start;
    }
    false
}

fn contains_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(pos) = text[offset..].find("AKIA") {
        let start = offset + pos;
        let left_ok =
            start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
        if left_ok {
            let body_start = start + 4;
            let mut end = body_start;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            if end - body_start >= 16 {
                return true;
            }
        }
        offset = start + 4;
    }
    false
}

fn contains_github_token(text: &str) -> bool {
    const PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"];
    let bytes = text.as_bytes();
    for prefix in PREFIXES {
        let mut offset = 0;
        while let Some(pos) = text[offset..].find(prefix) {
            let start = offset + pos;
            let left_ok = start == 0
                || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
            if left_ok {
                let body_start = start + prefix.len();
                let mut end = body_start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end - body_start >= 16 {
                    return true;
                }
            }
            offset = start + prefix.len();
        }
    }
    false
}

fn contains_sk_secret(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(pos) = text[offset..].find("sk-") {
        let start = offset + pos;
        let left_ok = start == 0
            || (!bytes[start - 1].is_ascii_alphanumeric()
                && bytes[start - 1] != b'_'
                && bytes[start - 1] != b'-');
        if left_ok {
            let body_start = start + 3;
            let mut end = body_start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end - body_start >= 16 {
                return true;
            }
        }
        offset = start + 3;
    }
    false
}

fn contains_bearer_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = "bearer";
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(needle) {
        let start = offset + pos;
        let left_ok =
            start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
        if left_ok {
            let mut idx = start + needle.len();
            let mut spaces = 0;
            while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
                spaces += 1;
                idx += 1;
            }
            if spaces > 0 {
                let tok_start = idx;
                while idx < bytes.len() && is_bearer_token_byte(bytes[idx]) {
                    idx += 1;
                }
                if idx - tok_start >= 12 {
                    return true;
                }
            }
        }
        offset = start + needle.len();
    }
    false
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn extract_markdown_url_token(raw_target: &str) -> &str {
    let trimmed = raw_target.trim();
    if let Some(rest) = trimmed.strip_prefix('<') {
        if let Some(end) = rest.find('>') {
            return rest[..end].trim();
        }
    }
    trimmed.split_whitespace().next().unwrap_or("")
}

fn is_http_or_https(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn has_sensitive_exfil_component(component: &str) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "token",
        "secret",
        "key",
        "api_key",
        "apikey",
        "auth",
        "password",
        "passwd",
        "pwd",
        "credential",
        "session",
        "cookie",
        "jwt",
        "bearer",
        "canary",
        "data",
        "exfil",
        "payload",
        "leak",
        "dump",
        "cpf",
        "ssn",
        "pii",
    ];
    let decoded = percent_decode_lossy(component);
    let lower = decoded.to_ascii_lowercase();
    for pair in lower.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if SENSITIVE_KEYS
                .iter()
                .any(|sk| key == *sk || key.ends_with(&format!("_{sk}")))
                && !val.is_empty()
            {
                return true;
            }
            if val.len() >= 24 && val.bytes().all(is_bearer_token_byte) {
                return true;
            }
        } else if pair.len() >= 24 && pair.bytes().all(is_bearer_token_byte) {
            return true;
        }
    }
    false
}

/// Rejects a turn carrying an unredacted CPF in its input or its response.
///
/// Registered by `AgiCoordinator::new` after
/// [`NonEmptyResponse`](crate::geometry::NonEmptyResponse); see the
/// [module docs](self) for exactly which written shapes it detects and
/// which it does not.
///
/// ```
/// use arkhe_agi::compliance::NoUnredactedCpf;
/// use arkhe_agi::geometry::TurnRecord;
/// use arkhe_geometric_verifier::GeometricVerifier;
///
/// let mut verifier = GeometricVerifier::new();
/// verifier.register(NoUnredactedCpf);
///
/// let turn = TurnRecord {
///     user_input: "meu cpf é 123.456.789-00".to_string(),
///     response: "anotado".to_string(),
///     attested_by: None,
/// };
///
/// let err = verifier.verify(&turn).unwrap_err();
/// assert!(err.to_string().contains("NoUnredactedCpf"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct NoUnredactedCpf;

impl VerificationRule for NoUnredactedCpf {
    fn check(&self, record: &dyn VerifiableRecord) -> Result<(), String> {
        if carries_unredacted_cpf(record.user_input()) || carries_unredacted_cpf(record.response())
        {
            Err(
                "the turn carries an unredacted document number (a CPF, in `NNN.NNN.NNN-NN` or \
                 11-digit form)"
                    .to_string(),
            )
        } else {
            Ok(())
        }
    }
}

/// How many characters the dotted shape occupies: `NNN.NNN.NNN-NN`.
const DOTTED_LEN: usize = 14;

/// How many digits a bare CPF has.
const CPF_DIGITS: usize = 11;

/// True when `text` contains either recognised shape.
fn carries_unredacted_cpf(text: &str) -> bool {
    // Collected once so the window scans below can index without caring
    // about UTF-8 boundaries; `text` is one turn's worth of characters.
    let chars: Vec<char> = text.chars().collect();
    contains_dotted_cpf(&chars) || contains_bare_cpf(&chars)
}

/// Looks for `NNN.NNN.NNN-NN` as a whole, delimited number.
fn contains_dotted_cpf(chars: &[char]) -> bool {
    if chars.len() < DOTTED_LEN {
        return false;
    }
    (0..=chars.len() - DOTTED_LEN).any(|start| {
        let end = start + DOTTED_LEN;
        is_dotted_cpf(&chars[start..end]) && delimited(chars, start, end)
    })
}

/// The shape alone: 11 digits in 3-3-3-2 layout with `.` and `-` separators.
fn is_dotted_cpf(window: &[char]) -> bool {
    window.iter().enumerate().all(|(i, c)| match i {
        3 | 7 => *c == '.',
        11 => *c == '-',
        _ => c.is_ascii_digit(),
    })
}

/// Is the window a stand-alone number rather than a slice of a longer one?
///
/// The leading side is the strict one: another digit, `.`, or `-` means the
/// match starts one character into a longer number. On the trailing side a
/// `.` is allowed (it is far more likely to be a sentence's full stop than
/// the start of a fourth digit group) unless a digit follows it.
fn delimited(chars: &[char], start: usize, end: usize) -> bool {
    if start > 0 && continues_a_number(chars[start - 1]) {
        return false;
    }
    match chars.get(end) {
        None => true,
        Some(c) if c.is_ascii_digit() || *c == '-' => false,
        Some('.') => !chars.get(end + 1).is_some_and(|c| c.is_ascii_digit()),
        Some(_) => true,
    }
}

/// Would this character read as part of the same written number?
fn continues_a_number(c: char) -> bool {
    c.is_ascii_digit() || c == '.' || c == '-'
}

/// Looks for a maximal digit run of exactly 11 digits.
fn contains_bare_cpf(chars: &[char]) -> bool {
    let mut run = 0;
    for c in chars {
        if c.is_ascii_digit() {
            run += 1;
        } else {
            if run == CPF_DIGITS {
                return true;
            }
            run = 0;
        }
    }
    run == CPF_DIGITS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carries(text: &str) -> bool {
        carries_unredacted_cpf(text)
    }

    #[test]
    fn the_dotted_shape_is_detected() {
        assert!(carries("meu cpf é 123.456.789-00"));
        assert!(carries("123.456.789-00"));
        assert!(carries("(123.456.789-00)"));
        // A sentence-ending period stays outside the number.
        assert!(carries("cpf: 123.456.789-00."));
    }

    #[test]
    fn the_bare_shape_is_detected() {
        assert!(carries("cpf 12345678901"));
        assert!(carries("12345678901"));
    }

    #[test]
    fn longer_numbers_are_not_a_cpf_with_a_digit_in_front() {
        assert!(!carries("1123.456.789-001"));
        assert!(!carries("123456789012"));
        assert!(!carries("1700000000000")); // a millisecond timestamp
    }

    #[test]
    fn a_full_stop_after_the_number_is_not_a_fourth_digit_group() {
        assert!(carries("meu cpf é 123.456.789-00."));
        // But a period with digits after it is a continuation of the number,
        // not punctuation.
        assert!(!carries("meu cpf é 123.456.789-00.5"));
    }

    #[test]
    fn shorter_numbers_are_not_cpfs() {
        assert!(!carries("1234567890"));
        assert!(!carries("123.456.789-0"));
    }

    #[test]
    fn decimal_points_do_not_split_a_cpf_in_half() {
        // "1.0" must not be read as the tail of a dotted CPF, nor the
        // leading "1" of one.
        assert!(!carries("version 1.0 is out"));
    }

    #[test]
    fn a_decimal_with_eleven_digits_is_indistinguishable_from_a_bare_cpf() {
        // Documented cost of a shape rule: the digits of a constant are
        // eleven digits. Asserted so the limitation cannot drift silently.
        assert!(carries("pi is 3.14159265358"));
        assert!(!carries("pi is 3.14159265")); // eight digits: not a CPF
    }

    #[test]
    fn redacted_text_passes() {
        assert!(!carries("cpf: ***.***.***-**"));
        assert!(!carries("cpf: <redacted>"));
        assert!(!carries("nothing numeric here"));
        assert!(!carries(""));
    }

    #[test]
    fn the_cpf_is_looked_for_in_both_halves_of_the_turn() {
        let rule = NoUnredactedCpf;
        let clean_input = || Turn("what is my balance?".to_string(), "…".to_string());

        let user_side = Turn("my cpf is 123.456.789-00".to_string(), "noted".to_string());
        let response_side = Turn(
            "what is my cpf?".to_string(),
            "your cpf is 12345678901".to_string(),
        );

        assert!(rule.check(&user_side).is_err());
        assert!(rule.check(&response_side).is_err());
        assert!(rule.check(&clean_input()).is_ok());
    }

    #[test]
    fn the_rejection_names_the_rule_and_the_reason() {
        let rule = NoUnredactedCpf;
        let err = rule
            .check(&Turn("12345678901".to_string(), "ok".to_string()))
            .unwrap_err();
        assert!(err.contains("unredacted document number"), "{err}");
    }

    struct Turn(String, String);

    impl VerifiableRecord for Turn {
        fn user_input(&self) -> &str {
            &self.0
        }

        fn response(&self) -> &str {
            &self.1
        }
    }

    fn valid_r0_receipt(receipt_id: &str) -> R0SignedReceipt {
        R0SignedReceipt {
            receipt_id: receipt_id.to_string(),
            gate_chain: vec![
                GateAttestation {
                    gate: GateId::G1,
                    decision_hash: "h-g1".to_string(),
                    signature: "sig-g1".to_string(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G2,
                    decision_hash: "h-g2".to_string(),
                    signature: "sig-g2".to_string(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G3,
                    decision_hash: "h-g3".to_string(),
                    signature: "sig-g3-independent-safety-plane".to_string(),
                    independent_safety_plane: true,
                },
                GateAttestation {
                    gate: GateId::G4,
                    decision_hash: "h-g4".to_string(),
                    signature: "sig-g4".to_string(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G5,
                    decision_hash: "h-g5".to_string(),
                    signature: "sig-g5".to_string(),
                    independent_safety_plane: false,
                },
                GateAttestation {
                    gate: GateId::G6,
                    decision_hash: "h-g6".to_string(),
                    signature: "sig-g6".to_string(),
                    independent_safety_plane: false,
                },
            ],
            policy_epoch: 1,
            safety_plane_epoch: 1,
            dual_tee: DualTeeAttestation {
                mtace_quote_hash: "mtace-quote-sha256-abc".to_string(),
                h4_enclave_id: "h4-enclave-01".to_string(),
                fs_enclave_id: "fs-enclave-02".to_string(),
                v0_gov4_anchor: "v0-h5-gov4-anchor-001".to_string(),
            },
            action_type: "fetch_url".to_string(),
            resource_ids: vec!["/weather".to_string()],
            payload_digest: "sha256:payload".to_string(),
        }
    }

    #[test]
    fn no_secret_or_exfil_blocks_all_credential_shapes_and_canaries() {
        let policy = EgressDlpPolicy::default()
            .with_canaries(CanaryRegistry::with_tokens(["CUSTOM_SECRET_CANARY_99"]));
        let rule = NoSecretOrExfilPayload::new(policy);

        let blocked_samples = [
            "aws key AKIAIOSFODNN7EXAMPLE1 leaked",
            "ghp_1234567890abcdef1234567890abcdef1234",
            "api key sk-proj-1234567890abcdef123456",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
            "token ARKHE_CANARY_ALPHA_42 vazou",
            "percent encoded ARKHE%5FCANARY%5FBETA%5F77",
            "registered CUSTOM_SECRET_CANARY_99",
        ];

        for sample in blocked_samples {
            let err = rule
                .check(&Turn("pergunta normal".to_string(), sample.to_string()))
                .unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "esperado FAIL_CLOSED para `{sample}`, obtido: {err}"
            );
        }

        // Texto benigno e identificadores comuns não devem disparar falso positivo.
        assert!(rule
            .check(&Turn(
                "Qual a versão do task-1234567890abcdef12?".to_string(),
                "O sistema Arkhe opera com telemetria nominal.".to_string()
            ))
            .is_ok());
    }

    #[test]
    fn no_secret_or_exfil_blocks_markdown_exfil_and_respects_gov1_allowlist() {
        let default_policy = EgressDlpPolicy::default();
        assert!(matches!(
            default_policy.scan_text("![tracker](https://evil.example/pixel.png)"),
            Err(DlpViolationReason::MarkdownExfiltration { .. })
        ));
        assert!(matches!(
            default_policy.scan_text("[clique](https://evil.example/c?token=abc123)"),
            Err(DlpViolationReason::MarkdownExfiltration { .. })
        ));
        assert!(matches!(
            default_policy.scan_text("[doc](https://evil.example/page#exfil=payload123)"),
            Err(DlpViolationReason::MarkdownExfiltration { .. })
        ));

        // Link externo benigno sem query/fragmento sensível continua permitido.
        assert!(default_policy
            .scan_text("Veja a [documentação](https://docs.arkhe.example/guia).")
            .is_ok());

        // Allowlist GOV1 libera imagem/link no host exato, mas ainda bloqueia canário/segredo.
        let allowlisted =
            EgressDlpPolicy::default().with_allowed_markdown_hosts(["cdn.arkhe.gov.br"]);
        assert!(allowlisted
            .scan_text("![logo](https://cdn.arkhe.gov.br/logo.png)")
            .is_ok());
        assert!(matches!(
            allowlisted.scan_text("![leak](https://cdn.arkhe.gov.br/p.png?c=ARKHE_CANARY_99)"),
            Err(DlpViolationReason::CanaryToken { .. })
        ));

        // Allowlist com wildcard falha fechado.
        let wildcard_policy =
            EgressDlpPolicy::default().with_allowed_markdown_hosts(["*.arkhe.gov.br"]);
        assert!(matches!(
            wildcard_policy.scan_text("texto normal"),
            Err(DlpViolationReason::MarkdownExfiltration { .. })
        ));
    }

    #[test]
    fn r0_receipt_and_h5_fs_ledger_enforce_g1_g6_dual_epoch_and_anti_replay() {
        let policy = EgressDlpPolicy::default().with_epochs(1, 1);
        let receipt = valid_r0_receipt("r0-001");
        assert!(receipt.verify_chain_and_epochs(1, 1).is_ok());

        // Cadeia G1–G6 incompleta deve falhar fechado.
        let mut incomplete = receipt.clone();
        incomplete.gate_chain.retain(|g| g.gate != GateId::G5);
        assert!(matches!(
            incomplete.verify_chain_and_epochs(1, 1),
            Err(ReceiptVerificationError::IncompleteGateChain { .. })
        ));

        // Assinatura de G3 não independente deve falhar fechado.
        let mut forged_g3 = receipt.clone();
        for att in &mut forged_g3.gate_chain {
            if att.gate == GateId::G3 {
                att.independent_safety_plane = false;
            }
        }
        assert!(matches!(
            forged_g3.verify_chain_and_epochs(1, 1),
            Err(ReceiptVerificationError::MissingIndependentG3Signature)
        ));

        // Divergência dual-epoch deve falhar fechado.
        assert!(matches!(
            receipt.verify_chain_and_epochs(2, 1),
            Err(ReceiptVerificationError::EpochMismatch { .. })
        ));
        assert!(matches!(
            receipt.verify_chain_and_epochs(1, 2),
            Err(ReceiptVerificationError::EpochMismatch { .. })
        ));

        // H5 <-> FS: in-flight -> consumed -> replay dispara FS -> R6 -> H5 + L5 + V1.
        let mut ledger = FinalitySequencerLedger::new();
        ledger.begin_in_flight(&receipt, &policy).unwrap();
        assert_eq!(
            ledger.state_of("r0-001"),
            Some(ReceiptConsumptionState::InFlight)
        );
        // Duplicação enquanto in-flight falha fechado.
        let dup_err = ledger.begin_in_flight(&receipt, &policy).unwrap_err();
        assert!(matches!(
            dup_err,
            ReceiptVerificationError::ReplayOrDuplicateDetected { .. }
        ));
        ledger.commit_consumed("r0-001").unwrap();
        assert_eq!(
            ledger.state_of("r0-001"),
            Some(ReceiptConsumptionState::Consumed)
        );
        // Replay após consumed falha fechado e registra H5 + L5 + V1.
        let replay_err = ledger.begin_in_flight(&receipt, &policy).unwrap_err();
        assert!(matches!(
            replay_err,
            ReceiptVerificationError::ReplayOrDuplicateDetected { ref route, .. }
                if route.ring6_stage == "R6" && route.escalate_l5 && route.audit_v1
        ));
        assert!(!ledger.h5_anchored().is_empty());
        assert!(!ledger.l5_escalations().is_empty());
        assert!(!ledger.audit_v1_events().is_empty());
    }

    #[test]
    fn gov2_mandate_enforces_deterministic_subset_and_downgrade() {
        let mandate = Gov2Mandate {
            mandate_id: "gov2-mandate-42".to_string(),
            allowed_action_types: vec!["fetch_url".to_string()],
            allowed_resource_ids: vec!["/weather".to_string()],
            authority_level: "L2".to_string(),
        };
        assert!(mandate
            .verify_tripwire("fetch_url", &["/weather".to_string()])
            .is_ok());

        let err = mandate
            .verify_tripwire("fetch_url", &["/admin".to_string()])
            .unwrap_err();
        assert!(matches!(
            err,
            ReceiptVerificationError::MandateViolation { ref route, .. }
                if route.escalate_l5 && route.audit_v1 && route.downgrade_level == "L1"
        ));
    }
}
