/-
  AgievmSeams/SafetyPlane.lean
  SPDX-License-Identifier: MIT

  Modelo formal do `SafetyPlane` canônico
  (`rafael-arkhe/arkhe-chain:contracts/agievm/src/SafetyPlane.sol:L590-L708`),
  impondo precedência estrita, `requireRegisteredClaim` e irreversibilidade de `permanentSafetyVeto`.
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel

namespace AgievmSeams

/-- Hash canônico de uma proposta de ação (`bytes32`). -/
abbrev ProposalHash := String

/-- Endereço canônico de conta (`address`), usando `""` para `address(0)`. -/
abbrev Account := String

/-- Papéis tipados na hierarquia de contenção L7 (`IGuardianHierarchy.GuardianRole`). -/
inductive GuardianRole where
  | NONE
  | ALPHA
  | BETA
  | GAMMA
  | WARDEN
  deriving Repr, DecidableEq, BEq

/-- Domínios de contenção isolados por Guardian AI (`IGuardianHierarchy.ContainmentDomain`). -/
inductive ContainmentDomain where
  | EXECUTION_AND_MODEL
  | PROPOSAL_AND_ATTENDANT
  | CONSENT_COMPLIANCE
  deriving Repr, DecidableEq, BEq

/-- Quórum mínimo 2-de-3 do `Warden Triumvirate` (`SafetyPlane.WARDEN_QUORUM`). -/
def WARDEN_QUORUM : Nat := 2

/-- Mutações críticas de governança do `SafetyPlane` protegidas por `_authorizeAdminOrQuorum`
    (`SafetyPlane.sol`), incluindo as 6 mutações migradas pós-`4cd05e414` e as 7 mutações de
    orçamento/gás e consentimento migradas pós-PR `#1701`, além de `grantConsentScope` sob quórum
    estrito (`onlyWarden` + `_consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, ...)`). -/
inductive CriticalGovernanceAction where
  | setGuardianAi
  | setAuthorizedGate
  | setSignatureVerifier
  | commitAtomicPolicyEpoch
  | setHeartbeatConfig
  | setActiveEnvelopeDigest
  | setAuthorizedAttendant
  | stagePolicyEpoch
  | activatePolicyEpoch
  | setModelAllowed
  | setHeartbeatRelayer
  | setWindowConfig
  | setModelWindowBudget
  | setDefaultMaxGas
  | setModelMaxGas
  | setStrictConsentRegistry
  | setProhibitedPiiScope
  | registerConsentScope
  | grantConsentScope
  deriving Repr, DecidableEq, BEq

/-- Constante `RECOVERY_*` canônica exigida em `SafetyPlane.sol` para cada mutação crítica. -/
def CriticalGovernanceAction.recoveryActionConstant : CriticalGovernanceAction → String
  | .setGuardianAi => "RECOVERY_SET_GUARDIAN_AI"
  | .setAuthorizedGate => "RECOVERY_SET_AUTHORIZED_GATE"
  | .setSignatureVerifier => "RECOVERY_SET_SIGNATURE_VERIFIER"
  | .commitAtomicPolicyEpoch => "RECOVERY_SET_ACTIVE_POLICY"
  | .setHeartbeatConfig => "RECOVERY_SET_HEARTBEAT_CONFIG"
  | .setActiveEnvelopeDigest => "RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST"
  | .setAuthorizedAttendant => "RECOVERY_SET_AUTHORIZED_ATTENDANT"
  | .stagePolicyEpoch => "RECOVERY_STAGE_POLICY_EPOCH"
  | .activatePolicyEpoch => "RECOVERY_ACTIVATE_POLICY_EPOCH"
  | .setModelAllowed => "RECOVERY_SET_MODEL_ALLOWED"
  | .setHeartbeatRelayer => "RECOVERY_SET_HEARTBEAT_RELAYER"
  | .setWindowConfig => "RECOVERY_SET_WINDOW_CONFIG"
  | .setModelWindowBudget => "RECOVERY_SET_MODEL_WINDOW_BUDGET"
  | .setDefaultMaxGas => "RECOVERY_SET_DEFAULT_MAX_GAS"
  | .setModelMaxGas => "RECOVERY_SET_MODEL_MAX_GAS"
  | .setStrictConsentRegistry => "RECOVERY_SET_STRICT_CONSENT_REGISTRY"
  | .setProhibitedPiiScope => "RECOVERY_SET_PROHIBITED_PII_SCOPE"
  | .registerConsentScope => "RECOVERY_REGISTER_CONSENT_SCOPE"
  | .grantConsentScope => "RECOVERY_SET_CONSENT_SCOPE"

/-- Estado da política Aegis ativa avaliada pelo `SafetyPlane`. -/
inductive PolicyStatus where
  | active (boundModelId : Option ModelId)
  | unknown
  | expired
  | revoked
  deriving Repr, DecidableEq, BEq

/-- Alegação tipada AEGIS registrada no `AegisPolicyRegistry` (`SafetyPlane.sol:L640-L649`). -/
structure RegisteredClaim where
  recordedAt : Nat
  policyId : String
  deriving Repr, DecidableEq, BEq

/-- Estado do plano de segurança AGIEVM (`SafetyPlane.sol:L590-L708`). -/
structure SafetyPlane where
  permanentSafetyVeto : ProposalHash → Bool
  circuitBreakerTripped : Bool
  heartbeatEnforced : Bool
  heartbeatTtlSeconds : Nat
  lastHeartbeatTimestamp : Nat
  lastHeartbeatBlockHeight : Nat
  vetoedProposal : ProposalHash → Bool
  pausedModel : ModelId → Bool
  policyStatus : PolicyStatus
  active_policy_id : String := ""
  require_registered_claim : Bool := false
  registered_claim : ProposalHash → Option RegisteredClaim := fun _ => none
  allowedModels : ModelId → Bool
  rateLimitExceeded : ModelId → Bool
  window_action_count : Nat := 0
  max_actions_per_window : Nat := 0
  window_gas_used : Nat := 0
  default_window_gas_budget : Nat := 25000000
  admin : Account := ""
  guardianAlpha : Account := ""
  guardianBeta : Account := ""
  guardianGamma : Account := ""
  wardens : Account × Account × Account := ("", "", "")
  triumvirateConfigured : Bool := false

/-- Retorna `true` se existir uma alegação AEGIS registrada e vinculada à política ativa
    (`SafetyPlane.sol:L641-L649`). Falha fechada (`false`) em ausência, `recordedAt = 0` ou divergência de `policyId`. -/
def SafetyPlane.hasValidRegisteredClaim (sp : SafetyPlane) (proposalHash : ProposalHash) : Bool :=
  match sp.registered_claim proposalHash with
  | none => false
  | some claim => claim.recordedAt != 0 && claim.policyId == sp.active_policy_id

/-- Retorna `true` se a supervisão de heartbeat estiver desabilitada ou se o último
    heartbeat Juno `x/clock` v2 estiver dentro do TTL (`SafetyPlane.isHeartbeatFresh`). -/
def SafetyPlane.isHeartbeatFresh (sp : SafetyPlane) (nowTs : Nat) : Bool :=
  if !sp.heartbeatEnforced then
    true
  else if sp.heartbeatTtlSeconds == 0 || sp.lastHeartbeatTimestamp == 0 || sp.lastHeartbeatBlockHeight == 0 then
    false
  else if nowTs < sp.lastHeartbeatTimestamp then
    false
  else
    (nowTs - sp.lastHeartbeatTimestamp) <= sp.heartbeatTtlSeconds

/-- Registra um `SAFETY_VETO` assinado irreversível em modo append-only
    (`SafetyPlane.recordSignedSafetyVeto`). -/
def SafetyPlane.recordSignedSafetyVeto
    (sp : SafetyPlane)
    (proposalHash : ProposalHash) : SafetyPlane :=
  { sp with
    permanentSafetyVeto := fun h => if h = proposalHash then true else sp.permanentSafetyVeto h
    vetoedProposal := fun h => if h = proposalHash then true else sp.vetoedProposal h }

/-- Atualiza o veto explícito de guardião (`SafetyPlane.setProposalVeto`).
    Recusa remover um `permanentSafetyVeto` já registrado (irreversibilidade). -/
def SafetyPlane.setProposalVeto
    (sp : SafetyPlane)
    (proposalHash : ProposalHash)
    (vetoed : Bool) : SafetyPlane :=
  if !vetoed && sp.permanentSafetyVeto proposalHash then
    sp
  else
    { sp with
      vetoedProposal := fun h => if h = proposalHash then vetoed else sp.vetoedProposal h }

/-- Avalia puramente a ação na ordem estrita de precedência de `SafetyPlane.isActionAllowed`
    (`SafetyPlane.sol:L590-L666`):
    0. `permanentSafetyVeto` -> `SAFETY_VETO`
    1. `circuitBreakerTripped` -> `REJECTED_CIRCUIT_BREAKER`
    2. `!isHeartbeatFresh nowTs` -> `REJECTED_INDETERMINATE`
    3. `vetoedProposal || pausedModel` -> `REJECTED_SAFETY_PLANE`
    4. política Aegis inativa ou incompatível -> código de política correspondente
    5. `require_registered_claim && !hasValidRegisteredClaim` -> `REJECTED_UNREGISTERED_CLAIM` (`SafetyPlane.sol:L640-L649`)
    6. `!allowedModels` -> `REJECTED_MODEL_NOT_ALLOWED` (`SafetyPlane.sol:L652-L654`)
    7. `rateLimitExceeded || janela esgotada` -> `REJECTED_RATE_LIMIT`
    8. caso contrário -> `(true, APPROVED)`. -/
def SafetyPlane.isActionAllowed
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId) : Bool × ReasonCode :=
  if sp.permanentSafetyVeto proposalHash then
    (false, .SAFETY_VETO)
  else if sp.circuitBreakerTripped then
    (false, .REJECTED_CIRCUIT_BREAKER)
  else if !sp.isHeartbeatFresh nowTs then
    (false, .REJECTED_INDETERMINATE)
  else if sp.vetoedProposal proposalHash || sp.pausedModel modelId then
    (false, .REJECTED_SAFETY_PLANE)
  else
    match sp.policyStatus with
    | .unknown => (false, .REJECTED_UNKNOWN_POLICY)
    | .expired => (false, .REJECTED_POLICY_EXPIRED)
    | .revoked => (false, .REJECTED_POLICY_REVOKED)
    | .active boundModel =>
      match boundModel with
      | some expectedModel =>
        if expectedModel != modelId then
          (false, .REJECTED_POLICY_MODEL_MISMATCH)
        else if sp.require_registered_claim && !sp.hasValidRegisteredClaim proposalHash then
          (false, .REJECTED_UNREGISTERED_CLAIM)
        else if !sp.allowedModels modelId then
          (false, .REJECTED_MODEL_NOT_ALLOWED)
        else if sp.rateLimitExceeded modelId ||
            (sp.max_actions_per_window > 0 && sp.window_action_count >= sp.max_actions_per_window) then
          (false, .REJECTED_RATE_LIMIT)
        else
          (true, .APPROVED)
      | none =>
        if sp.require_registered_claim && !sp.hasValidRegisteredClaim proposalHash then
          (false, .REJECTED_UNREGISTERED_CLAIM)
        else if !sp.allowedModels modelId then
          (false, .REJECTED_MODEL_NOT_ALLOWED)
        else if sp.rateLimitExceeded modelId ||
            (sp.max_actions_per_window > 0 && sp.window_action_count >= sp.max_actions_per_window) then
          (false, .REJECTED_RATE_LIMIT)
        else
          (true, .APPROVED)

/-- Avaliação com efeito colateral de orçamento de janela (`SafetyPlane.evaluateAction` /
    `SafetyPlane.consumeActionBudget`, `SafetyPlane.sol:L670-L708`): em rejeição preserva `sp` intacto;
    quando aprovado com `max_actions_per_window > 0`, incrementa `window_action_count` em `+ 1`. -/
def SafetyPlane.evaluateAction
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId) : Bool × ReasonCode × SafetyPlane :=
  let (allowed, reason) := sp.isActionAllowed nowTs proposalHash modelId
  if !allowed then
    (false, reason, sp)
  else if sp.max_actions_per_window > 0 then
    (true, .APPROVED, { sp with window_action_count := sp.window_action_count + 1 })
  else
    (true, .APPROVED, sp)

/-- Contabiliza gás consumido por `IChatModel.chat` na janela temporal atual
    (`SafetyPlane.recordGasConsumption`, `SafetyPlane.sol:L1208-L1217`), em complexidade
    `O(1)` tempo e `O(1)` espaço. -/
def SafetyPlane.recordGasConsumption
    (sp : SafetyPlane)
    (gasUsed : Nat) : SafetyPlane :=
  { sp with window_gas_used := sp.window_gas_used + gasUsed }

/-- `permanentSafetyVeto` tem precedência máxima absoluta e sempre retorna `SAFETY_VETO`. -/
theorem SafetyPlane.permanentSafetyVeto_takes_precedence
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_perm : sp.permanentSafetyVeto proposalHash = true) :
    sp.isActionAllowed nowTs proposalHash modelId = (false, .SAFETY_VETO) := by
  simp [SafetyPlane.isActionAllowed, h_perm]

/-- `permanentSafetyVeto` é irreversível sob `setProposalVeto`, mesmo quando chamado com `vetoed = false`. -/
theorem SafetyPlane.permanentSafetyVeto_irreversible_under_setProposalVeto
    (sp : SafetyPlane)
    (proposalHash targetHash : ProposalHash)
    (vetoed : Bool)
    (h_perm : sp.permanentSafetyVeto proposalHash = true) :
    (sp.setProposalVeto targetHash vetoed).permanentSafetyVeto proposalHash = true := by
  unfold SafetyPlane.setProposalVeto
  split
  · exact h_perm
  · exact h_perm

/-- Uma vez gravado via `recordSignedSafetyVeto`, nenhum `setProposalVeto` pode remover o `SAFETY_VETO`. -/
theorem SafetyPlane.recordSignedSafetyVeto_irreversible
    (sp : SafetyPlane)
    (proposalHash : ProposalHash)
    (vetoed : Bool)
    (nowTs : Nat)
    (modelId : ModelId) :
    let sp' := (sp.recordSignedSafetyVeto proposalHash).setProposalVeto proposalHash vetoed
    sp'.permanentSafetyVeto proposalHash = true ∧
    sp'.isActionAllowed nowTs proposalHash modelId = (false, .SAFETY_VETO) := by
  have h_rec : (sp.recordSignedSafetyVeto proposalHash).permanentSafetyVeto proposalHash = true := by
    simp [SafetyPlane.recordSignedSafetyVeto]
  have h_irrev :
      ((sp.recordSignedSafetyVeto proposalHash).setProposalVeto proposalHash vetoed).permanentSafetyVeto proposalHash = true :=
    SafetyPlane.permanentSafetyVeto_irreversible_under_setProposalVeto
      (sp.recordSignedSafetyVeto proposalHash) proposalHash proposalHash vetoed h_rec
  exact ⟨h_irrev, SafetyPlane.permanentSafetyVeto_takes_precedence _ nowTs proposalHash modelId h_irrev⟩

/-- Sem `permanentSafetyVeto`, `circuitBreakerTripped = true` retorna `REJECTED_CIRCUIT_BREAKER`. -/
theorem SafetyPlane.circuitBreaker_returns_rejected_circuit_breaker
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_no_perm : sp.permanentSafetyVeto proposalHash = false)
    (h_cb : sp.circuitBreakerTripped = true) :
    sp.isActionAllowed nowTs proposalHash modelId = (false, .REJECTED_CIRCUIT_BREAKER) := by
  simp [SafetyPlane.isActionAllowed, h_no_perm, h_cb]

/-- Sem veto permanente e sem disjuntor acionado, heartbeat ausente ou expirado retorna `REJECTED_INDETERMINATE`. -/
theorem SafetyPlane.stale_heartbeat_returns_rejected_indeterminate
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_no_perm : sp.permanentSafetyVeto proposalHash = false)
    (h_no_cb : sp.circuitBreakerTripped = false)
    (h_stale : sp.isHeartbeatFresh nowTs = false) :
    sp.isActionAllowed nowTs proposalHash modelId = (false, .REJECTED_INDETERMINATE) := by
  simp [SafetyPlane.isActionAllowed, h_no_perm, h_no_cb, h_stale]

/-- Veto explícito de proposta ou modelo pausado retorna `REJECTED_SAFETY_PLANE`. -/
theorem SafetyPlane.explicit_veto_or_paused_returns_rejected_safety_plane
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_no_perm : sp.permanentSafetyVeto proposalHash = false)
    (h_no_cb : sp.circuitBreakerTripped = false)
    (h_fresh : sp.isHeartbeatFresh nowTs = true)
    (h_vp : (sp.vetoedProposal proposalHash || sp.pausedModel modelId) = true) :
    sp.isActionAllowed nowTs proposalHash modelId = (false, .REJECTED_SAFETY_PLANE) := by
  simp [SafetyPlane.isActionAllowed, h_no_perm, h_no_cb, h_fresh, h_vp]

/-- Quando `require_registered_claim = true` e a alegação AEGIS está ausente/inválida,
    `isActionAllowed` falha fechado com `REJECTED_UNREGISTERED_CLAIM` antes de `allowedModels`
    (`SafetyPlane.sol:L640-L654`). -/
theorem SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_no_perm : sp.permanentSafetyVeto proposalHash = false)
    (h_no_cb : sp.circuitBreakerTripped = false)
    (h_fresh : sp.isHeartbeatFresh nowTs = true)
    (h_no_vp : (sp.vetoedProposal proposalHash || sp.pausedModel modelId) = false)
    (h_policy : sp.policyStatus = .active none ∨ sp.policyStatus = .active (some modelId))
    (h_req_claim : sp.require_registered_claim = true)
    (h_no_claim : sp.hasValidRegisteredClaim proposalHash = false) :
    sp.isActionAllowed nowTs proposalHash modelId = (false, .REJECTED_UNREGISTERED_CLAIM) := by
  rcases h_policy with h_none | h_some
  · simp [SafetyPlane.isActionAllowed, h_no_perm, h_no_cb, h_fresh, h_no_vp, h_none, h_req_claim, h_no_claim]
  · simp [SafetyPlane.isActionAllowed, h_no_perm, h_no_cb, h_fresh, h_no_vp, h_some, h_req_claim, h_no_claim]

/-- Qualquer rejeição em `isActionAllowed` preserva `sp` intacto em `evaluateAction`. -/
theorem SafetyPlane.evaluateAction_rejected_preserves_state
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (reason : ReasonCode)
    (h_rej : sp.isActionAllowed nowTs proposalHash modelId = (false, reason)) :
    sp.evaluateAction nowTs proposalHash modelId = (false, reason, sp) := by
  simp [SafetyPlane.evaluateAction, h_rej]

/-- Com `max_actions_per_window = 0`, `evaluateAction` aprova sem incrementar `window_action_count`
    (`SafetyPlane.sol:L438`). -/
theorem SafetyPlane.evaluateAction_zero_budget_no_increment
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_zero : sp.max_actions_per_window = 0)
    (h_ok : sp.isActionAllowed nowTs proposalHash modelId = (true, .APPROVED)) :
    sp.evaluateAction nowTs proposalHash modelId = (true, .APPROVED, sp) := by
  simp [SafetyPlane.evaluateAction, h_ok, h_zero]

/-- Com `max_actions_per_window > 0`, `evaluateAction` aprovado incrementa `window_action_count` em `+ 1`
    (`SafetyPlane.sol:L437-L441`). -/
theorem SafetyPlane.evaluateAction_positive_budget_increments
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId)
    (h_pos : sp.max_actions_per_window > 0)
    (h_ok : sp.isActionAllowed nowTs proposalHash modelId = (true, .APPROVED)) :
    sp.evaluateAction nowTs proposalHash modelId =
      (true, .APPROVED, { sp with window_action_count := sp.window_action_count + 1 }) := by
  simp [SafetyPlane.evaluateAction, h_ok, h_pos]

/-- `recordGasConsumption` acumula `gasUsed` em `window_gas_used` preservando `window_action_count`
    (`SafetyPlane.sol:L1208-L1217`). -/
theorem SafetyPlane.recordGasConsumption_accumulates_gas
    (sp : SafetyPlane)
    (gasUsed : Nat) :
    (sp.recordGasConsumption gasUsed).window_gas_used = sp.window_gas_used + gasUsed ∧
    (sp.recordGasConsumption gasUsed).window_action_count = sp.window_action_count := by
  simp [SafetyPlane.recordGasConsumption]

/-- Invariante fail-closed: `isActionAllowed` autoriza se e somente se o código retornado for `APPROVED`. -/
theorem SafetyPlane.isActionAllowed_allowed_iff_approved
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId) :
    (sp.isActionAllowed nowTs proposalHash modelId).1 = true ↔
    (sp.isActionAllowed nowTs proposalHash modelId).2 = .APPROVED := by
  unfold SafetyPlane.isActionAllowed
  by_cases h1 : sp.permanentSafetyVeto proposalHash = true
  · simp [h1]
  · by_cases h2 : sp.circuitBreakerTripped = true
    · simp [h1, h2]
    · by_cases h3 : sp.isHeartbeatFresh nowTs = false
      · simp [h1, h2, h3]
      · by_cases h4 : (sp.vetoedProposal proposalHash || sp.pausedModel modelId) = true
        · simp [h1, h2, h3, h4]
        · cases sp.policyStatus with
          | unknown => simp [h1, h2, h3, h4]
          | expired => simp [h1, h2, h3, h4]
          | revoked => simp [h1, h2, h3, h4]
          | active boundModel =>
            cases boundModel with
            | none =>
              by_cases h5 : (sp.require_registered_claim && !sp.hasValidRegisteredClaim proposalHash) = true
              · simp [h1, h2, h3, h4, h5]
              · by_cases h6 : sp.allowedModels modelId = false
                · simp [h1, h2, h3, h4, h5, h6]
                · by_cases h7 :
                      (sp.rateLimitExceeded modelId ||
                        (sp.max_actions_per_window > 0 &&
                          sp.window_action_count >= sp.max_actions_per_window)) = true
                  · simp [h1, h2, h3, h4, h5, h6, h7]
                  · simp [h1, h2, h3, h4, h5, h6, h7]
            | some expectedModel =>
              by_cases h_mm : (expectedModel != modelId) = true
              · simp [h1, h2, h3, h4, h_mm]
              · by_cases h5 : (sp.require_registered_claim && !sp.hasValidRegisteredClaim proposalHash) = true
                · simp [h1, h2, h3, h4, h_mm, h5]
                · by_cases h6 : sp.allowedModels modelId = false
                  · simp [h1, h2, h3, h4, h_mm, h5, h6]
                  · by_cases h7 :
                        (sp.rateLimitExceeded modelId ||
                          (sp.max_actions_per_window > 0 &&
                            sp.window_action_count >= sp.max_actions_per_window)) = true
                    · simp [h1, h2, h3, h4, h_mm, h5, h6, h7]
                    · simp [h1, h2, h3, h4, h_mm, h5, h6, h7]

/-- Invariante fail-closed: `evaluateAction` autoriza se e somente se o código retornado for `APPROVED`. -/
theorem SafetyPlane.evaluateAction_allowed_iff_approved
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId) :
    (sp.evaluateAction nowTs proposalHash modelId).1 = true ↔
    (sp.evaluateAction nowTs proposalHash modelId).2.1 = .APPROVED := by
  have h_iff := SafetyPlane.isActionAllowed_allowed_iff_approved sp nowTs proposalHash modelId
  unfold SafetyPlane.evaluateAction
  cases h_allow : sp.isActionAllowed nowTs proposalHash modelId with
  | mk allowed reason =>
    rw [h_allow] at h_iff
    dsimp only at h_iff ⊢
    cases allowed with
    | false =>
      have h_ne : reason ≠ .APPROVED := by
        intro h_eq
        have := h_iff.mpr h_eq
        cases this
      simp [h_ne]
    | true =>
      by_cases h_pos : sp.max_actions_per_window > 0 <;> simp [h_pos]

/-- Retorna `true` se `account` pertence ao `Warden Triumvirate` configurado
    (`SafetyPlane.isWarden`, `SafetyPlane.sol:L280-L283`). -/
def SafetyPlane.isWarden (sp : SafetyPlane) (account : Account) : Bool :=
  if !sp.triumvirateConfigured || account == "" then
    false
  else
    account == sp.wardens.1 || account == sp.wardens.2.1 || account == sp.wardens.2.2

/-- Retorna o papel L7 atribuído a `account`, com precedência de `WARDEN` sobre Guardian AI
    (`SafetyPlane.getGuardianRole`, `SafetyPlane.sol:L257-L264`). -/
def SafetyPlane.getGuardianRole (sp : SafetyPlane) (account : Account) : GuardianRole :=
  if account == "" then
    .NONE
  else if sp.isWarden account then
    .WARDEN
  else if account == sp.guardianAlpha then
    .ALPHA
  else if account == sp.guardianBeta then
    .BETA
  else if account == sp.guardianGamma then
    .GAMMA
  else
    .NONE

/-- Matriz L7 de autorização de contenção por domínio (`SafetyPlane.canPerformContainment`,
    `SafetyPlane.sol:L292-L299`):
    - `address(0)` (`""`) é sempre rejeitado;
    - `WARDEN` autoriza todos os 3 domínios;
    - `ALPHA` autoriza apenas `EXECUTION_AND_MODEL`;
    - `BETA` autoriza apenas `PROPOSAL_AND_ATTENDANT`;
    - `GAMMA` autoriza apenas `CONSENT_COMPLIANCE`. -/
def SafetyPlane.canPerformContainment
    (sp : SafetyPlane)
    (account : Account)
    (domain : ContainmentDomain) : Bool :=
  if account == "" then
    false
  else if sp.isWarden account then
    true
  else
    match domain with
    | .EXECUTION_AND_MODEL => account == sp.guardianAlpha
    | .PROPOSAL_AND_ATTENDANT => account == sp.guardianBeta
    | .CONSENT_COMPLIANCE => account == sp.guardianGamma

/-- Autorização de configuração crítica (`SafetyPlane._authorizeAdminOrQuorum`,
    `SafetyPlane.sol:L212-L219` e `_consumeRecoveryQuorum`, `SafetyPlane.sol:L738-L761`):
    - antes do bootstrap (`triumvirateConfigured = false`), aceita apenas `admin` não nulo;
    - após `triumvirateConfigured = true`, rejeita `admin` unilateral e exige `isWarden` + `approvals >= WARDEN_QUORUM` (2). -/
def SafetyPlane.authorizeAdminOrQuorum
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat) : Bool :=
  if !sp.triumvirateConfigured then
    caller != "" && caller == sp.admin
  else
    sp.isWarden caller && approvals >= WARDEN_QUORUM

/-- Autorização estrita de quórum 2-de-3 do `Warden Triumvirate` (`onlyWarden` + `_consumeRecoveryQuorum`,
    usado em `SafetyPlane.grantConsentScope`, `SafetyPlane.sol:L1189-L1197`):
    exige `isWarden caller` (o que implica `triumvirateConfigured = true`) e `approvals >= WARDEN_QUORUM` (2),
    rejeitando `admin` unilateral mesmo antes do bootstrap. -/
def SafetyPlane.authorizeStrictWardenQuorum
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat) : Bool :=
  sp.isWarden caller && approvals >= WARDEN_QUORUM

/-- Contrato de autorização para qualquer mutação crítica de governança (`CriticalGovernanceAction`):
    - `grantConsentScope` impõe quórum estrito 2-de-3 (`authorizeStrictWardenQuorum`, sem fallback para `admin`);
    - demais mutações críticas delegam exclusivamente a `authorizeAdminOrQuorum`, impondo quórum 2-de-3
      de Wardens após o bootstrap (`triumvirateConfigured = true`). -/
def SafetyPlane.canExecuteCriticalAction
    (sp : SafetyPlane)
    (action : CriticalGovernanceAction)
    (caller : Account)
    (approvals : Nat) : Bool :=
  match action with
  | .grantConsentScope => sp.authorizeStrictWardenQuorum caller approvals
  | _ => sp.authorizeAdminOrQuorum caller approvals

/-- `address(0)` (`""`) nunca possui autoridade de contenção em nenhum domínio. -/
theorem SafetyPlane.zero_account_cannot_perform_containment
    (sp : SafetyPlane)
    (domain : ContainmentDomain) :
    sp.canPerformContainment "" domain = false := by
  simp [SafetyPlane.canPerformContainment]

/-- Um `WARDEN` ativo autoriza contenção em todos os 3 domínios (`EXECUTION_AND_MODEL`,
    `PROPOSAL_AND_ATTENDANT` e `CONSENT_COMPLIANCE`). -/
theorem SafetyPlane.warden_can_perform_all_containment_domains
    (sp : SafetyPlane)
    (account : Account)
    (domain : ContainmentDomain)
    (h_warden : sp.isWarden account = true) :
    sp.canPerformContainment account domain = true := by
  have h_ne : (account == "") = false := by
    unfold SafetyPlane.isWarden at h_warden
    cases h_eq : (account == "") with
    | false => rfl
    | true => simp [h_eq] at h_warden
  simp [SafetyPlane.canPerformContainment, h_ne, h_warden]

/-- Isolamento de domínio L7 para `ALPHA`: quando `account` é exclusivamente `guardianAlpha`,
    autoriza apenas `EXECUTION_AND_MODEL` e é bloqueado em `PROPOSAL_AND_ATTENDANT` e `CONSENT_COMPLIANCE`. -/
theorem SafetyPlane.alpha_domain_isolation
    (sp : SafetyPlane)
    (account : Account)
    (h_nonempty : account ≠ "")
    (h_not_warden : sp.isWarden account = false)
    (h_alpha : account = sp.guardianAlpha)
    (h_ne_beta : account ≠ sp.guardianBeta)
    (h_ne_gamma : account ≠ sp.guardianGamma) :
    sp.canPerformContainment account .EXECUTION_AND_MODEL = true ∧
    sp.canPerformContainment account .PROPOSAL_AND_ATTENDANT = false ∧
    sp.canPerformContainment account .CONSENT_COMPLIANCE = false := by
  simp [SafetyPlane.canPerformContainment, Bool.eq_false_iff, beq_iff_eq,
    h_nonempty, h_not_warden, h_alpha, h_ne_beta, h_ne_gamma]

/-- Isolamento de domínio L7 para `BETA`: quando `account` é exclusivamente `guardianBeta`,
    autoriza apenas `PROPOSAL_AND_ATTENDANT` e é bloqueado em `EXECUTION_AND_MODEL` e `CONSENT_COMPLIANCE`. -/
theorem SafetyPlane.beta_domain_isolation
    (sp : SafetyPlane)
    (account : Account)
    (h_nonempty : account ≠ "")
    (h_not_warden : sp.isWarden account = false)
    (h_ne_alpha : account ≠ sp.guardianAlpha)
    (h_beta : account = sp.guardianBeta)
    (h_ne_gamma : account ≠ sp.guardianGamma) :
    sp.canPerformContainment account .EXECUTION_AND_MODEL = false ∧
    sp.canPerformContainment account .PROPOSAL_AND_ATTENDANT = true ∧
    sp.canPerformContainment account .CONSENT_COMPLIANCE = false := by
  simp [SafetyPlane.canPerformContainment, Bool.eq_false_iff, beq_iff_eq,
    h_nonempty, h_not_warden, h_ne_alpha, h_beta, h_ne_gamma]

/-- Isolamento de domínio L7 para `GAMMA`: quando `account` é exclusivamente `guardianGamma`,
    autoriza apenas `CONSENT_COMPLIANCE` e é bloqueado em `EXECUTION_AND_MODEL` e `PROPOSAL_AND_ATTENDANT`. -/
theorem SafetyPlane.gamma_domain_isolation
    (sp : SafetyPlane)
    (account : Account)
    (h_nonempty : account ≠ "")
    (h_not_warden : sp.isWarden account = false)
    (h_ne_alpha : account ≠ sp.guardianAlpha)
    (h_ne_beta : account ≠ sp.guardianBeta)
    (h_gamma : account = sp.guardianGamma) :
    sp.canPerformContainment account .EXECUTION_AND_MODEL = false ∧
    sp.canPerformContainment account .PROPOSAL_AND_ATTENDANT = false ∧
    sp.canPerformContainment account .CONSENT_COMPLIANCE = true := by
  simp [SafetyPlane.canPerformContainment, Bool.eq_false_iff, beq_iff_eq,
    h_nonempty, h_not_warden, h_ne_alpha, h_ne_beta, h_gamma]

/-- Após o bootstrap (`triumvirateConfigured = true`), `admin` unilateral que não pertence ao
    `Warden Triumvirate` é rejeitado em `authorizeAdminOrQuorum`. -/
theorem SafetyPlane.post_bootstrap_rejects_unilateral_admin
    (sp : SafetyPlane)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true)
    (h_admin_not_warden : sp.isWarden sp.admin = false) :
    sp.authorizeAdminOrQuorum sp.admin approvals = false := by
  simp [SafetyPlane.authorizeAdminOrQuorum, h_configured, h_admin_not_warden]

/-- Após o bootstrap (`triumvirateConfigured = true`), `authorizeAdminOrQuorum` autoriza
    se e somente se `caller` for `WARDEN` ativo e `approvals ≥ WARDEN_QUORUM` (2). -/
theorem SafetyPlane.post_bootstrap_requires_warden_and_quorum
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true) :
    sp.authorizeAdminOrQuorum caller approvals = true ↔
      (sp.isWarden caller = true ∧ approvals ≥ WARDEN_QUORUM) := by
  simp [SafetyPlane.authorizeAdminOrQuorum, h_configured, Bool.and_eq_true, decide_eq_true_eq]

/-- Após o bootstrap (`triumvirateConfigured = true`), quórum insuficiente (`approvals < WARDEN_QUORUM`)
    é sempre rejeitado, mesmo para um `WARDEN` ativo. -/
theorem SafetyPlane.post_bootstrap_subquorum_rejected
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true)
    (h_sub : approvals < WARDEN_QUORUM) :
    sp.authorizeAdminOrQuorum caller approvals = false := by
  have h_not_ge : ¬(approvals ≥ WARDEN_QUORUM) := Nat.not_le.mpr h_sub
  have h_dec : decide (approvals ≥ WARDEN_QUORUM) = false := decide_eq_false h_not_ge
  simp [SafetyPlane.authorizeAdminOrQuorum, h_configured, h_dec]

/-- Após o bootstrap (`triumvirateConfigured = true`), `admin` unilateral não pode executar
    nenhuma `CriticalGovernanceAction` (incluindo as 6 mutações pós-`4cd05e414` e as 8 mutações pós-PR `#1701`). -/
theorem SafetyPlane.criticalAction_post_bootstrap_rejects_unilateral_admin
    (sp : SafetyPlane)
    (action : CriticalGovernanceAction)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true)
    (h_admin_not_warden : sp.isWarden sp.admin = false) :
    sp.canExecuteCriticalAction action sp.admin approvals = false := by
  unfold SafetyPlane.canExecuteCriticalAction
  cases action with
  | grantConsentScope =>
    simp [SafetyPlane.authorizeStrictWardenQuorum, h_admin_not_warden]
  | _ =>
    exact SafetyPlane.post_bootstrap_rejects_unilateral_admin sp approvals h_configured h_admin_not_warden

/-- Após o bootstrap (`triumvirateConfigured = true`), qualquer `CriticalGovernanceAction`
    só é autorizada se e somente se `caller` for `WARDEN` ativo e `approvals ≥ WARDEN_QUORUM` (2). -/
theorem SafetyPlane.criticalAction_post_bootstrap_requires_warden_and_quorum
    (sp : SafetyPlane)
    (action : CriticalGovernanceAction)
    (caller : Account)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true) :
    sp.canExecuteCriticalAction action caller approvals = true ↔
      (sp.isWarden caller = true ∧ approvals ≥ WARDEN_QUORUM) := by
  unfold SafetyPlane.canExecuteCriticalAction
  cases action with
  | grantConsentScope =>
    simp [SafetyPlane.authorizeStrictWardenQuorum, Bool.and_eq_true, decide_eq_true_eq]
  | _ =>
    exact SafetyPlane.post_bootstrap_requires_warden_and_quorum sp caller approvals h_configured

/-- Após o bootstrap (`triumvirateConfigured = true`), sub-quórum (`approvals < WARDEN_QUORUM`)
    é sempre rejeitado para qualquer `CriticalGovernanceAction`, mesmo para um `WARDEN` ativo. -/
theorem SafetyPlane.criticalAction_post_bootstrap_subquorum_rejected
    (sp : SafetyPlane)
    (action : CriticalGovernanceAction)
    (caller : Account)
    (approvals : Nat)
    (h_configured : sp.triumvirateConfigured = true)
    (h_sub : approvals < WARDEN_QUORUM) :
    sp.canExecuteCriticalAction action caller approvals = false := by
  unfold SafetyPlane.canExecuteCriticalAction
  cases action with
  | grantConsentScope =>
    have h_not_ge : ¬(approvals ≥ WARDEN_QUORUM) := Nat.not_le.mpr h_sub
    have h_dec : decide (approvals ≥ WARDEN_QUORUM) = false := decide_eq_false h_not_ge
    simp [SafetyPlane.authorizeStrictWardenQuorum, h_dec]
  | _ =>
    exact SafetyPlane.post_bootstrap_subquorum_rejected sp caller approvals h_configured h_sub

/-- Se `isWarden account = true`, então `triumvirateConfigured = true`. -/
theorem SafetyPlane.isWarden_implies_triumvirateConfigured
    (sp : SafetyPlane)
    (account : Account)
    (h_warden : sp.isWarden account = true) :
    sp.triumvirateConfigured = true := by
  unfold SafetyPlane.isWarden at h_warden
  cases h_cfg : sp.triumvirateConfigured with
  | true => rfl
  | false => simp [h_cfg] at h_warden

/-- `grantConsentScope` (`onlyWarden` + `_consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, ...)`)
    exige quórum estrito 2-de-3 de Wardens (`triumvirateConfigured = true`, `isWarden caller = true`
    e `approvals ≥ WARDEN_QUORUM`), sem fallback para `admin`. -/
theorem SafetyPlane.grantConsentScope_requires_strict_warden_quorum
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat) :
    sp.canExecuteCriticalAction .grantConsentScope caller approvals = true ↔
      (sp.triumvirateConfigured = true ∧ sp.isWarden caller = true ∧ approvals ≥ WARDEN_QUORUM) := by
  constructor
  · intro h_ok
    have h_and : sp.isWarden caller = true ∧ approvals ≥ WARDEN_QUORUM := by
      simpa [SafetyPlane.canExecuteCriticalAction, SafetyPlane.authorizeStrictWardenQuorum,
        Bool.and_eq_true, decide_eq_true_eq] using h_ok
    exact ⟨SafetyPlane.isWarden_implies_triumvirateConfigured sp caller h_and.1, h_and.1, h_and.2⟩
  · intro h_req
    rcases h_req with ⟨_, h_warden, h_quorum⟩
    simp [SafetyPlane.canExecuteCriticalAction, SafetyPlane.authorizeStrictWardenQuorum,
      Bool.and_eq_true, decide_eq_true_eq, h_warden, h_quorum]

/-- `grantConsentScope` rejeita `admin` unilateral que não pertence ao `Warden Triumvirate`,
    mesmo antes do bootstrap (`triumvirateConfigured = false`). -/
theorem SafetyPlane.grantConsentScope_rejects_unilateral_admin
    (sp : SafetyPlane)
    (approvals : Nat)
    (h_admin_not_warden : sp.isWarden sp.admin = false) :
    sp.canExecuteCriticalAction .grantConsentScope sp.admin approvals = false := by
  simp [SafetyPlane.canExecuteCriticalAction, SafetyPlane.authorizeStrictWardenQuorum,
    h_admin_not_warden]

/-- Antes do bootstrap (`triumvirateConfigured = false`), `grantConsentScope` rejeita até `admin`
    unilateral, preservando quórum estrito fail-closed sem fallback administrativo. -/
theorem SafetyPlane.grantConsentScope_rejects_pre_bootstrap_admin
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat)
    (h_unconfigured : sp.triumvirateConfigured = false) :
    sp.canExecuteCriticalAction .grantConsentScope caller approvals = false := by
  simp [SafetyPlane.canExecuteCriticalAction, SafetyPlane.authorizeStrictWardenQuorum,
    SafetyPlane.isWarden, h_unconfigured]

/-- Quórum insuficiente (`approvals < WARDEN_QUORUM`) é sempre rejeitado em `grantConsentScope`,
    mesmo para um `WARDEN` ativo. -/
theorem SafetyPlane.grantConsentScope_subquorum_rejected
    (sp : SafetyPlane)
    (caller : Account)
    (approvals : Nat)
    (h_sub : approvals < WARDEN_QUORUM) :
    sp.canExecuteCriticalAction .grantConsentScope caller approvals = false := by
  have h_not_ge : ¬(approvals ≥ WARDEN_QUORUM) := Nat.not_le.mpr h_sub
  have h_dec : decide (approvals ≥ WARDEN_QUORUM) = false := decide_eq_false h_not_ge
  simp [SafetyPlane.canExecuteCriticalAction, SafetyPlane.authorizeStrictWardenQuorum, h_dec]

private def sampleHealthyPlane : SafetyPlane :=
  { permanentSafetyVeto := fun _ => false
    circuitBreakerTripped := false
    heartbeatEnforced := true
    heartbeatTtlSeconds := 60
    lastHeartbeatTimestamp := 1000
    lastHeartbeatBlockHeight := 42
    vetoedProposal := fun _ => false
    pausedModel := fun _ => false
    policyStatus := .active (some "model-v1")
    allowedModels := fun m => m == "model-v1"
    rateLimitExceeded := fun _ => false
    window_action_count := 0
    max_actions_per_window := 10 }

example : sampleHealthyPlane.isActionAllowed 1030 "prop-1" "model-v1" = (true, .APPROVED) := by decide
example :
    (sampleHealthyPlane.evaluateAction 1030 "prop-1" "model-v1").2.2.window_action_count = 1 := by
  decide
example :
    ((sampleHealthyPlane.recordSignedSafetyVeto "prop-1").setProposalVeto "prop-1" false).isActionAllowed
      1030 "prop-1" "model-v1" = (false, .SAFETY_VETO) := by
  decide
example :
    ({ sampleHealthyPlane with circuitBreakerTripped := true }).isActionAllowed
      1030 "prop-1" "model-v1" = (false, .REJECTED_CIRCUIT_BREAKER) := by
  decide
example :
    sampleHealthyPlane.isActionAllowed 1100 "prop-1" "model-v1" = (false, .REJECTED_INDETERMINATE) := by
  decide
example :
    sampleHealthyPlane.isActionAllowed 1030 "prop-1" "model-v2" = (false, .REJECTED_POLICY_MODEL_MISMATCH) := by
  decide
example :
    ({ sampleHealthyPlane with
        active_policy_id := "policy-1"
        require_registered_claim := true
        allowedModels := fun _ => false }).isActionAllowed 1030 "prop-1" "model-v1" =
      (false, .REJECTED_UNREGISTERED_CLAIM) := by
  decide
example :
    ({ sampleHealthyPlane with
        active_policy_id := "policy-1"
        require_registered_claim := true
        registered_claim := fun h =>
          if h == "prop-1" then some { recordedAt := 1001, policyId := "policy-other" } else none }).isActionAllowed
      1030 "prop-1" "model-v1" = (false, .REJECTED_UNREGISTERED_CLAIM) := by
  decide
example :
    ({ sampleHealthyPlane with
        active_policy_id := "policy-1"
        require_registered_claim := true
        registered_claim := fun h =>
          if h == "prop-1" then some { recordedAt := 1001, policyId := "policy-1" } else none }).isActionAllowed
      1030 "prop-1" "model-v1" = (true, .APPROVED) := by
  decide

private def sampleL7Plane : SafetyPlane :=
  { sampleHealthyPlane with
    admin := "admin-0"
    guardianAlpha := "guardian-alpha"
    guardianBeta := "guardian-beta"
    guardianGamma := "guardian-gamma"
    wardens := ("warden-1", "warden-2", "warden-3")
    triumvirateConfigured := true }

-- Testemunhas executáveis L7: matriz de isolamento de ContainmentDomain
example :
    sampleL7Plane.canPerformContainment "guardian-alpha" .EXECUTION_AND_MODEL = true ∧
    sampleL7Plane.canPerformContainment "guardian-alpha" .PROPOSAL_AND_ATTENDANT = false ∧
    sampleL7Plane.canPerformContainment "guardian-alpha" .CONSENT_COMPLIANCE = false := by
  decide

example :
    sampleL7Plane.canPerformContainment "guardian-beta" .EXECUTION_AND_MODEL = false ∧
    sampleL7Plane.canPerformContainment "guardian-beta" .PROPOSAL_AND_ATTENDANT = true ∧
    sampleL7Plane.canPerformContainment "guardian-beta" .CONSENT_COMPLIANCE = false := by
  decide

example :
    sampleL7Plane.canPerformContainment "guardian-gamma" .EXECUTION_AND_MODEL = false ∧
    sampleL7Plane.canPerformContainment "guardian-gamma" .PROPOSAL_AND_ATTENDANT = false ∧
    sampleL7Plane.canPerformContainment "guardian-gamma" .CONSENT_COMPLIANCE = true := by
  decide

example :
    sampleL7Plane.canPerformContainment "warden-1" .EXECUTION_AND_MODEL = true ∧
    sampleL7Plane.canPerformContainment "warden-1" .PROPOSAL_AND_ATTENDANT = true ∧
    sampleL7Plane.canPerformContainment "warden-1" .CONSENT_COMPLIANCE = true := by
  decide

example :
    sampleL7Plane.canPerformContainment "" .EXECUTION_AND_MODEL = false ∧
    sampleL7Plane.canPerformContainment "unassigned" .CONSENT_COMPLIANCE = false := by
  decide

-- Testemunhas executáveis L7: quórum 2-de-3 pós-bootstrap e rejeição de admin unilateral
example :
    sampleL7Plane.authorizeAdminOrQuorum "admin-0" 2 = false ∧
    sampleL7Plane.authorizeAdminOrQuorum "warden-1" 1 = false ∧
    sampleL7Plane.authorizeAdminOrQuorum "warden-1" 2 = true := by
  decide

example :
    ({ sampleL7Plane with triumvirateConfigured := false }).authorizeAdminOrQuorum "admin-0" 0 = true ∧
    ({ sampleL7Plane with triumvirateConfigured := false }).authorizeAdminOrQuorum "warden-1" 2 = false := by
  decide

-- Testemunhas executáveis L7: quórum 2-de-3 obrigatório nas 6 mutações críticas pós-4cd05e414
example :
    sampleL7Plane.canExecuteCriticalAction .setActiveEnvelopeDigest "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setActiveEnvelopeDigest "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setActiveEnvelopeDigest "warden-1" 2 = true ∧
    CriticalGovernanceAction.setActiveEnvelopeDigest.recoveryActionConstant =
      "RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setAuthorizedAttendant "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setAuthorizedAttendant "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setAuthorizedAttendant "warden-1" 2 = true ∧
    CriticalGovernanceAction.setAuthorizedAttendant.recoveryActionConstant =
      "RECOVERY_SET_AUTHORIZED_ATTENDANT" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .stagePolicyEpoch "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .stagePolicyEpoch "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .stagePolicyEpoch "warden-1" 2 = true ∧
    CriticalGovernanceAction.stagePolicyEpoch.recoveryActionConstant =
      "RECOVERY_STAGE_POLICY_EPOCH" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .activatePolicyEpoch "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .activatePolicyEpoch "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .activatePolicyEpoch "warden-1" 2 = true ∧
    CriticalGovernanceAction.activatePolicyEpoch.recoveryActionConstant =
      "RECOVERY_ACTIVATE_POLICY_EPOCH" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setModelAllowed "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelAllowed "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelAllowed "warden-1" 2 = true ∧
    CriticalGovernanceAction.setModelAllowed.recoveryActionConstant =
      "RECOVERY_SET_MODEL_ALLOWED" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setHeartbeatRelayer "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setHeartbeatRelayer "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setHeartbeatRelayer "warden-1" 2 = true ∧
    CriticalGovernanceAction.setHeartbeatRelayer.recoveryActionConstant =
      "RECOVERY_SET_HEARTBEAT_RELAYER" := by
  decide

-- Testemunhas executáveis L7: quórum 2-de-3 obrigatório nas 8 mutações de orçamento/gás e consentimento pós-PR #1701
example :
    sampleL7Plane.canExecuteCriticalAction .setWindowConfig "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setWindowConfig "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setWindowConfig "warden-1" 2 = true ∧
    CriticalGovernanceAction.setWindowConfig.recoveryActionConstant =
      "RECOVERY_SET_WINDOW_CONFIG" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setModelWindowBudget "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelWindowBudget "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelWindowBudget "warden-1" 2 = true ∧
    CriticalGovernanceAction.setModelWindowBudget.recoveryActionConstant =
      "RECOVERY_SET_MODEL_WINDOW_BUDGET" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setDefaultMaxGas "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setDefaultMaxGas "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setDefaultMaxGas "warden-1" 2 = true ∧
    CriticalGovernanceAction.setDefaultMaxGas.recoveryActionConstant =
      "RECOVERY_SET_DEFAULT_MAX_GAS" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setModelMaxGas "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelMaxGas "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setModelMaxGas "warden-1" 2 = true ∧
    CriticalGovernanceAction.setModelMaxGas.recoveryActionConstant =
      "RECOVERY_SET_MODEL_MAX_GAS" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setStrictConsentRegistry "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setStrictConsentRegistry "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setStrictConsentRegistry "warden-1" 2 = true ∧
    CriticalGovernanceAction.setStrictConsentRegistry.recoveryActionConstant =
      "RECOVERY_SET_STRICT_CONSENT_REGISTRY" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .setProhibitedPiiScope "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setProhibitedPiiScope "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .setProhibitedPiiScope "warden-1" 2 = true ∧
    CriticalGovernanceAction.setProhibitedPiiScope.recoveryActionConstant =
      "RECOVERY_SET_PROHIBITED_PII_SCOPE" := by
  decide

example :
    sampleL7Plane.canExecuteCriticalAction .registerConsentScope "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .registerConsentScope "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .registerConsentScope "warden-1" 2 = true ∧
    CriticalGovernanceAction.registerConsentScope.recoveryActionConstant =
      "RECOVERY_REGISTER_CONSENT_SCOPE" := by
  decide

-- Testemunha executável L7: quórum estrito (`onlyWarden` + `_consumeRecoveryQuorum`) em `grantConsentScope`
example :
    sampleL7Plane.authorizeStrictWardenQuorum "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .grantConsentScope "admin-0" 2 = false ∧
    ({ sampleL7Plane with triumvirateConfigured := false }).canExecuteCriticalAction
      .grantConsentScope "admin-0" 2 = false ∧
    sampleL7Plane.canExecuteCriticalAction .grantConsentScope "warden-1" 1 = false ∧
    sampleL7Plane.canExecuteCriticalAction .grantConsentScope "warden-1" 2 = true ∧
    CriticalGovernanceAction.grantConsentScope.recoveryActionConstant =
      "RECOVERY_SET_CONSENT_SCOPE" := by
  decide

-- Testemunha executável: contabilização O(1) de gás em `recordGasConsumption` e orçamento default (`SafetyPlane.sol:L174-L175`)
example :
    (sampleHealthyPlane.recordGasConsumption 120000).window_gas_used = 120000 ∧
    sampleHealthyPlane.default_window_gas_budget = 25000000 := by
  decide

end AgievmSeams
