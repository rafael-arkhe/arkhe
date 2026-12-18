/-
  AgievmSeams/ActionGate.lean
  SPDX-License-Identifier: MIT

  Modelo formal do pipeline fail-closed de 7 etapas `ActionGate._preflightAndExecute`
  de `rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol:L495-L649`.
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry
import AgievmSeams.SafetyPlane

namespace AgievmSeams

/-- Resultado da verificação de assinatura com defesa low-s
    (`ActionGate._verifySignature` em `ActionGate.sol:L788`, `ECDSAVerifier.sol:L43-L46`
    e `P256Verifier.sol:L50-L53`). -/
structure SignatureCheck where
  schemeSupported : Bool
  lowS : Bool
  signatureValid : Bool
  deriving Repr, DecidableEq, BEq

/-- Estado de atestação de confiança para decaimento monotônico
    (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L724-L749`). -/
structure TrustCheck where
  enforcementEnabled : Bool
  attested : Bool
  lastVerifiedAt : Nat
  decayLambda : Nat
  effectiveTrust : Nat
  minEffectiveTrust : Nat
  deriving Repr, DecidableEq, BEq

/-- Estado de pinagem de skill no `AegisPolicyRegistry`
    (`ActionGate._verifyAegisSkill`, `ActionGate.sol:L767-L786`). -/
inductive SkillPinState where
  | valid
  | unpinned
  | revoked
  | hashMismatch
  deriving Repr, DecidableEq, BEq

/-- Evidência de verificação duplo fator ZK + TEE
    (`ActionGate._checkModelProofScheme`, `ActionGate.sol:L957-L974`). -/
structure DualFactorEvidence where
  hasDualFactor : Bool
  hasTeeAttestation : Bool
  zkProofValid : Bool
  teeAttestationValid : Bool
  deriving Repr, DecidableEq, BEq

/-- Veredito discreto L7 do Seam S6 (`ISeamS6.Verdict`). -/
inductive SeamS6Verdict where
  | APPROVED
  | HOLD
  | VETOED
  deriving Repr, DecidableEq, BEq

/-- Estado de avaliação constitucional L7 do Seam S6 (`ISeamS6` / `SeamS6AxiomaticCore`). -/
structure SeamS6State where
  required : Bool := true
  available : Bool := true
  constitutionalRoot : Nat := 1
  expectedConstitutionalRoot : Nat := 1
  verdict : SeamS6Verdict := .APPROVED
  quorumDigestPresent : Bool := true
  deriving Repr, DecidableEq, BEq

/-- Estado do portão de identidade OpenAC+ G0 (`ActionGate._verifyIdentityG0` e
    `ActionGate._consumeIdentityG0`). -/
structure OpenACIdentityState where
  openACRequired : Bool := false
  hasIdentity : Bool := false
  verifierConfigured : Bool := true
  verifyValid : Bool := true
  verifyFailureReason : ReasonCode := .REJECTED_INVALID_IDENTITY_PROOF
  consumeValid : Bool := true
  consumeFailureReason : ReasonCode := .REJECTED_IDENTITY_NULLIFIER_REPLAY
  deriving Repr, DecidableEq, BEq

/-- Requisição de preflight e execução submetida ao `ActionGate`. -/
structure ActionRequest where
  nowTs : Nat
  proposalHash : ProposalHash
  modelId : ModelId
  prompt : Prompt
  nonce : Nat
  openAC : OpenACIdentityState := {}
  seamS6 : SeamS6State := {}
  signature : SignatureCheck
  trust : TrustCheck
  unknownCapabilities : Bool
  checkAegisSkill : Bool
  skillPin : SkillPinState
  dualFactor : DualFactorEvidence
  deriving Repr, DecidableEq, BEq

/-- Recibo formal de execução do pipeline de 7 etapas do `ActionGate`. -/
structure GateReceipt where
  approved : Bool
  reasonCode : ReasonCode
  chat_calls : Nat
  lastNonce : Nat
  windowActionCount : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Etapa 0 (OpenAC+ G0): verifica prova de identidade em modo fail-closed estritamente
    ANTES da Etapa 1 (`SafetyPlane.evaluateAction`), conforme `ActionGate._verifyIdentityG0`. -/
def verifyIdentityG0 (g0 : OpenACIdentityState) : Bool × ReasonCode :=
  if !(g0.openACRequired || g0.hasIdentity) then
    (true, .APPROVED)
  else if !g0.hasIdentity then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.verifierConfigured then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.verifyValid then
    (false, if g0.verifyFailureReason == .APPROVED then .REJECTED_INVALID_IDENTITY_PROOF else g0.verifyFailureReason)
  else
    (true, .APPROVED)

/-- Etapa 7 (OpenAC+ G0): consome atomicamente o nullifier de identidade estritamente
    ANTES de `IChatModel.chat`, conforme `ActionGate._consumeIdentityG0`. -/
def consumeIdentityG0 (g0 : OpenACIdentityState) : Bool × ReasonCode :=
  if !(g0.openACRequired || g0.hasIdentity) then
    (true, .APPROVED)
  else if !g0.verifierConfigured then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.consumeValid then
    (false, if g0.consumeFailureReason == .APPROVED then .REJECTED_INVALID_IDENTITY_PROOF else g0.consumeFailureReason)
  else
    (true, .APPROVED)

/-- Etapa 0.5 (Seam S6): avalia enforcement constitucional L7 e âncora axiomática em modo fail-closed. -/
def evaluateSeamS6 (s6 : SeamS6State) : Bool × ReasonCode :=
  if !s6.required then
    (true, .APPROVED)
  else if !s6.available then
    (false, .REJECTED_SEAM_S6_UNAVAILABLE)
  else if s6.constitutionalRoot == 0 || s6.constitutionalRoot != s6.expectedConstitutionalRoot then
    (false, .REJECTED_AXIOMATIC_INVARIANT)
  else
    match s6.verdict with
    | .HOLD => (false, .WARDEN_HOLD)
    | .VETOED => (false, .REJECTED_AXIOMATIC_INVARIANT)
    | .APPROVED =>
      if !s6.quorumDigestPresent then
        (false, .REJECTED_AXIOMATIC_INVARIANT)
      else
        (true, .APPROVED)

/-- Etapa 2: verifica suporte ao esquema, normalização low-s e validade da assinatura.
    Conforme `ECDSAVerifier.sol:L43-L46` e `P256Verifier.sol:L50-L53`, assinaturas
    high-s (`lowS = false`) retornam `.REJECTED_INVALID_SIGNATURE`. -/
def checkSignature (sig : SignatureCheck) : Bool × ReasonCode :=
  if !sig.schemeSupported then
    (false, .REJECTED_UNSUPPORTED_SIGNATURE_SCHEME)
  else if !sig.lowS then
    (false, .REJECTED_INVALID_SIGNATURE)
  else if !sig.signatureValid then
    (false, .REJECTED_INVALID_SIGNATURE)
  else
    (true, .APPROVED)

/-- Etapa 3: verifica decaimento monotônico de confiança atestada em modo fail-closed. -/
def checkTrust (trust : TrustCheck) (nowTs : Nat) : Bool × ReasonCode :=
  if !trust.enforcementEnabled then
    (true, .APPROVED)
  else if !trust.attested || trust.lastVerifiedAt == 0 || trust.lastVerifiedAt > nowTs
      || trust.decayLambda == 0 || trust.effectiveTrust < trust.minEffectiveTrust then
    (false, .REJECTED_LOW_TRUST)
  else
    (true, .APPROVED)

/-- Etapa 5: verifica capacidades desconhecidas e pinagem de skill Aegis. -/
def checkSkillPin
    (unknownCapabilities : Bool)
    (checkAegisSkill : Bool)
    (skillPin : SkillPinState) : Bool × ReasonCode :=
  if unknownCapabilities then
    (false, .REJECTED_POLICY_VIOLATION)
  else if !checkAegisSkill then
    (true, .APPROVED)
  else
    match skillPin with
    | .valid => (true, .APPROVED)
    | .unpinned => (false, .REJECTED_UNPINNED_SKILL)
    | .revoked => (false, .REJECTED_REVOKED_SKILL)
    | .hashMismatch => (false, .REJECTED_SKILL_HASH_MISMATCH)

/-- Etapa 7: verifica ciclo de vida do esquema de prova do modelo e duplo fator ZK + TEE. -/
def checkModelProofScheme
    (registry : ModelRegistry)
    (entry : ModelEntry)
    (nowTs : Nat)
    (df : DualFactorEvidence) : Bool × ReasonCode :=
  match entry.proof_scheme_id with
  | none => (true, .APPROVED)
  | some schemeId =>
    let (active, schemeReason, requiresTee) := registry.evaluateProofScheme schemeId nowTs
    if !active then
      (false, schemeReason)
    else if !requiresTee then
      (true, .APPROVED)
    else if !df.hasDualFactor || !df.hasTeeAttestation then
      (false, .REJECTED_MISSING_TEE_ATTESTATION)
    else if !df.zkProofValid then
      (false, .REJECTED_INVALID_ZK_PROOF)
    else if !df.teeAttestationValid then
      (false, .REJECTED_INVALID_TEE_ATTESTATION)
    else
      (true, .APPROVED)

/-- Constrói recibo de rejeição fail-closed preservando `lastNonce` e `chat_calls = 0`. -/
def mkRejectedReceipt
    (code : ReasonCode)
    (prevNonce : Nat)
    (windowActionCount : Nat := 0) : GateReceipt :=
  { approved := false
    reasonCode := code
    chat_calls := 0
    lastNonce := prevNonce
    windowActionCount := windowActionCount
    answer := none }

/-- Pipeline completo fail-closed (`ActionGate._preflightAndExecute`):
    0. OpenAC+ G0 (`verifyIdentityG0`, estritamente antes da Etapa 1)
    0.5. Seam S6 (`evaluateSeamS6`)
    1. `safetyPlane.evaluateAction` (propagando `sp'`, incluindo `require_registered_claim`)
    2. Assinatura e low-s (`checkSignature`)
    3. Decaimento de confiança (`checkTrust`)
    4. Nonce estritamente monotônico (`req.nonce > prevNonce`)
    5. Capacidades e pinagem de skill Aegis (`checkSkillPin`)
    6. Resolução no `ModelRegistry` (`registry.resolve req.modelId`) e esquema de prova (`checkModelProofScheme`)
    7. Consumo atômico de nullifier G0 (`consumeIdentityG0`) antes de `IChatModel.chat`.
    Somente com aprovação em todas as etapas atualiza `lastNonce` e chama `IChatModel.chat`. -/
def executeAction
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest) : GateReceipt :=
  -- 0. OpenAC+ G0 (estritamente antes de Seam S6 e SafetyPlane.evaluateAction)
  let (g0Ok, g0Reason) := verifyIdentityG0 req.openAC
  if !g0Ok then
    mkRejectedReceipt g0Reason prevNonce safetyPlane.window_action_count
  else
    -- 0.5. Seam S6 (enforcement constitucional L7 fail-closed, precedência antes de M1)
    let (s6Ok, s6Reason) := evaluateSeamS6 req.seamS6
    if !s6Ok then
      mkRejectedReceipt s6Reason prevNonce safetyPlane.window_action_count
    else
      -- 1. SafetyPlane (com efeito colateral de janela propagado em `sp'`)
      let (safetyOk, safetyReason, sp') :=
        safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId
      if !safetyOk then
        mkRejectedReceipt safetyReason prevNonce sp'.window_action_count
      else
        -- 2. Signature & low-s
        let (sigOk, sigReason) := checkSignature req.signature
        if !sigOk then
          mkRejectedReceipt sigReason prevNonce sp'.window_action_count
        else
          -- 3. Trust decay
          let (trustOk, trustReason) := checkTrust req.trust req.nowTs
          if !trustOk then
            mkRejectedReceipt trustReason prevNonce sp'.window_action_count
          else
            -- 4. Monotonic nonce
            if req.nonce <= prevNonce then
              mkRejectedReceipt .REJECTED_REPLAY_NONCE prevNonce sp'.window_action_count
            else
              -- 5. Capabilities & Aegis skill pin
              let (skillOk, skillReason) :=
                checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin
              if !skillOk then
                mkRejectedReceipt skillReason prevNonce sp'.window_action_count
              else
                -- 6. ModelRegistry.resolve
                match registry.resolve req.modelId with
                | none =>
                  mkRejectedReceipt .REJECTED_UNKNOWN_MODEL prevNonce sp'.window_action_count
                | some entry =>
                  -- 6b. Proof scheme & dual-factor TEE/ZK
                  let (schemeOk, schemeReason) :=
                    checkModelProofScheme registry entry req.nowTs req.dualFactor
                  if !schemeOk then
                    mkRejectedReceipt schemeReason prevNonce sp'.window_action_count
                  else
                    -- 7. Consumo atômico do nullifier OpenAC+ G0 antes de IChatModel.chat
                    let (g0Consumed, g0ConsumeReason) := consumeIdentityG0 req.openAC
                    if !g0Consumed then
                      mkRejectedReceipt g0ConsumeReason prevNonce sp'.window_action_count
                    else
                      let ans := entry.model.chat req.prompt
                      { approved := true
                        reasonCode := .APPROVED
                        chat_calls := 1
                        lastNonce := req.nonce
                        windowActionCount := sp'.window_action_count
                        answer := some ans }

/-- Alias canônico alinhado a `ActionGate._preflightAndExecute`. -/
abbrev preflightAndExecute := executeAction

/-- Lema auxiliar: `checkSignature` aprova se e somente se retornar `APPROVED`. -/
theorem checkSignature_ok_iff_approved (sig : SignatureCheck) :
    (checkSignature sig).1 = true ↔ (checkSignature sig).2 = .APPROVED := by
  unfold checkSignature
  by_cases h1 : sig.schemeSupported = false <;>
  by_cases h2 : sig.lowS = false <;>
  by_cases h3 : sig.signatureValid = false <;>
  simp [h1, h2, h3]

/-- Lema auxiliar: `checkTrust` aprova se e somente se retornar `APPROVED`. -/
theorem checkTrust_ok_iff_approved (trust : TrustCheck) (nowTs : Nat) :
    (checkTrust trust nowTs).1 = true ↔ (checkTrust trust nowTs).2 = .APPROVED := by
  unfold checkTrust
  by_cases h1 : trust.enforcementEnabled = false
  · simp [h1]
  · by_cases h2 :
        ((!trust.attested || trust.lastVerifiedAt == 0 || trust.lastVerifiedAt > nowTs ||
          trust.decayLambda == 0 || trust.effectiveTrust < trust.minEffectiveTrust) = true)
    · simp [h1, h2]
    · simp [h1, h2]

/-- Lema auxiliar: `checkSkillPin` aprova se e somente se retornar `APPROVED`. -/
theorem checkSkillPin_ok_iff_approved
    (unknownCapabilities : Bool)
    (checkAegisSkill : Bool)
    (skillPin : SkillPinState) :
    (checkSkillPin unknownCapabilities checkAegisSkill skillPin).1 = true ↔
    (checkSkillPin unknownCapabilities checkAegisSkill skillPin).2 = .APPROVED := by
  unfold checkSkillPin
  by_cases h1 : unknownCapabilities = true
  · simp [h1]
  · by_cases h2 : checkAegisSkill = false
    · simp [h1, h2]
    · cases skillPin <;> simp [h1, h2]

/-- Lema auxiliar: `checkModelProofScheme` aprova se e somente se retornar `APPROVED`. -/
theorem checkModelProofScheme_ok_iff_approved
    (registry : ModelRegistry)
    (entry : ModelEntry)
    (nowTs : Nat)
    (df : DualFactorEvidence) :
    (checkModelProofScheme registry entry nowTs df).1 = true ↔
    (checkModelProofScheme registry entry nowTs df).2 = .APPROVED := by
  unfold checkModelProofScheme
  cases h_id : entry.proof_scheme_id with
  | none => simp
  | some schemeId =>
    have h_eval := ModelRegistry.evaluateProofScheme_active_iff_approved registry schemeId nowTs
    dsimp only
    cases h_ev : registry.evaluateProofScheme schemeId nowTs with
    | mk active rest =>
      cases rest with
      | mk schemeReason requiresTee =>
        rw [h_ev] at h_eval
        dsimp only at h_eval
        cases active with
        | false =>
          have h_ne : schemeReason ≠ .APPROVED := by
            intro h_eq
            have := h_eval.mpr h_eq
            cases this
          simp [h_ne]
        | true =>
          cases requiresTee with
          | false => simp
          | true =>
            by_cases h1 : (!df.hasDualFactor || !df.hasTeeAttestation) = true
            · simp [h1]
            · by_cases h2 : df.zkProofValid = false
              · simp [h1, h2]
              · by_cases h3 : df.teeAttestationValid = false
                · simp [h1, h2, h3]
                · simp [h1, h2, h3]

/-- Invariante central fail-closed (S2 / Stages 0..3):
    Para TODO código de decisão distinto de `APPROVED`, o `ActionGate` registra
    `chat_calls = 0`, preserva `lastNonce = prevNonce`, não emite `Answer` e retorna `approved = false`. -/
theorem non_approved_blocks_chat_and_preserves_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_not_approved : (executeAction registry safetyPlane prevNonce req).reasonCode ≠ .APPROVED) :
    let r := executeAction registry safetyPlane prevNonce req
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false := by
  unfold executeAction at h_not_approved ⊢
  dsimp only at h_not_approved ⊢
  split
  · simp [mkRejectedReceipt]
  · split
    · simp [mkRejectedReceipt]
    · split
      · simp [mkRejectedReceipt]
      · split
        · simp [mkRejectedReceipt]
        · split
          · simp [mkRejectedReceipt]
          · split
            · simp [mkRejectedReceipt]
            · split
              · simp [mkRejectedReceipt]
              · cases h_res : registry.resolve req.modelId with
                | none =>
                  simp [mkRejectedReceipt]
                | some entry =>
                  simp only [h_res] at h_not_approved ⊢
                  split
                  · simp [mkRejectedReceipt]
                  · split
                    · simp [mkRejectedReceipt]
                    · rename_i h0 h05 h1 h2 h3 h4 h5 h6 h7
                      simp [h0, h05, h1, h2, h3, h4, h5, h6, h7] at h_not_approved

/-- Invariante dual: o recebimento de `approved = true` equivale a `chat_calls = 1` e `reasonCode = APPROVED`. -/
theorem executeAction_approved_implies_single_chat_call
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_ok : (executeAction registry safetyPlane prevNonce req).approved = true) :
    let r := executeAction registry safetyPlane prevNonce req
    r.reasonCode = .APPROVED ∧ r.chat_calls = 1 ∧ r.lastNonce = req.nonce := by
  unfold executeAction at h_ok ⊢
  dsimp only at h_ok ⊢
  split at h_ok
  · simp [mkRejectedReceipt] at h_ok
  · split at h_ok
    · simp [mkRejectedReceipt] at h_ok
    · split at h_ok
      · simp [mkRejectedReceipt] at h_ok
      · split at h_ok
        · simp [mkRejectedReceipt] at h_ok
        · split at h_ok
          · simp [mkRejectedReceipt] at h_ok
          · split at h_ok
            · simp [mkRejectedReceipt] at h_ok
            · split at h_ok
              · simp [mkRejectedReceipt] at h_ok
              · cases h_res : registry.resolve req.modelId with
                | none =>
                  simp [h_res, mkRejectedReceipt] at h_ok
                | some entry =>
                  simp only [h_res] at h_ok ⊢
                  split at h_ok
                  · simp [mkRejectedReceipt] at h_ok
                  · split at h_ok
                    · simp [mkRejectedReceipt] at h_ok
                    · rename_i h0 h05 h1 h2 h3 h4 h5 h6 h7
                      simp [h0, h05, h1, h2, h3, h4, h5, h6, h7]

/-- Etapa 0 (OpenAC+ G0): qualquer rejeição em `verifyIdentityG0` bloqueia estritamente
    ANTES de Seam S6 e `SafetyPlane.evaluateAction` (precedência sobre `SAFETY_VETO`),
    garantindo `chat_calls = 0`, `approved = false` e `answer = none`. -/
theorem g0_rejection_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (reason : ReasonCode)
    (h_g0_rej : verifyIdentityG0 req.openAC = (false, reason)) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = reason ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  simp [h_g0_rej, mkRejectedReceipt]

/-- Etapa 7 (OpenAC+ G0): falha ao consumir o nullifier em `consumeIdentityG0`
    bloqueia estritamente antes de `IChatModel.chat`, garantindo `chat_calls = 0`,
    `approved = false` e `answer = none`. -/
theorem g0_consume_rejection_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (entry : ModelEntry)
    (reason : ReasonCode)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_res : registry.resolve req.modelId = some entry)
    (h_scheme : checkModelProofScheme registry entry req.nowTs req.dualFactor = (true, .APPROVED))
    (h_consume_rej : consumeIdentityG0 req.openAC = (false, reason)) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = reason ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  simp [h_g0, h_s6, h_sp, h_sig, h_trust, h_nonce, h_skill, h_res, h_scheme, h_consume_rej, mkRejectedReceipt]

/-- Seam S6: veredito `HOLD` garante `WARDEN_HOLD`, `chat_calls = 0` e `lastNonce` preservado antes de M1. -/
theorem s6_hold_zero_chat_calls
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_req : req.seamS6.required = true)
    (h_avail : req.seamS6.available = true)
    (h_root_nz : req.seamS6.constitutionalRoot ≠ 0)
    (h_root_eq : req.seamS6.constitutionalRoot = req.seamS6.expectedConstitutionalRoot)
    (h_hold : req.seamS6.verdict = .HOLD) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .WARDEN_HOLD ∧ r.chat_calls = 0 ∧ r.lastNonce = prevNonce := by
  have h_exp_nz : req.seamS6.expectedConstitutionalRoot ≠ 0 := by
    rw [← h_root_eq]
    exact h_root_nz
  unfold executeAction evaluateSeamS6
  simp [h_g0, h_req, h_avail, h_root_eq, h_exp_nz, h_hold, mkRejectedReceipt]

/-- Seam S6: violação axiomática (divergência de raiz constitucional) bloqueia execução com `chat_calls = 0`. -/
theorem s6_axiomatic_violation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_req : req.seamS6.required = true)
    (h_avail : req.seamS6.available = true)
    (h_mismatch : req.seamS6.constitutionalRoot ≠ req.seamS6.expectedConstitutionalRoot) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_AXIOMATIC_INVARIANT ∧ r.chat_calls = 0 ∧ r.lastNonce = prevNonce := by
  unfold executeAction evaluateSeamS6
  simp [h_g0, h_req, h_avail, h_mismatch, mkRejectedReceipt]

/-- M1: após aprovação de OpenAC+ G0 (Etapa 0) e Seam S6 (Etapa 0.5), `SAFETY_VETO` bloqueia
    imediatamente na Etapa 1 com `chat_calls = 0` e `lastNonce` intacto. -/
theorem safety_veto_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_perm : safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    executeAction registry safetyPlane prevNonce req =
    mkRejectedReceipt .SAFETY_VETO prevNonce safetyPlane.window_action_count := by
  have h_allow :=
    SafetyPlane.permanentSafetyVeto_takes_precedence safetyPlane req.nowTs req.proposalHash req.modelId h_perm
  have h_sp :=
    SafetyPlane.evaluateAction_rejected_preserves_state
      safetyPlane req.nowTs req.proposalHash req.modelId .SAFETY_VETO h_allow
  unfold executeAction
  simp [h_g0, h_s6, h_sp]

/-- M1 (com precedência G0): `SAFETY_VETO` bloqueia `ActionGate` com `chat_calls = 0`,
    `approved = false` e `answer = none` quando G0 e Seam S6 aprovam. -/
theorem m1_safety_veto_blocks_action_gate
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_perm : safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .SAFETY_VETO ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_eq := safety_veto_blocks_execution registry safetyPlane prevNonce req h_g0 h_s6 h_perm
  simp [h_eq, mkRejectedReceipt]

/-- M1 (precedência de pipeline): aprovado G0 (Etapa 0) e Seam S6 (Etapa 0.5),
    `SAFETY_VETO` precede todas as etapas 2..7 do `ActionGate` (assinatura, confiança, nonce, modelo, G0 consume). -/
theorem m1_safety_veto_precedes_gate
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_perm : safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    (executeAction registry safetyPlane prevNonce req).reasonCode = .SAFETY_VETO := by
  have h_eq := safety_veto_blocks_execution registry safetyPlane prevNonce req h_g0 h_s6 h_perm
  simp [h_eq, mkRejectedReceipt]

/-- Etapa 1 (`SafetyPlane.require_registered_claim`): proposta sem alegação registrada bloqueia
    execução com `REJECTED_UNREGISTERED_CLAIM`, `chat_calls = 0`, `approved = false` e `answer = none`. -/
theorem unregistered_claim_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_no_perm : safetyPlane.permanentSafetyVeto req.proposalHash = false)
    (h_no_cb : safetyPlane.circuitBreakerTripped = false)
    (h_fresh : safetyPlane.isHeartbeatFresh req.nowTs = true)
    (h_no_vp : (safetyPlane.vetoedProposal req.proposalHash || safetyPlane.pausedModel req.modelId) = false)
    (h_pol : safetyPlane.policyStatus = .active none)
    (h_req_claim : safetyPlane.require_registered_claim = true)
    (h_unreg : safetyPlane.claimRegistered req.proposalHash = false) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_UNREGISTERED_CLAIM ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_allow :=
    SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim
      safetyPlane req.nowTs req.proposalHash req.modelId
      h_no_perm h_no_cb h_fresh h_no_vp h_pol h_req_claim h_unreg
  have h_sp :=
    SafetyPlane.evaluateAction_rejected_preserves_state
      safetyPlane req.nowTs req.proposalHash req.modelId .REJECTED_UNREGISTERED_CLAIM h_allow
  unfold executeAction
  simp [h_g0, h_s6, h_sp, mkRejectedReceipt]

/-- Etapa 2: assinatura high-s (`lowS = false`) bloqueia execução com `REJECTED_INVALID_SIGNATURE`
    (alinhado a `ECDSAVerifier.sol:L43-L46` e `P256Verifier.sol:L50-L53`). -/
theorem high_s_signature_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_sup : req.signature.schemeSupported = true)
    (h_high_s : req.signature.lowS = false) :
    executeAction registry safetyPlane prevNonce req =
    mkRejectedReceipt .REJECTED_INVALID_SIGNATURE prevNonce sp'.window_action_count := by
  unfold executeAction
  simp [h_g0, h_s6, h_sp, checkSignature, h_sup, h_high_s]

/-- Etapa 4: nonce não monotônico (`req.nonce <= prevNonce`) bloqueia com `REJECTED_REPLAY_NONCE`. -/
theorem stale_nonce_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : verifyIdentityG0 req.openAC = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : req.nonce ≤ prevNonce) :
    executeAction registry safetyPlane prevNonce req =
    mkRejectedReceipt .REJECTED_REPLAY_NONCE prevNonce sp'.window_action_count := by
  unfold executeAction
  simp [h_g0, h_s6, h_sp, h_sig, h_trust, h_nonce]

private def gateSampleModel : ChatModel :=
  { modelCard := "gate-model-v1"
    seedFor := fun p => p.length + 100
    infer := fun p s => "gate-reply:" ++ p ++ ":" ++ toString s }

private def gateSampleRegistry : ModelRegistry :=
  let base : ModelRegistry :=
    { activeModelId := none
      entries := []
      proofSchemes :=
        [ ("PROOF_SCHEME_BN254_GROTH16_TEE_V1",
            { status := .ACTIVE, sunsetTimestamp := 0, requiresTeeCoAttestation := true }) ] }
  base.registerModelWithScheme
    { model_id := "model-v1", weights_digest := "sha256:111", model := gateSampleModel }
    "PROOF_SCHEME_BN254_GROTH16_TEE_V1"

private def gateSamplePlane : SafetyPlane :=
  { permanentSafetyVeto := fun _ => false
    circuitBreakerTripped := false
    heartbeatEnforced := true
    heartbeatTtlSeconds := 60
    lastHeartbeatTimestamp := 1000
    lastHeartbeatBlockHeight := 10
    vetoedProposal := fun _ => false
    pausedModel := fun _ => false
    policyStatus := .active (some "model-v1")
    allowedModels := fun m => m == "model-v1"
    rateLimitExceeded := fun _ => false }

private def gateValidRequest : ActionRequest :=
  { nowTs := 1020
    proposalHash := "prop-ok"
    modelId := "model-v1"
    prompt := "ping"
    nonce := 5
    signature := { schemeSupported := true, lowS := true, signatureValid := true }
    trust :=
      { enforcementEnabled := true
        attested := true
        lastVerifiedAt := 1000
        decayLambda := 1
        effectiveTrust := 90
        minEffectiveTrust := 50 }
    unknownCapabilities := false
    checkAegisSkill := true
    skillPin := .valid
    dualFactor :=
      { hasDualFactor := true
        hasTeeAttestation := true
        zkProofValid := true
        teeAttestationValid := true } }

-- Aprovação completa nas 7 etapas
example :
    (executeAction gateSampleRegistry gateSamplePlane 4 gateValidRequest).reasonCode = .APPROVED ∧
    (executeAction gateSampleRegistry gateSamplePlane 4 gateValidRequest).chat_calls = 1 ∧
    (executeAction gateSampleRegistry gateSamplePlane 4 gateValidRequest).lastNonce = 5 := by
  decide

-- Etapa 0.5 (Seam S6): HOLD, divergência de raiz constitucional e indisponibilidade
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with seamS6 := { gateValidRequest.seamS6 with verdict := .HOLD } }) =
    mkRejectedReceipt .WARDEN_HOLD 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with seamS6 := { gateValidRequest.seamS6 with constitutionalRoot := 999 } }) =
    mkRejectedReceipt .REJECTED_AXIOMATIC_INVARIANT 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with seamS6 := { gateValidRequest.seamS6 with available := false } }) =
    mkRejectedReceipt .REJECTED_SEAM_S6_UNAVAILABLE 4 := by
  decide

-- Etapa 1: SAFETY_VETO e REJECTED_INDETERMINATE
example :
    (executeAction gateSampleRegistry (gateSamplePlane.recordSignedSafetyVeto "prop-ok") 4 gateValidRequest) =
    mkRejectedReceipt .SAFETY_VETO 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4 { gateValidRequest with nowTs := 1200 }) =
    mkRejectedReceipt .REJECTED_INDETERMINATE 4 := by
  decide

-- Etapa 2: high-s signature (`ECDSAVerifier.sol:L43-L46` / `P256Verifier.sol:L50-L53`)
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with signature := { gateValidRequest.signature with lowS := false } }) =
    mkRejectedReceipt .REJECTED_INVALID_SIGNATURE 4 := by
  decide

-- Etapa 3: low trust
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with effectiveTrust := 10 } }) =
    mkRejectedReceipt .REJECTED_LOW_TRUST 4 := by
  decide

-- Etapa 4: replay nonce
example :
    (executeAction gateSampleRegistry gateSamplePlane 5 gateValidRequest) =
    mkRejectedReceipt .REJECTED_REPLAY_NONCE 5 := by
  decide

-- Etapa 5: unpinned / revoked / hash mismatch skill
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with skillPin := .unpinned }) =
    mkRejectedReceipt .REJECTED_UNPINNED_SKILL 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with skillPin := .revoked }) =
    mkRejectedReceipt .REJECTED_REVOKED_SKILL 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with skillPin := .hashMismatch }) =
    mkRejectedReceipt .REJECTED_SKILL_HASH_MISMATCH 4 := by
  decide

-- Etapa 6: unknown model
example :
    (executeAction { gateSampleRegistry with entries := [] } gateSamplePlane 4 gateValidRequest) =
    mkRejectedReceipt .REJECTED_UNKNOWN_MODEL 4 := by
  decide

-- Etapa 7: deprecated proof scheme & missing TEE attestation & invalid ZK proof
example :
    (executeAction
      (gateSampleRegistry.deprecateProofScheme "PROOF_SCHEME_BN254_GROTH16_TEE_V1")
      gateSamplePlane 4 gateValidRequest) =
    mkRejectedReceipt .REJECTED_DEPRECATED_PROOF_SCHEME 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with dualFactor := { gateValidRequest.dualFactor with hasTeeAttestation := false } }) =
    mkRejectedReceipt .REJECTED_MISSING_TEE_ATTESTATION 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with dualFactor := { gateValidRequest.dualFactor with zkProofValid := false } }) =
    mkRejectedReceipt .REJECTED_INVALID_ZK_PROOF 4 := by
  decide

-- Etapa 0 (OpenAC+ G0): ausência de prova e precedência sobre SAFETY_VETO
example :
    (executeAction gateSampleRegistry (gateSamplePlane.recordSignedSafetyVeto "prop-ok") 4
      { gateValidRequest with openAC := { openACRequired := true, hasIdentity := false } }) =
    mkRejectedReceipt .REJECTED_MISSING_IDENTITY_PROOF 4 := by
  decide

-- Etapa 1 (`require_registered_claim`): proposta sem alegação registrada
example :
    (executeAction gateSampleRegistry
      { gateSamplePlane with require_registered_claim := true, claimRegistered := fun _ => false }
      4 gateValidRequest) =
    mkRejectedReceipt .REJECTED_UNREGISTERED_CLAIM 4 := by
  decide

-- Etapa 7 (OpenAC+ G0): falha no consumo de nullifier antes de IChatModel.chat
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        openAC :=
          { openACRequired := true
            hasIdentity := true
            verifyValid := true
            consumeValid := false
            consumeFailureReason := .REJECTED_IDENTITY_NULLIFIER_REPLAY } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_NULLIFIER_REPLAY 4 := by
  decide

end AgievmSeams
