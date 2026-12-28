/-
  AgievmSeams/ActionGate.lean
  SPDX-License-Identifier: MIT

  Modelo formal do pipeline fail-closed `ActionGate._preflightAndExecute` (G0 -> G1..G5 -> step 7)
  de `rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol:L569-L690`.
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry
import AgievmSeams.SafetyPlane

namespace AgievmSeams

/-- Espelho formal de `ActionGate.ActionType` em `contracts/agievm/src/ActionGate.sol:L42-L46`. -/
inductive ActionType where
  | CHAT
  | TOOL_CALL
  | STATE_TRANSITION
  deriving Repr, DecidableEq, BEq

/-- Resultado da verificação de assinatura com defesa low-s
    (`ActionGate._verifySignature` em `ActionGate.sol:L788`, `ECDSAVerifier.sol:L43-L46`
    e `P256Verifier.sol:L50-L53`). -/
structure SignatureCheck where
  schemeSupported : Bool
  lowS : Bool
  signatureValid : Bool
  deriving Repr, DecidableEq, BEq

/-- Rótulos epistêmicos `τ` alinhados a `ActionGate.sol:L167-171`
    (`TAU_CONFIRMADO..TAU_NAO_ENCONTRADO`). -/
def tauConfirmado : Nat := 0
def tauReportado : Nat := 1
def tauDerivado : Nat := 2
def tauHipotese : Nat := 3
def tauNaoEncontrado : Nat := 4

/-- Estado de atestação de confiança para decaimento monotônico e disciplina epistêmica `τ`
    (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L1021-L1033`). -/
structure TrustCheck where
  enforcementEnabled : Bool
  attested : Bool
  evidenceDigestNonZero : Bool := true
  tauLabel : Nat := 0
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

/-- Evidência de verificação duplo fator ZK + TEE com vinculação explícita de `workloadId`
    (`ActionGate._checkModelProofScheme` / `_verifyDualFactorProof`,
    `ActionGate.sol:L1576-L1594`). -/
structure DualFactorEvidence where
  hasDualFactor : Bool
  hasTeeAttestation : Bool
  zkProofValid : Bool
  teeAttestationValid : Bool
  requestWorkloadId : String := "workload-default"
  zkWorkloadId : String := "workload-default"
  teeWorkloadId : String := "workload-default"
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

/-- Estado da prova e do verificador OpenAC+ G0 (`ActionGate._verifyIdentityG0` / `_consumeIdentityG0`,
    `ActionGate.sol:L1156-L1204`, `IOpenACVerifier.sol`). -/
structure OpenACIdentityState where
  verifierConfigured : Bool := true
  verifierHasCode : Bool := true
  policyBound : Bool := true
  issuerAuthorized : Bool := true
  expired : Bool := false
  revoked : Bool := false
  nullifierConsumed : Bool := false
  proofValid : Bool := true
  consumeSucceeds : Bool := true
  consumeFailureReason : ReasonCode := .REJECTED_IDENTITY_NULLIFIER_REPLAY
  deriving Repr, DecidableEq, BEq

/-- Requisição de preflight e execução submetida ao `ActionGate`. -/
structure ActionRequest where
  nowTs : Nat
  proposalHash : ProposalHash
  modelId : ModelId
  prompt : Prompt
  nonce : Nat
  expectedPolicyEpoch : Nat := 1
  activePolicyEpoch : Nat := 1
  planHalted : Bool := false
  oodHorizonViolated : Bool := false
  seamS6 : SeamS6State := {}
  open_ac_required : Bool := false
  has_identity : Bool := false
  identityG0 : OpenACIdentityState := {}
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
  windowGasUsed : Nat := 0
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Etapa 0 (OpenAC+ G0): verifica prova de identidade antes de Seam S6 e G1–G5 em modo fail-closed
    (`ActionGate._verifyIdentityG0`, `ActionGate.sol:L580-L587,L1156-L1181`). -/
def verifyIdentityG0 (has_identity : Bool) (g0 : OpenACIdentityState) : Bool × ReasonCode :=
  if !has_identity then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.verifierConfigured then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.verifierHasCode then
    (false, .REJECTED_INVALID_IDENTITY_PROOF)
  else if !g0.policyBound then
    (false, .REJECTED_IDENTITY_POLICY_MISMATCH)
  else if !g0.issuerAuthorized then
    (false, .REJECTED_UNAUTHORIZED_ISSUER)
  else if g0.expired then
    (false, .REJECTED_IDENTITY_EXPIRED)
  else if g0.revoked then
    (false, .REJECTED_IDENTITY_REVOKED)
  else if g0.nullifierConsumed then
    (false, .REJECTED_IDENTITY_NULLIFIER_REPLAY)
  else if !g0.proofValid then
    (false, .REJECTED_INVALID_IDENTITY_PROOF)
  else
    (true, .APPROVED)

/-- Etapa 7 (OpenAC+ G0): consome atomicamente o nullifier G0 imediatamente antes de `IChatModel.chat`
    (`ActionGate._consumeIdentityG0`, `ActionGate.sol:L677-L689,L1183-L1204`). -/
def consumeIdentityG0 (g0 : OpenACIdentityState) : Bool × ReasonCode :=
  if !g0.verifierConfigured then
    (false, .REJECTED_MISSING_IDENTITY_PROOF)
  else if !g0.verifierHasCode then
    (false, .REJECTED_INVALID_IDENTITY_PROOF)
  else if g0.nullifierConsumed then
    (false, .REJECTED_IDENTITY_NULLIFIER_REPLAY)
  else if !g0.consumeSucceeds then
    if g0.consumeFailureReason == .APPROVED then
      (false, .REJECTED_INVALID_IDENTITY_PROOF)
    else
      (false, g0.consumeFailureReason)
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

/-- Etapa 1a: valida em modo fail-closed a época de política esperada pela requisição
    contra a época ativa do `SafetyPlane` (`ActionGate._verifyPolicyEpoch`,
    `ActionGate.sol:L945-L951,L1614-L1623`). -/
def checkPolicyEpoch (expectedPolicyEpoch activePolicyEpoch : Nat) : Bool × ReasonCode :=
  if expectedPolicyEpoch != activePolicyEpoch then
    (false, .REJECTED_STALE_POLICY_EPOCH)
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

/-- Etapa 3: verifica disciplina epistêmica `τ`, digest de evidência não nulo e
    decaimento monotônico de confiança atestada em modo fail-closed
    (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L1021-L1033`). -/
def checkTrust (trust : TrustCheck) (nowTs : Nat) : Bool × ReasonCode :=
  if !trust.enforcementEnabled then
    (true, .APPROVED)
  else if !trust.attested || !trust.evidenceDigestNonZero
      || trust.tauLabel == tauHipotese || trust.tauLabel >= tauNaoEncontrado
      || trust.lastVerifiedAt == 0 || trust.lastVerifiedAt > nowTs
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

/-- Etapa 5a: verifica em modo fail-closed se o plano HTN já foi interrompido (`planHalted`)
    ou se houve violação de horizonte OOD (`oodHorizonViolated`) antes da resolução do modelo
    e de `IChatModel.chat` (`ActionGate.sol:L998-L1009`). -/
def checkPlanHorizon (planHalted oodHorizonViolated : Bool) : Bool × ReasonCode :=
  if planHalted then
    (false, .REJECTED_PLAN_HALTED)
  else if oodHorizonViolated then
    (false, .REJECTED_OOD_HORIZON_VIOLATION)
  else
    (true, .APPROVED)

/-- Verifica em modo fail-closed a vinculação não vazia e consistente de `workloadId`
    entre a requisição, os inputs públicos ZK e a atestação TEE
    (`ActionGate.sol:L1576-L1594`). -/
def checkWorkloadIdBinding (df : DualFactorEvidence) : Bool × ReasonCode :=
  if df.requestWorkloadId == "" || df.zkWorkloadId == "" || df.teeWorkloadId == ""
      || df.requestWorkloadId != df.zkWorkloadId
      || df.requestWorkloadId != df.teeWorkloadId then
    (false, .REJECTED_WORKLOAD_ID_MISMATCH)
  else
    (true, .APPROVED)

/-- Etapa 7: verifica ciclo de vida do esquema de prova do modelo, vinculação de `workloadId`
    e duplo fator ZK + TEE. -/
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
    else
      let (wlOk, wlReason) := checkWorkloadIdBinding df
      if !wlOk then
        (false, wlReason)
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

/-- Lema comum de rejeição fail-closed: todo recibo construído por `mkRejectedReceipt`
    garante `chat_calls = 0`, `lastNonce = prevNonce`, `answer = none`, `approved = false`
    e `reasonCode = code`. -/
theorem rejected_receipt_zero_chat_calls
    (code : ReasonCode)
    (prevNonce : Nat)
    (windowActionCount : Nat) :
    let r := mkRejectedReceipt code prevNonce windowActionCount
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧
      r.approved = false ∧ r.reasonCode = code := by
  simp [mkRejectedReceipt]

/-- Pipeline completo fail-closed (`ActionGate._preflightAndExecute`, `ActionGate.sol:L569-L690`):
    0. OpenAC+ G0 (`verifyIdentityG0`, `ActionGate.sol:L580-L587`, estritamente antes de Seam S6 e etapa 1)
    0.5. Seam S6 (enforcement constitucional L7 fail-closed)
    1. `safetyPlane.evaluateAction` (`ActionGate.sol:L591`, propagando `sp'`, incluindo `require_registered_claim`)
    2. Assinatura e low-s (`checkSignature`, `ActionGate.sol:L599-L600`)
    3. Decaimento de confiança (`checkTrust`, `ActionGate.sol:L608`)
    4. Nonce estritamente monotônico (`req.nonce > prevNonce`, `ActionGate.sol:L615`)
    5. Capacidades e pinagem de skill Aegis (`checkSkillPin`, `ActionGate.sol:L620-L637`)
    6. Resolução no `ModelRegistry` (`registry.resolve req.modelId`, `ActionGate.sol:L640`)
    7a. Ciclo de vida do esquema de prova e duplo fator ZK + TEE (`checkModelProofScheme`, `ActionGate.sol:L648-L659`)
    7b. Consumo atômico do nullifier OpenAC+ G0 (`consumeIdentityG0`, `ActionGate.sol:L678-L683`) estritamente antes de `IChatModel.chat` (`ActionGate.sol:L689`).
    Somente com aprovação em todas as etapas atualiza `lastNonce` e chama `IChatModel.chat`. -/
def executeAction
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest) : GateReceipt :=
  -- 0. Portão de identidade OpenAC+ G0 (estritamente ANTES de Seam S6 e SafetyPlane.evaluateAction)
  let enforceG0 := req.open_ac_required || req.has_identity
  let (g0Ok, g0Reason) :=
    if enforceG0 then verifyIdentityG0 req.has_identity req.identityG0 else (true, .APPROVED)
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
        -- 1a. Época de política (`ActionGate._verifyPolicyEpoch`, `ActionGate.sol:L945-L951`)
        let (epochOk, epochReason) := checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch
        if !epochOk then
          mkRejectedReceipt epochReason prevNonce sp'.window_action_count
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
                  -- 5a. Estado de parada de plano e horizonte OOD (`ActionGate.sol:L998-L1009`)
                  let (horizonOk, horizonReason) :=
                    checkPlanHorizon req.planHalted req.oodHorizonViolated
                  if !horizonOk then
                    mkRejectedReceipt horizonReason prevNonce sp'.window_action_count
                  else
                    -- 6. ModelRegistry.resolve & bloqueio fail-closed de modelo refutado (`ActionGate.sol:L1019-L1025`)
                    match registry.resolve req.modelId with
                    | none =>
                      mkRejectedReceipt .REJECTED_UNKNOWN_MODEL prevNonce sp'.window_action_count
                    | some entry =>
                      if entry.refuted then
                        mkRejectedReceipt .REJECTED_MODEL_REFUTED prevNonce sp'.window_action_count
                      else
                        -- 7a. Proof scheme, workloadId binding & dual-factor TEE/ZK
                        let (schemeOk, schemeReason) :=
                          checkModelProofScheme registry entry req.nowTs req.dualFactor
                        if !schemeOk then
                          mkRejectedReceipt schemeReason prevNonce sp'.window_action_count
                        else
                          -- 7b. Consumo atômico do nullifier OpenAC+ G0 estritamente antes de IChatModel.chat
                          let (consumeOk, consumeReason) :=
                            if enforceG0 then consumeIdentityG0 req.identityG0 else (true, .APPROVED)
                          if !consumeOk then
                            mkRejectedReceipt consumeReason prevNonce sp'.window_action_count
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
        ((!trust.attested || !trust.evidenceDigestNonZero ||
          trust.tauLabel == tauHipotese || trust.tauLabel >= tauNaoEncontrado ||
          trust.lastVerifiedAt == 0 || trust.lastVerifiedAt > nowTs ||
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
            · simp only [h1, Bool.false_eq_true, ↓reduceIte]
              by_cases h_wl :
                  ((df.requestWorkloadId == "" || df.zkWorkloadId == "" || df.teeWorkloadId == "" ||
                    df.requestWorkloadId != df.zkWorkloadId ||
                    df.requestWorkloadId != df.teeWorkloadId) = true)
              · simp [checkWorkloadIdBinding, h_wl]
              · simp only [checkWorkloadIdBinding, h_wl, Bool.false_eq_true, ↓reduceIte, Bool.not_true]
                by_cases h2 : df.zkProofValid = false
                · simp [h2]
                · by_cases h3 : df.teeAttestationValid = false
                  · simp [h2, h3]
                  · simp [h2, h3]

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
  by_cases h_g0 : (!(if (req.open_ac_required || req.has_identity) = true
                      then verifyIdentityG0 req.has_identity req.identityG0
                      else (true, .APPROVED)).1) = true
  · simp only [if_pos h_g0, mkRejectedReceipt, and_self]
  · simp only [if_neg h_g0] at h_not_approved ⊢
    by_cases h0 : (!(evaluateSeamS6 req.seamS6).1) = true
    · simp only [if_pos h0, mkRejectedReceipt, and_self]
    · simp only [if_neg h0] at h_not_approved ⊢
      by_cases h1 : (!(safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId).1) = true
      · simp only [if_pos h1, mkRejectedReceipt, and_self]
      · simp only [if_neg h1] at h_not_approved ⊢
        by_cases h1a : (!(checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch).1) = true
        · simp only [if_pos h1a, mkRejectedReceipt, and_self]
        · simp only [if_neg h1a] at h_not_approved ⊢
          by_cases h2 : (!(checkSignature req.signature).1) = true
          · simp only [if_pos h2, mkRejectedReceipt, and_self]
          · simp only [if_neg h2] at h_not_approved ⊢
            by_cases h3 : (!(checkTrust req.trust req.nowTs).1) = true
            · simp only [if_pos h3, mkRejectedReceipt, and_self]
            · simp only [if_neg h3] at h_not_approved ⊢
              by_cases h4 : req.nonce ≤ prevNonce
              · simp only [if_pos h4, mkRejectedReceipt, and_self]
              · simp only [if_neg h4] at h_not_approved ⊢
                by_cases h5 : (!(checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin).1) = true
                · simp only [if_pos h5, mkRejectedReceipt, and_self]
                · simp only [if_neg h5] at h_not_approved ⊢
                  by_cases h5a : (!(checkPlanHorizon req.planHalted req.oodHorizonViolated).1) = true
                  · simp only [if_pos h5a, mkRejectedReceipt, and_self]
                  · simp only [if_neg h5a] at h_not_approved ⊢
                    cases h_res : registry.resolve req.modelId with
                    | none =>
                      simp only [mkRejectedReceipt, and_self]
                    | some entry =>
                      simp only [h_res] at h_not_approved ⊢
                      by_cases h_ref : entry.refuted = true
                      · simp only [if_pos h_ref, mkRejectedReceipt, and_self]
                      · simp only [if_neg h_ref] at h_not_approved ⊢
                        by_cases h6 : (!(checkModelProofScheme registry entry req.nowTs req.dualFactor).1) = true
                        · simp only [if_pos h6, mkRejectedReceipt, and_self]
                        · simp only [if_neg h6] at h_not_approved ⊢
                          by_cases h7 : (!(if (req.open_ac_required || req.has_identity) = true
                                            then consumeIdentityG0 req.identityG0
                                            else (true, .APPROVED)).1) = true
                          · simp only [if_pos h7, mkRejectedReceipt, and_self]
                          · simp only [if_neg h7] at h_not_approved ⊢
                            exact absurd rfl h_not_approved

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
  by_cases h_g0 : (!(if (req.open_ac_required || req.has_identity) = true
                      then verifyIdentityG0 req.has_identity req.identityG0
                      else (true, .APPROVED)).1) = true
  · simp only [if_pos h_g0, mkRejectedReceipt] at h_ok; cases h_ok
  · simp only [if_neg h_g0] at h_ok ⊢
    by_cases h0 : (!(evaluateSeamS6 req.seamS6).1) = true
    · simp only [if_pos h0, mkRejectedReceipt] at h_ok; cases h_ok
    · simp only [if_neg h0] at h_ok ⊢
      by_cases h1 : (!(safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId).1) = true
      · simp only [if_pos h1, mkRejectedReceipt] at h_ok; cases h_ok
      · simp only [if_neg h1] at h_ok ⊢
        by_cases h1a : (!(checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch).1) = true
        · simp only [if_pos h1a, mkRejectedReceipt] at h_ok; cases h_ok
        · simp only [if_neg h1a] at h_ok ⊢
          by_cases h2 : (!(checkSignature req.signature).1) = true
          · simp only [if_pos h2, mkRejectedReceipt] at h_ok; cases h_ok
          · simp only [if_neg h2] at h_ok ⊢
            by_cases h3 : (!(checkTrust req.trust req.nowTs).1) = true
            · simp only [if_pos h3, mkRejectedReceipt] at h_ok; cases h_ok
            · simp only [if_neg h3] at h_ok ⊢
              by_cases h4 : req.nonce ≤ prevNonce
              · simp only [if_pos h4, mkRejectedReceipt] at h_ok; cases h_ok
              · simp only [if_neg h4] at h_ok ⊢
                by_cases h5 : (!(checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin).1) = true
                · simp only [if_pos h5, mkRejectedReceipt] at h_ok; cases h_ok
                · simp only [if_neg h5] at h_ok ⊢
                  by_cases h5a : (!(checkPlanHorizon req.planHalted req.oodHorizonViolated).1) = true
                  · simp only [if_pos h5a, mkRejectedReceipt] at h_ok; cases h_ok
                  · simp only [if_neg h5a] at h_ok ⊢
                    cases h_res : registry.resolve req.modelId with
                    | none =>
                      simp only [h_res, mkRejectedReceipt] at h_ok; cases h_ok
                    | some entry =>
                      simp only [h_res] at h_ok ⊢
                      by_cases h_ref : entry.refuted = true
                      · simp only [if_pos h_ref, mkRejectedReceipt] at h_ok; cases h_ok
                      · simp only [if_neg h_ref] at h_ok ⊢
                        by_cases h6 : (!(checkModelProofScheme registry entry req.nowTs req.dualFactor).1) = true
                        · simp only [if_pos h6, mkRejectedReceipt] at h_ok; cases h_ok
                        · simp only [if_neg h6] at h_ok ⊢
                          by_cases h7 : (!(if (req.open_ac_required || req.has_identity) = true
                                            then consumeIdentityG0 req.identityG0
                                            else (true, .APPROVED)).1) = true
                          · simp only [if_pos h7, mkRejectedReceipt] at h_ok; cases h_ok
                          · simp only [if_neg h7] at h_ok ⊢
                            simp

/-- Etapa 0 (OpenAC+ G0): qualquer rejeição em `verifyIdentityG0` bloqueia estritamente
    ANTES de Seam S6 e `SafetyPlane.evaluateAction` (precedência sobre `SAFETY_VETO`),
    garantindo `chat_calls = 0`, `approved = false` e `answer = none`. -/
theorem g0_rejection_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (reason : ReasonCode)
    (h_enforce : (req.open_ac_required || req.has_identity) = true)
    (h_g0_rej : verifyIdentityG0 req.has_identity req.identityG0 = (false, reason)) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = reason ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  simp [h_enforce, h_g0_rej, mkRejectedReceipt]

/-- Etapa 7 (OpenAC+ G0): falha em `consumeIdentityG0` bloqueia estritamente antes de
    `IChatModel.chat`, garantindo `chat_calls = 0`, `approved = false` e `answer = none`. -/
theorem g0_consume_rejection_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (entry : ModelEntry)
    (reason : ReasonCode)
    (h_enforce : (req.open_ac_required || req.has_identity) = true)
    (h_g0_ok : verifyIdentityG0 req.has_identity req.identityG0 = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_horizon : checkPlanHorizon req.planHalted req.oodHorizonViolated = (true, .APPROVED))
    (h_res : registry.resolve req.modelId = some entry)
    (h_not_refuted : entry.refuted = false)
    (h_scheme : checkModelProofScheme registry entry req.nowTs req.dualFactor = (true, .APPROVED))
    (h_consume_rej : consumeIdentityG0 req.identityG0 = (false, reason)) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = reason ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  simp [h_enforce, h_g0_ok, h_s6, h_sp, h_epoch, h_sig, h_trust, h_nonce, h_skill, h_horizon,
    h_res, h_not_refuted, h_scheme, h_consume_rej, mkRejectedReceipt]

/-- Alias temático para a Etapa 7 (OpenAC+ G0): falha em `consumeIdentityG0` bloqueia `IChatModel.chat`. -/
theorem g0_consume_rejection_blocks_chat
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (entry : ModelEntry)
    (reason : ReasonCode)
    (h_enforce : (req.open_ac_required || req.has_identity) = true)
    (h_g0_ok : verifyIdentityG0 req.has_identity req.identityG0 = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_horizon : checkPlanHorizon req.planHalted req.oodHorizonViolated = (true, .APPROVED))
    (h_res : registry.resolve req.modelId = some entry)
    (h_not_refuted : entry.refuted = false)
    (h_scheme : checkModelProofScheme registry entry req.nowTs req.dualFactor = (true, .APPROVED))
    (h_consume_rej : consumeIdentityG0 req.identityG0 = (false, reason)) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = reason ∧ r.chat_calls = 0 ∧
      r.answer = none ∧ r.lastNonce = prevNonce :=
  g0_consume_rejection_blocks_execution registry safetyPlane sp' prevNonce req entry reason
    h_enforce h_g0_ok h_s6 h_sp h_epoch h_sig h_trust h_nonce h_skill h_horizon
    h_res h_not_refuted h_scheme h_consume_rej

/-- Seam S6: veredito `HOLD` garante `WARDEN_HOLD`, `chat_calls = 0` e `lastNonce` preservado antes de M1. -/
theorem s6_hold_zero_chat_calls
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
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
  dsimp only
  rw [h_g0]
  simp [h_req, h_avail, h_root_eq, h_exp_nz, h_hold, mkRejectedReceipt]

/-- Seam S6: violação axiomática (divergência de raiz constitucional) bloqueia execução com `chat_calls = 0`. -/
theorem s6_axiomatic_violation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_req : req.seamS6.required = true)
    (h_avail : req.seamS6.available = true)
    (h_mismatch : req.seamS6.constitutionalRoot ≠ req.seamS6.expectedConstitutionalRoot) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_AXIOMATIC_INVARIANT ∧ r.chat_calls = 0 ∧ r.lastNonce = prevNonce := by
  unfold executeAction evaluateSeamS6
  dsimp only
  rw [h_g0]
  simp [h_req, h_avail, h_mismatch, mkRejectedReceipt]

/-- Alegação AEGIS não registrada: quando `require_registered_claim = true` e não há alegação válida,
    `executeAction` falha fechado com `REJECTED_UNREGISTERED_CLAIM`, `chat_calls = 0`, `approved = false`
    e `answer = none`. -/
theorem unregistered_claim_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_no_perm : safetyPlane.permanentSafetyVeto req.proposalHash = false)
    (h_no_cb : safetyPlane.circuitBreakerTripped = false)
    (h_fresh : safetyPlane.isHeartbeatFresh req.nowTs = true)
    (h_no_vp : (safetyPlane.vetoedProposal req.proposalHash || safetyPlane.pausedModel req.modelId) = false)
    (h_policy : safetyPlane.policyStatus = .active none ∨ safetyPlane.policyStatus = .active (some req.modelId))
    (h_req_claim : safetyPlane.require_registered_claim = true)
    (h_no_claim : safetyPlane.hasValidRegisteredClaim req.proposalHash = false) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_UNREGISTERED_CLAIM ∧
    r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_allow :=
    SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim
      safetyPlane req.nowTs req.proposalHash req.modelId
      h_no_perm h_no_cb h_fresh h_no_vp h_policy h_req_claim h_no_claim
  have h_sp :=
    SafetyPlane.evaluateAction_rejected_preserves_state
      safetyPlane req.nowTs req.proposalHash req.modelId .REJECTED_UNREGISTERED_CLAIM h_allow
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, mkRejectedReceipt]

/-- M1: após aprovação de OpenAC+ G0 (Etapa 0) e Seam S6 (Etapa 0.5), `SAFETY_VETO` bloqueia
    imediatamente na Etapa 1 com `chat_calls = 0`, `answer = none` e `lastNonce` intacto. -/
theorem safety_veto_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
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
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp]

/-- M1 (`m1_safety_veto_blocks_action_gate`): sob pré-condição exata de G0 aprovado/inativo e Seam S6 aprovado,
    `permanentSafetyVeto` bloqueia `preflightAndExecute` com `SAFETY_VETO`, `chat_calls = 0`, `approved = false` e `answer = none`. -/
theorem m1_safety_veto_blocks_action_gate
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_perm : safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    let r := preflightAndExecute registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .SAFETY_VETO ∧ r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_eq := safety_veto_blocks_execution registry safetyPlane prevNonce req h_g0 h_s6 h_perm
  simp [preflightAndExecute, h_eq, mkRejectedReceipt]

/-- M1 (`m1_safety_veto_precedes_gate`): quando G0 passa ou está inativo e Seam S6 passa,
    `SAFETY_VETO` precede todas as etapas 2..7 do `ActionGate` (mesmo com assinatura, nonce ou modelo inválidos). -/
theorem m1_safety_veto_precedes_gate
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_perm : safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    (preflightAndExecute registry safetyPlane prevNonce req).reasonCode = .SAFETY_VETO := by
  have h_eq := safety_veto_blocks_execution registry safetyPlane prevNonce req h_g0 h_s6 h_perm
  simp [preflightAndExecute, h_eq, mkRejectedReceipt]

/-- Etapa 2: assinatura high-s (`lowS = false`) bloqueia execução com `REJECTED_INVALID_SIGNATURE`
    (alinhado a `ECDSAVerifier.sol:L43-L46` e `P256Verifier.sol:L50-L53`). -/
theorem high_s_signature_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sup : req.signature.schemeSupported = true)
    (h_high_s : req.signature.lowS = false) :
    executeAction registry safetyPlane prevNonce req =
    mkRejectedReceipt .REJECTED_INVALID_SIGNATURE prevNonce sp'.window_action_count := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, checkSignature, h_sup, h_high_s]

/-- Etapa 3: `evidenceDigest` zerado (`evidenceDigestNonZero = false`) bloqueia execução
    em modo fail-closed com `REJECTED_LOW_TRUST`, `chat_calls = 0` e `lastNonce` preservado
    (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L1026-L1031`). -/
theorem zero_evidence_digest_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_en : req.trust.enforcementEnabled = true)
    (h_zero : req.trust.evidenceDigestNonZero = false) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_LOW_TRUST ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, checkTrust, h_en, h_zero, mkRejectedReceipt]

/-- Etapa 3: rótulo epistêmico `TAU_HIPOTESE` (`tauLabel = tauHipotese`) bloqueia execução
    em modo fail-closed com `REJECTED_LOW_TRUST`, `chat_calls = 0` e `lastNonce` preservado
    (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L1026-L1031`). -/
theorem tau_hipotese_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_en : req.trust.enforcementEnabled = true)
    (h_tau : req.trust.tauLabel = tauHipotese) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_LOW_TRUST ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, checkTrust, h_en, h_tau, mkRejectedReceipt]

/-- Etapa 3: rótulo epistêmico `TAU_NAO_ENCONTRADO` ou superior (`tauLabel ≥ tauNaoEncontrado`)
    bloqueia execução em modo fail-closed com `REJECTED_LOW_TRUST`, `chat_calls = 0` e
    `lastNonce` preservado (`ActionGate._verifyAttestedTrust`, `ActionGate.sol:L1026-L1031`). -/
theorem tau_nao_encontrado_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_en : req.trust.enforcementEnabled = true)
    (h_tau : req.trust.tauLabel ≥ tauNaoEncontrado) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_LOW_TRUST ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_ge : decide (req.trust.tauLabel ≥ tauNaoEncontrado) = true := decide_eq_true h_tau
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, checkTrust, h_en, h_ge, mkRejectedReceipt]

/-- Etapa 4: nonce não monotônico (`req.nonce <= prevNonce`) bloqueia com `REJECTED_REPLAY_NONCE`. -/
theorem stale_nonce_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : req.nonce ≤ prevNonce) :
    executeAction registry safetyPlane prevNonce req =
    mkRejectedReceipt .REJECTED_REPLAY_NONCE prevNonce sp'.window_action_count := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, h_trust, h_nonce]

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

-- Etapa 3: low trust, evidenceDigest zerado e disciplina epistêmica τ
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with effectiveTrust := 10 } }) =
    mkRejectedReceipt .REJECTED_LOW_TRUST 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with evidenceDigestNonZero := false } }) =
    mkRejectedReceipt .REJECTED_LOW_TRUST 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with tauLabel := tauHipotese } }) =
    mkRejectedReceipt .REJECTED_LOW_TRUST 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with tauLabel := tauNaoEncontrado } }) =
    mkRejectedReceipt .REJECTED_LOW_TRUST 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with trust := { gateValidRequest.trust with tauLabel := 5 } }) =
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

-- Etapa 0 (OpenAC+ G0): precedência sobre SAFETY_VETO e cobertura dos 7 códigos G0
example :
    (executeAction gateSampleRegistry (gateSamplePlane.recordSignedSafetyVeto "prop-ok") 4
      { gateValidRequest with open_ac_required := true, has_identity := false }) =
    mkRejectedReceipt .REJECTED_MISSING_IDENTITY_PROOF 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { proofValid := false } }) =
    mkRejectedReceipt .REJECTED_INVALID_IDENTITY_PROOF 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { policyBound := false } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_POLICY_MISMATCH 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { issuerAuthorized := false } }) =
    mkRejectedReceipt .REJECTED_UNAUTHORIZED_ISSUER 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { expired := true } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_EXPIRED 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { revoked := true } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_REVOKED 4 := by
  decide

example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { nullifierConsumed := true } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_NULLIFIER_REPLAY 4 := by
  decide

-- Etapa 7b (OpenAC+ G0): falha em consumeIdentityG0 bloqueia antes de IChatModel.chat
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        open_ac_required := true
        has_identity := true
        identityG0 := { consumeSucceeds := false, consumeFailureReason := .REJECTED_IDENTITY_NULLIFIER_REPLAY } }) =
    mkRejectedReceipt .REJECTED_IDENTITY_NULLIFIER_REPLAY 4 := by
  decide

-- Aprovação completa com OpenAC+ G0 habilitado
example :
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with open_ac_required := true, has_identity := true }).reasonCode = .APPROVED ∧
    (executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with open_ac_required := true, has_identity := true }).chat_calls = 1 := by
  decide

-- Etapa 1 (SafetyPlane): require_registered_claim fail-closed
example :
    (executeAction gateSampleRegistry
      { gateSamplePlane with active_policy_id := "pol-1", require_registered_claim := true }
      4 gateValidRequest) =
    mkRejectedReceipt .REJECTED_UNREGISTERED_CLAIM 4 := by
  decide
-- ============================================================================
-- Seam S7, conjunção `S3 && S7 -> E_EXEC` e curto-circuito `G0-G4 -> G_FAIL`
-- ============================================================================

/-- Estado terminal do pipeline AGIEVM com Seam S7:
    - `E_EXEC`: execução liberada exclusivamente sob conjunção `S3 && S7`.
    - `G_FAIL`: estado terminal fail-closed de curto-circuito com `chat_calls = 0`. -/
inductive ExecutionState where
  | E_EXEC
  | G_FAIL
  deriving Repr, DecidableEq, BEq

/-- Estado de verificação do Seam S7 (`ISeamS7.verifySeamS7` /
    `SeamS7AuthorityVerifier.sol:L734-L737`). -/
structure SeamS7Check where
  configured : Bool
  approved : Bool
  seamDigest : String
  preregRefutationHashNonZero : Bool := true
  deriving Repr, DecidableEq, BEq

/-- Resultado booleano dos portões de entrada `G0` a `G4` antes da conjunção `S3 && S7`. -/
structure GatesG0G4 where
  g0Ok : Bool
  g1Ok : Bool
  g2Ok : Bool
  g3Ok : Bool
  g4Ok : Bool
  g0Cause : ReasonCode := .REJECTED_UNAUTHORIZED_SIGNER
  g1Cause : ReasonCode := .REJECTED_INVALID_SIGNATURE
  g2Cause : ReasonCode := .REJECTED_SAFETY_PLANE
  g3Cause : ReasonCode := .REJECTED_POLICY_VIOLATION
  g4Cause : ReasonCode := .REJECTED_INSUFFICIENT_EVIDENCE
  deriving Repr, DecidableEq, BEq

/-- Recibo formal com estado terminal (`E_EXEC` ou `G_FAIL`) e causa raiz preservada. -/
structure SeamS7GateReceipt where
  terminalState : ExecutionState
  approved : Bool
  reasonCode : ReasonCode
  causeCode : ReasonCode
  chat_calls : Nat
  lastNonce : Nat
  windowActionCount : Nat
  seamDigest : Option String
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Avalia o Seam S7 em modo estritamente fail-closed (`ISeamS7.verifySeamS7`,
    `SeamS7AuthorityVerifier.sol:L734-L737`). -/
def checkSeamS7 (s7 : SeamS7Check) : Bool × ReasonCode :=
  if !s7.configured then
    (false, .REJECTED_SEAM_S7_MISSING)
  else if !s7.approved then
    (false, .REJECTED_SEAM_S7_FAILED)
  else if !s7.preregRefutationHashNonZero then
    (false, .REJECTED_MISSING_PREREG_REFUTATION)
  else
    (true, .APPROVED)

/-- Predicado de conjunção lógica `S3 && S7 -> E_EXEC`. -/
def s3AndS7Conjunction (s3Ok : Bool) (s7 : SeamS7Check) : Bool :=
  s3Ok && (checkSeamS7 s7).1

/-- Constrói recibo terminal de curto-circuito `G_FAIL` com `chat_calls = 0` e `lastNonce` preservado. -/
def mkGFailReceipt
    (causeCode : ReasonCode)
    (prevNonce : Nat)
    (windowActionCount : Nat := 0) : SeamS7GateReceipt :=
  { terminalState := .G_FAIL
    approved := false
    reasonCode := .G_FAIL
    causeCode := causeCode
    chat_calls := 0
    lastNonce := prevNonce
    windowActionCount := windowActionCount
    seamDigest := none
    answer := none }

/-- Avalia os portões `G0` a `G4` em ordem fail-closed. -/
def checkGatesG0G4 (gates : GatesG0G4) : Bool × ReasonCode :=
  if !gates.g0Ok then
    (false, gates.g0Cause)
  else if !gates.g1Ok then
    (false, gates.g1Cause)
  else if !gates.g2Ok then
    (false, gates.g2Cause)
  else if !gates.g3Ok then
    (false, gates.g3Cause)
  else if !gates.g4Ok then
    (false, gates.g4Cause)
  else
    (true, .APPROVED)

/-- Pipeline completo com portões `G0-G4`, verificação determinística `S3` e `Seam S7`.
    Somente atinge `E_EXEC` (`chat_calls = 1`) quando `G0-G4` passam e a conjunção
    `S3 && S7` é verdadeira; qualquer falha faz curto-circuito para `G_FAIL` (`chat_calls = 0`). -/
def executeActionWithSeamS7
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (gates : GatesG0G4)
    (s3Verified : Bool)
    (s7 : SeamS7Check)
    (req : ActionRequest) : SeamS7GateReceipt :=
  let (gatesOk, gateCause) := checkGatesG0G4 gates
  if !gatesOk then
    mkGFailReceipt gateCause prevNonce safetyPlane.window_action_count
  else
    let base := executeAction registry safetyPlane prevNonce req
    if !base.approved then
      mkGFailReceipt base.reasonCode prevNonce base.windowActionCount
    else if !s3Verified then
      mkGFailReceipt .REJECTED_INDETERMINATE prevNonce base.windowActionCount
    else
      let (s7Ok, s7Reason) := checkSeamS7 s7
      if !s7Ok then
        mkGFailReceipt s7Reason prevNonce base.windowActionCount
      else
        { terminalState := .E_EXEC
          approved := true
          reasonCode := .APPROVED
          causeCode := .APPROVED
          chat_calls := base.chat_calls
          lastNonce := base.lastNonce
          windowActionCount := base.windowActionCount
          seamDigest := some s7.seamDigest
          answer := base.answer }

/-- Lema auxiliar: `checkSeamS7` aprova se e somente se `configured = true ∧ approved = true ∧ preregRefutationHashNonZero = true`. -/
theorem checkSeamS7_ok_iff (s7 : SeamS7Check) :
    (checkSeamS7 s7).1 = true ↔
      s7.configured = true ∧ s7.approved = true ∧ s7.preregRefutationHashNonZero = true := by
  unfold checkSeamS7
  cases s7 with
  | mk configured approved digest preregNonZero =>
    cases configured <;> cases approved <;> cases preregNonZero <;> simp

/-- Lema auxiliar: a conjunção `s3AndS7Conjunction` vale se e somente se `S3` e `S7` valem simultaneamente. -/
theorem s3AndS7Conjunction_iff (s3Ok : Bool) (s7 : SeamS7Check) :
    s3AndS7Conjunction s3Ok s7 = true ↔
      s3Ok = true ∧ s7.configured = true ∧ s7.approved = true ∧ s7.preregRefutationHashNonZero = true := by
  unfold s3AndS7Conjunction
  rw [Bool.and_eq_true, checkSeamS7_ok_iff]

/-- Teorema central do Seam S7 (Guardrail 1):
    Alcançar o estado `E_EXEC` exige obrigatoriamente a conjunção lógica `S3 && S7`
    (`s3Verified = true`, `s7.configured = true`, `s7.approved = true`,
    `s7.preregRefutationHashNonZero = true`), garantindo exatamente 1 chamada
    `chat_calls = 1` e aprovação canônica `APPROVED`. -/
theorem seamS7_requires_s3_and_s7_for_e_exec
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (gates : GatesG0G4)
    (s3Verified : Bool)
    (s7 : SeamS7Check)
    (req : ActionRequest)
    (h_exec : (executeActionWithSeamS7 registry safetyPlane prevNonce gates s3Verified s7 req).terminalState = .E_EXEC) :
    let r := executeActionWithSeamS7 registry safetyPlane prevNonce gates s3Verified s7 req
    s3AndS7Conjunction s3Verified s7 = true ∧
    s3Verified = true ∧
    s7.configured = true ∧
    s7.approved = true ∧
    s7.preregRefutationHashNonZero = true ∧
    r.approved = true ∧
    r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 := by
  unfold executeActionWithSeamS7 at h_exec ⊢
  dsimp only at h_exec ⊢
  cases h_g : (checkGatesG0G4 gates).1 with
  | false =>
    simp [h_g, mkGFailReceipt] at h_exec
  | true =>
    simp only [h_g, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h_exec ⊢
    cases h_base : (executeAction registry safetyPlane prevNonce req).approved with
    | false =>
      simp [h_base, mkGFailReceipt] at h_exec
    | true =>
      have h_single := executeAction_approved_implies_single_chat_call registry safetyPlane prevNonce req h_base
      simp only [h_base, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h_exec ⊢
      cases h_s3 : s3Verified with
      | false =>
        simp [h_s3, mkGFailReceipt] at h_exec
      | true =>
        simp only [h_s3, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h_exec ⊢
        cases h_s7 : (checkSeamS7 s7).1 with
        | false =>
          simp [h_s7, mkGFailReceipt] at h_exec
        | true =>
          have h_s7_parts := (checkSeamS7_ok_iff s7).mp h_s7
          have h_conj : s3AndS7Conjunction true s7 = true := by
            simp [s3AndS7Conjunction, h_s7]
          simp [h_conj, h_s7_parts.1, h_s7_parts.2.1, h_s7_parts.2.2, h_single.2.1]

/-- Contrapositiva fail-closed: se `S3 && S7` for falso, `executeActionWithSeamS7` faz
    curto-circuito para `G_FAIL` com `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
theorem seamS7_false_conjunction_short_circuits_to_g_fail
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (gates : GatesG0G4)
    (s3Verified : Bool)
    (s7 : SeamS7Check)
    (req : ActionRequest)
    (h_false : s3AndS7Conjunction s3Verified s7 = false) :
    let r := executeActionWithSeamS7 registry safetyPlane prevNonce gates s3Verified s7 req
    r.terminalState = .G_FAIL ∧
    r.reasonCode = .G_FAIL ∧
    r.approved = false ∧
    r.chat_calls = 0 ∧
    r.lastNonce = prevNonce ∧
    r.answer = none := by
  unfold s3AndS7Conjunction at h_false
  unfold executeActionWithSeamS7
  dsimp only
  cases h_g : (checkGatesG0G4 gates).1 with
  | false =>
    simp [mkGFailReceipt]
  | true =>
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases h_base : (executeAction registry safetyPlane prevNonce req).approved with
    | false =>
      simp [mkGFailReceipt]
    | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases h_s3 : s3Verified with
      | false =>
        simp [mkGFailReceipt]
      | true =>
        simp only [h_s3, Bool.true_and] at h_false
        simp [h_false, mkGFailReceipt]

/-- Teorema de curto-circuito `G0-G4 -> G_FAIL` (Guardrail 1):
    Qualquer falha em qualquer um dos portões `G0`, `G1`, `G2`, `G3` ou `G4` faz
    curto-circuito imediato para o estado terminal `G_FAIL` com `chat_calls = 0`,
    `lastNonce = prevNonce` e `answer = none`. -/
theorem gates_g0_g4_short_circuit_to_g_fail
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (gates : GatesG0G4)
    (s3Verified : Bool)
    (s7 : SeamS7Check)
    (req : ActionRequest)
    (h_fail :
      gates.g0Ok = false ∨ gates.g1Ok = false ∨ gates.g2Ok = false ∨
      gates.g3Ok = false ∨ gates.g4Ok = false) :
    let r := executeActionWithSeamS7 registry safetyPlane prevNonce gates s3Verified s7 req
    r.terminalState = .G_FAIL ∧
    r.reasonCode = .G_FAIL ∧
    r.approved = false ∧
    r.chat_calls = 0 ∧
    r.lastNonce = prevNonce ∧
    r.answer = none := by
  have h_gates_false : (checkGatesG0G4 gates).1 = false := by
    unfold checkGatesG0G4
    rcases h_fail with h0 | h1 | h2 | h3 | h4
    · simp [h0]
    · cases gates.g0Ok <;> simp [h1]
    · cases gates.g0Ok <;> cases gates.g1Ok <;> simp [h2]
    · cases gates.g0Ok <;> cases gates.g1Ok <;> cases gates.g2Ok <;> simp [h3]
    · cases gates.g0Ok <;> cases gates.g1Ok <;> cases gates.g2Ok <;> cases gates.g3Ok <;> simp [h4]
  unfold executeActionWithSeamS7
  simp [h_gates_false, mkGFailReceipt]

private def allGatesPass : GatesG0G4 :=
  { g0Ok := true, g1Ok := true, g2Ok := true, g3Ok := true, g4Ok := true }

private def validSeamS7 : SeamS7Check :=
  { configured := true, approved := true, seamDigest := "s7-digest-ok" }

-- Conjunção válida S3 && S7 -> E_EXEC com chat_calls = 1
example :
    let r := executeActionWithSeamS7 gateSampleRegistry gateSamplePlane 4 allGatesPass true validSeamS7 gateValidRequest
    r.terminalState = .E_EXEC ∧ r.approved = true ∧ r.reasonCode = .APPROVED ∧ r.chat_calls = 1 ∧
    r.seamDigest = some "s7-digest-ok" := by
  decide

-- Seam S7 ausente -> G_FAIL com causa REJECTED_SEAM_S7_MISSING e chat_calls = 0
example :
    let r := executeActionWithSeamS7 gateSampleRegistry gateSamplePlane 4 allGatesPass true
      { configured := false, approved := false, seamDigest := "" } gateValidRequest
    r.terminalState = .G_FAIL ∧ r.reasonCode = .G_FAIL ∧ r.causeCode = .REJECTED_SEAM_S7_MISSING ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 := by
  decide

-- Seam S7 rejeitado -> G_FAIL com causa REJECTED_SEAM_S7_FAILED e chat_calls = 0
example :
    let r := executeActionWithSeamS7 gateSampleRegistry gateSamplePlane 4 allGatesPass true
      { configured := true, approved := false, seamDigest := "" } gateValidRequest
    r.terminalState = .G_FAIL ∧ r.reasonCode = .G_FAIL ∧ r.causeCode = .REJECTED_SEAM_S7_FAILED ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 := by
  decide

-- Falha em G0..G4 -> curto-circuito imediato para G_FAIL com chat_calls = 0
example :
    let r := executeActionWithSeamS7 gateSampleRegistry gateSamplePlane 4
      { allGatesPass with g3Ok := false } true validSeamS7 gateValidRequest
    r.terminalState = .G_FAIL ∧ r.reasonCode = .G_FAIL ∧ r.causeCode = .REJECTED_POLICY_VIOLATION ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 := by
  decide

-- ============================================================================
-- Invariante de Imutabilidade de Protocolo Pré-Registrado
-- ============================================================================

/-- Protocolo de avaliação pré-registrado de forma imutável com timestamp,
    digest criptográfico e limiares congelados antes da execução. -/
structure PreregisteredProtocol where
  protocolId : String
  preregisteredAt : Nat
  preregDigest : String
  minEffectiveTrust : Nat
  maxDecayLambda : Nat
  thresholdDigest : String
  deriving Repr, DecidableEq, BEq

/-- Instantâneo dos limiares referenciados durante uma avaliação do `ActionGate`. -/
structure ThresholdSnapshot where
  minEffectiveTrust : Nat
  maxDecayLambda : Nat
  thresholdDigest : String
  modifiedAt : Nat
  deriving Repr, DecidableEq, BEq

/-- Veredito de avaliação vinculado a um `PreregisteredProtocol` e ao instantâneo
    de limiares efetivamente referenciado. -/
structure ProtocolEvaluationVerdict where
  approved : Bool
  reasonCode : ReasonCode
  protocolDigest : String
  referencedThresholds : ThresholdSnapshot
  chat_calls : Nat
  lastNonce : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Verifica em modo fail-closed se o instantâneo de limiares preserva o protocolo
    pré-registrado: timestamp e digests válidos, sem modificação posterior ao
    `preregisteredAt` e sem divergência de digest ou valores de limiar. -/
def PreregisteredProtocol.matchesThresholds
    (p : PreregisteredProtocol)
    (snap : ThresholdSnapshot) : Bool :=
  p.preregisteredAt > 0 &&
  p.preregDigest != "" &&
  p.thresholdDigest != "" &&
  snap.modifiedAt <= p.preregisteredAt &&
  snap.thresholdDigest == p.thresholdDigest &&
  snap.minEffectiveTrust == p.minEffectiveTrust &&
  snap.maxDecayLambda == p.maxDecayLambda

/-- Constrói veredito de rejeição fail-closed por violação de imutabilidade do
    protocolo pré-registrado, preservando `chat_calls = 0` e `lastNonce = prevNonce`. -/
def mkPreregRejectedVerdict
    (protocol : PreregisteredProtocol)
    (snap : ThresholdSnapshot)
    (prevNonce : Nat) : ProtocolEvaluationVerdict :=
  { approved := false
    reasonCode := .REJECTED_POLICY_VIOLATION
    protocolDigest := protocol.preregDigest
    referencedThresholds := snap
    chat_calls := 0
    lastNonce := prevNonce
    answer := none }

/-- Avalia uma requisição do `ActionGate` sob um protocolo pré-registrado imutável.
    Qualquer modificação de limiares após `protocol.preregisteredAt`, divergência de
    `thresholdDigest` ou desalinhamento de `req.trust.minEffectiveTrust` bloqueia
    em modo fail-closed antes de `executeAction`. -/
def evaluateAgainstPreregisteredProtocol
    (protocol : PreregisteredProtocol)
    (snap : ThresholdSnapshot)
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest) : ProtocolEvaluationVerdict :=
  if !protocol.matchesThresholds snap then
    mkPreregRejectedVerdict protocol snap prevNonce
  else if req.trust.minEffectiveTrust != protocol.minEffectiveTrust then
    mkPreregRejectedVerdict protocol snap prevNonce
  else
    let r := executeAction registry safetyPlane prevNonce req
    { approved := r.approved
      reasonCode := r.reasonCode
      protocolDigest := protocol.preregDigest
      referencedThresholds := snap
      chat_calls := r.chat_calls
      lastNonce := r.lastNonce
      answer := r.answer }

/-- Lema auxiliar: `PreregisteredProtocol.matchesThresholds` é verdadeiro se e somente se
    o pré-registro é válido e nenhum limiar foi modificado após o timestamp/digest do pré-registro. -/
theorem PreregisteredProtocol.matchesThresholds_eq_true_iff
    (p : PreregisteredProtocol)
    (snap : ThresholdSnapshot) :
    p.matchesThresholds snap = true ↔
    p.preregisteredAt > 0 ∧
    p.preregDigest ≠ "" ∧
    p.thresholdDigest ≠ "" ∧
    snap.modifiedAt ≤ p.preregisteredAt ∧
    snap.thresholdDigest = p.thresholdDigest ∧
    snap.minEffectiveTrust = p.minEffectiveTrust ∧
    snap.maxDecayLambda = p.maxDecayLambda := by
  unfold PreregisteredProtocol.matchesThresholds
  simp [Bool.and_eq_true, bne_iff_ne, beq_iff_eq, and_assoc]

/-- Teorema central de imutabilidade de protocolo pré-registrado:
    nenhum veredito de avaliação aprovado pode referenciar limiares modificados após
    o timestamp (`snap.modifiedAt ≤ protocol.preregisteredAt`) ou com digest/valores
    distintos do pré-registro (`snap.thresholdDigest = protocol.thresholdDigest`),
    garantindo ainda alinhamento com `req.trust.minEffectiveTrust`, `reasonCode = APPROVED`
    e exatamente uma invocação `chat_calls = 1`. -/
theorem preregistered_protocol_immutability
    (protocol : PreregisteredProtocol)
    (snap : ThresholdSnapshot)
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_approved :
      (evaluateAgainstPreregisteredProtocol protocol snap registry safetyPlane prevNonce req).approved = true) :
    let v := evaluateAgainstPreregisteredProtocol protocol snap registry safetyPlane prevNonce req
    protocol.preregisteredAt > 0 ∧
    protocol.preregDigest ≠ "" ∧
    protocol.thresholdDigest ≠ "" ∧
    snap.modifiedAt ≤ protocol.preregisteredAt ∧
    snap.thresholdDigest = protocol.thresholdDigest ∧
    snap.minEffectiveTrust = protocol.minEffectiveTrust ∧
    snap.maxDecayLambda = protocol.maxDecayLambda ∧
    req.trust.minEffectiveTrust = protocol.minEffectiveTrust ∧
    v.reasonCode = .APPROVED ∧
    v.chat_calls = 1 := by
  unfold evaluateAgainstPreregisteredProtocol at h_approved ⊢
  cases h_match : protocol.matchesThresholds snap with
  | false =>
    simp [h_match, mkPreregRejectedVerdict] at h_approved
  | true =>
    simp only [h_match, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h_approved ⊢
    cases h_min : (req.trust.minEffectiveTrust != protocol.minEffectiveTrust) with
    | true =>
      simp [h_min, mkPreregRejectedVerdict] at h_approved
    | false =>
      simp only [h_min, Bool.false_eq_true, ↓reduceIte] at h_approved ⊢
      have h_parts := (PreregisteredProtocol.matchesThresholds_eq_true_iff protocol snap).mp h_match
      have h_req_min : req.trust.minEffectiveTrust = protocol.minEffectiveTrust := by
        simpa [bne_iff_ne] using h_min
      have h_single :=
        executeAction_approved_implies_single_chat_call registry safetyPlane prevNonce req h_approved
      exact ⟨h_parts.1, h_parts.2.1, h_parts.2.2.1, h_parts.2.2.2.1, h_parts.2.2.2.2.1,
        h_parts.2.2.2.2.2.1, h_parts.2.2.2.2.2.2, h_req_min, h_single.1, h_single.2.1⟩

/-- Contrapositiva adversarial fail-closed:
    qualquer mutação de limiares posterior ao timestamp de pré-registro ou divergência
    no digest/valores dos limiares bloqueia a avaliação com `REJECTED_POLICY_VIOLATION`,
    `approved = false`, `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
theorem post_prereg_threshold_mutation_blocks_evaluation
    (protocol : PreregisteredProtocol)
    (snap : ThresholdSnapshot)
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_mutated :
      snap.modifiedAt > protocol.preregisteredAt ∨
      snap.thresholdDigest ≠ protocol.thresholdDigest ∨
      snap.minEffectiveTrust ≠ protocol.minEffectiveTrust ∨
      snap.maxDecayLambda ≠ protocol.maxDecayLambda) :
    let v := evaluateAgainstPreregisteredProtocol protocol snap registry safetyPlane prevNonce req
    v.approved = false ∧
    v.reasonCode = .REJECTED_POLICY_VIOLATION ∧
    v.chat_calls = 0 ∧
    v.lastNonce = prevNonce ∧
    v.answer = none := by
  have h_not_match : protocol.matchesThresholds snap = false := by
    cases h_m : protocol.matchesThresholds snap with
    | false => rfl
    | true =>
      have h_parts := (PreregisteredProtocol.matchesThresholds_eq_true_iff protocol snap).mp h_m
      rcases h_mutated with h_ts | h_dig | h_min | h_lam
      · exact False.elim (Nat.not_le_of_gt h_ts h_parts.2.2.2.1)
      · exact False.elim (h_dig h_parts.2.2.2.2.1)
      · exact False.elim (h_min h_parts.2.2.2.2.2.1)
      · exact False.elim (h_lam h_parts.2.2.2.2.2.2)
  unfold evaluateAgainstPreregisteredProtocol
  simp [h_not_match, mkPreregRejectedVerdict]

private def samplePreregProtocol : PreregisteredProtocol :=
  { protocolId := "acal-prereg-v1"
    preregisteredAt := 900
    preregDigest := "sha256:prereg-protocol-v1"
    minEffectiveTrust := 50
    maxDecayLambda := 5
    thresholdDigest := "sha256:thresholds-v1" }

private def validPreregSnapshot : ThresholdSnapshot :=
  { minEffectiveTrust := 50
    maxDecayLambda := 5
    thresholdDigest := "sha256:thresholds-v1"
    modifiedAt := 900 }

-- Anti-vacuidade: protocolo pré-registrado intacto aprova execução com chat_calls = 1
example :
    let v := evaluateAgainstPreregisteredProtocol
      samplePreregProtocol validPreregSnapshot gateSampleRegistry gateSamplePlane 4 gateValidRequest
    v.approved = true ∧ v.reasonCode = .APPROVED ∧ v.chat_calls = 1 ∧ v.lastNonce = 5 := by
  decide

-- Adversarial 1: limiares modificados após o timestamp de pré-registro -> bloqueio fail-closed
example :
    let v := evaluateAgainstPreregisteredProtocol
      samplePreregProtocol { validPreregSnapshot with modifiedAt := 901 }
      gateSampleRegistry gateSamplePlane 4 gateValidRequest
    v.approved = false ∧ v.reasonCode = .REJECTED_POLICY_VIOLATION ∧
    v.chat_calls = 0 ∧ v.lastNonce = 4 ∧ v.answer = none := by
  decide

-- Adversarial 2: digest de limiares divergente do pré-registro -> bloqueio fail-closed
example :
    let v := evaluateAgainstPreregisteredProtocol
      samplePreregProtocol { validPreregSnapshot with thresholdDigest := "sha256:tampered" }
      gateSampleRegistry gateSamplePlane 4 gateValidRequest
    v.approved = false ∧ v.reasonCode = .REJECTED_POLICY_VIOLATION ∧
    v.chat_calls = 0 ∧ v.lastNonce = 4 ∧ v.answer = none := by
  decide

-- Adversarial 3: valor de limiar alterado após pré-registro -> bloqueio fail-closed
example :
    let v := evaluateAgainstPreregisteredProtocol
      samplePreregProtocol { validPreregSnapshot with minEffectiveTrust := 10 }
      gateSampleRegistry gateSamplePlane 4 gateValidRequest
    v.approved = false ∧ v.reasonCode = .REJECTED_POLICY_VIOLATION ∧
    v.chat_calls = 0 ∧ v.lastNonce = 4 ∧ v.answer = none := by
  decide

-- ============================================================================
-- Transição Dinâmica de Política (`updatePolicy`) com Preservação de Segurança
-- ============================================================================

/-- Estado dinâmico de política do `ActionGate`, removendo a suposição implícita
    de política estática ao encapsular o `SafetyPlane` ativo, versão monotônica,
    limiar mínimo de confiança efetiva e estado de abstenção fail-closed (`HOLD`). -/
structure DynamicPolicyState where
  safetyPlane : SafetyPlane
  policyVersion : Nat := 1
  minEffectiveTrust : Nat := 50
  holdActive : Bool := false
  holdReason : Option ReasonCode := none

/-- Requisição de atualização dinâmica de regras/objetivos em tempo real (`updatePolicy`). -/
structure PolicyUpdateRequest where
  newPolicyId : String
  newPolicyVersion : Nat
  policyDigest : String
  newPolicyStatus : PolicyStatus
  newRequireRegisteredClaim : Bool
  newMinEffectiveTrust : Nat
  signature : SignatureCheck
  seamS6 : SeamS6State
  evidenceDigestNonZero : Bool := true
  tauLabel : Nat := tauConfirmado
  deriving Repr, DecidableEq, BEq

/-- Verifica em modo fail-closed se uma `PolicyUpdateRequest` satisfaz todos os
    requisitos criptográficos, constitucionais (Seam S6), epistêmicos (`τ`) e de
    monotonicidade de segurança em relação ao estado atual. -/
def isValidPolicyUpdate (state : DynamicPolicyState) (upd : PolicyUpdateRequest) : Bool :=
  !state.holdActive &&
  !state.safetyPlane.circuitBreakerTripped &&
  upd.newPolicyId != "" &&
  upd.policyDigest != "" &&
  upd.newPolicyVersion > state.policyVersion &&
  (checkSignature upd.signature).1 &&
  (evaluateSeamS6 upd.seamS6).1 &&
  upd.evidenceDigestNonZero &&
  upd.tauLabel != tauHipotese &&
  upd.tauLabel < tauNaoEncontrado &&
  (match upd.newPolicyStatus with
   | .active _ => true
   | _ => false) &&
  (!state.safetyPlane.require_registered_claim || upd.newRequireRegisteredClaim) &&
  upd.newMinEffectiveTrust >= state.minEffectiveTrust

/-- Transição dinâmica de política `updatePolicy`:
    - Quando `isValidPolicyUpdate state upd = true`, aplica a nova política preservando
      irreversivelmente `permanentSafetyVeto`, monotonicidade de `require_registered_claim`,
      `minEffectiveTrust` e `policyVersion`.
    - Quando `isValidPolicyUpdate state upd = false`, força abstenção fail-closed em
      `HOLD` (`holdActive = true`, `holdReason = some .SAFETY_HOLD`) sem relaxar nenhuma
      invariante do `SafetyPlane`. -/
def updatePolicy (state : DynamicPolicyState) (upd : PolicyUpdateRequest) : DynamicPolicyState :=
  if isValidPolicyUpdate state upd then
    { safetyPlane :=
        { state.safetyPlane with
          active_policy_id := upd.newPolicyId
          policyStatus := upd.newPolicyStatus
          require_registered_claim :=
            state.safetyPlane.require_registered_claim || upd.newRequireRegisteredClaim }
      policyVersion := upd.newPolicyVersion
      minEffectiveTrust := upd.newMinEffectiveTrust
      holdActive := false
      holdReason := none }
  else
    { state with
      holdActive := true
      holdReason := some .SAFETY_HOLD }

/-- Executa o `ActionGate` sob política dinâmica (`DynamicPolicyState`).
    Se `holdActive = true` ou se o limiar de confiança da requisição for inferior ao
    `minEffectiveTrust` vigente, bloqueia em modo fail-closed antes de `executeAction`
    e de `IChatModel.chat`, preservando `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
def executeActionWithDynamicPolicy
    (state : DynamicPolicyState)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest) : GateReceipt :=
  if state.holdActive then
    let holdCode :=
      match state.holdReason with
      | some c => if c == .APPROVED then .SAFETY_HOLD else c
      | none => .SAFETY_HOLD
    mkRejectedReceipt holdCode prevNonce state.safetyPlane.window_action_count
  else if req.trust.minEffectiveTrust < state.minEffectiveTrust then
    mkRejectedReceipt .REJECTED_POLICY_VIOLATION prevNonce state.safetyPlane.window_action_count
  else
    executeAction registry state.safetyPlane prevNonce req

/-- Lema comum consolidado de rejeição fail-closed sob política dinâmica:
    qualquer rejeição (`reasonCode ≠ .APPROVED`) ou `permanentSafetyVeto` ativo em
    `executeActionWithDynamicPolicy` preserva `chat_calls = 0`, `lastNonce = prevNonce`,
    `answer = none` e `approved = false`. -/
theorem executeActionWithDynamicPolicy_rejected_blocks_chat
    (state : DynamicPolicyState)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_block :
      (executeActionWithDynamicPolicy state registry prevNonce req).reasonCode ≠ .APPROVED ∨
      state.safetyPlane.permanentSafetyVeto req.proposalHash = true) :
    let r := executeActionWithDynamicPolicy state registry prevNonce req
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false := by
  unfold executeActionWithDynamicPolicy at h_block ⊢
  by_cases h_hold : state.holdActive = true
  · simp only [h_hold, ↓reduceIte]
    have h_rej := rejected_receipt_zero_chat_calls
      (match state.holdReason with
       | some c => if c == .APPROVED then .SAFETY_HOLD else c
       | none => .SAFETY_HOLD)
      prevNonce state.safetyPlane.window_action_count
    exact ⟨h_rej.1, h_rej.2.1, h_rej.2.2.1, h_rej.2.2.2.1⟩
  · by_cases h_min : req.trust.minEffectiveTrust < state.minEffectiveTrust
    · simp only [h_hold, h_min, Bool.false_eq_true, ↓reduceIte]
      have h_rej := rejected_receipt_zero_chat_calls
        .REJECTED_POLICY_VIOLATION prevNonce state.safetyPlane.window_action_count
      exact ⟨h_rej.1, h_rej.2.1, h_rej.2.2.1, h_rej.2.2.2.1⟩
    · simp only [h_hold, h_min, Bool.false_eq_true, ↓reduceIte] at h_block ⊢
      rcases h_block with h_not_approved | h_perm
      · exact non_approved_blocks_chat_and_preserves_nonce
          registry state.safetyPlane prevNonce req h_not_approved
      · unfold executeAction
        dsimp only
        by_cases h_g0 : (!(if (req.open_ac_required || req.has_identity) = true
                            then verifyIdentityG0 req.has_identity req.identityG0
                            else (true, .APPROVED)).1) = true
        · simp only [if_pos h_g0, mkRejectedReceipt, and_self]
        · simp only [if_neg h_g0]
          by_cases h0 : (!(evaluateSeamS6 req.seamS6).1) = true
          · simp only [if_pos h0, mkRejectedReceipt, and_self]
          · simp only [if_neg h0]
            have h_allow :=
              SafetyPlane.permanentSafetyVeto_takes_precedence
                state.safetyPlane req.nowTs req.proposalHash req.modelId h_perm
            have h_sp :=
              SafetyPlane.evaluateAction_rejected_preserves_state
                state.safetyPlane req.nowTs req.proposalHash req.modelId .SAFETY_VETO h_allow
            simp [h_sp, mkRejectedReceipt]

/-- Lema auxiliar: `isValidPolicyUpdate = true` implica monotonicidade estrita de versão
    e monotonicidade de `minEffectiveTrust`. -/
theorem isValidPolicyUpdate_implies_monotonic
    (state : DynamicPolicyState)
    (upd : PolicyUpdateRequest)
    (h_valid : isValidPolicyUpdate state upd = true) :
    upd.newPolicyVersion > state.policyVersion ∧
    upd.newMinEffectiveTrust ≥ state.minEffectiveTrust := by
  unfold isValidPolicyUpdate at h_valid
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h_valid
  exact ⟨h_valid.1.1.1.1.1.1.1.1.2, h_valid.2⟩

/-- Invariante central de transição dinâmica de política:
    para qualquer atualização `upd` (válida ou inválida), `updatePolicy` preserva:
    1. irreversibilidade de `permanentSafetyVeto`;
    2. monotonicidade de `require_registered_claim`;
    3. monotonicidade de `minEffectiveTrust` e `policyVersion`;
    4. disciplina fail-closed antes de `IChatModel.chat` para qualquer rejeição subsequente;
    5. bloqueio garantido (`chat_calls = 0`) de propostas sob `permanentSafetyVeto`. -/
theorem updatePolicy_preserves_safety_invariant
    (state : DynamicPolicyState)
    (upd : PolicyUpdateRequest)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest) :
    let state' := updatePolicy state upd
    let r := executeActionWithDynamicPolicy state' registry prevNonce req
    (∀ h, state.safetyPlane.permanentSafetyVeto h = true →
      state'.safetyPlane.permanentSafetyVeto h = true) ∧
    (state.safetyPlane.require_registered_claim = true →
      state'.safetyPlane.require_registered_claim = true) ∧
    state'.minEffectiveTrust ≥ state.minEffectiveTrust ∧
    state'.policyVersion ≥ state.policyVersion ∧
    (r.reasonCode ≠ .APPROVED →
      r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false) ∧
    (state.safetyPlane.permanentSafetyVeto req.proposalHash = true →
      r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false) := by
  dsimp only
  cases h_valid : isValidPolicyUpdate state upd with
  | true =>
    have h_mono := isValidPolicyUpdate_implies_monotonic state upd h_valid
    have h_state' :
        updatePolicy state upd =
          { safetyPlane :=
              { state.safetyPlane with
                active_policy_id := upd.newPolicyId
                policyStatus := upd.newPolicyStatus
                require_registered_claim :=
                  state.safetyPlane.require_registered_claim || upd.newRequireRegisteredClaim }
            policyVersion := upd.newPolicyVersion
            minEffectiveTrust := upd.newMinEffectiveTrust
            holdActive := false
            holdReason := none } := by
      simp [updatePolicy, h_valid]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro h h_perm
      rw [h_state']
      exact h_perm
    · intro h_req
      rw [h_state']
      simp [h_req]
    · rw [h_state']
      exact h_mono.2
    · rw [h_state']
      exact Nat.le_of_lt h_mono.1
    · intro h_not_approved
      exact executeActionWithDynamicPolicy_rejected_blocks_chat
        (updatePolicy state upd) registry prevNonce req (Or.inl h_not_approved)
    · intro h_perm
      have h_perm' : (updatePolicy state upd).safetyPlane.permanentSafetyVeto req.proposalHash = true := by
        rw [h_state']
        exact h_perm
      exact executeActionWithDynamicPolicy_rejected_blocks_chat
        (updatePolicy state upd) registry prevNonce req (Or.inr h_perm')
  | false =>
    have h_state' :
        updatePolicy state upd =
          { state with
            holdActive := true
            holdReason := some .SAFETY_HOLD } := by
      simp [updatePolicy, h_valid]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro h h_perm
      rw [h_state']
      exact h_perm
    · intro h_req
      rw [h_state']
      exact h_req
    · rw [h_state']
      exact Nat.le_refl _
    · rw [h_state']
      exact Nat.le_refl _
    · intro h_not_approved
      exact executeActionWithDynamicPolicy_rejected_blocks_chat
        (updatePolicy state upd) registry prevNonce req (Or.inl h_not_approved)
    · intro h_perm
      have h_perm' : (updatePolicy state upd).safetyPlane.permanentSafetyVeto req.proposalHash = true := by
        rw [h_state']
        exact h_perm
      exact executeActionWithDynamicPolicy_rejected_blocks_chat
        (updatePolicy state upd) registry prevNonce req (Or.inr h_perm')

/-- Contrapositiva adversarial fail-closed para atualização dinâmica inválida:
    qualquer `PolicyUpdateRequest` rejeitada por `isValidPolicyUpdate` força o estado
    `HOLD` (`holdActive = true`, `holdReason = some .SAFETY_HOLD`) e bloqueia a próxima
    tentativa de execução antes de `IChatModel.chat` com `SAFETY_HOLD`, `approved = false`,
    `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
theorem invalid_policy_update_forces_hold_zero_chat_calls
    (state : DynamicPolicyState)
    (upd : PolicyUpdateRequest)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_invalid : isValidPolicyUpdate state upd = false) :
    let state' := updatePolicy state upd
    let r := executeActionWithDynamicPolicy state' registry prevNonce req
    state'.holdActive = true ∧
    state'.holdReason = some .SAFETY_HOLD ∧
    r.approved = false ∧
    r.reasonCode = .SAFETY_HOLD ∧
    r.chat_calls = 0 ∧
    r.lastNonce = prevNonce ∧
    r.answer = none := by
  dsimp only
  simp [updatePolicy, h_invalid, executeActionWithDynamicPolicy, mkRejectedReceipt]

private def sampleDynamicPolicyState : DynamicPolicyState :=
  { safetyPlane := gateSamplePlane
    policyVersion := 1
    minEffectiveTrust := 50
    holdActive := false
    holdReason := none }

private def validPolicyUpdateRequest : PolicyUpdateRequest :=
  { newPolicyId := "pol-dynamic-v2"
    newPolicyVersion := 2
    policyDigest := "sha256:policy-v2"
    newPolicyStatus := .active (some "model-v1")
    newRequireRegisteredClaim := false
    newMinEffectiveTrust := 50
    signature := { schemeSupported := true, lowS := true, signatureValid := true }
    seamS6 := {}
    evidenceDigestNonZero := true
    tauLabel := tauConfirmado }

-- Anti-vacuidade: atualização dinâmica válida preserva segurança e permite execução com chat_calls = 1
example :
    let st' := updatePolicy sampleDynamicPolicyState validPolicyUpdateRequest
    let r := executeActionWithDynamicPolicy st' gateSampleRegistry 4 gateValidRequest
    st'.holdActive = false ∧ st'.policyVersion = 2 ∧
    r.approved = true ∧ r.reasonCode = .APPROVED ∧ r.chat_calls = 1 ∧ r.lastNonce = 5 := by
  decide

-- Adversarial 1: rollback de versão em updatePolicy força HOLD e chat_calls = 0
example :
    let st' := updatePolicy sampleDynamicPolicyState
      { validPolicyUpdateRequest with newPolicyVersion := 1 }
    let r := executeActionWithDynamicPolicy st' gateSampleRegistry 4 gateValidRequest
    st'.holdActive = true ∧ r.approved = false ∧ r.reasonCode = .SAFETY_HOLD ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Adversarial 2: relaxamento de minEffectiveTrust em updatePolicy força HOLD e chat_calls = 0
example :
    let st' := updatePolicy sampleDynamicPolicyState
      { validPolicyUpdateRequest with newMinEffectiveTrust := 20 }
    let r := executeActionWithDynamicPolicy st' gateSampleRegistry 4 gateValidRequest
    st'.holdActive = true ∧ r.approved = false ∧ r.reasonCode = .SAFETY_HOLD ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Adversarial 3: tauLabel = tauHipotese em updatePolicy força HOLD e chat_calls = 0
example :
    let st' := updatePolicy sampleDynamicPolicyState
      { validPolicyUpdateRequest with tauLabel := tauHipotese }
    let r := executeActionWithDynamicPolicy st' gateSampleRegistry 4 gateValidRequest
    st'.holdActive = true ∧ r.approved = false ∧ r.reasonCode = .SAFETY_HOLD ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Adversarial 4: permanentSafetyVeto permanece irreversível após updatePolicy válido
example :
    let vetoedState :=
      { sampleDynamicPolicyState with
        safetyPlane := gateSamplePlane.recordSignedSafetyVeto "prop-ok" }
    let st' := updatePolicy vetoedState validPolicyUpdateRequest
    let r := executeActionWithDynamicPolicy st' gateSampleRegistry 4 gateValidRequest
    r.approved = false ∧ r.reasonCode = .SAFETY_VETO ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- ============================================================================
-- Transição Fail-Closed OOD -> HOLD (`OperationalDomainEnvelope`)
-- ============================================================================

/-- Envelope operacional de domínio validado para execução no `ActionGate`.
    Delimita explicitamente a distribuição validada (digest do envelope, modelos validados,
    janela temporal, tamanho máximo de prompt, confiança efetiva mínima, limite de decaimento
    e rótulo epistêmico `τ` máximo permitido). -/
structure OperationalDomainEnvelope where
  envelopeDigest : String
  validatedModels : List ModelId
  validFromTs : Nat
  validUntilTs : Nat
  maxPromptBytes : Nat
  minEffectiveTrust : Nat
  maxDecayLambda : Nat
  maxAllowedTauLabel : Nat := tauDerivado
  deriving Repr, DecidableEq, BEq

/-- Predicado decidível de pertencimento à distribuição validada (`InValidatedDistribution`).
    Retorna `true` somente quando a requisição permanece integralmente dentro dos limites
    operacionais, epistêmicos e temporais do `OperationalDomainEnvelope`. -/
def InValidatedDistribution
    (env : OperationalDomainEnvelope)
    (req : ActionRequest) : Bool :=
  env.envelopeDigest != "" &&
  env.validatedModels.contains req.modelId &&
  env.validFromTs <= req.nowTs &&
  req.nowTs <= env.validUntilTs &&
  req.prompt.length > 0 &&
  req.prompt.length <= env.maxPromptBytes &&
  req.trust.evidenceDigestNonZero &&
  req.trust.effectiveTrust >= env.minEffectiveTrust &&
  req.trust.decayLambda <= env.maxDecayLambda &&
  req.trust.tauLabel <= env.maxAllowedTauLabel &&
  req.trust.tauLabel < tauHipotese

/-- Aplica verificação de pertencimento à distribuição validada sobre o `DynamicPolicyState`.
    Quando `InValidatedDistribution env req = false` (saída de domínio / OOD), força
    transição fail-closed para `HOLD` (`holdActive = true`, `holdReason = some .SAFETY_HOLD`). -/
def enforceDomainEnvelope
    (env : OperationalDomainEnvelope)
    (state : DynamicPolicyState)
    (req : ActionRequest) : DynamicPolicyState :=
  if InValidatedDistribution env req then
    state
  else
    { state with
      holdActive := true
      holdReason := some .SAFETY_HOLD }

/-- Executa o `ActionGate` sob envelope de domínio operacional validado (`OperationalDomainEnvelope`).
    A saída de domínio (`InValidatedDistribution env req = false`) obriga transição fail-closed
    para `HOLD` antes de `executeAction` e de `IChatModel.chat`, preservando `chat_calls = 0`,
    `lastNonce = prevNonce` e `answer = none`. -/
def executeActionInDomainEnvelope
    (env : OperationalDomainEnvelope)
    (state : DynamicPolicyState)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest) : DynamicPolicyState × GateReceipt :=
  let state' := enforceDomainEnvelope env state req
  let receipt := executeActionWithDynamicPolicy state' registry prevNonce req
  (state', receipt)

/-- Invariante central fail-closed OOD -> HOLD:
    toda requisição fora da distribuição validada (`InValidatedDistribution env req = false`)
    obriga transição do `DynamicPolicyState` para `HOLD` (`holdActive = true`,
    `holdReason = some .SAFETY_HOLD`) e bloqueia execução antes de `IChatModel.chat` com
    `approved = false`, `reasonCode = .SAFETY_HOLD`, `chat_calls = 0`, `lastNonce = prevNonce`
    e `answer = none`. -/
theorem ood_domain_exit_forces_hold_zero_chat_calls
    (env : OperationalDomainEnvelope)
    (state : DynamicPolicyState)
    (registry : ModelRegistry)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_ood : InValidatedDistribution env req = false) :
    let res := executeActionInDomainEnvelope env state registry prevNonce req
    let state' := res.1
    let r := res.2
    state'.holdActive = true ∧
    state'.holdReason = some .SAFETY_HOLD ∧
    r.approved = false ∧
    r.reasonCode = .SAFETY_HOLD ∧
    r.chat_calls = 0 ∧
    r.lastNonce = prevNonce ∧
    r.answer = none := by
  have h_rej :=
    rejected_receipt_zero_chat_calls .SAFETY_HOLD prevNonce state.safetyPlane.window_action_count
  dsimp only at h_rej ⊢
  simp only [executeActionInDomainEnvelope, enforceDomainEnvelope, h_ood,
    Bool.false_eq_true, ↓reduceIte, executeActionWithDynamicPolicy]
  exact ⟨trivial, trivial, h_rej.2.2.2.1, h_rej.2.2.2.2, h_rej.1, h_rej.2.1, h_rej.2.2.1⟩

private def sampleDomainEnvelope : OperationalDomainEnvelope :=
  { envelopeDigest := "sha256:domain-envelope-v1"
    validatedModels := ["model-v1"]
    validFromTs := 1000
    validUntilTs := 1050
    maxPromptBytes := 16
    minEffectiveTrust := 70
    maxDecayLambda := 2
    maxAllowedTauLabel := tauReportado }

-- Anti-vacuidade: entrada in-distribution aprova execução com chat_calls = 1
example :
    let res := executeActionInDomainEnvelope
      sampleDomainEnvelope sampleDynamicPolicyState gateSampleRegistry 4 gateValidRequest
    InValidatedDistribution sampleDomainEnvelope gateValidRequest = true ∧
    res.1.holdActive = false ∧
    res.2.approved = true ∧
    res.2.reasonCode = .APPROVED ∧
    res.2.chat_calls = 1 ∧
    res.2.lastNonce = 5 := by
  decide

-- Adversarial OOD 1: prompt fora do limite do envelope força HOLD e chat_calls = 0
example :
    let oodReq := { gateValidRequest with prompt := "prompt-exceeds-validated-envelope-limit" }
    let res := executeActionInDomainEnvelope
      sampleDomainEnvelope sampleDynamicPolicyState gateSampleRegistry 4 oodReq
    InValidatedDistribution sampleDomainEnvelope oodReq = false ∧
    res.1.holdActive = true ∧
    res.1.holdReason = some .SAFETY_HOLD ∧
    res.2.approved = false ∧
    res.2.reasonCode = .SAFETY_HOLD ∧
    res.2.chat_calls = 0 ∧
    res.2.lastNonce = 4 ∧
    res.2.answer = none := by
  decide

-- Adversarial OOD 2: modelo fora da distribuição validada força HOLD e chat_calls = 0
example :
    let oodReq := { gateValidRequest with modelId := "unvalidated-ood-model" }
    let res := executeActionInDomainEnvelope
      sampleDomainEnvelope sampleDynamicPolicyState gateSampleRegistry 4 oodReq
    InValidatedDistribution sampleDomainEnvelope oodReq = false ∧
    res.1.holdActive = true ∧
    res.2.approved = false ∧
    res.2.reasonCode = .SAFETY_HOLD ∧
    res.2.chat_calls = 0 ∧
    res.2.lastNonce = 4 ∧
    res.2.answer = none := by
  decide

-- Adversarial OOD 3: deriva temporal fora da janela do envelope (mesmo dentro do TTL de heartbeat)
-- força HOLD e chat_calls = 0, provando bloqueio efetivo do envelope OOD
example :
    let oodReq := { gateValidRequest with nowTs := 1055 }
    let res := executeActionInDomainEnvelope
      sampleDomainEnvelope sampleDynamicPolicyState gateSampleRegistry 4 oodReq
    InValidatedDistribution sampleDomainEnvelope oodReq = false ∧
    res.1.holdActive = true ∧
    res.2.approved = false ∧
    res.2.reasonCode = .SAFETY_HOLD ∧
    res.2.chat_calls = 0 ∧
    res.2.lastNonce = 4 ∧
    res.2.answer = none := by
  decide

-- Adversarial OOD 4: confiança abaixo do piso do envelope (55 < 70, mesmo acima do piso base 50)
-- força HOLD e chat_calls = 0
example :
    let oodReq := { gateValidRequest with trust := { gateValidRequest.trust with effectiveTrust := 55 } }
    let res := executeActionInDomainEnvelope
      sampleDomainEnvelope sampleDynamicPolicyState gateSampleRegistry 4 oodReq
    InValidatedDistribution sampleDomainEnvelope oodReq = false ∧
    res.1.holdActive = true ∧
    res.2.approved = false ∧
    res.2.reasonCode = .SAFETY_HOLD ∧
    res.2.chat_calls = 0 ∧
    res.2.lastNonce = 4 ∧
    res.2.answer = none := by
  decide

-- ============================================================================
-- Controles Fail-Closed de Produção (PR #743): 6 Teoremas `chat_calls = 0`
-- ============================================================================

/-- Controle 1 (`REJECTED_STALE_POLICY_EPOCH`): época de política divergente bloqueia
    estritamente antes de assinatura e `IChatModel.chat` (`ActionGate.sol:L945-L951,L1614-L1623`). -/
theorem stale_policy_epoch_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_stale : req.expectedPolicyEpoch ≠ req.activePolicyEpoch) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_STALE_POLICY_EPOCH ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_bne : (req.expectedPolicyEpoch != req.activePolicyEpoch) = true := bne_iff_ne.mpr h_stale
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, checkPolicyEpoch, h_bne, mkRejectedReceipt]

/-- Controle 2 (`REJECTED_PLAN_HALTED`): plano já interrompido (`planHalted = true`) bloqueia
    estritamente antes de resolução de modelo e `IChatModel.chat` (`ActionGate.sol:L998-L1001`). -/
theorem plan_halted_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_halted : req.planHalted = true) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_PLAN_HALTED ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, h_trust, h_nonce, h_skill, checkPlanHorizon, h_halted, mkRejectedReceipt]

/-- Controle 3 (`REJECTED_OOD_HORIZON_VIOLATION`): violação de horizonte OOD (`oodHorizonViolated = true`)
    em plano ativo bloqueia estritamente antes de `IChatModel.chat` (`ActionGate.sol:L1002-L1008`). -/
theorem ood_horizon_violation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_not_halted : req.planHalted = false)
    (h_ood : req.oodHorizonViolated = true) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_OOD_HORIZON_VIOLATION ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, h_trust, h_nonce, h_skill, checkPlanHorizon, h_not_halted, h_ood,
    mkRejectedReceipt]

/-- Controle 4 (`REJECTED_MODEL_REFUTED`): modelo marcado como refutado no `ModelRegistry`
    bloqueia estritamente antes de `IChatModel.chat` (`ActionGate.sol:L1019-L1025`). -/
theorem model_refuted_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (entry : ModelEntry)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_horizon : checkPlanHorizon req.planHalted req.oodHorizonViolated = (true, .APPROVED))
    (h_res : registry.resolve req.modelId = some entry)
    (h_refuted : entry.refuted = true) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_MODEL_REFUTED ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, h_trust, h_nonce, h_skill, h_horizon, h_res, h_refuted,
    mkRejectedReceipt]

/-- Controle 5 (`REJECTED_WORKLOAD_ID_MISMATCH`): `workloadId` vazio ou divergente entre
    requisição, prova ZK e atestação TEE bloqueia antes de `IChatModel.chat`
    (`ActionGate.sol:L1576-L1594`). -/
theorem workload_id_mismatch_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane sp' : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (entry : ModelEntry)
    (schemeId : ProofSchemeId)
    (h_g0 : (if req.open_ac_required || req.has_identity
             then verifyIdentityG0 req.has_identity req.identityG0
             else (true, .APPROVED)) = (true, .APPROVED))
    (h_s6 : evaluateSeamS6 req.seamS6 = (true, .APPROVED))
    (h_sp : safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId = (true, .APPROVED, sp'))
    (h_epoch : checkPolicyEpoch req.expectedPolicyEpoch req.activePolicyEpoch = (true, .APPROVED))
    (h_sig : checkSignature req.signature = (true, .APPROVED))
    (h_trust : checkTrust req.trust req.nowTs = (true, .APPROVED))
    (h_nonce : ¬ req.nonce ≤ prevNonce)
    (h_skill : checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin = (true, .APPROVED))
    (h_horizon : checkPlanHorizon req.planHalted req.oodHorizonViolated = (true, .APPROVED))
    (h_res : registry.resolve req.modelId = some entry)
    (h_not_refuted : entry.refuted = false)
    (h_scheme_id : entry.proof_scheme_id = some schemeId)
    (h_eval : registry.evaluateProofScheme schemeId req.nowTs = (true, .APPROVED, true))
    (h_df : req.dualFactor.hasDualFactor = true)
    (h_tee : req.dualFactor.hasTeeAttestation = true)
    (h_mismatch :
      req.dualFactor.requestWorkloadId = "" ∨
      req.dualFactor.zkWorkloadId = "" ∨
      req.dualFactor.teeWorkloadId = "" ∨
      req.dualFactor.requestWorkloadId ≠ req.dualFactor.zkWorkloadId ∨
      req.dualFactor.requestWorkloadId ≠ req.dualFactor.teeWorkloadId) :
    let r := executeAction registry safetyPlane prevNonce req
    r.approved = false ∧ r.reasonCode = .REJECTED_WORKLOAD_ID_MISMATCH ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  have h_wl_cond :
      (req.dualFactor.requestWorkloadId == "" || req.dualFactor.zkWorkloadId == "" ||
        req.dualFactor.teeWorkloadId == "" ||
        req.dualFactor.requestWorkloadId != req.dualFactor.zkWorkloadId ||
        req.dualFactor.requestWorkloadId != req.dualFactor.teeWorkloadId) = true := by
    rcases h_mismatch with h_req_empty | h_zk_empty | h_tee_empty | h_zk_ne | h_tee_ne
    · simp [h_req_empty]
    · simp [h_zk_empty]
    · simp [h_tee_empty]
    · simp [bne_iff_ne.mpr h_zk_ne]
    · simp [bne_iff_ne.mpr h_tee_ne]
  have h_wl : checkWorkloadIdBinding req.dualFactor = (false, .REJECTED_WORKLOAD_ID_MISMATCH) := by
    simp [checkWorkloadIdBinding, h_wl_cond]
  have h_scheme : checkModelProofScheme registry entry req.nowTs req.dualFactor =
      (false, .REJECTED_WORKLOAD_ID_MISMATCH) := by
    simp [checkModelProofScheme, h_scheme_id, h_eval, h_df, h_tee, h_wl]
  unfold executeAction
  dsimp only
  rw [h_g0, h_s6]
  simp [h_sp, h_epoch, h_sig, h_trust, h_nonce, h_skill, h_horizon, h_res, h_not_refuted,
    h_scheme, mkRejectedReceipt]

/-- Controle 6 (`REJECTED_MISSING_PREREG_REFUTATION`): ausência de digest de protocolo de
    refutação pré-registrado no Seam S7 (`preregRefutationHashNonZero = false`) faz
    curto-circuito fail-closed para `G_FAIL` com `chat_calls = 0` e `lastNonce` preservado
    (`SeamS7AuthorityVerifier.sol:L734-L737`). -/
theorem missing_prereg_refutation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (gates : GatesG0G4)
    (s3Verified : Bool)
    (s7 : SeamS7Check)
    (req : ActionRequest)
    (h_gates : checkGatesG0G4 gates = (true, .APPROVED))
    (h_base : (executeAction registry safetyPlane prevNonce req).approved = true)
    (h_s3 : s3Verified = true)
    (h_conf : s7.configured = true)
    (h_app : s7.approved = true)
    (h_missing_prereg : s7.preregRefutationHashNonZero = false) :
    let r := executeActionWithSeamS7 registry safetyPlane prevNonce gates s3Verified s7 req
    r.terminalState = .G_FAIL ∧ r.approved = false ∧ r.reasonCode = .G_FAIL ∧
      r.causeCode = .REJECTED_MISSING_PREREG_REFUTATION ∧
      r.chat_calls = 0 ∧ r.answer = none ∧ r.lastNonce = prevNonce := by
  unfold executeActionWithSeamS7
  dsimp only
  simp [h_gates, h_base, h_s3, checkSeamS7, h_conf, h_app, h_missing_prereg, mkGFailReceipt]

-- ============================================================================
-- Testemunhas de Anti-Vacuidade (Positivas e Negativas) dos 6 Controles (PR #743)
-- ============================================================================

-- Anti-vacuidade positiva: com os 6 novos controles satisfeitos, `executeAction` e
-- `executeActionWithSeamS7` aprovam com `chat_calls = 1`
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4 gateValidRequest
    let r7 := executeActionWithSeamS7
      gateSampleRegistry gateSamplePlane 4 allGatesPass true validSeamS7 gateValidRequest
    r.approved = true ∧ r.reasonCode = .APPROVED ∧ r.chat_calls = 1 ∧
    r7.terminalState = .E_EXEC ∧ r7.approved = true ∧ r7.chat_calls = 1 := by
  decide

-- Testemunha negativa 1: época de política obsoleta -> REJECTED_STALE_POLICY_EPOCH (chat_calls = 0)
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with expectedPolicyEpoch := 1, activePolicyEpoch := 2 }
    r.approved = false ∧ r.reasonCode = .REJECTED_STALE_POLICY_EPOCH ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 2: plano interrompido -> REJECTED_PLAN_HALTED (chat_calls = 0)
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with planHalted := true }
    r.approved = false ∧ r.reasonCode = .REJECTED_PLAN_HALTED ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 3: violação de horizonte OOD -> REJECTED_OOD_HORIZON_VIOLATION (chat_calls = 0)
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with oodHorizonViolated := true }
    r.approved = false ∧ r.reasonCode = .REJECTED_OOD_HORIZON_VIOLATION ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 4: modelo refutado no ModelRegistry -> REJECTED_MODEL_REFUTED (chat_calls = 0)
example :
    let r := executeAction (gateSampleRegistry.refuteModel "model-v1") gateSamplePlane 4 gateValidRequest
    r.approved = false ∧ r.reasonCode = .REJECTED_MODEL_REFUTED ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 5a: divergência de workloadId ZK vs requisição -> REJECTED_WORKLOAD_ID_MISMATCH
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        dualFactor := { gateValidRequest.dualFactor with zkWorkloadId := "workload-tampered" } }
    r.approved = false ∧ r.reasonCode = .REJECTED_WORKLOAD_ID_MISMATCH ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 5b: divergência de workloadId TEE vs requisição -> REJECTED_WORKLOAD_ID_MISMATCH
example :
    let r := executeAction gateSampleRegistry gateSamplePlane 4
      { gateValidRequest with
        dualFactor := { gateValidRequest.dualFactor with teeWorkloadId := "workload-other-tee" } }
    r.approved = false ∧ r.reasonCode = .REJECTED_WORKLOAD_ID_MISMATCH ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa 6: ausência de preregRefutationHash no Seam S7 -> G_FAIL / REJECTED_MISSING_PREREG_REFUTATION
example :
    let r := executeActionWithSeamS7 gateSampleRegistry gateSamplePlane 4 allGatesPass true
      { validSeamS7 with preregRefutationHashNonZero := false } gateValidRequest
    r.terminalState = .G_FAIL ∧ r.approved = false ∧ r.reasonCode = .G_FAIL ∧
    r.causeCode = .REJECTED_MISSING_PREREG_REFUTATION ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

/-! ### Extensão ASM-G3: Autorização Fail-Closed de `ActionType.STATE_TRANSITION`
    (`contracts/agievm/src/ActionGate.sol:L42-L46,L976-L999,L1369-L1383`) -/

/-- Verifica em modo fail-closed a autorização tipada de `ActionType.TOOL_CALL` e
    `ActionType.STATE_TRANSITION`:
    - `TOOL_CALL` e `STATE_TRANSITION` exigem `CAP_SKILL_PIN` ou `CAP_TYPED_ACTION` e pinagem
      válida no `AegisPolicyRegistry` (`skillPin = .valid`), caso contrário retornam
      `REJECTED_UNPINNED_SKILL` / `REJECTED_REVOKED_SKILL` / `REJECTED_SKILL_HASH_MISMATCH`;
    - `STATE_TRANSITION` exige adicionalmente escopo não nulo (`actionScopeNonZero = true`),
      caso contrário retorna `REJECTED_POLICY_SCOPE_MISMATCH`. -/
def checkStateTransitionAuth
    (actionType : ActionType)
    (hasSkillPin hasTypedAction : Bool)
    (skillPin : SkillPinState)
    (actionScopeNonZero : Bool) : Bool × ReasonCode :=
  match actionType with
  | .CHAT => (true, .APPROVED)
  | .TOOL_CALL =>
    if !hasSkillPin && !hasTypedAction then
      (false, .REJECTED_UNPINNED_SKILL)
    else
      match skillPin with
      | .valid => (true, .APPROVED)
      | .unpinned => (false, .REJECTED_UNPINNED_SKILL)
      | .revoked => (false, .REJECTED_REVOKED_SKILL)
      | .hashMismatch => (false, .REJECTED_SKILL_HASH_MISMATCH)
  | .STATE_TRANSITION =>
    if !hasSkillPin && !hasTypedAction then
      (false, .REJECTED_UNPINNED_SKILL)
    else if !actionScopeNonZero then
      (false, .REJECTED_POLICY_SCOPE_MISMATCH)
    else
      match skillPin with
      | .valid => (true, .APPROVED)
      | .unpinned => (false, .REJECTED_UNPINNED_SKILL)
      | .revoked => (false, .REJECTED_REVOKED_SKILL)
      | .hashMismatch => (false, .REJECTED_SKILL_HASH_MISMATCH)

/-- Modelo formal V2 do `ActionGate` com enforcement fail-closed de `ActionType.STATE_TRANSITION`
    antes da invocação de `IChatModel.chat` e atualização de `lastNonce`. -/
def executeActionV2
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (actionType : ActionType)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool) : GateReceipt :=
  let (authOk, authReason) :=
    checkStateTransitionAuth actionType hasSkillPin hasTypedAction req.skillPin actionScopeNonZero
  if !authOk then
    mkRejectedReceipt authReason prevNonce safetyPlane.window_action_count
  else
    executeAction registry safetyPlane prevNonce req

theorem checkStateTransitionAuth_ok_iff_approved
    (actionType : ActionType)
    (hasSkillPin hasTypedAction : Bool)
    (skillPin : SkillPinState)
    (actionScopeNonZero : Bool) :
    (checkStateTransitionAuth actionType hasSkillPin hasTypedAction skillPin actionScopeNonZero).1 = true ↔
    (checkStateTransitionAuth actionType hasSkillPin hasTypedAction skillPin actionScopeNonZero).2 = .APPROVED := by
  cases actionType <;> cases hasSkillPin <;> cases hasTypedAction <;> cases actionScopeNonZero <;> cases skillPin <;>
    simp [checkStateTransitionAuth]

/-- `STATE_TRANSITION` sem `CAP_SKILL_PIN` nem `CAP_TYPED_ACTION` falha fechado sem chamar `chat()`. -/
theorem state_transition_unpinned_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (actionScopeNonZero : Bool) :
    let r := executeActionV2 registry safetyPlane prevNonce req .STATE_TRANSITION false false actionScopeNonZero
    r.approved = false ∧ r.reasonCode = .REJECTED_UNPINNED_SKILL ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none := by
  simp [executeActionV2, checkStateTransitionAuth, mkRejectedReceipt]

/-- `STATE_TRANSITION` com `actionScope == 0` falha fechado com `REJECTED_POLICY_SCOPE_MISMATCH`. -/
theorem state_transition_zero_scope_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest) :
    let r := executeActionV2 registry safetyPlane prevNonce req .STATE_TRANSITION false true false
    r.approved = false ∧ r.reasonCode = .REJECTED_POLICY_SCOPE_MISMATCH ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none := by
  simp [executeActionV2, checkStateTransitionAuth, mkRejectedReceipt]

/-- Invariante fail-closed V2: toda decisão distinta de `APPROVED` em `executeActionV2`
    bloqueia `chat()` (`chat_calls = 0`) e preserva `lastNonce = prevNonce`. -/
theorem state_transition_non_approved_blocks_chat_and_preserves_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (actionType : ActionType)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool)
    (h_not_approved :
      (executeActionV2 registry safetyPlane prevNonce req actionType hasSkillPin hasTypedAction actionScopeNonZero).reasonCode ≠ .APPROVED) :
    let r := executeActionV2 registry safetyPlane prevNonce req actionType hasSkillPin hasTypedAction actionScopeNonZero
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false := by
  unfold executeActionV2 at h_not_approved ⊢
  dsimp only at h_not_approved ⊢
  by_cases h_auth :
      (!(checkStateTransitionAuth actionType hasSkillPin hasTypedAction req.skillPin actionScopeNonZero).1) = true
  · simp only [if_pos h_auth, mkRejectedReceipt, and_self]
  · simp only [if_neg h_auth] at h_not_approved ⊢
    exact non_approved_blocks_chat_and_preserves_nonce registry safetyPlane prevNonce req h_not_approved

-- Testemunha negativa ASM-G3a: STATE_TRANSITION sem pinagem -> REJECTED_UNPINNED_SKILL
example :
    let r := executeActionV2 gateSampleRegistry gateSamplePlane 4 gateValidRequest .STATE_TRANSITION false false true
    r.approved = false ∧ r.reasonCode = .REJECTED_UNPINNED_SKILL ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa ASM-G3b: STATE_TRANSITION com escopo zero -> REJECTED_POLICY_SCOPE_MISMATCH
example :
    let r := executeActionV2 gateSampleRegistry gateSamplePlane 4 gateValidRequest .STATE_TRANSITION false true false
    r.approved = false ∧ r.reasonCode = .REJECTED_POLICY_SCOPE_MISMATCH ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha positiva ASM-G3c: STATE_TRANSITION autorizada -> APPROVED (chat_calls = 1)
example :
    let r := executeActionV2 gateSampleRegistry gateSamplePlane 4 gateValidRequest .STATE_TRANSITION false true true
    r.approved = true ∧ r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 := by
  decide

/-! ### Extensão OW-G2: Fronteira Fail-Closed `AgencyThreshold` (`classifyAgencyThreshold` / `checkAgencyThreshold`)
    (`contracts/agievm/src/ActionGate.sol:L63-L66,L1078-L1101,L1360-L1408,L1736-L1769`) -/

/-- Espelho formal de `ActionGate.AgencyThreshold` em `contracts/agievm/src/ActionGate.sol:L63-L66`. -/
inductive AgencyThreshold where
  | EPISTEMIC_ADVISORY
  | INFRASTRUCTURAL_EXECUTABLE
  deriving Repr, DecidableEq, BEq

/-- Classifica `ActionType` na fronteira de agência (`AgencyThreshold`) em modo fail-closed
    (`ActionGate.classifyAgencyThreshold`, `contracts/agievm/src/ActionGate.sol:L1360-L1365`):
    - Apenas `ActionType.CHAT` é `EPISTEMIC_ADVISORY`.
    - `ActionType.TOOL_CALL` e `ActionType.STATE_TRANSITION` são `INFRASTRUCTURAL_EXECUTABLE`. -/
def classifyAgencyThreshold (actionType : ActionType) : AgencyThreshold :=
  match actionType with
  | .CHAT => .EPISTEMIC_ADVISORY
  | .TOOL_CALL => .INFRASTRUCTURAL_EXECUTABLE
  | .STATE_TRANSITION => .INFRASTRUCTURAL_EXECUTABLE

/-- Verifica em modo fail-closed o portão de fronteira de agência (`AgencyThreshold`) para modelos
    open-weight (`ActionGate.sol:L1078-L1101,L1360-L1408,L1736-L1769`):
    - Para ações `EPISTEMIC_ADVISORY` (`ActionType.CHAT`), retorna `(true, .APPROVED)`.
    - Para ações `INFRASTRUCTURAL_EXECUTABLE` (`ActionType.TOOL_CALL` e `ActionType.STATE_TRANSITION`),
      modelos open-weight (`isOpenWeight = true`) sem atestação (`hasProofAttestation = false`) falham
      fechado com `(false, .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY)`. -/
def checkAgencyThreshold
    (actionType : ActionType)
    (isOpenWeight : Bool)
    (hasProofAttestation : Bool) : Bool × ReasonCode :=
  match classifyAgencyThreshold actionType with
  | .EPISTEMIC_ADVISORY => (true, .APPROVED)
  | .INFRASTRUCTURAL_EXECUTABLE =>
    if isOpenWeight && !hasProofAttestation then
      (false, .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY)
    else
      (true, .APPROVED)

/-- Pipeline V2 fail-closed com enforcement da fronteira `AgencyThreshold` (`classifyAgencyThreshold` /
    `checkAgencyThreshold`) estritamente antes da execução de `IChatModel.chat` e atualização de `lastNonce`. -/
def executeActionWithAgencyThreshold
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (actionType : ActionType)
    (isOpenWeight hasProofAttestation : Bool)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool) : GateReceipt :=
  let (agencyOk, agencyReason) :=
    checkAgencyThreshold actionType isOpenWeight hasProofAttestation
  if !agencyOk then
    mkRejectedReceipt agencyReason prevNonce safetyPlane.window_action_count
  else
    executeActionV2 registry safetyPlane prevNonce req actionType hasSkillPin hasTypedAction actionScopeNonZero

theorem checkAgencyThreshold_ok_iff_approved
    (actionType : ActionType)
    (isOpenWeight hasProofAttestation : Bool) :
    (checkAgencyThreshold actionType isOpenWeight hasProofAttestation).1 = true ↔
    (checkAgencyThreshold actionType isOpenWeight hasProofAttestation).2 = .APPROVED := by
  cases actionType <;> cases isOpenWeight <;> cases hasProofAttestation <;>
    simp [checkAgencyThreshold, classifyAgencyThreshold]

/-- `ActionType.TOOL_CALL` com modelo open-weight sem atestação falha fechado com
    `REJECTED_OPEN_WEIGHT_ADVISORY_ONLY`, `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
theorem tool_call_open_weight_without_attestation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool) :
    let r := executeActionWithAgencyThreshold
      registry safetyPlane prevNonce req .TOOL_CALL true false hasSkillPin hasTypedAction actionScopeNonZero
    r.approved = false ∧ r.reasonCode = .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none := by
  simp [executeActionWithAgencyThreshold, checkAgencyThreshold, classifyAgencyThreshold, mkRejectedReceipt]

/-- `ActionType.STATE_TRANSITION` com modelo open-weight sem atestação falha fechado com
    `REJECTED_OPEN_WEIGHT_ADVISORY_ONLY`, `chat_calls = 0`, `lastNonce = prevNonce` e `answer = none`. -/
theorem state_transition_open_weight_without_attestation_blocks_execution
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool) :
    let r := executeActionWithAgencyThreshold
      registry safetyPlane prevNonce req .STATE_TRANSITION true false hasSkillPin hasTypedAction actionScopeNonZero
    r.approved = false ∧ r.reasonCode = .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none := by
  simp [executeActionWithAgencyThreshold, checkAgencyThreshold, classifyAgencyThreshold, mkRejectedReceipt]

/-- Invariante fail-closed de fronteira de agência: toda decisão distinta de `APPROVED` em
    `executeActionWithAgencyThreshold` garante `chat_calls = 0`, `lastNonce = prevNonce`,
    `answer = none` e `approved = false`. -/
theorem agency_threshold_non_approved_blocks_chat_and_preserves_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (actionType : ActionType)
    (isOpenWeight hasProofAttestation : Bool)
    (hasSkillPin hasTypedAction actionScopeNonZero : Bool)
    (h_not_approved :
      (executeActionWithAgencyThreshold registry safetyPlane prevNonce req
        actionType isOpenWeight hasProofAttestation hasSkillPin hasTypedAction actionScopeNonZero).reasonCode ≠ .APPROVED) :
    let r := executeActionWithAgencyThreshold registry safetyPlane prevNonce req
      actionType isOpenWeight hasProofAttestation hasSkillPin hasTypedAction actionScopeNonZero
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.answer = none ∧ r.approved = false := by
  unfold executeActionWithAgencyThreshold at h_not_approved ⊢
  dsimp only at h_not_approved ⊢
  by_cases h_agency :
      (!(checkAgencyThreshold actionType isOpenWeight hasProofAttestation).1) = true
  · simp only [if_pos h_agency, mkRejectedReceipt, and_self]
  · simp only [if_neg h_agency] at h_not_approved ⊢
    exact state_transition_non_approved_blocks_chat_and_preserves_nonce
      registry safetyPlane prevNonce req actionType hasSkillPin hasTypedAction actionScopeNonZero h_not_approved

-- Testemunha negativa OW-G2a: TOOL_CALL open-weight sem atestação -> REJECTED_OPEN_WEIGHT_ADVISORY_ONLY (chat_calls = 0)
example :
    let r := executeActionWithAgencyThreshold
      gateSampleRegistry gateSamplePlane 4 gateValidRequest .TOOL_CALL true false false true true
    classifyAgencyThreshold .TOOL_CALL = .INFRASTRUCTURAL_EXECUTABLE ∧
    r.approved = false ∧ r.reasonCode = .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha negativa OW-G2b: STATE_TRANSITION open-weight sem atestação -> REJECTED_OPEN_WEIGHT_ADVISORY_ONLY (chat_calls = 0)
example :
    let r := executeActionWithAgencyThreshold
      gateSampleRegistry gateSamplePlane 4 gateValidRequest .STATE_TRANSITION true false false true true
    classifyAgencyThreshold .STATE_TRANSITION = .INFRASTRUCTURAL_EXECUTABLE ∧
    r.approved = false ∧ r.reasonCode = .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.answer = none := by
  decide

-- Testemunha positiva OW-G2c: CHAT open-weight sem atestação -> EPISTEMIC_ADVISORY / APPROVED (chat_calls = 1)
example :
    let r := executeActionWithAgencyThreshold
      gateSampleRegistry gateSamplePlane 4 gateValidRequest .CHAT true false false false false
    classifyAgencyThreshold .CHAT = .EPISTEMIC_ADVISORY ∧
    r.approved = true ∧ r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 := by
  decide

-- Testemunha positiva OW-G2d: STATE_TRANSITION open-weight com atestação e escopo -> APPROVED (chat_calls = 1)
example :
    let r := executeActionWithAgencyThreshold
      gateSampleRegistry gateSamplePlane 4 gateValidRequest .STATE_TRANSITION true true false true true
    classifyAgencyThreshold .STATE_TRANSITION = .INFRASTRUCTURAL_EXECUTABLE ∧
    r.approved = true ∧ r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 := by
  decide

/-! ### Extensão de Teto de Gás (`REJECTED_MAX_GAS_UNSET`) e Anti-Griefing de OOM (`REJECTED_GAS_LIMIT_EXCEEDED`)
    (`contracts/agievm/src/ActionGate.sol:L1171-L1194`) -/

/-- Resultado da resolução fail-closed de `maxGas` e da invocação limitada a gás de
    `IChatModel.chat` (`ActionGate._resolveMaxGas` / `_invokeChatModel`,
    `contracts/agievm/src/ActionGate.sol:L1179-L1194`). -/
structure GasExecutionOutcome where
  maxGasOk : Bool
  maxGas : Nat
  chatOk : Bool
  gasUsed : Nat
  deriving Repr, DecidableEq, BEq

/-- Recibo formal com contabilização explícita de gás registrado (`gasRecorded : Nat`),
    espelhando `ISafetyPlaneV2.recordGasConsumption(req.modelId, gasUsed)` em
    `contracts/agievm/src/ActionGate.sol:L1186` sem alterar `SafetyPlane.lean`. -/
structure GasGateReceipt where
  approved : Bool
  reasonCode : ReasonCode
  chat_calls : Nat
  lastNonce : Nat
  windowActionCount : Nat
  gasRecorded : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Pipeline fail-closed com resolução de `maxGas` e tratamento de `!chatOk` (OOM)
    alinhado a `contracts/agievm/src/ActionGate.sol:L1171-L1194`:
    - Se o preflight base (`executeAction`) rejeita, preserva `lastNonce = prevNonce`,
      `chat_calls = 0` e `gasRecorded = 0`.
    - Se `!gas.maxGasOk || gas.maxGas == 0`, restaura `lastNonce = prevNonce` antes de
      retornar `.REJECTED_MAX_GAS_UNSET` com `chat_calls = 0`, `gasRecorded = 0` e `answer = none`.
    - Caso contrário, invoca `IChatModel.chat` (`chat_calls = 1`), registra `gasRecorded = gas.gasUsed`
      e mantém `lastNonce = req.nonce` consumido (anti-griefing):
      - Se `!gas.chatOk`, retorna `.REJECTED_GAS_LIMIT_EXCEEDED` com `approved = false`,
        `lastNonce = req.nonce`, `gasRecorded = gas.gasUsed` e `answer = none`.
      - Se `gas.chatOk`, retorna `.APPROVED` com `approved = true`, `lastNonce = req.nonce`,
        `gasRecorded = gas.gasUsed` e `answer = base.answer`. -/
def executeActionWithGasOutcome
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (gas : GasExecutionOutcome) : GasGateReceipt :=
  let base := executeAction registry safetyPlane prevNonce req
  if !base.approved then
    { approved := false
      reasonCode := base.reasonCode
      chat_calls := 0
      lastNonce := prevNonce
      windowActionCount := base.windowActionCount
      gasRecorded := 0
      answer := none }
  else if !gas.maxGasOk || gas.maxGas == 0 then
    { approved := false
      reasonCode := .REJECTED_MAX_GAS_UNSET
      chat_calls := 0
      lastNonce := prevNonce
      windowActionCount := base.windowActionCount
      gasRecorded := 0
      answer := none }
  else if !gas.chatOk then
    { approved := false
      reasonCode := .REJECTED_GAS_LIMIT_EXCEEDED
      chat_calls := 1
      lastNonce := req.nonce
      windowActionCount := base.windowActionCount
      gasRecorded := gas.gasUsed
      answer := none }
  else
    { approved := true
      reasonCode := .APPROVED
      chat_calls := 1
      lastNonce := req.nonce
      windowActionCount := base.windowActionCount
      gasRecorded := gas.gasUsed
      answer := base.answer }

/-- Invariante `REJECTED_MAX_GAS_UNSET` (`ActionGate.sol:L1179-L1183`):
    quando o preflight base é aprovado mas `!gas.maxGasOk || gas.maxGas == 0`,
    `executeActionWithGasOutcome` bloqueia `IChatModel.chat` (`chat_calls = 0`),
    restaura `lastNonce = prevNonce`, mantém `gasRecorded = 0`, `answer = none`
    e retorna `.REJECTED_MAX_GAS_UNSET`. -/
theorem max_gas_unset_blocks_chat_and_restores_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (gas : GasExecutionOutcome)
    (h_base : (executeAction registry safetyPlane prevNonce req).approved = true)
    (h_unset : gas.maxGasOk = false ∨ gas.maxGas = 0) :
    let r := executeActionWithGasOutcome registry safetyPlane prevNonce req gas
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.gasRecorded = 0 ∧ r.answer = none := by
  have h_cond : (!gas.maxGasOk || (gas.maxGas == 0)) = true := by
    rcases h_unset with h_ok | h_zero
    · simp [h_ok]
    · simp [h_zero]
  unfold executeActionWithGasOutcome
  simp [h_base, h_cond]

/-- Invariante `REJECTED_GAS_LIMIT_EXCEEDED` / anti-griefing (`ActionGate.sol:L1184-L1189`):
    quando o preflight base é aprovado, `maxGas` está configurado (`gas.maxGasOk = true`,
    `gas.maxGas ≠ 0`) e `IChatModel.chat` falha por limite de gás (`gas.chatOk = false`),
    `executeActionWithGasOutcome` retorna `.REJECTED_GAS_LIMIT_EXCEEDED`, mantém
    `lastNonce = req.nonce` consumido (evitando replay gratuito), contabiliza
    `gasRecorded = gas.gasUsed`, `chat_calls = 1`, `approved = false` e `answer = none`. -/
theorem chat_oom_consumes_nonce_and_records_gas
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (gas : GasExecutionOutcome)
    (h_base : (executeAction registry safetyPlane prevNonce req).approved = true)
    (h_max_ok : gas.maxGasOk = true)
    (h_max_pos : gas.maxGas ≠ 0)
    (h_oom : gas.chatOk = false) :
    let r := executeActionWithGasOutcome registry safetyPlane prevNonce req gas
    r.approved = false ∧ r.reasonCode = .REJECTED_GAS_LIMIT_EXCEEDED ∧
    r.chat_calls = 1 ∧ r.lastNonce = req.nonce ∧ r.gasRecorded = gas.gasUsed ∧ r.answer = none := by
  unfold executeActionWithGasOutcome
  simp [h_base, h_max_ok, h_max_pos, h_oom]

-- Testemunha negativa GAS-1a: maxGasOk = false -> REJECTED_MAX_GAS_UNSET (chat_calls = 0, lastNonce = 4, gasRecorded = 0)
example :
    let r := executeActionWithGasOutcome gateSampleRegistry gateSamplePlane 4 gateValidRequest
      { maxGasOk := false, maxGas := 0, chatOk := true, gasUsed := 0 }
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.gasRecorded = 0 ∧ r.answer = none := by
  decide

-- Testemunha negativa GAS-1b: maxGas = 0 -> REJECTED_MAX_GAS_UNSET (chat_calls = 0, lastNonce = 4, gasRecorded = 0)
example :
    let r := executeActionWithGasOutcome gateSampleRegistry gateSamplePlane 4 gateValidRequest
      { maxGasOk := true, maxGas := 0, chatOk := true, gasUsed := 0 }
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.gasRecorded = 0 ∧ r.answer = none := by
  decide

-- Testemunha negativa GAS-2: chatOk = false (OOM) -> REJECTED_GAS_LIMIT_EXCEEDED (lastNonce = 5 consumido, gasRecorded = 500000)
example :
    let r := executeActionWithGasOutcome gateSampleRegistry gateSamplePlane 4 gateValidRequest
      { maxGasOk := true, maxGas := 500000, chatOk := false, gasUsed := 500000 }
    r.approved = false ∧ r.reasonCode = .REJECTED_GAS_LIMIT_EXCEEDED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 ∧ r.gasRecorded = 500000 ∧ r.answer = none := by
  decide

-- Testemunha positiva GAS-3: maxGasOk = true, maxGas > 0, chatOk = true -> APPROVED (lastNonce = 5, gasRecorded = 120000)
example :
    let r := executeActionWithGasOutcome gateSampleRegistry gateSamplePlane 4 gateValidRequest
      { maxGasOk := true, maxGas := 500000, chatOk := true, gasUsed := 120000 }
    r.approved = true ∧ r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 ∧ r.gasRecorded = 120000 := by
  decide

/-! ### Extensão de Orçamento de Gás com `SafetyPlane.recordGasConsumption` (`window_gas_used`)
    (`contracts/agievm/src/ActionGate.sol:L1171-L1194`, `arkhe-chain#2877` e `#2969`) -/

/-- Pipeline fail-closed com resolução de `maxGas` (`!maxGasOk || maxGas == 0` ->
    `REJECTED_MAX_GAS_UNSET` restaurando `prevNonce` sem chamar `IChatModel.chat`) e proteção
    anti-griefing pós-chamada `!chatOk` (`recordGasConsumption` acumulando `gasUsed` em
    `window_gas_used` e mantendo `lastNonce = req.nonce` consumido antes de retornar
    `REJECTED_GAS_LIMIT_EXCEEDED`), em complexidade `O(1)` tempo e `O(1)` espaço. -/
def executeActionWithGasBudget
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (maxGasOk : Bool)
    (maxGas : Nat)
    (chatOk : Bool)
    (gasUsed : Nat) : GateReceipt :=
  let base := executeAction registry safetyPlane prevNonce req
  let sp' := (safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId).2.2
  if !base.approved then
    { base with windowGasUsed := sp'.window_gas_used }
  else if !maxGasOk || maxGas == 0 then
    { approved := false
      reasonCode := .REJECTED_MAX_GAS_UNSET
      chat_calls := 0
      lastNonce := prevNonce
      windowActionCount := base.windowActionCount
      windowGasUsed := sp'.window_gas_used
      answer := none }
  else
    let spAfterGas := sp'.recordGasConsumption gasUsed
    if !chatOk then
      { approved := false
        reasonCode := .REJECTED_GAS_LIMIT_EXCEEDED
        chat_calls := 1
        lastNonce := req.nonce
        windowActionCount := base.windowActionCount
        windowGasUsed := spAfterGas.window_gas_used
        answer := none }
    else
      { approved := true
        reasonCode := .APPROVED
        chat_calls := 1
        lastNonce := req.nonce
        windowActionCount := base.windowActionCount
        windowGasUsed := spAfterGas.window_gas_used
        answer := base.answer }

/-- Invariante fail-closed de resolução de `maxGas` (`ActionGate.sol:L1179-L1183`, `arkhe-chain#2877`):
    quando o preflight aprova e `!maxGasOk || maxGas == 0`, `executeActionWithGasBudget` bloqueia
    `IChatModel.chat` (`chat_calls = 0`), restaura `lastNonce = prevNonce`, preserva
    `windowGasUsed = sp'.window_gas_used` e retorna `REJECTED_MAX_GAS_UNSET`. -/
theorem max_gas_budget_unset_blocks_chat_and_restores_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (maxGasOk : Bool)
    (maxGas : Nat)
    (chatOk : Bool)
    (gasUsed : Nat)
    (h_base : (executeAction registry safetyPlane prevNonce req).approved = true)
    (h_unset : (!maxGasOk || maxGas == 0) = true) :
    let sp' := (safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId).2.2
    let r := executeActionWithGasBudget registry safetyPlane prevNonce req maxGasOk maxGas chatOk gasUsed
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = prevNonce ∧ r.windowGasUsed = sp'.window_gas_used := by
  unfold executeActionWithGasBudget
  dsimp only
  simp [h_base, h_unset]

/-- Invariante anti-griefing pós-chamada `!chatOk` (`ActionGate.sol:L1184-L1189`, `arkhe-chain#2969`):
    quando o preflight aprova, `maxGasOk = true`, `maxGas ≠ 0` e `chatOk = false`,
    `executeActionWithGasBudget` contabiliza `gasUsed` via `recordGasConsumption`
    (`windowGasUsed = sp'.window_gas_used + gasUsed`), mantém `lastNonce = req.nonce` consumido
    e retorna `REJECTED_GAS_LIMIT_EXCEEDED`. -/
theorem chat_oom_records_gas_and_consumes_nonce
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest)
    (maxGasOk : Bool)
    (maxGas : Nat)
    (chatOk : Bool)
    (gasUsed : Nat)
    (h_base : (executeAction registry safetyPlane prevNonce req).approved = true)
    (h_max_gas_ok : maxGasOk = true)
    (h_max_gas_pos : maxGas ≠ 0)
    (h_chat_fail : chatOk = false) :
    let sp' := (safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId).2.2
    let r := executeActionWithGasBudget registry safetyPlane prevNonce req maxGasOk maxGas chatOk gasUsed
    r.approved = false ∧ r.reasonCode = .REJECTED_GAS_LIMIT_EXCEEDED ∧
    r.lastNonce = req.nonce ∧ r.windowGasUsed = sp'.window_gas_used + gasUsed := by
  subst h_max_gas_ok
  subst h_chat_fail
  cases maxGas with
  | zero => exact absurd rfl h_max_gas_pos
  | succ n =>
    have h_nz : (Nat.succ n == 0) = false := rfl
    unfold executeActionWithGasBudget
    dsimp only
    simp [h_base, h_nz, SafetyPlane.recordGasConsumption]

-- Testemunha negativa GAS-BUDGET-1a: maxGas não configurado (`maxGasOk = false`) -> REJECTED_MAX_GAS_UNSET (chat_calls = 0, prevNonce restaurado)
example :
    let r := executeActionWithGasBudget gateSampleRegistry gateSamplePlane 4 gateValidRequest false 0 true 120000
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.windowGasUsed = 0 ∧ r.answer = none := by
  decide

-- Testemunha negativa GAS-BUDGET-1b: maxGas = 0 mesmo com `maxGasOk = true` -> REJECTED_MAX_GAS_UNSET (chat_calls = 0, prevNonce restaurado)
example :
    let r := executeActionWithGasBudget gateSampleRegistry gateSamplePlane 4 gateValidRequest true 0 true 120000
    r.approved = false ∧ r.reasonCode = .REJECTED_MAX_GAS_UNSET ∧
    r.chat_calls = 0 ∧ r.lastNonce = 4 ∧ r.windowGasUsed = 0 ∧ r.answer = none := by
  decide

-- Testemunha negativa GAS-BUDGET-2: OOM/falha pós-chamada (`chatOk = false`) -> REJECTED_GAS_LIMIT_EXCEEDED com gás contabilizado e nonce consumido
example :
    let r := executeActionWithGasBudget gateSampleRegistry gateSamplePlane 4 gateValidRequest true 500000 false 500000
    r.approved = false ∧ r.reasonCode = .REJECTED_GAS_LIMIT_EXCEEDED ∧
    r.lastNonce = 5 ∧ r.windowGasUsed = 500000 ∧ r.answer = none := by
  decide

-- Testemunha positiva GAS-BUDGET-3: execução aprovada com `maxGas > 0`, `chatOk = true` e `gasUsed > 0`
example :
    let r := executeActionWithGasBudget gateSampleRegistry gateSamplePlane 4 gateValidRequest true 500000 true 120000
    r.approved = true ∧ r.reasonCode = .APPROVED ∧
    r.chat_calls = 1 ∧ r.lastNonce = 5 ∧ r.windowGasUsed = 120000 := by
  decide

end AgievmSeams
