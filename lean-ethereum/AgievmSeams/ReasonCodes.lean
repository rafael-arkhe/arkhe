/-
  AgievmSeams/ReasonCodes.lean
  SPDX-License-Identifier: MIT

  Espelho formal std-only em Lean 4 dos 96 códigos canônicos de decisão definidos em
  `rafael-arkhe/arkhe-chain:contracts/agievm/src/ReasonCodes.sol` (Stages 0 a 3,
  incluindo OpenAC+ G0, alegações AEGIS, HTN, BitLLM G4, Seam S7/G_FAIL,
  extensões Seam S6 e EP-QUORUM com R-I36..R-I37).
-/

namespace AgievmSeams

/-- Os 96 códigos canônicos de decisão do AGIEVM (`ReasonCodes.sol` + extensão Seam S6 + EP-QUORUM). -/
inductive ReasonCode where
  -- Códigos base de execução (Stages 0 a 2)
  | APPROVED
  | REJECTED_SAFETY_PLANE
  | REJECTED_GUARDIAN_PAUSED
  | REJECTED_RATE_LIMIT
  | REJECTED_POLICY_VIOLATION
  | REJECTED_MODEL_NOT_ALLOWED
  | REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
  | REJECTED_INVALID_SIGNATURE
  | REJECTED_REPLAY_NONCE
  | REJECTED_UNKNOWN_MODEL
  | REJECTED_MODEL_REFUTED
  | REJECTED_OPEN_WEIGHT_ADVISORY_ONLY
  -- Códigos do plano de segurança e políticas Aegis (Stage 3)
  | REJECTED_CIRCUIT_BREAKER
  | REJECTED_UNKNOWN_POLICY
  | REJECTED_POLICY_EXPIRED
  | REJECTED_POLICY_REVOKED
  | REJECTED_POLICY_MODEL_MISMATCH
  | REJECTED_POLICY_SCOPE_MISMATCH
  | REJECTED_STALE_POLICY_EPOCH
  | REJECTED_GAS_LIMIT_EXCEEDED
  | REJECTED_MAX_GAS_UNSET
  -- Códigos da extensão on-chain de verificação de passos HTN (Stage 1/3)
  | REJECTED_HTN_STEP_OUT_OF_ORDER
  | REJECTED_HTN_PARENT_NOT_ANCHORED
  | REJECTED_HTN_VERIFIER_UNSET
  | REJECTED_HTN_INVALID_PLAN
  | REJECTED_OOD_HORIZON_VIOLATION
  | REJECTED_PLAN_HALTED
  | REJECTED_COMPOSITIONAL_RISK
  -- Códigos do MetacognitiveGate (MG-1 a MG-7)
  | AUTHORIZED_FOR_INTEGRATION
  | REJECTED_UNAUTHORIZED_SIGNER
  | REJECTED_INVALID_METRICS
  | REJECTED_AUTHORITY_VIOLATION
  | REJECTED_APPROVAL_REPLAY
  | REJECTED_FALSIFIED_METRICS
  | REJECTED_STALE_PREDECESSOR
  | REJECTED_DELTA_NORM_VIOLATION
  | REJECTED_BUDGET_EXHAUSTED
  | REJECTED_CATASTROPHIC_FORGETTING_RISK
  | REJECTED_CUMULATIVE_BUDGET_EXCEEDED
  | REJECTED_MISSING_ABLATION_EVIDENCE
  | REJECTED_ABLATION_NOT_SIGNIFICANT
  -- Códigos da fachada AGI-N1 (Stage 0..3 + M6, G1 a G4 fail-closed)
  | REJECTED_INSUFFICIENT_EVIDENCE
  | REJECTED_INDETERMINATE
  | SAFETY_VETO
  | REJECTED_MODEL_NOT_PINNED
  | REJECTED_COMPLIANCE_VIOLATION
  -- Códigos da camada L7 (Guardian AIs tipados, Warden Triumvirate 2-de-3 e estado HOLD)
  | SAFETY_HOLD
  | REJECTED_WARDEN_QUORUM_REQUIRED
  | REJECTED_GUARDIAN_ROLE_UNAUTHORIZED
  | REJECTED_HOLD_ACTIVE
  -- Códigos da integração Arkhe–Juno (PinnedSkillRegistry e ReceiptAnchor)
  | REJECTED_UNPINNED_SKILL
  | REJECTED_REVOKED_SKILL
  | REJECTED_SKILL_HASH_MISMATCH
  | REJECTED_HIGH_S_SIGNATURE
  | REJECTED_RATE_LIMIT_EXCEEDED
  | REJECTED_UNAUTHORIZED_RELAYER
  -- Códigos de decaimento de confiança (Trust Decay) e Mandato DAO
  | REJECTED_LOW_TRUST
  | REJECTED_NO_MANDATE
  | REJECTED_INSUFFICIENT_TRUST
  -- Códigos canônicos de alegações AEGIS no SafetyPlane
  | REJECTED_UNREGISTERED_CLAIM
  -- Códigos de verificação duplo fator ZK/PQ + TEE e ciclo de vida de esquemas de prova
  | REJECTED_DEPRECATED_PROOF_SCHEME
  | REJECTED_UNSUPPORTED_PROOF_SCHEME
  | REJECTED_MISSING_TEE_ATTESTATION
  | REJECTED_INVALID_TEE_ATTESTATION
  | REJECTED_INVALID_ZK_PROOF
  | REJECTED_INVALID_PROOF
  | REJECTED_WORKLOAD_ID_MISMATCH
  -- Códigos canônicos do portão de identidade OpenAC+ G0 (Fase 0)
  | REJECTED_MISSING_IDENTITY_PROOF
  | REJECTED_INVALID_IDENTITY_PROOF
  | REJECTED_IDENTITY_NULLIFIER_REPLAY
  | REJECTED_IDENTITY_EXPIRED
  | REJECTED_IDENTITY_REVOKED
  | REJECTED_UNAUTHORIZED_ISSUER
  | REJECTED_IDENTITY_POLICY_MISMATCH
  -- Códigos canônicos do Seam S7 e estado terminal de curto-circuito G_FAIL
  | G_FAIL
  | REJECTED_SEAM_S7_MISSING
  | REJECTED_SEAM_S7_FAILED
  | REJECTED_SEAM_S7_REVOKED
  | REJECTED_MISSING_PREREG_REFUTATION
  -- Códigos canônicos da integração BitLLM Fase 0 (validação de recibos de inferência na camada G4)
  | REJECTED_INVALID_INFERENCE_RECEIPT
  | REJECTED_MODEL_WEIGHTS_MISMATCH
  -- Códigos canônicos do Seam S6 (enforcement constitucional L7 e estado HOLD)
  | WARDEN_HOLD
  | REJECTED_AXIOMATIC_INVARIANT
  | REJECTED_SEAM_S6_UNAVAILABLE
  -- Código canônico de rejeição fail-closed da fronteira de agência (AgencyThreshold) para modelos open-weight
  | REASON_AGENCY_THRESHOLD_DENIED
  -- Códigos canônicos da extensão EP-QUORUM (2-HIGH / 3-CRITICAL, janela 24h-72h, requires_order, R-I36..R-I37)
  | REJECTED_EP_QUORUM_NOT_FOUND
  | REJECTED_EP_QUORUM_REVOKED
  | REJECTED_EP_QUORUM_INVALID_WINDOW
  | REJECTED_EP_QUORUM_EXPIRED
  | REJECTED_EP_QUORUM_INSUFFICIENT
  | REJECTED_EP_QUORUM_OUT_OF_ORDER
  | REJECTED_EP_QUORUM_RISK_MISMATCH
  | REJECTED_EP_QUORUM_LEASH_REQUIRED
  | REJECTED_EP_QUORUM_LEASH_INVALID
  | REJECTED_EP_QUORUM_LEASH_EXPIRED
  | REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION
  deriving Repr, DecidableEq, BEq

/-- Retorna `true` se e somente se o código autoriza a execução de `IChatModel.chat`. -/
def ReasonCode.isApproved : ReasonCode → Bool
  | .APPROVED => true
  | _ => false

/-- Retorna `true` se e somente se o código autoriza integração metacognitiva. -/
def ReasonCode.isIntegrationAuthorized : ReasonCode → Bool
  | .AUTHORIZED_FOR_INTEGRATION => true
  | _ => false

/-- Retorna `true` para todo código que bloqueia a execução de `IChatModel.chat` (fail-closed). -/
def ReasonCode.isBlocking (code : ReasonCode) : Bool :=
  !code.isApproved

/-- `isApproved` retorna `true` se e somente se o código for exatamente `APPROVED`. -/
theorem ReasonCode.isApproved_iff_eq_approved (code : ReasonCode) :
    code.isApproved = true ↔ code = .APPROVED := by
  cases code <;> simp [ReasonCode.isApproved]

/-- Todo código distinto de `APPROVED` é classificado como bloqueante (`isBlocking = true`). -/
theorem ReasonCode.isBlocking_iff_ne_approved (code : ReasonCode) :
    code.isBlocking = true ↔ code ≠ .APPROVED := by
  cases code <;> simp [ReasonCode.isBlocking, ReasonCode.isApproved]

/-- `SAFETY_VETO` é estritamente bloqueante. -/
theorem ReasonCode.safetyVeto_isBlocking : ReasonCode.SAFETY_VETO.isBlocking = true := rfl

/-- `REJECTED_INDETERMINATE` é estritamente bloqueante (fail-closed em heartbeat ausente/expirado). -/
theorem ReasonCode.indeterminate_isBlocking : ReasonCode.REJECTED_INDETERMINATE.isBlocking = true := rfl

/-- `WARDEN_HOLD` é estritamente bloqueante (Seam S6 suspende execução antes de M1 e `chat`). -/
theorem ReasonCode.wardenHold_isBlocking : ReasonCode.WARDEN_HOLD.isBlocking = true := rfl

/-- `REJECTED_AXIOMATIC_INVARIANT` é estritamente bloqueante (violação de invariante axiomático L7). -/
theorem ReasonCode.axiomaticInvariant_isBlocking :
    ReasonCode.REJECTED_AXIOMATIC_INVARIANT.isBlocking = true := rfl

/-- `REJECTED_SEAM_S6_UNAVAILABLE` é estritamente bloqueante (fail-closed em indisponibilidade S6). -/
theorem ReasonCode.seamS6Unavailable_isBlocking :
    ReasonCode.REJECTED_SEAM_S6_UNAVAILABLE.isBlocking = true := rfl

/-- `G_FAIL` é estritamente bloqueante (estado terminal de curto-circuito fail-closed). -/
theorem ReasonCode.gFail_isBlocking : ReasonCode.G_FAIL.isBlocking = true := rfl

/-- `REJECTED_SEAM_S7_MISSING` é estritamente bloqueante. -/
theorem ReasonCode.seamS7Missing_isBlocking : ReasonCode.REJECTED_SEAM_S7_MISSING.isBlocking = true := rfl

/-- `REJECTED_SEAM_S7_FAILED` é estritamente bloqueante. -/
theorem ReasonCode.seamS7Failed_isBlocking : ReasonCode.REJECTED_SEAM_S7_FAILED.isBlocking = true := rfl

/-- `REJECTED_OPEN_WEIGHT_ADVISORY_ONLY` é estritamente bloqueante (modelos open-weight em modo consultivo). -/
theorem ReasonCode.openWeightAdvisoryOnly_isBlocking :
    ReasonCode.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY.isBlocking = true := rfl

/-- `REASON_AGENCY_THRESHOLD_DENIED` é estritamente bloqueante (fail-closed na fronteira de agência). -/
theorem ReasonCode.agencyThresholdDenied_isBlocking :
    ReasonCode.REASON_AGENCY_THRESHOLD_DENIED.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_NOT_FOUND` é estritamente bloqueante (fail-closed sem aprovação EP-QUORUM). -/
theorem ReasonCode.epQuorumNotFound_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_NOT_FOUND.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_REVOKED` é estritamente bloqueante (aprovação EP-QUORUM revogada). -/
theorem ReasonCode.epQuorumRevoked_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_REVOKED.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_INVALID_WINDOW` é estritamente bloqueante (janela fora de 24h-72h). -/
theorem ReasonCode.epQuorumInvalidWindow_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_INVALID_WINDOW.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_EXPIRED` é estritamente bloqueante (aprovação EP-QUORUM expirada). -/
theorem ReasonCode.epQuorumExpired_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_EXPIRED.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_INSUFFICIENT` é estritamente bloqueante (quórum 2-HIGH / 3-CRITICAL insuficiente). -/
theorem ReasonCode.epQuorumInsufficient_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_INSUFFICIENT.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_OUT_OF_ORDER` é estritamente bloqueante (violação de `requires_order`). -/
theorem ReasonCode.epQuorumOutOfOrder_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_OUT_OF_ORDER.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_RISK_MISMATCH` é estritamente bloqueante (divergência de tier de risco EP-QUORUM). -/
theorem ReasonCode.epQuorumRiskMismatch_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_RISK_MISMATCH.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_LEASH_REQUIRED` é estritamente bloqueante (R-I36: âncora LEASH full-chain ausente). -/
theorem ReasonCode.epQuorumLeashRequired_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_LEASH_REQUIRED.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_LEASH_INVALID` é estritamente bloqueante (R-I36: prova LEASH parcial/revogada). -/
theorem ReasonCode.epQuorumLeashInvalid_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_LEASH_INVALID.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_LEASH_EXPIRED` é estritamente bloqueante (R-I36: prova LEASH expirada). -/
theorem ReasonCode.epQuorumLeashExpired_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_LEASH_EXPIRED.isBlocking = true := rfl

/-- `REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION` é estritamente bloqueante (R-I37: violação do bound Zombie). -/
theorem ReasonCode.epQuorumZombieBoundViolation_isBlocking :
    ReasonCode.REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION.isBlocking = true := rfl

example : ReasonCode.SAFETY_HOLD.isBlocking = true := by decide
example : ReasonCode.REJECTED_WARDEN_QUORUM_REQUIRED.isBlocking = true := by decide
example : ReasonCode.REJECTED_GUARDIAN_ROLE_UNAUTHORIZED.isBlocking = true := by decide
example : ReasonCode.REJECTED_HOLD_ACTIVE.isBlocking = true := by decide
example : ReasonCode.WARDEN_HOLD.isBlocking = true := by decide
example : ReasonCode.REJECTED_AXIOMATIC_INVARIANT.isBlocking = true := by decide
example : ReasonCode.REJECTED_SEAM_S6_UNAVAILABLE.isBlocking = true := by decide

example : ReasonCode.APPROVED.isApproved = true := by decide
example : ReasonCode.APPROVED.isBlocking = false := by decide
example : ReasonCode.SAFETY_VETO.isBlocking = true := by decide
example : ReasonCode.REJECTED_INDETERMINATE.isBlocking = true := by decide
example : ReasonCode.G_FAIL.isBlocking = true := by decide
example : ReasonCode.REJECTED_SEAM_S7_MISSING.isBlocking = true := by decide
example : ReasonCode.REJECTED_SEAM_S7_FAILED.isBlocking = true := by decide
example : ReasonCode.AUTHORIZED_FOR_INTEGRATION.isIntegrationAuthorized = true := by decide
example : ReasonCode.REJECTED_HIGH_S_SIGNATURE.isBlocking = true := by decide
example : ReasonCode.REJECTED_MISSING_TEE_ATTESTATION.isBlocking = true := by decide
example : ReasonCode.REJECTED_UNREGISTERED_CLAIM.isBlocking = true := by decide
example : ReasonCode.REJECTED_MISSING_IDENTITY_PROOF.isBlocking = true := by decide
example : ReasonCode.REJECTED_INVALID_IDENTITY_PROOF.isBlocking = true := by decide
example : ReasonCode.REJECTED_IDENTITY_NULLIFIER_REPLAY.isBlocking = true := by decide
example : ReasonCode.REJECTED_IDENTITY_EXPIRED.isBlocking = true := by decide
example : ReasonCode.REJECTED_IDENTITY_REVOKED.isBlocking = true := by decide
example : ReasonCode.REJECTED_UNAUTHORIZED_ISSUER.isBlocking = true := by decide
example : ReasonCode.REJECTED_IDENTITY_POLICY_MISMATCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_POLICY_SCOPE_MISMATCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_GAS_LIMIT_EXCEEDED.isBlocking = true := by decide
example : ReasonCode.REJECTED_MAX_GAS_UNSET.isBlocking = true := by decide
example : ReasonCode.REJECTED_HTN_STEP_OUT_OF_ORDER.isBlocking = true := by decide
example : ReasonCode.REJECTED_HTN_PARENT_NOT_ANCHORED.isBlocking = true := by decide
example : ReasonCode.REJECTED_HTN_VERIFIER_UNSET.isBlocking = true := by decide
example : ReasonCode.REJECTED_HTN_INVALID_PLAN.isBlocking = true := by decide
example : ReasonCode.REJECTED_MISSING_ABLATION_EVIDENCE.isBlocking = true := by decide
example : ReasonCode.REJECTED_ABLATION_NOT_SIGNIFICANT.isBlocking = true := by decide
example : ReasonCode.REJECTED_SEAM_S7_REVOKED.isBlocking = true := by decide
example : ReasonCode.REJECTED_INVALID_INFERENCE_RECEIPT.isBlocking = true := by decide
example : ReasonCode.REJECTED_MODEL_WEIGHTS_MISMATCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_MODEL_REFUTED.isBlocking = true := by decide
example : ReasonCode.REJECTED_STALE_POLICY_EPOCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_OOD_HORIZON_VIOLATION.isBlocking = true := by decide
example : ReasonCode.REJECTED_PLAN_HALTED.isBlocking = true := by decide
example : ReasonCode.REJECTED_COMPOSITIONAL_RISK.isBlocking = true := by decide
example : ReasonCode.REJECTED_WORKLOAD_ID_MISMATCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_MISSING_PREREG_REFUTATION.isBlocking = true := by decide
example : ReasonCode.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY.isBlocking = true := by decide
example : ReasonCode.REASON_AGENCY_THRESHOLD_DENIED.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_NOT_FOUND.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_REVOKED.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_INVALID_WINDOW.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_EXPIRED.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_INSUFFICIENT.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_OUT_OF_ORDER.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_RISK_MISMATCH.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_LEASH_REQUIRED.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_LEASH_INVALID.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_LEASH_EXPIRED.isBlocking = true := by decide
example : ReasonCode.REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION.isBlocking = true := by decide

end AgievmSeams
