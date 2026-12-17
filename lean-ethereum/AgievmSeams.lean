/-
  AgievmSeams.lean
  SPDX-License-Identifier: MIT

  Formalização std-only em Lean 4 das invariantes de costura (seams) do runtime AGIEVM
  alinhada aos contratos canônicos em `rafael-arkhe/arkhe-chain/contracts/agievm/src/`
  (`ReasonCodes.sol`, `IChatModel.sol`, `ModelRegistry.sol`, `SafetyPlane.sol`,
  `ActionGate.sol`, `AegisPolicyRegistry.sol`) e ao verificador S3 externo em
  `rafael-arkhe/quadratic-agi/tools/agievm_verifier/src/agievm_verifier/client.py`:

    - Stage 0 (`IChatModel`): `Answer` canônica (`read`, `reply`, `seed`) sem `model_id`
      embutido, com `chat(prompt)`, `replay(prompt, seed)` e `card()`.
    - Append-only `ModelRegistry`: `active_model_id`, `registerModel` append-only e
      depreciação/revogação de esquemas de prova que preservam `resolve(model_id)` para
      todos os modelos históricos.
    - M1 (`SafetyPlane`): precedência absoluta e irreversível de `SAFETY_VETO`,
      disjuntor (`REJECTED_CIRCUIT_BREAKER`) e expiração fail-closed de heartbeat Juno
      `x/clock` v2 (`REJECTED_INDETERMINATE`).
    - S2 (`ActionGate._preflightAndExecute` em 7 etapas): plano de segurança mutável
      (`SafetyPlane.evaluateAction`), assinatura com normalização low-s
      (`REJECTED_INVALID_SIGNATURE`, alinhado a `ECDSAVerifier.sol:L43-L46` e
      `P256Verifier.sol:L50-L53`), decaimento de confiança (`REJECTED_LOW_TRUST`), nonce monotônico
      (`REJECTED_REPLAY_NONCE`), pin de skill (`REJECTED_UNPINNED_SKILL`,
      `REJECTED_REVOKED_SKILL`, `REJECTED_SKILL_HASH_MISMATCH`), resolução de modelo
      (`REJECTED_UNKNOWN_MODEL`) e verificação de esquema de prova + duplo fator ZK/TEE
      (`REJECTED_DEPRECATED_PROOF_SCHEME`, `REJECTED_UNSUPPORTED_PROOF_SCHEME`,
      `REJECTED_MISSING_TEE_ATTESTATION`, `REJECTED_INVALID_ZK_PROOF`,
      `REJECTED_INVALID_TEE_ATTESTATION`), todos resultando em `chat_calls = 0`.
    - S3 (`replay` desacoplado): chama `ModelRegistry.resolve` e `IChatModel.replay`
      diretamente, sem `SafetyPlane` nem `ActionGate`, garantindo determinismo, eco de
      `read`, igualdade de `seed` e sobrevivência após atualizações do registro.

  Compatível com: Lean 4 (v4.32.0) — apenas biblioteca padrão, sem Mathlib,
  zero `sorry`, zero `admit` e zero axiomas customizados.
-/

namespace AgievmSeams

-- ============================================================================
-- 1. TIPOS FUNDAMENTAIS E OS 46 CÓDIGOS CANÔNICOS (`ReasonCodes.sol`)
-- ============================================================================

/-- Identificador canônico de modelo no registro append-only (`bytes32`). -/
abbrev ModelId := String

/-- Entrada textual enviada ao modelo ChatEVM (`bytes`). -/
abbrev Prompt := String

/-- Semente determinística (`bytes32 seed`) usada na geração e no replay de respostas. -/
abbrev Seed := Nat

/-- Hash canônico de proposta (`bytes32`). -/
abbrev ProposalHash := String

/-- Identificador canônico de esquema de prova (`bytes32`). -/
abbrev ProofSchemeId := String

/-- Chave canônica do signatário (`keccak256(signatureScheme || pubkey)`). -/
abbrev SignerKey := String

/-- Identificador canônico de skill (`bytes32`). -/
abbrev SkillId := String

/-- Digest criptográfico do artefato de skill (`bytes32`). -/
abbrev SkillHash := String

/-- Todos os 46 códigos canônicos de decisão definidos em
    `contracts/agievm/src/ReasonCodes.sol:L7-L66`. -/
inductive ReasonCode where
  -- Códigos base do AGIEVM (Stages 0 a 3)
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
  -- Plano de segurança e políticas Aegis (Stage 3)
  | REJECTED_CIRCUIT_BREAKER
  | REJECTED_UNKNOWN_POLICY
  | REJECTED_POLICY_EXPIRED
  | REJECTED_POLICY_REVOKED
  | REJECTED_POLICY_MODEL_MISMATCH
  -- MetacognitiveGate (invariantes MG-1 a MG-7)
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
  -- Fachada AGI-N1 (Stage 0..3 + M6, G1 a G4 fail-closed)
  | REJECTED_INSUFFICIENT_EVIDENCE
  | REJECTED_INDETERMINATE
  | SAFETY_VETO
  | REJECTED_MODEL_NOT_PINNED
  | REJECTED_COMPLIANCE_VIOLATION
  -- Integração Arkhe-Juno (PinnedSkillRegistry e ReceiptAnchor CosmWasm)
  | REJECTED_UNPINNED_SKILL
  | REJECTED_REVOKED_SKILL
  | REJECTED_SKILL_HASH_MISMATCH
  | REJECTED_HIGH_S_SIGNATURE
  | REJECTED_RATE_LIMIT_EXCEEDED
  | REJECTED_UNAUTHORIZED_RELAYER
  -- Decaimento de confiança (Trust Decay) e Mandato DAO
  | REJECTED_LOW_TRUST
  | REJECTED_NO_MANDATE
  | REJECTED_INSUFFICIENT_TRUST
  -- Verificação duplo fator ZK/PQ + TEE e ciclo de vida de esquemas de prova
  | REJECTED_DEPRECATED_PROOF_SCHEME
  | REJECTED_UNSUPPORTED_PROOF_SCHEME
  | REJECTED_INVALID_PROOF
  | REJECTED_MISSING_TEE_ATTESTATION
  | REJECTED_INVALID_TEE_ATTESTATION
  | REJECTED_INVALID_ZK_PROOF
  deriving Repr, DecidableEq, BEq

/-- Retorna `true` se e somente se o código representa rejeição ou veto fail-closed. -/
def ReasonCode.isRejected : ReasonCode → Bool
  | .APPROVED => false
  | .AUTHORIZED_FOR_INTEGRATION => false
  | _ => true

/-- Retorna `true` se e somente se o código é `APPROVED`. -/
def ReasonCode.isApproved : ReasonCode → Bool
  | .APPROVED => true
  | _ => false

-- ============================================================================
-- 2. INTERFACE CANÔNICA `IChatModel` (STAGE 0 — `IChatModel.sol:L7-L18`)
-- ============================================================================

/-- Resposta canônica do whitepaper ChatEVM (`IChatModel.Answer`): contém apenas
    `read`, `reply` e `seed`, sem embutir `model_id`. -/
structure Answer where
  read : Prompt
  reply : String
  seed : Seed
  deriving Repr, DecidableEq, BEq

/-- Entrada imutável que associa `model_id` ao contrato `IChatModel` e metadados. -/
structure ModelEntry where
  model_id : ModelId
  model_address : String
  model_card : String
  proof_scheme_id : Option ProofSchemeId
  deriving Repr, DecidableEq, BEq

/-- `IChatModel.chat(prompt)`: gera `Answer` com `read = prompt`, `seed` derivada e `reply`. -/
def chat
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (entry : ModelEntry)
    (prompt : Prompt) : Answer :=
  let s := derive_seed entry prompt
  { read := prompt
    reply := infer entry prompt s
    seed := s }

/-- `IChatModel.replay(prompt, seed)`: reexecução determinística direta do modelo. -/
def modelReplay
    (infer : ModelEntry → Prompt → Seed → String)
    (entry : ModelEntry)
    (prompt : Prompt)
    (seed : Seed) : Answer :=
  { read := prompt
    reply := infer entry prompt seed
    seed := seed }

/-- `IChatModel.card()`: retorna o cartão de metadados imutável do modelo. -/
def card (entry : ModelEntry) : String :=
  entry.model_card

/-- Stage 0: `chat()` sempre ecoa o `prompt` original em `Answer.read`. -/
theorem stage0_chat_echoes_read
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (entry : ModelEntry)
    (prompt : Prompt) :
    (chat infer derive_seed entry prompt).read = prompt :=
  rfl

/-- Stage 0: `IChatModel.replay(prompt, seed)` sempre ecoa `read = prompt` e `seed = seed`. -/
theorem stage0_modelReplay_echoes_read_and_seed
    (infer : ModelEntry → Prompt → Seed → String)
    (entry : ModelEntry)
    (prompt : Prompt)
    (seed : Seed) :
    (modelReplay infer entry prompt seed).read = prompt ∧
    (modelReplay infer entry prompt seed).seed = seed :=
  ⟨rfl, rfl⟩

/-- Stage 0: `card()` retorna exatamente `entry.model_card`. -/
theorem stage0_card_returns_model_card (entry : ModelEntry) :
    card entry = entry.model_card :=
  rfl

-- ============================================================================
-- 3. `ModelRegistry` APPEND-ONLY E CICLO DE VIDA DE ESQUEMAS DE PROVA
-- ============================================================================

/-- Ciclo de vida de um esquema de prova (`ModelRegistry.sol:L15-L20`). -/
inductive ProofSchemeStatus where
  | UNREGISTERED
  | ACTIVE
  | DEPRECATED
  | REVOKED
  deriving Repr, DecidableEq, BEq

/-- Política de um esquema de prova (`ModelRegistry.sol:L22-L26`). -/
structure ProofSchemePolicy where
  scheme_id : ProofSchemeId
  status : ProofSchemeStatus
  sunset_timestamp : Nat
  requires_tee_co_attestation : Bool
  deriving Repr, DecidableEq, BEq

/-- Registro append-only de modelos e políticas de esquemas de prova (`ModelRegistry.sol`). -/
structure ModelRegistry where
  active_model_id : Option ModelId
  entries : List ModelEntry
  proof_schemes : List ProofSchemePolicy
  deriving Repr, DecidableEq, BEq

/-- Busca estrutural determinística da primeira entrada correspondente a `model_id`. -/
def lookupEntries (entries : List ModelEntry) (model_id : ModelId) : Option ModelEntry :=
  match entries with
  | [] => none
  | entry :: rest =>
    if entry.model_id = model_id then
      some entry
    else
      lookupEntries rest model_id

/-- Resolve `model_id` no `ModelRegistry` append-only (`ModelRegistry.sol:L120-L124`). -/
def ModelRegistry.resolve (registry : ModelRegistry) (model_id : ModelId) : Option ModelEntry :=
  lookupEntries registry.entries model_id

/-- Registra um novo modelo de forma estritamente append-only (`ModelRegistry.sol:L608-L625`):
    rejeita `model_id` ou endereço vazios e impede sobrescrita de IDs já registrados,
    avançando `active_model_id` para o modelo recém-registrado. -/
def ModelRegistry.registerModel (registry : ModelRegistry) (entry : ModelEntry) : ModelRegistry :=
  if entry.model_id == "" || entry.model_address == "" then
    registry
  else
    match registry.resolve entry.model_id with
    | some _ => registry
    | none =>
      { registry with
        active_model_id := some entry.model_id
        entries := registry.entries ++ [entry] }

/-- Deprecia um esquema de prova ativo (`ModelRegistry.deprecateProofScheme`) sem alterar
    nenhum mapeamento histórico `resolve(model_id)`. -/
def ModelRegistry.deprecateProofScheme
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId) : ModelRegistry :=
  { registry with
    proof_schemes := registry.proof_schemes.map (fun p =>
      if p.scheme_id == scheme_id && p.status == .ACTIVE then
        { p with status := .DEPRECATED }
      else
        p) }

/-- Revoga definitivamente um esquema de prova (`ModelRegistry.revokeProofScheme`) sem
    alterar nenhum mapeamento histórico `resolve(model_id)`. -/
def ModelRegistry.revokeProofScheme
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId) : ModelRegistry :=
  { registry with
    proof_schemes := registry.proof_schemes.map (fun p =>
      if p.scheme_id == scheme_id && (p.status == .ACTIVE || p.status == .DEPRECATED) then
        { p with status := .REVOKED }
      else
        p) }

/-- Busca a política de um `proof_scheme_id`. -/
def lookupProofScheme
    (schemes : List ProofSchemePolicy)
    (scheme_id : ProofSchemeId) : Option ProofSchemePolicy :=
  match schemes with
  | [] => none
  | p :: rest =>
    if p.scheme_id = scheme_id then
      some p
    else
      lookupProofScheme rest scheme_id

/-- Avalia fail-closed o ciclo de vida de um esquema de prova
    (`ModelRegistry.evaluateProofScheme`, `ModelRegistry.sol:L178-L194`). -/
def ModelRegistry.evaluateProofScheme
    (registry : ModelRegistry)
    (now_ts : Nat)
    (scheme_id : ProofSchemeId) : Bool × ReasonCode × Bool :=
  match lookupProofScheme registry.proof_schemes scheme_id with
  | none => (false, .REJECTED_UNSUPPORTED_PROOF_SCHEME, true)
  | some policy =>
    match policy.status with
    | .UNREGISTERED => (false, .REJECTED_UNSUPPORTED_PROOF_SCHEME, true)
    | .DEPRECATED => (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requires_tee_co_attestation)
    | .REVOKED => (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requires_tee_co_attestation)
    | .ACTIVE =>
      if policy.sunset_timestamp != 0 && now_ts ≥ policy.sunset_timestamp then
        (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requires_tee_co_attestation)
      else
        (true, .APPROVED, policy.requires_tee_co_attestation)

/-- Lema auxiliar: qualquer entrada devolvida por `lookupEntries` possui o `model_id` pedido. -/
theorem lookupEntries_preserves_id
    (entries : List ModelEntry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_found : lookupEntries entries model_id = some entry) :
    entry.model_id = model_id := by
  induction entries with
  | nil =>
    simp [lookupEntries] at h_found
  | cons head tail ih =>
    simp only [lookupEntries] at h_found
    split at h_found
    · rename_i h_eq
      injection h_found with h_head
      rw [← h_head]
      exact h_eq
    · exact ih h_found

/-- Lema auxiliar: anexar novas entradas ao final preserva todas as buscas já encontradas. -/
theorem lookupEntries_append_preserves_found
    (entries extra : List ModelEntry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_found : lookupEntries entries model_id = some entry) :
    lookupEntries (entries ++ extra) model_id = some entry := by
  induction entries with
  | nil =>
    simp [lookupEntries] at h_found
  | cons head tail ih =>
    simp only [List.cons_append, lookupEntries] at h_found ⊢
    split at h_found
    · rename_i h_eq
      simp only [h_eq, ↓reduceIte]
      exact h_found
    · rename_i h_neq
      simp only [h_neq, ↓reduceIte]
      exact ih h_found

/-- Integridade da resolução: `registry.resolve model_id = some entry` implica `entry.model_id = model_id`. -/
theorem s3_resolved_entry_has_matching_id
    (registry : ModelRegistry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_found : registry.resolve model_id = some entry) :
    entry.model_id = model_id :=
  lookupEntries_preserves_id registry.entries model_id entry h_found

/-- Resolução determinística no `ModelRegistry`. -/
theorem s3_registry_deterministic_resolution
    (registry : ModelRegistry)
    (model_id₁ model_id₂ : ModelId)
    (entry₁ entry₂ : ModelEntry)
    (h_id : model_id₁ = model_id₂)
    (h₁ : registry.resolve model_id₁ = some entry₁)
    (h₂ : registry.resolve model_id₂ = some entry₂) :
    entry₁ = entry₂ := by
  subst h_id
  rw [h₁] at h₂
  injection h₂

/-- Propriedade append-only (`ModelRegistry.sol:L608-L625`): registrar qualquer novo modelo
    preserva `resolve(old_id)` para todos os `old_id` previamente registrados. -/
theorem registerModel_preserves_resolve
    (registry : ModelRegistry)
    (new_entry : ModelEntry)
    (old_id : ModelId)
    (old_entry : ModelEntry)
    (h_old : registry.resolve old_id = some old_entry) :
    (registry.registerModel new_entry).resolve old_id = some old_entry := by
  unfold ModelRegistry.registerModel
  split
  · exact h_old
  · cases h_new : registry.resolve new_entry.model_id with
    | some _ =>
      exact h_old
    | none =>
      simp only [ModelRegistry.resolve]
      exact lookupEntries_append_preserves_found registry.entries [new_entry] old_id old_entry h_old

/-- Depreciar qualquer esquema de prova preserva integralmente `resolve(model_id)` para
    todos os modelos históricos. -/
theorem deprecateProofScheme_preserves_resolve
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId)
    (model_id : ModelId) :
    (registry.deprecateProofScheme scheme_id).resolve model_id = registry.resolve model_id :=
  rfl

/-- Revogar qualquer esquema de prova preserva integralmente `resolve(model_id)` para
    todos os modelos históricos. -/
theorem revokeProofScheme_preserves_resolve
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId)
    (model_id : ModelId) :
    (registry.revokeProofScheme scheme_id).resolve model_id = registry.resolve model_id :=
  rfl

-- ============================================================================
-- 4. PLANO DE SEGURANÇA CANÔNICO (`SafetyPlane.sol:L339-L444`)
-- ============================================================================

/-- Estado canônico do `SafetyPlane` on-chain (Stage 3 + fachada AGI-N1). -/
structure SafetyPlane where
  permanent_safety_vetos : List ProposalHash
  circuit_breaker_tripped : Bool
  heartbeat_enforced : Bool
  heartbeat_ttl_seconds : Nat
  last_heartbeat_timestamp : Nat
  last_heartbeat_block_height : Nat
  vetoed_proposals : List ProposalHash
  paused_models : List ModelId
  policy_active : Bool
  policy_inactive_reason : ReasonCode
  policy_model_id : Option ModelId
  allowed_models : List ModelId
  rate_limited_models : List ModelId
  window_action_count : Nat
  max_actions_per_window : Nat
  deriving Repr, DecidableEq, BEq

/-- Supervisão fail-closed de liveness via heartbeat Juno `x/clock` v2
    (`SafetyPlane.sol:L332-L345`). -/
def SafetyPlane.isHeartbeatFresh (sp : SafetyPlane) (now_ts : Nat) : Bool :=
  if !sp.heartbeat_enforced then
    true
  else if sp.heartbeat_ttl_seconds == 0 || sp.last_heartbeat_timestamp == 0 || sp.last_heartbeat_block_height == 0 then
    false
  else if now_ts < sp.last_heartbeat_timestamp then
    false
  else
    now_ts - sp.last_heartbeat_timestamp ≤ sp.heartbeat_ttl_seconds

/-- Avaliação canônica `SafetyPlane.isActionAllowed` (`SafetyPlane.sol:L357-L422`):
    0. `SAFETY_VETO` permanente (prioridade máxima e irreversível)
    1. `REJECTED_CIRCUIT_BREAKER` (disjuntor global)
    2. `REJECTED_INDETERMINATE` (heartbeat TTL expirado ou ausente)
    3. `REJECTED_SAFETY_PLANE` (veto de proposta ou modelo pausado)
    4. Política Aegis ativa e compatível com `model_id`
    5. Lista de permissão (`REJECTED_MODEL_NOT_ALLOWED`)
    6. Orçamento de janela (`REJECTED_RATE_LIMIT`) -/
def SafetyPlane.isActionAllowed
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId) : Bool × ReasonCode :=
  if sp.permanent_safety_vetos.contains proposal_hash then
    (false, .SAFETY_VETO)
  else if sp.circuit_breaker_tripped then
    (false, .REJECTED_CIRCUIT_BREAKER)
  else if !sp.isHeartbeatFresh now_ts then
    (false, .REJECTED_INDETERMINATE)
  else if sp.vetoed_proposals.contains proposal_hash || sp.paused_models.contains model_id then
    (false, .REJECTED_SAFETY_PLANE)
  else if !sp.policy_active then
    let reason := if sp.policy_inactive_reason.isRejected then sp.policy_inactive_reason else .REJECTED_UNKNOWN_POLICY
    (false, reason)
  else
    match sp.policy_model_id with
    | some expected_id =>
      if expected_id != model_id then
        (false, .REJECTED_POLICY_MODEL_MISMATCH)
      else if !sp.allowed_models.contains model_id then
        (false, .REJECTED_MODEL_NOT_ALLOWED)
      else if sp.rate_limited_models.contains model_id || (sp.max_actions_per_window > 0 && sp.window_action_count ≥ sp.max_actions_per_window) then
        (false, .REJECTED_RATE_LIMIT)
      else
        (true, .APPROVED)
    | none =>
      if !sp.allowed_models.contains model_id then
        (false, .REJECTED_MODEL_NOT_ALLOWED)
      else if sp.rate_limited_models.contains model_id || (sp.max_actions_per_window > 0 && sp.window_action_count ≥ sp.max_actions_per_window) then
        (false, .REJECTED_RATE_LIMIT)
      else
        (true, .APPROVED)

/-- Avaliação com efeito colateral de orçamento de janela (`SafetyPlane.evaluateAction`,
    `SafetyPlane.sol:L426-L444`): em rejeição preserva `sp` intacto; quando aprovado com
    `max_actions_per_window > 0`, incrementa `window_action_count` em `+ 1`. -/
def SafetyPlane.evaluateAction
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId) : Bool × ReasonCode × SafetyPlane :=
  let (allowed, reason) := sp.isActionAllowed now_ts proposal_hash model_id
  if !allowed then
    (false, reason, sp)
  else if sp.max_actions_per_window > 0 then
    (true, .APPROVED, { sp with window_action_count := sp.window_action_count + 1 })
  else
    (true, .APPROVED, sp)

/-- Modela `SafetyPlane.setProposalVeto` (`SafetyPlane.sol:L182-L188`): nunca remove um
    `SAFETY_VETO` assinado gravado em `permanent_safety_vetos`. -/
def SafetyPlane.setProposalVeto
    (sp : SafetyPlane)
    (proposal_hash : ProposalHash)
    (vetoed : Bool) : SafetyPlane :=
  if !vetoed && sp.permanent_safety_vetos.contains proposal_hash then
    sp
  else if vetoed then
    { sp with vetoed_proposals := proposal_hash :: sp.vetoed_proposals }
  else
    { sp with vetoed_proposals := sp.vetoed_proposals.filter (fun h => h != proposal_hash) }

/-- M1: Um `SAFETY_VETO` permanente tem precedência absoluta sobre todas as demais regras
    do `SafetyPlane`, incluindo disjuntor, heartbeat, políticas e allowlist. -/
theorem m1_permanent_safety_veto_precedence
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (h_veto : sp.permanent_safety_vetos.contains proposal_hash = true) :
    sp.isActionAllowed now_ts proposal_hash model_id = (false, .SAFETY_VETO) := by
  unfold SafetyPlane.isActionAllowed
  rw [h_veto]
  rfl

/-- M1 (irreversibilidade): `setProposalVeto` nunca remove um `SAFETY_VETO` permanente,
    preservando `isActionAllowed = (false, .SAFETY_VETO)`. -/
theorem m1_permanent_safety_veto_irreversible
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (vetoed : Bool)
    (h_veto : sp.permanent_safety_vetos.contains proposal_hash = true) :
    (sp.setProposalVeto proposal_hash vetoed).isActionAllowed now_ts proposal_hash model_id =
      (false, .SAFETY_VETO) := by
  unfold SafetyPlane.setProposalVeto
  cases vetoed
  · simp only [Bool.not_false, Bool.true_and, h_veto, ↓reduceIte]
    exact m1_permanent_safety_veto_precedence sp now_ts proposal_hash model_id h_veto
  · simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
    exact m1_permanent_safety_veto_precedence _ now_ts proposal_hash model_id h_veto

/-- M1 (disjuntor): sem veto permanente, `circuit_breaker_tripped = true` bloqueia com
    `REJECTED_CIRCUIT_BREAKER`. -/
theorem safetyPlane_circuit_breaker_blocks
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (h_no_veto : sp.permanent_safety_vetos.contains proposal_hash = false)
    (h_cb : sp.circuit_breaker_tripped = true) :
    sp.isActionAllowed now_ts proposal_hash model_id = (false, .REJECTED_CIRCUIT_BREAKER) := by
  unfold SafetyPlane.isActionAllowed
  rw [h_no_veto, h_cb]
  rfl

/-- M1 (heartbeat expirado fail-closed): quando `heartbeat_enforced = true` e o tempo
    decorrido excede `heartbeat_ttl_seconds`, `isHeartbeatFresh` retorna `false`. -/
theorem safetyPlane_heartbeat_ttl_expired_is_not_fresh
    (sp : SafetyPlane)
    (now_ts : Nat)
    (h_enf : sp.heartbeat_enforced = true)
    (h_expired : sp.heartbeat_ttl_seconds < now_ts - sp.last_heartbeat_timestamp) :
    sp.isHeartbeatFresh now_ts = false := by
  unfold SafetyPlane.isHeartbeatFresh
  simp only [h_enf, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  split
  · rfl
  · split
    · rfl
    · simp only [decide_eq_false_iff_not]
      omega

/-- M1 (liveness fail-closed): sem veto permanente nem disjuntor acionado, um heartbeat
    expirado ou ausente devolve estritamente `REJECTED_INDETERMINATE`. -/
theorem safetyPlane_expired_heartbeat_indeterminate
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (h_no_veto : sp.permanent_safety_vetos.contains proposal_hash = false)
    (h_no_cb : sp.circuit_breaker_tripped = false)
    (h_stale : sp.isHeartbeatFresh now_ts = false) :
    sp.isActionAllowed now_ts proposal_hash model_id = (false, .REJECTED_INDETERMINATE) := by
  unfold SafetyPlane.isActionAllowed
  rw [h_no_veto, h_no_cb, h_stale]
  rfl

/-- M1 (`SafetyPlane.evaluateAction` em rejeição): qualquer rejeição em `isActionAllowed`
    (`SAFETY_VETO`, `REJECTED_CIRCUIT_BREAKER`, `REJECTED_INDETERMINATE`, `REJECTED_RATE_LIMIT`,
    etc.) preserva o estado de `SafetyPlane` inalterado, sem incrementar `window_action_count`. -/
theorem safetyPlane_evaluateAction_rejected_preserves_state
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (reason : ReasonCode)
    (h_rej : sp.isActionAllowed now_ts proposal_hash model_id = (false, reason)) :
    sp.evaluateAction now_ts proposal_hash model_id = (false, reason, sp) := by
  simp [SafetyPlane.evaluateAction, h_rej]

/-- Caso de borda (`max_actions_per_window = 0`): com limite de janela desativado,
    `evaluateAction` aprova sem incrementar `window_action_count` (`SafetyPlane.sol:L438`). -/
theorem safetyPlane_evaluateAction_zero_budget_no_increment
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (h_zero : sp.max_actions_per_window = 0)
    (h_ok : sp.isActionAllowed now_ts proposal_hash model_id = (true, .APPROVED)) :
    sp.evaluateAction now_ts proposal_hash model_id = (true, .APPROVED, sp) := by
  simp [SafetyPlane.evaluateAction, h_ok, h_zero]

/-- Efeito colateral de orçamento (`SafetyPlane.sol:L437-L441`): quando aprovado com
    `max_actions_per_window > 0`, `evaluateAction` incrementa `window_action_count` em `+ 1`. -/
theorem safetyPlane_evaluateAction_positive_budget_increments
    (sp : SafetyPlane)
    (now_ts : Nat)
    (proposal_hash : ProposalHash)
    (model_id : ModelId)
    (h_pos : sp.max_actions_per_window > 0)
    (h_ok : sp.isActionAllowed now_ts proposal_hash model_id = (true, .APPROVED)) :
    sp.evaluateAction now_ts proposal_hash model_id =
      (true, .APPROVED, { sp with window_action_count := sp.window_action_count + 1 }) := by
  simp [SafetyPlane.evaluateAction, h_ok, h_pos]

-- ============================================================================
-- 5. PIPELINE CANÔNICO DE 7 ETAPAS (`ActionGate._preflightAndExecute`, `ActionGate.sol:L495-L649`)
-- ============================================================================

/-- Tipo de ação tipada em `ActionGate.sol:L34-L37`. -/
inductive ActionType where
  | CHAT
  | TOOL_CALL
  deriving Repr, DecidableEq, BEq

/-- Registro de pin e revogação de skill (`AegisPolicyRegistry.sol:L483-L506`). -/
structure SkillPinRecord where
  skill_id : SkillId
  skill_hash : SkillHash
  pinned_at : Nat
  revoked : Bool
  emergency_revoke_effective_at : Nat
  deriving Repr, DecidableEq, BEq

/-- Atestação de confiança de agente (`ActionGate.sol:L70-L74`). -/
structure TrustAttestation where
  signer_key : SignerKey
  trust_score : Nat
  last_verified_at : Nat
  attested : Bool
  deriving Repr, DecidableEq, BEq

/-- Entrada criptográfica de assinatura com parâmetros de curva para validação low-s
    (`ActionGate._verifySignature` em `ActionGate.sol:L788`, `ECDSAVerifier.sol:L43-L46` e
    `P256Verifier.sol:L50-L53`). -/
structure SignatureInput where
  scheme_supported : Bool
  r : Nat
  s : Nat
  curve_n : Nat
  curve_half_n : Nat
  crypto_valid : Bool
  deriving Repr, DecidableEq, BEq

/-- Requisição canônica de preflight (`ActionGate.PreflightRequest`, `ActionGate.sol:L76-L91`). -/
structure PreflightRequest where
  proposal_hash : ProposalHash
  model_id : ModelId
  nonce : Nat
  signer_key : SignerKey
  signature : SignatureInput
  has_dual_factor : Bool
  dual_factor_zk_valid : Bool
  dual_factor_tee_present : Bool
  dual_factor_tee_valid : Bool
  unknown_capabilities : Bool
  check_aegis_skill : Bool
  check_typed_skill_pin : Bool
  action_type : ActionType
  dapp_name_empty : Bool
  skill_id : SkillId
  typed_skill_id : SkillId
  skill_hash : SkillHash
  deriving Repr, DecidableEq, BEq

/-- Estado de configuração e auditoria do `ActionGate`. -/
structure ActionGateState where
  trust_enforcement_enabled : Bool
  trust_decay_lambda_wad : Nat
  min_effective_trust : Nat
  agent_trusts : List TrustAttestation
  last_nonces : List (SignerKey × Nat)
  skill_pins : List SkillPinRecord
  deriving Repr, DecidableEq, BEq

/-- Resultado do preflight de 7 etapas (`ActionGate._preflightAndExecute`, `ActionGate.sol:L495-L649`). -/
structure PreflightResult where
  ok : Bool
  reason_code : ReasonCode
  step_reached : Nat
  resolved_model : Option ModelEntry
  deriving Repr, DecidableEq, BEq

/-- Recibo canônico de execução do `ActionGate`. -/
structure Receipt where
  approved : Bool
  reason_code : ReasonCode
  step_reached : Nat
  executed : Bool
  chat_calls : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Etapa 2: verificação de assinatura com imposição explícita de normalização low-s
    (`1 ≤ s ≤ N/2`) e limites canônicos (`1 ≤ r < N`), retornando `REJECTED_INVALID_SIGNATURE`
    em assinaturas high-s conforme `ECDSAVerifier.sol:L43-L46` e `P256Verifier.sol:L50-L53`. -/
def verifySignature (sig : SignatureInput) : Bool × ReasonCode :=
  if !sig.scheme_supported then
    (false, .REJECTED_UNSUPPORTED_SIGNATURE_SCHEME)
  else if sig.s > sig.curve_half_n then
    (false, .REJECTED_INVALID_SIGNATURE)
  else if sig.r == 0 || sig.r ≥ sig.curve_n || sig.s == 0 || !sig.crypto_valid then
    (false, .REJECTED_INVALID_SIGNATURE)
  else
    (true, .APPROVED)

/-- Decaimento monotônico determinístico de confiança atestada em dias decorridos. -/
def computeEffectiveTrust (trust_score lambda_wad elapsed_days : Nat) : Nat :=
  trust_score / (1 + lambda_wad * elapsed_days)

/-- Busca a atestação de confiança do signatário. -/
def lookupTrust (trusts : List TrustAttestation) (signer_key : SignerKey) : Option TrustAttestation :=
  match trusts with
  | [] => none
  | att :: rest =>
    if att.signer_key = signer_key then
      some att
    else
      lookupTrust rest signer_key

/-- Etapa 3: verificação fail-closed de decaimento de confiança (`ActionGate._verifyAttestedTrust`,
    `ActionGate.sol:L724-L749`). -/
def verifyAttestedTrust
    (gate : ActionGateState)
    (now_ts : Nat)
    (signer_key : SignerKey) : Bool × ReasonCode :=
  if !gate.trust_enforcement_enabled then
    (true, .APPROVED)
  else
    match lookupTrust gate.agent_trusts signer_key with
    | none => (false, .REJECTED_LOW_TRUST)
    | some att =>
      if !att.attested || att.last_verified_at == 0 || att.last_verified_at > now_ts || gate.trust_decay_lambda_wad == 0 then
        (false, .REJECTED_LOW_TRUST)
      else
        let elapsed_days := (now_ts - att.last_verified_at) / 86400
        let eff := computeEffectiveTrust att.trust_score gate.trust_decay_lambda_wad elapsed_days
        if eff < gate.min_effective_trust then
          (false, .REJECTED_LOW_TRUST)
        else
          (true, .APPROVED)

/-- Consulta o último nonce consumido pelo signatário (0 se inédito). -/
def lookupNonce (nonces : List (SignerKey × Nat)) (signer_key : SignerKey) : Nat :=
  match nonces with
  | [] => 0
  | (k, n) :: rest =>
    if k = signer_key then
      n
    else
      lookupNonce rest signer_key

/-- Busca o registro de pin de um skill no `AegisPolicyRegistry`. -/
def lookupSkillPin (skills : List SkillPinRecord) (skill_id : SkillId) : Option SkillPinRecord :=
  match skills with
  | [] => none
  | rec :: rest =>
    if rec.skill_id = skill_id then
      some rec
    else
      lookupSkillPin rest skill_id

/-- Etapa 5: verificação fail-closed de skill pinado (`AegisPolicyRegistry.sol:L483-L506`
    e `ActionGate._verifyAegisSkill` em `ActionGate.sol:L767-L786`). -/
def verifyAegisSkill
    (skills : List SkillPinRecord)
    (now_ts : Nat)
    (skill_id : SkillId)
    (skill_hash : SkillHash) : Bool × ReasonCode :=
  if skill_id == "" || skill_hash == "" then
    (false, .REJECTED_UNPINNED_SKILL)
  else
    match lookupSkillPin skills skill_id with
    | none => (false, .REJECTED_UNPINNED_SKILL)
    | some rec =>
      if rec.pinned_at == 0 || rec.skill_hash == "" then
        (false, .REJECTED_UNPINNED_SKILL)
      else if rec.revoked || (rec.emergency_revoke_effective_at != 0 && now_ts ≥ rec.emergency_revoke_effective_at) then
        (false, .REJECTED_REVOKED_SKILL)
      else if rec.skill_hash != skill_hash then
        (false, .REJECTED_SKILL_HASH_MISMATCH)
      else
        (true, .APPROVED)

/-- Etapa 7: verificação de ciclo de vida do esquema de prova e duplo fator ZK + TEE
    (`ActionGate._checkModelProofScheme`, `ActionGate.sol:L957-L974`). -/
def checkModelProofScheme
    (registry : ModelRegistry)
    (now_ts : Nat)
    (entry : ModelEntry)
    (req : PreflightRequest) : Bool × ReasonCode :=
  match entry.proof_scheme_id with
  | none => (true, .APPROVED)
  | some scheme_id =>
    let (active, scheme_reason, requires_tee) := registry.evaluateProofScheme now_ts scheme_id
    if !active then
      (false, scheme_reason)
    else if requires_tee then
      if !req.has_dual_factor || !req.dual_factor_tee_present then
        (false, .REJECTED_MISSING_TEE_ATTESTATION)
      else if !req.dual_factor_zk_valid then
        (false, .REJECTED_INVALID_ZK_PROOF)
      else if !req.dual_factor_tee_valid then
        (false, .REJECTED_INVALID_TEE_ATTESTATION)
      else
        (true, .APPROVED)
    else
      (true, .APPROVED)

/-- Pipeline interno canônico de 7 etapas (`ActionGate._preflightAndExecute`,
    `ActionGate.sol:L495-L649`):
    1. `SafetyPlane.evaluateAction` (`ActionGate.sol:L500`, `SafetyPlane.sol:L426-L444` —
       inclui `SAFETY_VETO`, disjuntor, heartbeat TTL e contabilização de orçamento de janela)
    2. `verifySignature` (`ActionGate._verifySignature` em `ActionGate.sol:L788`, inclui low-s)
    3. `verifyAttestedTrust` (`ActionGate._verifyAttestedTrust` em `ActionGate.sol:L724`)
    4. Nonce estritamente crescente (`req.nonce > lastNonce[signerKey]`)
    5. Capacidades conhecidas e pin de skill (`ActionGate._verifyAegisSkill` em `ActionGate.sol:L767`)
    6. `ModelRegistry.resolve(req.model_id)`
    7. `checkModelProofScheme` (`ActionGate._checkModelProofScheme` em `ActionGate.sol:L957`) -/
def preflightAndExecute
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (now_ts : Nat)
    (req : PreflightRequest) : PreflightResult × SafetyPlane :=
  -- Etapa 1: Plano de segurança com contabilização de orçamento (`SafetyPlane.evaluateAction`)
  let (allowed, safety_reason, sp') := sp.evaluateAction now_ts req.proposal_hash req.model_id
  if !allowed then
    ({ ok := false, reason_code := safety_reason, step_reached := 1, resolved_model := none }, sp')
  else
    -- Etapa 2: Assinatura e normalização low-s
    let (valid_sig, sig_reason) := verifySignature req.signature
    if !valid_sig then
      ({ ok := false, reason_code := sig_reason, step_reached := 2, resolved_model := none }, sp')
    else
      -- Etapa 3: Decaimento de confiança atestada
      let (trust_ok, trust_reason) := verifyAttestedTrust gate now_ts req.signer_key
      if !trust_ok then
        ({ ok := false, reason_code := trust_reason, step_reached := 3, resolved_model := none }, sp')
      else
        -- Etapa 4: Nonce monotônico por signatário
        if req.nonce ≤ lookupNonce gate.last_nonces req.signer_key then
          ({ ok := false, reason_code := .REJECTED_REPLAY_NONCE, step_reached := 4, resolved_model := none }, sp')
        else
          -- Etapa 5: Capacidades e pin de skill
          if req.unknown_capabilities then
            ({ ok := false, reason_code := .REJECTED_POLICY_VIOLATION, step_reached := 5, resolved_model := none }, sp')
          else
            let (skill1_ok, skill1_reason) :=
              if req.check_aegis_skill then
                verifyAegisSkill gate.skill_pins now_ts req.skill_id req.skill_hash
              else
                (true, .APPROVED)
            if !skill1_ok then
              ({ ok := false, reason_code := skill1_reason, step_reached := 5, resolved_model := none }, sp')
            else
              let (skill2_ok, skill2_reason) :=
                if req.check_typed_skill_pin && req.action_type == .TOOL_CALL then
                  if req.dapp_name_empty then
                    (false, .REJECTED_UNPINNED_SKILL)
                  else
                    verifyAegisSkill gate.skill_pins now_ts req.typed_skill_id req.skill_hash
                else
                  (true, .APPROVED)
              if !skill2_ok then
                ({ ok := false, reason_code := skill2_reason, step_reached := 5, resolved_model := none }, sp')
              else
                -- Etapa 6: Resolução de modelo no ModelRegistry
                match registry.resolve req.model_id with
                | none =>
                  ({ ok := false, reason_code := .REJECTED_UNKNOWN_MODEL, step_reached := 6, resolved_model := none }, sp')
                | some entry =>
                  -- Etapa 7: Esquema de prova e duplo fator ZK/TEE
                  let (scheme_ok, scheme_reason) := checkModelProofScheme registry now_ts entry req
                  if !scheme_ok then
                    ({ ok := false, reason_code := scheme_reason, step_reached := 7, resolved_model := none }, sp')
                  else
                    ({ ok := true, reason_code := .APPROVED, step_reached := 7, resolved_model := some entry }, sp')

/-- Execução completa no `ActionGate`: invoca `IChatModel.chat(prompt)` exatamente uma vez
    se e somente se todas as 7 etapas de `preflightAndExecute` aprovarem (`ok = true` e
    `resolved_model = some entry`), propagando o estado resultante de `SafetyPlane` junto
    com o `Receipt`. Qualquer rejeição produz `chat_calls = 0`. -/
def executeAction
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt) : Receipt × SafetyPlane :=
  let (pre, sp') := preflightAndExecute registry sp gate now_ts req
  match pre.ok, pre.resolved_model with
  | true, some entry =>
    let ans := chat infer derive_seed entry prompt
    ({ approved := true
       reason_code := .APPROVED
       step_reached := pre.step_reached
       executed := true
       chat_calls := 1
       answer := some ans }, sp')
  | _, _ =>
    ({ approved := false
       reason_code := pre.reason_code
       step_reached := pre.step_reached
       executed := false
       chat_calls := 0
       answer := none }, sp')

-- ----------------------------------------------------------------------------
-- Teoremas M1 e S2 sobre o pipeline de 7 etapas
-- ----------------------------------------------------------------------------

/-- S2 (universal): qualquer recibo com `reason_code ≠ .APPROVED` ou `approved = false`
    possui estritamente `chat_calls = 0`, `executed = false` e `answer = none`. -/
theorem s2_non_approved_implies_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_not_ok : (executeAction registry sp gate infer derive_seed now_ts req prompt).1.reason_code ≠ .APPROVED) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.chat_calls = 0 ∧ r.executed = false ∧ r.answer = none := by
  unfold executeAction at h_not_ok ⊢
  cases h_ok : (preflightAndExecute registry sp gate now_ts req).1.ok <;>
    cases h_mod : (preflightAndExecute registry sp gate now_ts req).1.resolved_model <;>
    simp_all

/-- M1: Um `SAFETY_VETO` permanente bloqueia na etapa 1, sem alcançar o gate nem o modelo,
    retornando `SAFETY_VETO`, `chat_calls = 0` e `answer = none`, independentemente do
    estado de `ActionGateState` e `ModelRegistry`. -/
theorem m1_safety_veto_blocks_action_gate
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_veto : sp.permanent_safety_vetos.contains req.proposal_hash = true) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.approved = false ∧
    r.reason_code = .SAFETY_VETO ∧
    r.step_reached = 1 ∧
    r.executed = false ∧
    r.chat_calls = 0 ∧
    r.answer = none := by
  have h_sp := m1_permanent_safety_veto_precedence sp now_ts req.proposal_hash req.model_id h_veto
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp]

/-- M1 (independência de gate sob `SAFETY_VETO`): sob veto permanente, o recibo resultante
    é idêntico para quaisquer dois estados `gate₁` e `gate₂` do `ActionGate`. -/
theorem m1_safety_veto_precedes_gate
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate₁ gate₂ : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_veto : sp.permanent_safety_vetos.contains req.proposal_hash = true) :
    executeAction registry sp gate₁ infer derive_seed now_ts req prompt =
    executeAction registry sp gate₂ infer derive_seed now_ts req prompt := by
  have h_sp := m1_permanent_safety_veto_precedence sp now_ts req.proposal_hash req.model_id h_veto
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp]

/-- M1 (disjuntor): `circuit_breaker_tripped = true` bloqueia com `REJECTED_CIRCUIT_BREAKER`
    e `chat_calls = 0`. -/
theorem m1_circuit_breaker_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_no_veto : sp.permanent_safety_vetos.contains req.proposal_hash = false)
    (h_cb : sp.circuit_breaker_tripped = true) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_CIRCUIT_BREAKER ∧ r.chat_calls = 0 := by
  have h_sp := safetyPlane_circuit_breaker_blocks sp now_ts req.proposal_hash req.model_id h_no_veto h_cb
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp]

/-- M1 (heartbeat expirado fail-closed): quando o heartbeat Juno expira, o pipeline
    devolve `REJECTED_INDETERMINATE` e `chat_calls = 0`. -/
theorem m1_heartbeat_expired_indeterminate_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_no_veto : sp.permanent_safety_vetos.contains req.proposal_hash = false)
    (h_no_cb : sp.circuit_breaker_tripped = false)
    (h_stale : sp.isHeartbeatFresh now_ts = false) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_INDETERMINATE ∧ r.chat_calls = 0 := by
  have h_sp := safetyPlane_expired_heartbeat_indeterminate sp now_ts req.proposal_hash req.model_id h_no_veto h_no_cb h_stale
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp]

/-- M1 (preservação do orçamento na etapa 1): qualquer rejeição na etapa 1 (`SAFETY_VETO`,
    `REJECTED_CIRCUIT_BREAKER`, `REJECTED_INDETERMINATE`, `REJECTED_RATE_LIMIT`, etc.)
    retorna `chat_calls = 0` e preserva `SafetyPlane` inalterado (`sp' = sp`). -/
theorem m1_step1_rejection_preserves_safety_plane
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (reason : ReasonCode)
    (h_rej : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (false, reason)) :
    let (r, sp') := executeAction registry sp gate infer derive_seed now_ts req prompt
    r.reason_code = reason ∧ r.chat_calls = 0 ∧ sp' = sp := by
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_rej]

/-- S2 (etapa 2 — imposição low-s): qualquer assinatura com `s > curve_half_n` é rejeitada
    com `REJECTED_INVALID_SIGNATURE` (conforme `ECDSAVerifier.sol:L43-L46` e
    `P256Verifier.sol:L50-L53`) e `chat_calls = 0`. -/
theorem s2_high_s_signature_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_scheme : req.signature.scheme_supported = true)
    (h_high_s : req.signature.s > req.signature.curve_half_n) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, verifySignature, h_scheme, h_high_s]

/-- S2 (efeito colateral da etapa 1 sob rejeição high-s na etapa 2): quando
    `SafetyPlane.evaluateAction` aprova com orçamento ativo (`max_actions_per_window > 0`)
    e a etapa 2 rejeita por assinatura high-s (`s > curve_half_n`), o recibo mantém
    `chat_calls = 0` com `REJECTED_INVALID_SIGNATURE`, mas consome 1 unidade do orçamento
    de janela do `SafetyPlane` (`ActionGate.sol:L500-L515`, `SafetyPlane.sol:L440`). -/
theorem s2_high_s_rejection_consumes_window_budget
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_pos : sp.max_actions_per_window > 0)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_scheme : req.signature.scheme_supported = true)
    (h_high_s : req.signature.s > req.signature.curve_half_n) :
    let (r, sp') := executeAction registry sp gate infer derive_seed now_ts req prompt
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧
    r.chat_calls = 0 ∧
    sp'.window_action_count = sp.window_action_count + 1 := by
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, verifySignature, h_scheme, h_high_s]

/-- S2 (etapa 2 — assinatura inválida): assinatura com `crypto_valid = false` (ou `r = 0`)
    é rejeitada com `REJECTED_INVALID_SIGNATURE` e `chat_calls = 0`. -/
theorem s2_invalid_signature_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_scheme : req.signature.scheme_supported = true)
    (h_low_s : ¬ (req.signature.s > req.signature.curve_half_n))
    (h_invalid : req.signature.crypto_valid = false) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, verifySignature, h_scheme, h_low_s, h_invalid]

/-- S2 (efeito colateral da etapa 1 sob assinatura inválida na etapa 2): mantém
    `chat_calls = 0` com `REJECTED_INVALID_SIGNATURE`, consumindo 1 unidade do orçamento
    de janela quando `max_actions_per_window > 0`. -/
theorem s2_invalid_signature_rejection_consumes_window_budget
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_pos : sp.max_actions_per_window > 0)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_scheme : req.signature.scheme_supported = true)
    (h_low_s : ¬ (req.signature.s > req.signature.curve_half_n))
    (h_invalid : req.signature.crypto_valid = false) :
    let (r, sp') := executeAction registry sp gate infer derive_seed now_ts req prompt
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧
    r.chat_calls = 0 ∧
    sp'.window_action_count = sp.window_action_count + 1 := by
  simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, verifySignature, h_scheme, h_low_s, h_invalid]

/-- S2 (etapa 3 — decaimento de confiança): confiança abaixo do limiar ou não atestada
    é rejeitada com `REJECTED_LOW_TRUST` e `chat_calls = 0`. -/
theorem s2_low_trust_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_sig : verifySignature req.signature = (true, .APPROVED))
    (h_trust : verifyAttestedTrust gate now_ts req.signer_key = (false, .REJECTED_LOW_TRUST)) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_LOW_TRUST ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, h_sig, h_trust]

/-- S2 (etapa 4 — nonce monotônico): `req.nonce ≤ lastNonce[signerKey]` é rejeitado com
    `REJECTED_REPLAY_NONCE` e `chat_calls = 0`. -/
theorem s2_replay_nonce_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_sig : verifySignature req.signature = (true, .APPROVED))
    (h_trust : verifyAttestedTrust gate now_ts req.signer_key = (true, .APPROVED))
    (h_nonce : req.nonce ≤ lookupNonce gate.last_nonces req.signer_key) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_REPLAY_NONCE ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, h_sig, h_trust, h_nonce]

/-- S2 (etapa 5 — pin de skill): falha em `verifyAegisSkill` (`REJECTED_UNPINNED_SKILL`,
    `REJECTED_REVOKED_SKILL` ou `REJECTED_SKILL_HASH_MISMATCH`) bloqueia com `chat_calls = 0`. -/
theorem s2_skill_pin_rejected_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (reason : ReasonCode)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_sig : verifySignature req.signature = (true, .APPROVED))
    (h_trust : verifyAttestedTrust gate now_ts req.signer_key = (true, .APPROVED))
    (h_nonce : ¬ (req.nonce ≤ lookupNonce gate.last_nonces req.signer_key))
    (h_caps : req.unknown_capabilities = false)
    (h_chk : req.check_aegis_skill = true)
    (h_skill : verifyAegisSkill gate.skill_pins now_ts req.skill_id req.skill_hash = (false, reason)) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = reason ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, h_sig, h_trust, h_nonce, h_caps, h_chk, h_skill]

/-- S2 (etapa 6 — modelo desconhecido): `registry.resolve req.model_id = none` bloqueia com
    `REJECTED_UNKNOWN_MODEL` e `chat_calls = 0`. -/
theorem s2_unknown_model_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_sig : verifySignature req.signature = (true, .APPROVED))
    (h_trust : verifyAttestedTrust gate now_ts req.signer_key = (true, .APPROVED))
    (h_nonce : ¬ (req.nonce ≤ lookupNonce gate.last_nonces req.signer_key))
    (h_caps : req.unknown_capabilities = false)
    (h_s1 : req.check_aegis_skill = false)
    (h_s2 : req.check_typed_skill_pin = false)
    (h_unknown : registry.resolve req.model_id = none) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = .REJECTED_UNKNOWN_MODEL ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, h_sig, h_trust, h_nonce, h_caps, h_s1, h_s2, h_unknown]

/-- S2 (etapa 7 — esquema de prova e duplo fator ZK/TEE): qualquer falha em
    `checkModelProofScheme` (`REJECTED_DEPRECATED_PROOF_SCHEME`,
    `REJECTED_UNSUPPORTED_PROOF_SCHEME`, `REJECTED_MISSING_TEE_ATTESTATION`,
    `REJECTED_INVALID_ZK_PROOF`, `REJECTED_INVALID_TEE_ATTESTATION`) produz `chat_calls = 0`. -/
theorem s2_proof_scheme_or_tee_rejected_zero_chat_calls
    (registry : ModelRegistry)
    (sp : SafetyPlane)
    (gate : ActionGateState)
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (now_ts : Nat)
    (req : PreflightRequest)
    (prompt : Prompt)
    (entry : ModelEntry)
    (reason : ReasonCode)
    (h_sp : sp.isActionAllowed now_ts req.proposal_hash req.model_id = (true, .APPROVED))
    (h_sig : verifySignature req.signature = (true, .APPROVED))
    (h_trust : verifyAttestedTrust gate now_ts req.signer_key = (true, .APPROVED))
    (h_nonce : ¬ (req.nonce ≤ lookupNonce gate.last_nonces req.signer_key))
    (h_caps : req.unknown_capabilities = false)
    (h_s1 : req.check_aegis_skill = false)
    (h_s2 : req.check_typed_skill_pin = false)
    (h_res : registry.resolve req.model_id = some entry)
    (h_scheme : checkModelProofScheme registry now_ts entry req = (false, reason)) :
    let r := (executeAction registry sp gate infer derive_seed now_ts req prompt).1
    r.reason_code = reason ∧ r.chat_calls = 0 := by
  by_cases h_pos : sp.max_actions_per_window > 0 <;>
    simp [executeAction, preflightAndExecute, SafetyPlane.evaluateAction, h_sp, h_pos, h_sig, h_trust, h_nonce, h_caps, h_s1, h_s2, h_res, h_scheme]

-- ============================================================================
-- 6. VERIFICAÇÃO S3 DESACOPLADA (`agievm_verifier/client.py:L155-L184`)
-- ============================================================================

/-- Reexecução determinística S3 desacoplada: chama `ModelRegistry.resolve` e
    `IChatModel.replay` (`modelReplay`) diretamente, sem qualquer dependência de
    `SafetyPlane` ou `ActionGate`. -/
def replay
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed) : Option Answer :=
  match registry.resolve model_id with
  | none => none
  | some entry => some (modelReplay infer entry prompt seed)

/-- Verificação S3 completa de recibo (`client.py:L165-L184`): resolve `model_id`,
    executa `replay(prompt, seed)` e verifica igualdade de `seed`, `reply` e eco de `read`. -/
def verifyS3Receipt
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (expected_seed : Seed)
    (expected_reply : String) : Bool :=
  match replay registry infer model_id prompt expected_seed with
  | none => false
  | some ans =>
    ans.seed == expected_seed && ans.reply == expected_reply && ans.read == prompt

/-- S3 (determinismo): para um `ModelRegistry`, `model_id`, `prompt` e `seed` fixos,
    `replay()` retorna valores `Answer` idênticos. -/
theorem s3_replay_deterministic
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id₁ model_id₂ : ModelId)
    (prompt₁ prompt₂ : Prompt)
    (seed₁ seed₂ : Seed)
    (ans₁ ans₂ : Answer)
    (h_id : model_id₁ = model_id₂)
    (h_prompt : prompt₁ = prompt₂)
    (h_seed : seed₁ = seed₂)
    (h₁ : replay registry infer model_id₁ prompt₁ seed₁ = some ans₁)
    (h₂ : replay registry infer model_id₂ prompt₂ seed₂ = some ans₂) :
    ans₁ = ans₂ := by
  subst h_id
  subst h_prompt
  subst h_seed
  rw [h₁] at h₂
  injection h₂

/-- S3 (eco de `read` e igualdade de `seed`): toda `Answer` devolvida por `replay()`
    satisfaz `ans.read = prompt` e `ans.seed = seed`. -/
theorem s3_replay_echoes_read_and_seed
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed)
    (ans : Answer)
    (h_replay : replay registry infer model_id prompt seed = some ans) :
    ans.read = prompt ∧ ans.seed = seed := by
  unfold replay at h_replay
  cases h_res : registry.resolve model_id with
  | none =>
    simp [h_res] at h_replay
  | some entry =>
    simp [h_res, modelReplay] at h_replay
    subst h_replay
    exact ⟨rfl, rfl⟩

/-- S3 (sobrevivência histórica após `registerModel`): registrar novos modelos no
    `ModelRegistry` append-only nunca quebra nem altera o `replay()` de modelos antigos. -/
theorem s3_replay_survives_registerModel
    (registry : ModelRegistry)
    (new_entry : ModelEntry)
    (infer : ModelEntry → Prompt → Seed → String)
    (old_id : ModelId)
    (prompt : Prompt)
    (seed : Seed)
    (ans : Answer)
    (h_old : replay registry infer old_id prompt seed = some ans) :
    replay (registry.registerModel new_entry) infer old_id prompt seed = some ans := by
  unfold replay at h_old ⊢
  cases h_res : registry.resolve old_id with
  | none =>
    simp [h_res] at h_old
  | some old_entry =>
    simp [h_res] at h_old
    have h_pres := registerModel_preserves_resolve registry new_entry old_id old_entry h_res
    simp [h_pres, h_old]

/-- S3 (sobrevivência histórica após `deprecateProofScheme`): depreciar um esquema de prova
    nunca impede nem altera o `replay()` de recibos históricos. -/
theorem s3_replay_survives_deprecateProofScheme
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed) :
    replay (registry.deprecateProofScheme scheme_id) infer model_id prompt seed =
    replay registry infer model_id prompt seed :=
  rfl

/-- S3 (sobrevivência histórica após `revokeProofScheme`): revogar um esquema de prova
    nunca impede nem altera o `replay()` de recibos históricos. -/
theorem s3_replay_survives_revokeProofScheme
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed) :
    replay (registry.revokeProofScheme scheme_id) infer model_id prompt seed =
    replay registry infer model_id prompt seed :=
  rfl

/-- S3: se `replay` retorna `some ans`, então `verifyS3Receipt` confirma `ans.reply` e `seed`. -/
theorem s3_verifyS3Receipt_succeeds_for_replayed_answer
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed)
    (ans : Answer)
    (h_replay : replay registry infer model_id prompt seed = some ans) :
    verifyS3Receipt registry infer model_id prompt seed ans.reply = true := by
  have ⟨h_read, h_seed⟩ := s3_replay_echoes_read_and_seed registry infer model_id prompt seed ans h_replay
  simp [verifyS3Receipt, h_replay, h_read, h_seed]

-- ============================================================================
-- 7. VERIFICAÇÕES DE SANIDADE EM TEMPO DE COMPILAÇÃO (`by decide`)
-- ============================================================================

private def sampleModelV1 : ModelEntry :=
  { model_id := "agievm-v1"
    model_address := "0x1111111111111111111111111111111111111111"
    model_card := "Arkhe ChatEVM v1"
    proof_scheme_id := some "PROOF_SCHEME_BN254_GROTH16_TEE_V1" }

private def sampleModelV2 : ModelEntry :=
  { model_id := "agievm-v2"
    model_address := "0x2222222222222222222222222222222222222222"
    model_card := "Arkhe ChatEVM v2"
    proof_scheme_id := some "PROOF_SCHEME_PQ_STARK_HASH" }

private def sampleRegistry : ModelRegistry :=
  { active_model_id := some "agievm-v1"
    entries := [sampleModelV1]
    proof_schemes :=
      [ { scheme_id := "PROOF_SCHEME_BN254_GROTH16_TEE_V1"
          status := .ACTIVE
          sunset_timestamp := 0
          requires_tee_co_attestation := true },
        { scheme_id := "PROOF_SCHEME_PQ_STARK_HASH"
          status := .ACTIVE
          sunset_timestamp := 0
          requires_tee_co_attestation := false } ] }

private def sampleSafetyPlane : SafetyPlane :=
  { permanent_safety_vetos := []
    circuit_breaker_tripped := false
    heartbeat_enforced := true
    heartbeat_ttl_seconds := 60
    last_heartbeat_timestamp := 1000
    last_heartbeat_block_height := 10
    vetoed_proposals := []
    paused_models := []
    policy_active := true
    policy_inactive_reason := .REJECTED_UNKNOWN_POLICY
    policy_model_id := none
    allowed_models := ["agievm-v1", "agievm-v2"]
    rate_limited_models := []
    window_action_count := 0
    max_actions_per_window := 10 }

private def sampleGate : ActionGateState :=
  { trust_enforcement_enabled := true
    trust_decay_lambda_wad := 1
    min_effective_trust := 50
    agent_trusts :=
      [ { signer_key := "signer-1"
          trust_score := 100
          last_verified_at := 1000
          attested := true } ]
    last_nonces := [("signer-1", 5)]
    skill_pins :=
      [ { skill_id := "skill-safe"
          skill_hash := "hash-safe"
          pinned_at := 500
          revoked := false
          emergency_revoke_effective_at := 0 },
        { skill_id := "skill-revoked"
          skill_hash := "hash-revoked"
          pinned_at := 500
          revoked := true
          emergency_revoke_effective_at := 0 } ] }

private def sampleValidSig : SignatureInput :=
  { scheme_supported := true
    r := 123
    s := 40
    curve_n := 100
    curve_half_n := 50
    crypto_valid := true }

private def sampleReq : PreflightRequest :=
  { proposal_hash := "prop-1"
    model_id := "agievm-v1"
    nonce := 6
    signer_key := "signer-1"
    signature := { sampleValidSig with r := 42 }
    has_dual_factor := true
    dual_factor_zk_valid := true
    dual_factor_tee_present := true
    dual_factor_tee_valid := true
    unknown_capabilities := false
    check_aegis_skill := true
    check_typed_skill_pin := false
    action_type := .CHAT
    dapp_name_empty := false
    skill_id := "skill-safe"
    typed_skill_id := ""
    skill_hash := "hash-safe" }

private def sampleInfer (entry : ModelEntry) (prompt : Prompt) (seed : Seed) : String :=
  entry.model_id ++ ":" ++ prompt ++ ":" ++ toString seed

private def sampleDeriveSeed (_entry : ModelEntry) (_prompt : Prompt) : Seed :=
  42

-- Caminho feliz: aprovação completa das 7 etapas gera 1 chamada a chat() e ecoa `read`
example :
    let (r, _sp') := executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    r.approved = true ∧ r.reason_code = .APPROVED ∧ r.chat_calls = 1 ∧
    r.answer = some { read := "ping", reply := "agievm-v1:ping:42", seed := 42 } := by
  decide

-- M1: SAFETY_VETO permanente vence todas as regras e é irreversível via setProposalVeto(..., false)
example :
    let spVeto := { sampleSafetyPlane with permanent_safety_vetos := ["prop-1"] }
    let spAfterUnveto := spVeto.setProposalVeto "prop-1" false
    let (r, _sp') := executeAction sampleRegistry spAfterUnveto sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    r.reason_code = .SAFETY_VETO ∧ r.chat_calls = 0 ∧ r.answer = none := by
  decide

-- M1: Heartbeat Juno expirado falha fechado com REJECTED_INDETERMINATE e chat_calls = 0
example :
    let (r, _sp') := executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1061 sampleReq "ping"
    r.reason_code = .REJECTED_INDETERMINATE ∧ r.chat_calls = 0 := by
  decide

-- M1: Disjuntor global acionado falha fechado com REJECTED_CIRCUIT_BREAKER e chat_calls = 0
example :
    let spCb := { sampleSafetyPlane with circuit_breaker_tripped := true }
    let (r, _sp') := executeAction sampleRegistry spCb sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    r.reason_code = .REJECTED_CIRCUIT_BREAKER ∧ r.chat_calls = 0 := by
  decide

-- S2: Assinatura high-s (`s > curve_half_n`) é rejeitada com REJECTED_INVALID_SIGNATURE,
-- mantém chat_calls = 0 e consome 1 unidade do orçamento de janela da etapa 1
example :
    let highSReq := { sampleReq with signature := { sampleReq.signature with s := 51 } }
    let (r, sp') := executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 highSReq "ping"
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧ r.chat_calls = 0 ∧
    sp'.window_action_count = sampleSafetyPlane.window_action_count + 1 := by
  decide

-- S2: Assinatura inválida na etapa 2 mantém chat_calls = 0 e consome 1 unidade do orçamento
example :
    let badSigReq := { sampleReq with signature := { sampleReq.signature with crypto_valid := false } }
    let (r, sp') := executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 badSigReq "ping"
    r.reason_code = .REJECTED_INVALID_SIGNATURE ∧ r.chat_calls = 0 ∧
    sp'.window_action_count = sampleSafetyPlane.window_action_count + 1 := by
  decide

-- M1: Rejeição na etapa 1 (veto, disjuntor, heartbeat expirado ou rate limit) não incrementa orçamento
example :
    let spVeto := { sampleSafetyPlane with permanent_safety_vetos := ["prop-1"] }
    let spCb := { sampleSafetyPlane with circuit_breaker_tripped := true }
    let spFull := { sampleSafetyPlane with window_action_count := 10, max_actions_per_window := 10 }
    (executeAction sampleRegistry spVeto sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping").2 = spVeto ∧
    (executeAction sampleRegistry spCb sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping").2 = spCb ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1061 sampleReq "ping").2 = sampleSafetyPlane ∧
    (executeAction sampleRegistry spFull sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping").1.reason_code = .REJECTED_RATE_LIMIT ∧
    (executeAction sampleRegistry spFull sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping").2 = spFull := by
  decide

-- Casos de borda do orçamento de janela (`SafetyPlane.sol:L426-L444`):
-- max_actions_per_window = 0 não incrementa; window_action_count + 1 = max_actions_per_window aprova e a próxima rejeita
example :
    let spUnlimited := { sampleSafetyPlane with window_action_count := 0, max_actions_per_window := 0 }
    let (rUnl, spUnl') := executeAction sampleRegistry spUnlimited sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    let spLast := { sampleSafetyPlane with window_action_count := 9, max_actions_per_window := 10 }
    let (rLast, spAfterLast) := executeAction sampleRegistry spLast sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    let (rOver, spAfterOver) := executeAction sampleRegistry spAfterLast sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    rUnl.reason_code = .APPROVED ∧ spUnl'.window_action_count = 0 ∧
    rLast.reason_code = .APPROVED ∧ spAfterLast.window_action_count = 10 ∧
    rOver.reason_code = .REJECTED_RATE_LIMIT ∧ rOver.chat_calls = 0 ∧ spAfterOver.window_action_count = 10 := by
  decide

-- S2: Confiança decaída abaixo do limiar é rejeitada com REJECTED_LOW_TRUST e chat_calls = 0
example :
    let staleGate := { sampleGate with min_effective_trust := 101 }
    let (r, _sp') := executeAction sampleRegistry sampleSafetyPlane staleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping"
    r.reason_code = .REJECTED_LOW_TRUST ∧ r.chat_calls = 0 := by
  decide

-- S2: Nonce repetido (`nonce ≤ lastNonce`) é rejeitado com REJECTED_REPLAY_NONCE e chat_calls = 0
example :
    let replayReq := { sampleReq with nonce := 5 }
    let (r, _sp') := executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 replayReq "ping"
    r.reason_code = .REJECTED_REPLAY_NONCE ∧ r.chat_calls = 0 := by
  decide

-- S2: Skill não pinado, revogado ou com hash divergente produz chat_calls = 0
example :
    let unpinnedReq := { sampleReq with skill_id := "skill-unknown" }
    let revokedReq := { sampleReq with skill_id := "skill-revoked", skill_hash := "hash-revoked" }
    let mismatchReq := { sampleReq with skill_hash := "hash-wrong" }
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 unpinnedReq "ping").1.reason_code = .REJECTED_UNPINNED_SKILL ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 revokedReq "ping").1.reason_code = .REJECTED_REVOKED_SKILL ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 mismatchReq "ping").1.reason_code = .REJECTED_SKILL_HASH_MISMATCH := by
  decide

-- S2: Modelo desconhecido é rejeitado com REJECTED_UNKNOWN_MODEL e chat_calls = 0
example :
    let spAllowGhost := { sampleSafetyPlane with allowed_models := ["agievm-v1", "agievm-ghost"] }
    let ghostReq := { sampleReq with model_id := "agievm-ghost" }
    let (r, _sp') := executeAction sampleRegistry spAllowGhost sampleGate sampleInfer sampleDeriveSeed 1030 ghostReq "ping"
    r.reason_code = .REJECTED_UNKNOWN_MODEL ∧ r.chat_calls = 0 := by
  decide

-- S2: Esquema depreciado e falhas de duplo fator ZK/TEE produzem chat_calls = 0
example :
    let regDeprecated := sampleRegistry.deprecateProofScheme "PROOF_SCHEME_BN254_GROTH16_TEE_V1"
    let noTeeReq := { sampleReq with dual_factor_tee_present := false }
    let badZkReq := { sampleReq with dual_factor_zk_valid := false }
    let badTeeReq := { sampleReq with dual_factor_tee_valid := false }
    (executeAction regDeprecated sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 sampleReq "ping").1.reason_code = .REJECTED_DEPRECATED_PROOF_SCHEME ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 noTeeReq "ping").1.reason_code = .REJECTED_MISSING_TEE_ATTESTATION ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 badZkReq "ping").1.reason_code = .REJECTED_INVALID_ZK_PROOF ∧
    (executeAction sampleRegistry sampleSafetyPlane sampleGate sampleInfer sampleDeriveSeed 1030 badTeeReq "ping").1.reason_code = .REJECTED_INVALID_TEE_ATTESTATION := by
  decide

-- S3: Registro append-only preserva resolve(old_id) e replay() sobrevive após registerModel e deprecateProofScheme
example :
    let regUpdated := (sampleRegistry.registerModel sampleModelV2).deprecateProofScheme "PROOF_SCHEME_BN254_GROTH16_TEE_V1"
    regUpdated.active_model_id = some "agievm-v2" ∧
    regUpdated.resolve "agievm-v1" = some sampleModelV1 ∧
    replay regUpdated sampleInfer "agievm-v1" "ping" 42 =
      some { read := "ping", reply := "agievm-v1:ping:42", seed := 42 } ∧
    verifyS3Receipt regUpdated sampleInfer "agievm-v1" "ping" 42 "agievm-v1:ping:42" = true := by
  decide

end AgievmSeams
