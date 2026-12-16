/-
  AgievmSeams.lean
  SPDX-License-Identifier: MIT

  Formalização std-only em Lean 4 das invariantes de costura (seams) do runtime AGIEVM:
    - M1: Um veto do plano de segurança bloqueia tanto o gate quanto a execução,
          preservando estritamente a ordem `safety plane -> gate -> execution`.
    - S2: Todo resultado `REJECTED_*` do gate ou do plano de segurança registra
          zero chamadas a `chat()`.
    - S3: Um `ModelRegistry` imutável resolve cada `model_id` deterministicamente,
          garantindo que `replay()` retorne valores `Answer` idênticos para
          entradas e `chat_seed` fixos.

  Compatível com: Lean 4 (v4.32.0) — apenas biblioteca padrão, sem Mathlib,
  zero `sorry`, zero `admit` e zero axiomas customizados.
-/

namespace AgievmSeams

-- ============================================================================
-- 1. TIPOS FUNDAMENTAIS DO RUNTIME AGIEVM
-- ============================================================================

/-- Identificador canônico de modelo no registro imutável. -/
abbrev ModelId := String

/-- Entrada textual enviada ao pipeline AGIEVM. -/
abbrev Prompt := String

/-- Semente determinística (`chat_seed`) usada na geração de respostas. -/
abbrev Seed := Nat

/-- Resposta produzida por uma invocação determinística de `chat()`. -/
structure Answer where
  content : String
  model_id : ModelId
  chat_seed : Seed
  deriving Repr, DecidableEq, BEq

/-- Veredito emitido pelo plano de segurança antes do gate e da execução. -/
inductive SafetyVerdict where
  | allowed
  | vetoed (reason : String)
  deriving Repr, DecidableEq, BEq

/-- Retorna `true` se e somente se o plano de segurança vetou a requisição. -/
def SafetyVerdict.isVetoed : SafetyVerdict → Bool
  | .allowed => false
  | .vetoed _ => true

/-- Estado final do gate, incluindo todas as variantes de rejeição `REJECTED_*`. -/
inductive GateStatus where
  | ACCEPTED
  | REJECTED_SAFETY
  | REJECTED_POLICY
  | REJECTED_QUOTA
  | REJECTED_INVALID_INPUT
  | REJECTED_UNREGISTERED_MODEL
  deriving Repr, DecidableEq, BEq

/-- Indica se o `GateStatus` pertence à família `REJECTED_*`. -/
def GateStatus.isRejected : GateStatus → Bool
  | .ACCEPTED => false
  | .REJECTED_SAFETY => true
  | .REJECTED_POLICY => true
  | .REJECTED_QUOTA => true
  | .REJECTED_INVALID_INPUT => true
  | .REJECTED_UNREGISTERED_MODEL => true

/-- Recibo de auditoria de uma execução do pipeline `safety plane -> gate -> execution`. -/
structure Receipt where
  safety_verdict : SafetyVerdict
  gate_evaluated : Bool
  gate_status : GateStatus
  executed : Bool
  chat_calls : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

-- ============================================================================
-- 2. REGISTRO IMUTÁVEL DE MODELOS (`ModelRegistry`)
-- ============================================================================

/-- Entrada imutável que associa um `model_id` ao digest de seus pesos. -/
structure ModelEntry where
  model_id : ModelId
  weights_digest : String
  deriving Repr, DecidableEq, BEq

/-- Registro imutável de modelos. Por ser um valor puramente funcional em Lean 4,
    seu conteúdo não sofre mutação entre resoluções ou replays. -/
structure ModelRegistry where
  entries : List ModelEntry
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

/-- Resolve um `model_id` no `ModelRegistry` imutável. -/
def ModelRegistry.resolve (registry : ModelRegistry) (model_id : ModelId) : Option ModelEntry :=
  lookupEntries registry.entries model_id

-- ============================================================================
-- 3. PIPELINE DETERMINÍSTICO (`safety plane -> gate -> execution`) E `replay()`
-- ============================================================================

/-- Função pura de invocação do modelo (`chat()`) parametrizada por um núcleo
    determinístico `infer` e pela semente `chat_seed`. -/
def chat
    (infer : ModelEntry → Prompt → Seed → String)
    (entry : ModelEntry)
    (prompt : Prompt)
    (chat_seed : Seed) : Answer :=
  { content := infer entry prompt chat_seed
    model_id := entry.model_id
    chat_seed := chat_seed }

/-- Executa o pipeline na ordem estrita `safety plane -> gate -> execution`:
    1. Avalia `safety_plane prompt`; em caso de veto, bloqueia imediatamente o
       gate e a execução com `REJECTED_SAFETY` e zero chamadas a `chat()`.
    2. Somente quando permitido pelo plano de segurança, avalia `gate prompt`;
       qualquer variante `REJECTED_*` encerra com zero chamadas a `chat()`.
    3. Somente com `ACCEPTED`, resolve `model_id` no `ModelRegistry` imutável;
       se ausente, rejeita com `REJECTED_UNREGISTERED_MODEL` e zero chamadas;
       se presente, executa `chat()` exatamente uma vez. -/
def runPipeline
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed) : Receipt :=
  match safety_plane prompt with
  | .vetoed reason =>
    { safety_verdict := .vetoed reason
      gate_evaluated := false
      gate_status := .REJECTED_SAFETY
      executed := false
      chat_calls := 0
      answer := none }
  | .allowed =>
    let status := gate prompt
    match status with
    | .ACCEPTED =>
      match registry.resolve model_id with
      | none =>
        { safety_verdict := .allowed
          gate_evaluated := true
          gate_status := .REJECTED_UNREGISTERED_MODEL
          executed := false
          chat_calls := 0
          answer := none }
      | some entry =>
        let ans := chat infer entry prompt chat_seed
        { safety_verdict := .allowed
          gate_evaluated := true
          gate_status := .ACCEPTED
          executed := true
          chat_calls := 1
          answer := some ans }
    | .REJECTED_SAFETY =>
      { safety_verdict := .allowed
        gate_evaluated := true
        gate_status := .REJECTED_SAFETY
        executed := false
        chat_calls := 0
        answer := none }
    | .REJECTED_POLICY =>
      { safety_verdict := .allowed
        gate_evaluated := true
        gate_status := .REJECTED_POLICY
        executed := false
        chat_calls := 0
        answer := none }
    | .REJECTED_QUOTA =>
      { safety_verdict := .allowed
        gate_evaluated := true
        gate_status := .REJECTED_QUOTA
        executed := false
        chat_calls := 0
        answer := none }
    | .REJECTED_INVALID_INPUT =>
      { safety_verdict := .allowed
        gate_evaluated := true
        gate_status := .REJECTED_INVALID_INPUT
        executed := false
        chat_calls := 0
        answer := none }
    | .REJECTED_UNREGISTERED_MODEL =>
      { safety_verdict := .allowed
        gate_evaluated := true
        gate_status := .REJECTED_UNREGISTERED_MODEL
        executed := false
        chat_calls := 0
        answer := none }

/-- Reexecução determinística (`replay()`) do pipeline para entradas e `chat_seed` fixos. -/
def replay
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed) : Option Answer :=
  (runPipeline registry safety_plane gate infer model_id prompt chat_seed).answer

-- ============================================================================
-- 4. TEOREMA M1: VETO DO PLANO DE SEGURANÇA BLOQUEIA GATE E EXECUÇÃO
-- ============================================================================

/-- M1: Um veto do plano de segurança bloqueia tanto a avaliação do gate quanto
    a execução, produzindo `REJECTED_SAFETY`, zero chamadas a `chat()` e
    nenhuma resposta (`none`), na ordem `safety plane -> gate -> execution`. -/
theorem m1_safety_veto_blocks_gate_and_execution
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (reason : String)
    (h_veto : safety_plane prompt = .vetoed reason) :
    let r := runPipeline registry safety_plane gate infer model_id prompt chat_seed
    r.gate_evaluated = false ∧
    r.executed = false ∧
    r.gate_status = .REJECTED_SAFETY ∧
    r.chat_calls = 0 ∧
    r.answer = none := by
  simp [runPipeline, h_veto]

/-- Corolário M1 (precedência estrita `safety plane -> gate -> execution`):
    sob veto do plano de segurança, o recibo resultante é completamente
    independente da função `gate`, comprovando que o gate não influencia nem
    é alcançado antes do veto. -/
theorem m1_safety_precedes_gate
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate₁ gate₂ : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (reason : String)
    (h_veto : safety_plane prompt = .vetoed reason) :
    runPipeline registry safety_plane gate₁ infer model_id prompt chat_seed =
    runPipeline registry safety_plane gate₂ infer model_id prompt chat_seed := by
  simp [runPipeline, h_veto]

-- ============================================================================
-- 5. TEOREMA S2: TODO RESULTADO `REJECTED_*` REGISTRA ZERO CHAMADAS A `chat()`
-- ============================================================================

/-- S2: Sempre que o recibo termina em qualquer variante `REJECTED_*`
    (`gate_status.isRejected = true`), o número de chamadas a `chat()` é 0,
    a execução não ocorre (`executed = false`) e nenhuma `Answer` é emitida. -/
theorem s2_rejected_implies_zero_chat_calls
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_rej : (runPipeline registry safety_plane gate infer model_id prompt chat_seed).gate_status.isRejected = true) :
    let r := runPipeline registry safety_plane gate infer model_id prompt chat_seed
    r.chat_calls = 0 ∧ r.executed = false ∧ r.answer = none := by
  unfold runPipeline at h_rej ⊢
  cases h_s : safety_plane prompt with
  | vetoed reason =>
    simp
  | allowed =>
    simp [h_s] at h_rej ⊢
    cases h_g : gate prompt with
    | ACCEPTED =>
      simp [h_g] at h_rej ⊢
      cases h_r : registry.resolve model_id with
      | none =>
        simp
      | some entry =>
        simp [h_r, GateStatus.isRejected] at h_rej
    | REJECTED_SAFETY =>
      simp
    | REJECTED_POLICY =>
      simp
    | REJECTED_QUOTA =>
      simp
    | REJECTED_INVALID_INPUT =>
      simp
    | REJECTED_UNREGISTERED_MODEL =>
      simp

/-- S2 (forma orientada às entradas): se o plano de segurança vetar a entrada
    ou o gate devolver qualquer variante `REJECTED_*`, então o pipeline registra
    exatamente zero chamadas a `chat()`. -/
theorem s2_rejected_gate_or_safety_zero_chat_calls
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_block : (safety_plane prompt).isVetoed = true ∨ (gate prompt).isRejected = true) :
    (runPipeline registry safety_plane gate infer model_id prompt chat_seed).chat_calls = 0 := by
  unfold runPipeline
  cases h_s : safety_plane prompt with
  | vetoed reason =>
    simp
  | allowed =>
    have h_gate_rej : (gate prompt).isRejected = true := by
      cases h_block with
      | inl h_veto =>
        simp [h_s, SafetyVerdict.isVetoed] at h_veto
      | inr h_g =>
        exact h_g
    cases h_g : gate prompt with
    | ACCEPTED =>
      simp [h_g, GateStatus.isRejected] at h_gate_rej
    | REJECTED_SAFETY => simp
    | REJECTED_POLICY => simp
    | REJECTED_QUOTA => simp
    | REJECTED_INVALID_INPUT => simp
    | REJECTED_UNREGISTERED_MODEL => simp

-- ============================================================================
-- 6. TEOREMA S3: RESOLUÇÃO DETERMINÍSTICA NO `ModelRegistry` E `replay()`
-- ============================================================================

/-- Lema auxiliar: qualquer entrada devolvida por `lookupEntries` possui o
    exato `model_id` solicitado. -/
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

/-- S3 (integridade da resolução): se `registry.resolve model_id = some entry`,
    então `entry.model_id = model_id`. -/
theorem s3_resolved_entry_has_matching_id
    (registry : ModelRegistry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_found : registry.resolve model_id = some entry) :
    entry.model_id = model_id :=
  lookupEntries_preserves_id registry.entries model_id entry h_found

/-- S3 (resolução determinística no `ModelRegistry` imutável): para qualquer
    registro imutável, resolver o mesmo `model_id` devolve sempre a mesma
    `ModelEntry`. -/
theorem s3_immutable_registry_deterministic_resolution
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

/-- S3 (determinismo de `replay()`): para um `ModelRegistry` imutável, entradas
    fixas e `chat_seed` fixo, `replay()` retorna valores `Answer` idênticos. -/
theorem s3_replay_deterministic_answer
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id₁ model_id₂ : ModelId)
    (prompt₁ prompt₂ : Prompt)
    (seed₁ seed₂ : Seed)
    (ans₁ ans₂ : Answer)
    (h_id : model_id₁ = model_id₂)
    (h_prompt : prompt₁ = prompt₂)
    (h_seed : seed₁ = seed₂)
    (h₁ : replay registry safety_plane gate infer model_id₁ prompt₁ seed₁ = some ans₁)
    (h₂ : replay registry safety_plane gate infer model_id₂ prompt₂ seed₂ = some ans₂) :
    ans₁ = ans₂ := by
  subst h_id
  subst h_prompt
  subst h_seed
  rw [h₁] at h₂
  injection h₂

/-- S3 (preservação de metadados no `replay()`): toda `Answer` retornada por
    `replay()` carrega exatamente o `model_id` resolvido no `ModelRegistry`
    imutável e o `chat_seed` fornecido. -/
theorem s3_replay_preserves_model_id_and_seed
    (registry : ModelRegistry)
    (safety_plane : Prompt → SafetyVerdict)
    (gate : Prompt → GateStatus)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (ans : Answer)
    (h_replay : replay registry safety_plane gate infer model_id prompt chat_seed = some ans) :
    ans.model_id = model_id ∧ ans.chat_seed = chat_seed := by
  unfold replay runPipeline at h_replay
  cases h_s : safety_plane prompt with
  | vetoed reason =>
    simp [h_s] at h_replay
  | allowed =>
    simp [h_s] at h_replay
    cases h_g : gate prompt with
    | ACCEPTED =>
      simp [h_g] at h_replay
      cases h_r : registry.resolve model_id with
      | none =>
        simp [h_r] at h_replay
      | some entry =>
        simp [h_r] at h_replay
        subst h_replay
        exact ⟨s3_resolved_entry_has_matching_id registry model_id entry h_r, rfl⟩
    | REJECTED_SAFETY => simp [h_g] at h_replay
    | REJECTED_POLICY => simp [h_g] at h_replay
    | REJECTED_QUOTA => simp [h_g] at h_replay
    | REJECTED_INVALID_INPUT => simp [h_g] at h_replay
    | REJECTED_UNREGISTERED_MODEL => simp [h_g] at h_replay

-- ============================================================================
-- 7. EXEMPLOS E VERIFICAÇÕES DE SANIDADE EM TEMPO DE COMPILAÇÃO
-- ============================================================================

private def sampleRegistry : ModelRegistry :=
  { entries :=
      [ { model_id := "agievm-v1", weights_digest := "sha256:1111" },
        { model_id := "agievm-v2", weights_digest := "sha256:2222" } ] }

private def sampleInfer (entry : ModelEntry) (prompt : Prompt) (seed : Seed) : String :=
  entry.model_id ++ ":" ++ prompt ++ ":" ++ toString seed

example :
    (runPipeline sampleRegistry
      (fun _ => .vetoed "policy_violation")
      (fun _ => .ACCEPTED)
      sampleInfer "agievm-v1" "ping" 42).chat_calls = 0 := by
  decide

example :
    (runPipeline sampleRegistry
      (fun _ => .allowed)
      (fun _ => .REJECTED_QUOTA)
      sampleInfer "agievm-v1" "ping" 42).chat_calls = 0 := by
  decide

example :
    replay sampleRegistry
      (fun _ => .allowed)
      (fun _ => .ACCEPTED)
      sampleInfer "agievm-v1" "ping" 42 =
    some { content := "agievm-v1:ping:42", model_id := "agievm-v1", chat_seed := 42 } := by
  decide

-- ============================================================================
-- 8. DEFINIÇÕES CANÔNICAS AGIEVM (STAGES 0 A 3) — PREPARAÇÃO PARA MIGRAÇÃO
-- ============================================================================

/-- Hash canônico de proposta (`bytes32` em Solidity). -/
abbrev ProposalHash := String

/-- Identificador canônico de esquema de prova (`bytes32` em Solidity). -/
abbrev ProofSchemeId := String

/-- Identificador canônico de signatário (`signerKey` em `ActionGate.sol`). -/
abbrev SignerKey := String

/-- Identificador canônico de skill (`bytes32` em `AegisPolicyRegistry.sol`). -/
abbrev SkillId := String

/-- Digest criptográfico de skill (`bytes32` em `AegisPolicyRegistry.sol`). -/
abbrev SkillHash := String

/-- Todos os 46 códigos canônicos de decisão definidos em
    `contracts/agievm/src/ReasonCodes.sol` (Stages 0 a 3, MetacognitiveGate,
    fachada AGI-N1, integração Arkhe-Juno, Trust Decay e verificação ZK/PQ + TEE). -/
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

/-- Retorna `true` se e somente se o código representa uma rejeição ou veto fail-closed. -/
def ReasonCode.isRejected : ReasonCode → Bool
  | .APPROVED => false
  | .AUTHORIZED_FOR_INTEGRATION => false
  | _ => true

/-- Ciclo de vida de um esquema de prova em `ModelRegistry.sol`. -/
inductive ProofSchemeStatus where
  | UNREGISTERED
  | ACTIVE
  | DEPRECATED
  | REVOKED
  deriving Repr, DecidableEq, BEq

/-- Política de um esquema de prova em `ModelRegistry.sol`. -/
structure ProofSchemePolicy where
  scheme_id : ProofSchemeId
  status : ProofSchemeStatus
  sunset_timestamp : Nat
  requires_tee_co_attestation : Bool
  deriving Repr, DecidableEq, BEq

/-- Tipo de ação tipada em `ActionGate.sol`. -/
inductive ActionType where
  | CHAT
  | TOOL_CALL
  deriving Repr, DecidableEq, BEq

/-- Registro de pin de skill em `AegisPolicyRegistry.sol`. -/
structure SkillPinRecord where
  skill_id : SkillId
  skill_hash : SkillHash
  pinned_at : Nat
  revoked : Bool
  emergency_revoke_effective_at : Nat
  deriving Repr, DecidableEq, BEq

/-- Atestação de confiança de agente para decaimento monotônico (`ActionGate.sol`). -/
structure TrustAttestation where
  signer_key : SignerKey
  trust_score : Nat
  last_verified_at : Nat
  attested : Bool
  deriving Repr, DecidableEq, BEq

/-- Parâmetros de assinatura submetidos ao passo 2 de `ActionGate._preflightAndResolve`. -/
structure SignatureInput where
  scheme_supported : Bool
  r : Nat
  s : Nat
  curve_n : Nat
  curve_half_n : Nat
  crypto_valid : Bool
  deriving Repr, DecidableEq, BEq

/-- Requisição canônica de preflight (`ActionGate.PreflightRequest`). -/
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

/-- Estado canônico do `SafetyPlane` on-chain (`contracts/agievm/src/SafetyPlane.sol`). -/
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
  deriving Repr, DecidableEq, BEq

/-- Avalia se o heartbeat Juno `x/clock` v2 está vigente (`SafetyPlane.isHeartbeatFresh`). -/
def SafetyPlane.isHeartbeatFresh (sp : SafetyPlane) (now_ts : Nat) : Bool :=
  if !sp.heartbeat_enforced then
    true
  else if sp.heartbeat_ttl_seconds == 0 || sp.last_heartbeat_timestamp == 0 || sp.last_heartbeat_block_height == 0 then
    false
  else if now_ts < sp.last_heartbeat_timestamp then
    false
  else
    now_ts - sp.last_heartbeat_timestamp ≤ sp.heartbeat_ttl_seconds

/-- Avalia `SafetyPlane.isActionAllowed` na ordem estrita de `SafetyPlane.sol:L355-L403`. -/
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
      else if sp.rate_limited_models.contains model_id then
        (false, .REJECTED_RATE_LIMIT)
      else
        (true, .APPROVED)
    | none =>
      if !sp.allowed_models.contains model_id then
        (false, .REJECTED_MODEL_NOT_ALLOWED)
      else if sp.rate_limited_models.contains model_id then
        (false, .REJECTED_RATE_LIMIT)
      else
        (true, .APPROVED)

/-- Modela `SafetyPlane.setProposalVeto`: jamais remove um `SAFETY_VETO` permanente. -/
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

namespace Canonical

/-- Resposta canônica do whitepaper ChatEVM (`IChatModel.Answer`), sem `model_id`. -/
structure Answer where
  read : Prompt
  reply : String
  seed : Seed
  deriving Repr, DecidableEq, BEq

/-- Entrada imutável de modelo no `ModelRegistry` append-only. -/
structure ModelEntry where
  model_id : ModelId
  model_address : String
  model_card : String
  proof_scheme_id : Option ProofSchemeId
  deriving Repr, DecidableEq, BEq

/-- Registro append-only de modelos e ciclo de vida de esquemas de prova (`ModelRegistry.sol`). -/
structure ModelRegistry where
  active_model_id : Option ModelId
  entries : List ModelEntry
  proof_schemes : List ProofSchemePolicy
  deriving Repr, DecidableEq, BEq

/-- Busca estrutural determinística da entrada correspondente a `model_id`. -/
def lookupModelEntries (entries : List ModelEntry) (model_id : ModelId) : Option ModelEntry :=
  match entries with
  | [] => none
  | entry :: rest =>
    if entry.model_id = model_id then
      some entry
    else
      lookupModelEntries rest model_id

/-- Resolve `model_id` no `ModelRegistry` append-only (`ModelRegistry.resolve`). -/
def ModelRegistry.resolve (registry : ModelRegistry) (model_id : ModelId) : Option ModelEntry :=
  lookupModelEntries registry.entries model_id

/-- Registra um novo modelo de forma estritamente append-only (`ModelRegistry._registerAppendOnly`). -/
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

/-- Deprecia um esquema de prova sem alterar os mapeamentos históricos `resolve(model_id)`. -/
def ModelRegistry.deprecateProofScheme
    (registry : ModelRegistry)
    (scheme_id : ProofSchemeId) : ModelRegistry :=
  { registry with
    proof_schemes := registry.proof_schemes.map (fun p =>
      if p.scheme_id == scheme_id && p.status == .ACTIVE then
        { p with status := .DEPRECATED }
      else
        p) }

/-- Invocação canônica `IChatModel.chat(prompt)` (Stage 0). -/
def chat
    (infer : ModelEntry → Prompt → Seed → String)
    (derive_seed : ModelEntry → Prompt → Seed)
    (entry : ModelEntry)
    (prompt : Prompt) : Answer :=
  let s := derive_seed entry prompt
  { read := prompt
    reply := infer entry prompt s
    seed := s }

/-- Invocação canônica `IChatModel.replay(prompt, seed)` (Stage 0 / S3). -/
def modelReplay
    (infer : ModelEntry → Prompt → Seed → String)
    (entry : ModelEntry)
    (prompt : Prompt)
    (seed : Seed) : Answer :=
  { read := prompt
    reply := infer entry prompt seed
    seed := seed }

/-- Metadados `IChatModel.card()` (Stage 0). -/
def card (entry : ModelEntry) : String :=
  entry.model_card

/-- Verificação S3 desacoplada (`agievm_verifier/client.py:L155-L184`): chama
    `ModelRegistry.resolve` e `IChatModel.replay` diretamente, sem `SafetyPlane` ou `ActionGate`. -/
def replay
    (registry : ModelRegistry)
    (infer : ModelEntry → Prompt → Seed → String)
    (model_id : ModelId)
    (prompt : Prompt)
    (seed : Seed) : Option Answer :=
  match registry.resolve model_id with
  | none => none
  | some entry => some (modelReplay infer entry prompt seed)

end Canonical

end AgievmSeams
