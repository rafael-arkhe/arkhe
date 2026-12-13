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

end AgievmSeams
