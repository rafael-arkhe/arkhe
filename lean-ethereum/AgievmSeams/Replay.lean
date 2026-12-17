/-
  AgievmSeams/Replay.lean
  SPDX-License-Identifier: MIT

  Modelo formal de `replay()` S3 desacoplado de `SafetyPlane` e `ActionGate`,
  alinhado ao verificador externo em
  `rafael-arkhe/quadratic-agi:tools/agievm_verifier/src/agievm_verifier/client.py:L155-L184`.
-/

import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry

namespace AgievmSeams

/-- Reexecução determinística S3 direta sobre `ModelRegistry.resolve` e `IChatModel.replay`.
    Não consulta `SafetyPlane` nem `ActionGate`, garantindo auditoria independente após
    rotações de `activeModelId`, vetos de segurança ou depreciação de esquemas de prova. -/
def replay
    (registry : ModelRegistry)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed) : Option Answer :=
  match registry.resolve model_id with
  | none => none
  | some entry => some (entry.model.replay prompt chat_seed)

/-- S3 (determinismo): para um `ModelRegistry`, `model_id`, `prompt` e `chat_seed` fixos,
    `replay()` retorna resultados `Answer` idênticos. -/
theorem replay_deterministic
    (registry : ModelRegistry)
    (model_id₁ model_id₂ : ModelId)
    (prompt₁ prompt₂ : Prompt)
    (seed₁ seed₂ : Seed)
    (ans₁ ans₂ : Answer)
    (h_id : model_id₁ = model_id₂)
    (h_prompt : prompt₁ = prompt₂)
    (h_seed : seed₁ = seed₂)
    (h₁ : replay registry model_id₁ prompt₁ seed₁ = some ans₁)
    (h₂ : replay registry model_id₂ prompt₂ seed₂ = some ans₂) :
    ans₁ = ans₂ := by
  subst h_id
  subst h_prompt
  subst h_seed
  rw [h₁] at h₂
  injection h₂

/-- S3 (eco canônico): toda `Answer` retornada por `replay()` satisfaz
    `ans.read = prompt` e `ans.seed = chat_seed` (paridade com `client.py:L169-L184`). -/
theorem replay_echoes_prompt_and_seed
    (registry : ModelRegistry)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed)
    (ans : Answer)
    (h_rep : replay registry model_id prompt chat_seed = some ans) :
    ans.read = prompt ∧ ans.seed = chat_seed := by
  unfold replay at h_rep
  cases h_res : registry.resolve model_id with
  | none =>
    simp [h_res] at h_rep
  | some entry =>
    simp [h_res] at h_rep
    subst h_rep
    exact ⟨rfl, rfl⟩

/-- S3 (fidelidade ao `chat()`): se `registry.resolve model_id = some entry`, então
    `replay` com a `seed` gerada por `entry.model.chat prompt` reproduz exatamente a mesma `Answer`. -/
theorem replay_matches_chat_answer
    (registry : ModelRegistry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (prompt : Prompt)
    (h_res : registry.resolve model_id = some entry) :
    replay registry model_id prompt (entry.model.chat prompt).seed = some (entry.model.chat prompt) := by
  unfold replay
  simp [h_res, ChatModel.replay_after_chat_eq_chat]

/-- S3 (invariância sob rotação de `activeModelId`): registrar um novo modelo em `ModelRegistry`
    não altera o resultado de `replay()` para nenhum `model_id` histórico já registrado. -/
theorem replay_invariant_under_registerModel
    (registry : ModelRegistry)
    (newEntry : ModelEntry)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_old : registry.resolve old_id = some oldEntry) :
    replay (registry.registerModel newEntry) old_id prompt chat_seed =
    replay registry old_id prompt chat_seed := by
  unfold replay
  have h_pres := registerModel_preserves_historical_resolve registry newEntry old_id oldEntry h_old
  simp [h_old, h_pres]

/-- S3 (invariância sob registro com esquema): `registerModelWithScheme` preserva `replay()` histórico. -/
theorem replay_invariant_under_registerModelWithScheme
    (registry : ModelRegistry)
    (newEntry : ModelEntry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_old : registry.resolve old_id = some oldEntry) :
    replay (registry.registerModelWithScheme newEntry schemeId) old_id prompt chat_seed =
    replay registry old_id prompt chat_seed := by
  unfold replay
  have h_pres :=
    registerModelWithScheme_preserves_historical_resolve registry newEntry schemeId old_id oldEntry h_old
  simp [h_old, h_pres]

/-- S3 (invariância sob depreciação de esquema de prova): `deprecateProofScheme` preserva `replay()`. -/
theorem replay_invariant_under_deprecateProofScheme
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_old : registry.resolve old_id = some oldEntry) :
    replay (registry.deprecateProofScheme schemeId) old_id prompt chat_seed =
    replay registry old_id prompt chat_seed := by
  unfold replay
  have h_pres := deprecateProofScheme_preserves_historical_resolve registry schemeId old_id oldEntry h_old
  simp [h_old, h_pres]

/-- S3 (invariância sob revogação de esquema de prova): `revokeProofScheme` preserva `replay()`. -/
theorem replay_invariant_under_revokeProofScheme
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (prompt : Prompt)
    (chat_seed : Seed)
    (h_old : registry.resolve old_id = some oldEntry) :
    replay (registry.revokeProofScheme schemeId) old_id prompt chat_seed =
    replay registry old_id prompt chat_seed := by
  unfold replay
  have h_pres := revokeProofScheme_preserves_historical_resolve registry schemeId old_id oldEntry h_old
  simp [h_old, h_pres]

private def replaySampleModelV1 : ChatModel :=
  { modelCard := "s3-model-v1"
    seedFor := fun p => p.length + 42
    infer := fun p s => "s3-v1:" ++ p ++ ":" ++ toString s }

private def replaySampleModelV2 : ChatModel :=
  { modelCard := "s3-model-v2"
    seedFor := fun p => p.length + 99
    infer := fun p s => "s3-v2:" ++ p ++ ":" ++ toString s }

private def replaySampleRegistryV1 : ModelRegistry :=
  let base : ModelRegistry :=
    { activeModelId := none
      entries := []
      proofSchemes :=
        [ ("PROOF_SCHEME_BN254_GROTH16_TEE_V1",
            { status := .ACTIVE, sunsetTimestamp := 0, requiresTeeCoAttestation := true }) ] }
  base.registerModelWithScheme
    { model_id := "agievm-v1", weights_digest := "sha256:1111", model := replaySampleModelV1 }
    "PROOF_SCHEME_BN254_GROTH16_TEE_V1"

private def replaySampleRegistryRotatedAndDeprecated : ModelRegistry :=
  (replaySampleRegistryV1.registerModel
    { model_id := "agievm-v2", weights_digest := "sha256:2222", model := replaySampleModelV2 }).deprecateProofScheme
    "PROOF_SCHEME_BN254_GROTH16_TEE_V1"

-- Replay histórico sobrevive à rotação de activeModelId e à depreciação do esquema de prova
example :
    replay replaySampleRegistryRotatedAndDeprecated "agievm-v1" "ping" 46 =
    some { read := "ping", reply := "s3-v1:ping:46", seed := 46 } := by
  decide

example :
    replay replaySampleRegistryRotatedAndDeprecated "agievm-v1" "ping" 46 =
    replay replaySampleRegistryV1 "agievm-v1" "ping" 46 := by
  decide

end AgievmSeams
