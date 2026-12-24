/-
  AgievmSeams/ModelRegistry.lean
  SPDX-License-Identifier: MIT

  Modelo formal append-only do `ModelRegistry` canônico
  (`rafael-arkhe/arkhe-chain:contracts/agievm/src/ModelRegistry.sol`),
  incluindo `activeModelId`, `registerModel`, `registerModelWithScheme`
  e ciclo de vida de esquemas de prova (depreciação e revogação).
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel

namespace AgievmSeams

/-- Identificador de esquema de prova vinculado a um modelo (`bytes32`). -/
abbrev ProofSchemeId := String

/-- Estado do ciclo de vida de um esquema de prova em `ModelRegistry.sol`. -/
inductive ProofSchemeStatus where
  | UNREGISTERED
  | ACTIVE
  | DEPRECATED
  | REVOKED
  deriving Repr, DecidableEq, BEq

/-- Política de ciclo de vida e co-atestação TEE de um esquema de prova. -/
structure ProofSchemePolicy where
  status : ProofSchemeStatus
  sunsetTimestamp : Nat
  requiresTeeCoAttestation : Bool
  deriving Repr, DecidableEq, BEq

/-- Classe de expressividade teórica alinhada a ARCH-G1/ARCH-G2 em `ModelRegistry.sol`. -/
inductive ExpressivityClass where
  | UNSPECIFIED
  | TC0
  | TC0_SSM_LINEAR
  | NC1
  | HYBRID_EXPLICIT_STATE
  | OUT_OF_CLASS
  deriving Repr, DecidableEq, BEq

/-- Predicado indicando se a classe de expressividade reivindica pertencimento a `NC1`. -/
def ExpressivityClass.claimsNc1 (cls : ExpressivityClass) : Bool :=
  cls == .NC1

/-- Entrada imutável registrada em `ModelRegistry`. -/
structure ModelEntry where
  model_id : ModelId
  weights_digest : String
  model : ChatModel
  proof_scheme_id : Option ProofSchemeId := none
  refuted : Bool := false
  expressivityClass : ExpressivityClass := .TC0
  archExpressivityDigest : String := "sha256:arch-expressivity-default"

/-- Registro append-only de modelos e políticas de esquema de prova. -/
structure ModelRegistry where
  activeModelId : Option ModelId
  entries : List ModelEntry
  proofSchemes : List (ProofSchemeId × ProofSchemePolicy) := []

/-- Busca determinística da entrada correspondente a `model_id`. -/
def lookupEntries (entries : List ModelEntry) (model_id : ModelId) : Option ModelEntry :=
  match entries with
  | [] => none
  | entry :: rest =>
    if entry.model_id = model_id then
      some entry
    else
      lookupEntries rest model_id

/-- Busca determinística da política de esquema de prova para `schemeId`. -/
def lookupProofScheme
    (schemes : List (ProofSchemeId × ProofSchemePolicy))
    (schemeId : ProofSchemeId) : ProofSchemePolicy :=
  match schemes with
  | [] => { status := .UNREGISTERED, sunsetTimestamp := 0, requiresTeeCoAttestation := true }
  | (sid, policy) :: rest =>
    if sid = schemeId then
      policy
    else
      lookupProofScheme rest schemeId

/-- Atualiza ou insere a política de um esquema de prova na lista de políticas. -/
def upsertProofScheme
    (schemes : List (ProofSchemeId × ProofSchemePolicy))
    (schemeId : ProofSchemeId)
    (policy : ProofSchemePolicy) : List (ProofSchemeId × ProofSchemePolicy) :=
  (schemeId, policy) :: schemes

/-- Resolve o `ModelEntry` imutável associado a `model_id` (inclusive modelos históricos). -/
def ModelRegistry.resolve (registry : ModelRegistry) (model_id : ModelId) : Option ModelEntry :=
  lookupEntries registry.entries model_id

/-- Resolve o `ModelEntry` correspondente ao `activeModelId` atual, se houver. -/
def ModelRegistry.resolveActive (registry : ModelRegistry) : Option ModelEntry :=
  match registry.activeModelId with
  | none => none
  | some mid => registry.resolve mid

/-- Verifica se `model_id` está marcado como refutado no `ModelRegistry`
    (`ModelRegistry.isModelRefuted`, `ModelRegistry.sol:L357-L359`). -/
def ModelRegistry.isModelRefuted (registry : ModelRegistry) (model_id : ModelId) : Bool :=
  match registry.resolve model_id with
  | none => false
  | some entry => entry.refuted

/-- Retorna o digest imutável de expressividade arquitetural (`archExpressivityDigest`)
    vinculado a `model_id` (`ModelRegistry.modelArchExpressivityDigest`). -/
def ModelRegistry.modelArchExpressivityDigest
    (registry : ModelRegistry)
    (model_id : ModelId) : String :=
  match registry.resolve model_id with
  | none => ""
  | some entry => entry.archExpressivityDigest

/-- Verifica em modo fail-closed se `model_id` possui `archExpressivityDigest` não-vazio. -/
def ModelRegistry.hasArchExpressivityDigest
    (registry : ModelRegistry)
    (model_id : ModelId) : Bool :=
  !(registry.modelArchExpressivityDigest model_id == "")

/-- Marca um modelo já registrado como refutado (`refuted := true`) preservando
    o histórico de `entries` para auditoria determinística `replay()` S3. -/
def ModelRegistry.refuteModel (registry : ModelRegistry) (model_id : ModelId) : ModelRegistry :=
  { registry with
    entries := registry.entries.map fun entry =>
      if entry.model_id = model_id then { entry with refuted := true } else entry }

/-- Registra um novo modelo em modo append-only (`_registerAppendOnly`).
    Rejeita fail-closed entradas com `expressivityClass = .UNSPECIFIED` ou
    `archExpressivityDigest = ""` (ARCH-G1) e preserva o registro inalterado se
    `model_id` já estiver registrado (equivalente a revert). -/
def ModelRegistry.registerModel
    (registry : ModelRegistry)
    (entry : ModelEntry) : ModelRegistry :=
  if entry.expressivityClass = .UNSPECIFIED ∨ entry.archExpressivityDigest = "" then
    registry
  else
    match registry.resolve entry.model_id with
    | some _ => registry
    | none =>
      { registry with
        activeModelId := some entry.model_id
        entries := entry :: registry.entries }

/-- Registra um novo modelo vinculando explicitamente um `proofSchemeId` em modo append-only. -/
def ModelRegistry.registerModelWithScheme
    (registry : ModelRegistry)
    (entry : ModelEntry)
    (schemeId : ProofSchemeId) : ModelRegistry :=
  registry.registerModel { entry with proof_scheme_id := some schemeId }

/-- Avalia fail-closed o esquema de prova (`ModelRegistry.evaluateProofScheme`).
    Retorna `(active, reasonCode, requiresTee)`. -/
def ModelRegistry.evaluateProofScheme
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (nowTs : Nat) : Bool × ReasonCode × Bool :=
  let policy := lookupProofScheme registry.proofSchemes schemeId
  match policy.status with
  | .UNREGISTERED =>
    (false, .REJECTED_UNSUPPORTED_PROOF_SCHEME, true)
  | .DEPRECATED =>
    (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation)
  | .REVOKED =>
    (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation)
  | .ACTIVE =>
    if policy.sunsetTimestamp != 0 && nowTs >= policy.sunsetTimestamp then
      (false, .REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation)
    else
      (true, .APPROVED, policy.requiresTeeCoAttestation)

/-- Deprecia um esquema de prova sem modificar o histórico de `entries` (`resolve`). -/
def ModelRegistry.deprecateProofScheme
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId) : ModelRegistry :=
  let policy := lookupProofScheme registry.proofSchemes schemeId
  match policy.status with
  | .ACTIVE =>
    { registry with
      proofSchemes := upsertProofScheme registry.proofSchemes schemeId
        { policy with status := .DEPRECATED } }
  | _ => registry

/-- Revoga definitivamente um esquema de prova sem modificar o histórico de `entries` (`resolve`). -/
def ModelRegistry.revokeProofScheme
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId) : ModelRegistry :=
  let policy := lookupProofScheme registry.proofSchemes schemeId
  match policy.status with
  | .ACTIVE | .DEPRECATED =>
    { registry with
      proofSchemes := upsertProofScheme registry.proofSchemes schemeId
        { policy with status := .REVOKED } }
  | _ => registry

/-- Lema auxiliar: qualquer entrada encontrada por `lookupEntries` possui o `model_id` solicitado. -/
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

/-- Toda resolução bem-sucedida em `ModelRegistry` retorna uma entrada com `model_id` idêntico. -/
theorem ModelRegistry.resolve_preserves_id
    (registry : ModelRegistry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_found : registry.resolve model_id = some entry) :
    entry.model_id = model_id :=
  lookupEntries_preserves_id registry.entries model_id entry h_found

/-- A resolução de um `model_id` em um `ModelRegistry` é determinística. -/
theorem ModelRegistry.resolve_deterministic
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

/-- ARCH-G1 (fail-closed): `registerModel` rejeita qualquer entrada com
    `expressivityClass = .UNSPECIFIED` ou `archExpressivityDigest = ""`,
    mantendo o `ModelRegistry` completamente inalterado. -/
theorem registerModel_rejects_unspecified_expressivity
    (registry : ModelRegistry)
    (entry : ModelEntry)
    (h_invalid : entry.expressivityClass = .UNSPECIFIED ∨ entry.archExpressivityDigest = "") :
    registry.registerModel entry = registry := by
  unfold ModelRegistry.registerModel
  simp [h_invalid]

/-- ARCH-G2: um modelo classificado como `OUT_OF_CLASS` (por falha em composição de
    permutação ou benchmark negativo) não pode reivindicar expressividade `NC1`. -/
theorem outOfClass_model_cannot_claim_nc1
    (entry : ModelEntry)
    (h_out : entry.expressivityClass = .OUT_OF_CLASS) :
    entry.expressivityClass ≠ .NC1 ∧ entry.expressivityClass.claimsNc1 = false := by
  rw [h_out]
  exact ⟨by decide, by decide⟩

/-- Registrar um novo modelo (rotacionando `activeModelId`) preserva exatamente a resolução
    de todos os `model_id` históricos já registrados (`ModelRegistry.sol:L608-L625`). -/
theorem registerModel_preserves_historical_resolve
    (registry : ModelRegistry)
    (newEntry : ModelEntry)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (h_old : registry.resolve old_id = some oldEntry) :
    (registry.registerModel newEntry).resolve old_id = some oldEntry := by
  unfold ModelRegistry.registerModel
  split
  · exact h_old
  · cases h_dup : registry.resolve newEntry.model_id with
    | some _ =>
      exact h_old
    | none =>
      simp only [ModelRegistry.resolve, lookupEntries]
      split
      · rename_i h_eq
        rw [h_eq] at h_dup
        rw [h_old] at h_dup
        cases h_dup
      · exact h_old

/-- Registrar um novo modelo com `proofSchemeId` preserva exatamente a resolução histórica. -/
theorem registerModelWithScheme_preserves_historical_resolve
    (registry : ModelRegistry)
    (newEntry : ModelEntry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (h_old : registry.resolve old_id = some oldEntry) :
    (registry.registerModelWithScheme newEntry schemeId).resolve old_id = some oldEntry :=
  registerModel_preserves_historical_resolve
    registry { newEntry with proof_scheme_id := some schemeId } old_id oldEntry h_old

/-- Depreciar um esquema de prova preserva exatamente a resolução de todo `model_id` histórico. -/
theorem deprecateProofScheme_preserves_historical_resolve
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (h_old : registry.resolve old_id = some oldEntry) :
    (registry.deprecateProofScheme schemeId).resolve old_id = some oldEntry := by
  unfold ModelRegistry.deprecateProofScheme
  dsimp only
  cases (lookupProofScheme registry.proofSchemes schemeId).status <;> exact h_old

/-- Revogar um esquema de prova preserva exatamente a resolução de todo `model_id` histórico. -/
theorem revokeProofScheme_preserves_historical_resolve
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (old_id : ModelId)
    (oldEntry : ModelEntry)
    (h_old : registry.resolve old_id = some oldEntry) :
    (registry.revokeProofScheme schemeId).resolve old_id = some oldEntry := by
  unfold ModelRegistry.revokeProofScheme
  dsimp only
  cases (lookupProofScheme registry.proofSchemes schemeId).status <;> exact h_old

/-- `evaluateProofScheme` retorna `active = true` se e somente se o `reasonCode` for `APPROVED`. -/
theorem ModelRegistry.evaluateProofScheme_active_iff_approved
    (registry : ModelRegistry)
    (schemeId : ProofSchemeId)
    (nowTs : Nat) :
    (registry.evaluateProofScheme schemeId nowTs).1 = true ↔
    (registry.evaluateProofScheme schemeId nowTs).2.1 = .APPROVED := by
  unfold ModelRegistry.evaluateProofScheme
  cases h_st : (lookupProofScheme registry.proofSchemes schemeId).status with
  | UNREGISTERED => simp [h_st]
  | DEPRECATED => simp [h_st]
  | REVOKED => simp [h_st]
  | ACTIVE =>
    by_cases h_sun :
        ((lookupProofScheme registry.proofSchemes schemeId).sunsetTimestamp != 0 &&
          nowTs >= (lookupProofScheme registry.proofSchemes schemeId).sunsetTimestamp) = true
    · simp [h_st, h_sun]
    · simp [h_st, h_sun]

private def sampleModelV1 : ChatModel :=
  { modelCard := "arkhe-v1", seedFor := fun _ => 11, infer := fun p s => "v1:" ++ p ++ ":" ++ toString s }

private def sampleModelV2 : ChatModel :=
  { modelCard := "arkhe-v2", seedFor := fun _ => 22, infer := fun p s => "v2:" ++ p ++ ":" ++ toString s }

private def sampleRegistryV1 : ModelRegistry :=
  let base : ModelRegistry :=
    { activeModelId := none
      entries := []
      proofSchemes :=
        [ ("PROOF_SCHEME_BN254_GROTH16_TEE_V1",
            { status := .ACTIVE, sunsetTimestamp := 0, requiresTeeCoAttestation := true }) ] }
  base.registerModelWithScheme
    { model_id := "model-v1"
      weights_digest := "sha256:aaa"
      model := sampleModelV1
      archExpressivityDigest := "sha256:expr-v1" }
    "PROOF_SCHEME_BN254_GROTH16_TEE_V1"

private def sampleRegistryV2 : ModelRegistry :=
  sampleRegistryV1.registerModel
    { model_id := "model-v2", weights_digest := "sha256:bbb", model := sampleModelV2 }

/-- Se `registry.resolve model_id = some entry`, então `isModelRefuted` coincide exatamente com `entry.refuted`. -/
theorem ModelRegistry.isModelRefuted_of_resolve
    (registry : ModelRegistry)
    (model_id : ModelId)
    (entry : ModelEntry)
    (h_res : registry.resolve model_id = some entry) :
    registry.isModelRefuted model_id = entry.refuted := by
  simp [ModelRegistry.isModelRefuted, h_res]

example : sampleRegistryV2.activeModelId = some "model-v2" := by decide
example : sampleRegistryV2.isModelRefuted "model-v1" = false := by decide
example : sampleRegistryV2.hasArchExpressivityDigest "model-v1" = true := by decide
example : sampleRegistryV2.hasArchExpressivityDigest "model-v2" = true := by decide
example : sampleRegistryV2.hasArchExpressivityDigest "model-unregistered" = false := by decide
example : (sampleRegistryV2.refuteModel "model-v1").isModelRefuted "model-v1" = true := by decide
example : (sampleRegistryV2.refuteModel "model-v1").isModelRefuted "model-v2" = false := by decide
example :
    ((sampleRegistryV2.deprecateProofScheme "PROOF_SCHEME_BN254_GROTH16_TEE_V1").evaluateProofScheme
      "PROOF_SCHEME_BN254_GROTH16_TEE_V1" 1000).2.1 = .REJECTED_DEPRECATED_PROOF_SCHEME := by
  decide
example :
    ((sampleRegistryV2.revokeProofScheme "PROOF_SCHEME_BN254_GROTH16_TEE_V1").evaluateProofScheme
      "PROOF_SCHEME_BN254_GROTH16_TEE_V1" 1000).2.1 = .REJECTED_DEPRECATED_PROOF_SCHEME := by
  decide
example :
    (sampleRegistryV1.registerModel
      { model_id := "model-unspec"
        weights_digest := "sha256:ccc"
        model := sampleModelV2
        expressivityClass := .UNSPECIFIED
        archExpressivityDigest := "sha256:arch-ccc" }).activeModelId = some "model-v1" := by
  decide
example :
    (sampleRegistryV1.registerModel
      { model_id := "model-empty-digest"
        weights_digest := "sha256:ddd"
        model := sampleModelV2
        expressivityClass := .NC1
        archExpressivityDigest := "" }).activeModelId = some "model-v1" := by
  decide
example : ExpressivityClass.OUT_OF_CLASS.claimsNc1 = false := by decide

end AgievmSeams
