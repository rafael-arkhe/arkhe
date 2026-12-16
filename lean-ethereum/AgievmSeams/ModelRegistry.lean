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

/-- Entrada imutável registrada em `ModelRegistry`. -/
structure ModelEntry where
  model_id : ModelId
  weights_digest : String
  model : ChatModel
  proof_scheme_id : Option ProofSchemeId := none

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

/-- Registra um novo modelo em modo append-only (`_registerAppendOnly`).
    Se `model_id` já estiver registrado, mantém o registro inalterado (equivalente a revert). -/
def ModelRegistry.registerModel
    (registry : ModelRegistry)
    (entry : ModelEntry) : ModelRegistry :=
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

end AgievmSeams
