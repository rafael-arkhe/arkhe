/-
  AcalEpistemic.lean
  SPDX-License-Identifier: MIT

  Formalização pura em Lean 4 das invariantes de disciplina epistêmica (`τ`)
  e ablação fail-closed do protocolo ACAL, espelhando `AcalProvenance::validate_tau`
  e `AcalLesionMode` de `cognition/arkhe-cognition-bridge/src/acal.rs`.

  Zero dependência de Mathlib, zero `noncomputable`, zero `sorry`, zero `axiom`
  e zero axiomas fenomenais ou de qualia: restringe-se estritamente a propriedades
  estruturais e funcionais verificáveis.
-/
import Init

namespace AcalEpistemic

-- ============================================================================
-- 1. TIPOS CANÔNICOS (PARIDADE 1:1 COM `arkhe-cognition-bridge/src/acal.rs`)
-- ============================================================================

/-- Rótulo epistemológico explícito (`τ`) associado a telemetria ou métrica ACAL. -/
inductive AcalTauLabel where
  | confirmado
  | reportado
  | derivado
  | hipotese
  | naoEncontrado
  deriving DecidableEq, Repr

/-- Proveniência estrutural obrigatória da telemetria ACAL no envelope `acal-ipc/v2`. -/
inductive AcalProvenance where
  | inMemorySimulation
  | hardwareAttested (attestationDigest : String)
  deriving DecidableEq, Repr

/-- Modo de lesão controlada solicitável via ponte IPC somente leitura. -/
inductive AcalLesionMode where
  | none
  | metacognition
  | broadcast
  | attentionSchema
  | processSelfModel
  deriving DecidableEq, Repr

/-- Veredito determinístico da validação epistêmica (`τ`) e de acoplamento ACAL. -/
inductive AcalVerdict where
  | ok
  | errInMemoryDisallowsTau
  | errEmptyAttestationDigest
  | errLesionActive
  deriving DecidableEq, Repr

-- ============================================================================
-- 2. SERIALIZAÇÃO CANÔNICA DE RÓTULOS
-- ============================================================================

def AcalTauLabel.asStr : AcalTauLabel → String
  | .confirmado => "CONFIRMADO"
  | .reportado => "REPORTADO"
  | .derivado => "DERIVADO"
  | .hipotese => "HIPÓTESE"
  | .naoEncontrado => "NÃO ENCONTRADO"

def AcalProvenance.asStr : AcalProvenance → String
  | .inMemorySimulation => "in_memory_simulation"
  | .hardwareAttested _ => "hardware_attested"

def AcalLesionMode.asStr : AcalLesionMode → String
  | .none => "none"
  | .metacognition => "metacognition"
  | .broadcast => "broadcast"
  | .attentionSchema => "attention_schema"
  | .processSelfModel => "process_self_model"

def AcalVerdict.asStr : AcalVerdict → String
  | .ok => "OK"
  | .errInMemoryDisallowsTau => "ERR_IN_MEMORY_DISALLOWS_TAU"
  | .errEmptyAttestationDigest => "ERR_EMPTY_ATTESTATION_DIGEST"
  | .errLesionActive => "ERR_LESION_ACTIVE"

def AcalVerdict.isOk : AcalVerdict → Bool
  | .ok => true
  | _ => false

-- ============================================================================
-- 3. PREDICADOS COMPUTÁVEIS FAIL-CLOSED
-- ============================================================================

/-- Verifica se o digest de atestação de hardware possui ao menos um caractere
    não branco (equivalente a `!attestation_digest.trim().is_empty()` em Rust). -/
def hasNonEmptyDigest (digest : String) : Bool :=
  digest.toList.any (fun c => !c.isWhitespace)

/-- Retorna `true` quando qualquer um dos 4 modos de lesão controlada ACAL está ativo. -/
def AcalLesionMode.isLesioned : AcalLesionMode → Bool
  | .none => false
  | .metacognition => true
  | .broadcast => true
  | .attentionSchema => true
  | .processSelfModel => true

/-- Valida a compatibilidade epistemológica (`τ`) com a proveniência declarada
    em modo estritamente fail-closed (paridade 1:1 com `AcalProvenance::validate_tau`). -/
def validateTau (provenance : AcalProvenance) (tauStatus : AcalTauLabel) : AcalVerdict :=
  match provenance with
  | .inMemorySimulation =>
    match tauStatus with
    | .derivado => .ok
    | .hipotese => .ok
    | _ => .errInMemoryDisallowsTau
  | .hardwareAttested digest =>
    if hasNonEmptyDigest digest then
      .ok
    else
      .errEmptyAttestationDigest

/-- Valida conjuntamente a disciplina epistêmica (`τ`) e a integridade do
    acoplamento ACAL sob ablação: qualquer um dos 4 modos de lesão controlada
    bloqueia a autorização em modo fail-closed. -/
def validateCoupling
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel)
    (lesionMode : AcalLesionMode) : AcalVerdict :=
  match validateTau provenance tauStatus with
  | .ok =>
    if lesionMode.isLesioned then
      .errLesionActive
    else
      .ok
  | err => err

-- ============================================================================
-- 4. TEOREMAS FORMAIS DE DISCIPLINA EPISTÊMICA `τ` E ABLAÇÃO FAIL-CLOSED
-- ============================================================================

/-- Simulação em memória nunca pode emitir `CONFIRMADO`. -/
theorem inMemory_rejects_confirmado :
    validateTau .inMemorySimulation .confirmado = .errInMemoryDisallowsTau := by
  rfl

/-- Simulação em memória nunca pode emitir `REPORTADO`. -/
theorem inMemory_rejects_reportado :
    validateTau .inMemorySimulation .reportado = .errInMemoryDisallowsTau := by
  rfl

/-- Simulação em memória nunca pode emitir `NÃO ENCONTRADO`. -/
theorem inMemory_rejects_naoEncontrado :
    validateTau .inMemorySimulation .naoEncontrado = .errInMemoryDisallowsTau := by
  rfl

/-- Caracterização exata: simulação em memória aceita exclusivamente `DERIVADO` ou `HIPÓTESE`. -/
theorem inMemory_only_allows_derivado_or_hipotese (tauStatus : AcalTauLabel) :
    validateTau .inMemorySimulation tauStatus = .ok ↔
      (tauStatus = .derivado ∨ tauStatus = .hipotese) := by
  cases tauStatus <;> simp [validateTau]

/-- Nenhuma afirmação `HIPÓTESE` em simulação em memória pode ser promovida a `CONFIRMADO`. -/
theorem hipotese_not_auto_promoted_in_memory :
    validateTau .inMemorySimulation .hipotese = .ok ∧
      validateTau .inMemorySimulation .confirmado ≠ .ok := by
  constructor
  · rfl
  · decide

/-- `HardwareAttested` com digest vazio ou apenas espaços é rejeitado para todo rótulo `τ`. -/
theorem hardwareAttested_empty_digest_rejected
    (digest : String)
    (hEmpty : hasNonEmptyDigest digest = false)
    (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested digest) tauStatus = .errEmptyAttestationDigest := by
  simp [validateTau, hEmpty]

/-- Caso concreto de fronteira: string vazia em `HardwareAttested` é sempre rejeitada. -/
theorem hardwareAttested_literal_empty_rejected (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested "") tauStatus = .errEmptyAttestationDigest := by
  have h : hasNonEmptyDigest "" = false := by decide
  exact hardwareAttested_empty_digest_rejected "" h tauStatus

/-- Caso concreto de fronteira: string contendo apenas espaços em `HardwareAttested` é rejeitada. -/
theorem hardwareAttested_whitespace_only_rejected (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested "   ") tauStatus = .errEmptyAttestationDigest := by
  have h : hasNonEmptyDigest "   " = false := by decide
  exact hardwareAttested_empty_digest_rejected "   " h tauStatus

/-- `HardwareAttested` com digest não vazio é aceito para qualquer rótulo `τ`. -/
theorem hardwareAttested_nonempty_digest_accepted
    (digest : String)
    (hNonEmpty : hasNonEmptyDigest digest = true)
    (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested digest) tauStatus = .ok := by
  simp [validateTau, hNonEmpty]

/-- `CONFIRMADO` exige obrigatoriamente proveniência `HardwareAttested` com digest não vazio. -/
theorem confirmado_requires_nonempty_hardware_attestation (provenance : AcalProvenance) :
    validateTau provenance .confirmado = .ok ↔
      ∃ digest, provenance = .hardwareAttested digest ∧ hasNonEmptyDigest digest = true := by
  cases provenance with
  | inMemorySimulation =>
    simp [validateTau]
  | hardwareAttested digest =>
    cases h : hasNonEmptyDigest digest <;> simp [validateTau, h]

/-- `isLesioned` é verdadeiro se e somente se o modo de lesão for diferente de `none`. -/
theorem isLesioned_iff_ne_none (lesionMode : AcalLesionMode) :
    lesionMode.isLesioned = true ↔ lesionMode ≠ .none := by
  cases lesionMode <;> simp [AcalLesionMode.isLesioned]

/-- Caracterização exata do acoplamento ACAL: `validateCoupling` retorna `.ok`
    se e somente se `validateTau` retorna `.ok` e não há lesão ativa (`none`). -/
theorem coupling_ok_iff_tau_ok_and_no_lesion
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel)
    (lesionMode : AcalLesionMode) :
    validateCoupling provenance tauStatus lesionMode = .ok ↔
      validateTau provenance tauStatus = .ok ∧ lesionMode = .none := by
  unfold validateCoupling
  cases hTau : validateTau provenance tauStatus with
  | ok =>
    cases lesionMode <;> simp [AcalLesionMode.isLesioned]
  | errInMemoryDisallowsTau =>
    simp
  | errEmptyAttestationDigest =>
    simp
  | errLesionActive =>
    simp

/-- Qualquer modo de lesão diferente de `none` bloqueia o acoplamento em modo fail-closed. -/
theorem lesion_blocks_coupling_fail_closed
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel)
    (lesionMode : AcalLesionMode)
    (hLesion : lesionMode ≠ .none) :
    validateCoupling provenance tauStatus lesionMode ≠ .ok := by
  intro hOk
  have hPair := (coupling_ok_iff_tau_ok_and_no_lesion provenance tauStatus lesionMode).mp hOk
  exact hLesion hPair.2

/-- Lesão em `Metacognition` (HOT) é sempre rejeitada fail-closed. -/
theorem metacognition_lesion_rejected
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel) :
    validateCoupling provenance tauStatus .metacognition ≠ .ok :=
  lesion_blocks_coupling_fail_closed provenance tauStatus .metacognition (by decide)

/-- Lesão em `Broadcast` (GWT) é sempre rejeitada fail-closed. -/
theorem broadcast_lesion_rejected
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel) :
    validateCoupling provenance tauStatus .broadcast ≠ .ok :=
  lesion_blocks_coupling_fail_closed provenance tauStatus .broadcast (by decide)

/-- Lesão em `AttentionSchema` (AST) é sempre rejeitada fail-closed. -/
theorem attentionSchema_lesion_rejected
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel) :
    validateCoupling provenance tauStatus .attentionSchema ≠ .ok :=
  lesion_blocks_coupling_fail_closed provenance tauStatus .attentionSchema (by decide)

/-- Lesão em `ProcessSelfModel` é sempre rejeitada fail-closed. -/
theorem processSelfModel_lesion_rejected
    (provenance : AcalProvenance)
    (tauStatus : AcalTauLabel) :
    validateCoupling provenance tauStatus .processSelfModel ≠ .ok :=
  lesion_blocks_coupling_fail_closed provenance tauStatus .processSelfModel (by decide)

/-- Acoplamento com `CONFIRMADO` só é aceito quando há atestação de hardware
    com digest não vazio E nenhuma lesão ACAL ativa. -/
theorem confirmado_coupling_requires_attested_and_intact
    (provenance : AcalProvenance)
    (lesionMode : AcalLesionMode) :
    validateCoupling provenance .confirmado lesionMode = .ok ↔
      (∃ digest, provenance = .hardwareAttested digest ∧ hasNonEmptyDigest digest = true) ∧
        lesionMode = .none := by
  rw [coupling_ok_iff_tau_ok_and_no_lesion, confirmado_requires_nonempty_hardware_attestation]

-- ============================================================================
-- 5. GERADOR DETERMINÍSTICO DE VETORES CANÔNICOS (CONTRATO LEAN -> RUST)
-- ============================================================================

private def jsonStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def jsonBool (b : Bool) : String :=
  if b then "true" else "false"

private def jsonOptStr : Option String → String
  | Option.none => "null"
  | Option.some s => jsonStr s

private def allTauLabels : List AcalTauLabel :=
  [.confirmado, .reportado, .derivado, .hipotese, .naoEncontrado]

private def allLesionModes : List AcalLesionMode :=
  [.none, .metacognition, .broadcast, .attentionSchema, .processSelfModel]

private structure ProvenanceCase where
  caseId : String
  provenance : AcalProvenance
  digestJson : Option String

private def allProvenanceCases : List ProvenanceCase :=
  [ { caseId := "in_memory_simulation"
      provenance := .inMemorySimulation
      digestJson := Option.none }
  , { caseId := "hardware_attested_empty_digest"
      provenance := .hardwareAttested ""
      digestJson := Option.some "" }
  , { caseId := "hardware_attested_whitespace_digest"
      provenance := .hardwareAttested "   "
      digestJson := Option.some "   " }
  , { caseId := "hardware_attested_valid_digest"
      provenance := .hardwareAttested "sha256:abcdef0123456789"
      digestJson := Option.some "sha256:abcdef0123456789" }
  ]

private def renderVector
    (pCase : ProvenanceCase)
    (tauStatus : AcalTauLabel)
    (lesionMode : AcalLesionMode) : String :=
  let tauVerdict := validateTau pCase.provenance tauStatus
  let couplingVerdict := validateCoupling pCase.provenance tauStatus lesionMode
  let vecName := pCase.caseId ++ "__" ++ tauStatus.asStr ++ "__" ++ lesionMode.asStr
  "    {\"name\": " ++ jsonStr vecName ++
  ", \"provenance\": " ++ jsonStr pCase.provenance.asStr ++
  ", \"attestation_digest\": " ++ jsonOptStr pCase.digestJson ++
  ", \"tau_status\": " ++ jsonStr tauStatus.asStr ++
  ", \"lesion_mode\": " ++ jsonStr lesionMode.asStr ++
  ", \"expected_tau_ok\": " ++ jsonBool tauVerdict.isOk ++
  ", \"expected_tau_verdict\": " ++ jsonStr tauVerdict.asStr ++
  ", \"expected_coupling_ok\": " ++ jsonBool couplingVerdict.isOk ++
  ", \"expected_coupling_verdict\": " ++ jsonStr couplingVerdict.asStr ++ "}"

def renderAcalVectorsJson : String :=
  let rows : List String :=
    allProvenanceCases.flatMap fun pCase =>
      allTauLabels.flatMap fun tauStatus =>
        allLesionModes.map fun lesionMode =>
          renderVector pCase tauStatus lesionMode
  "{\n" ++
  "  \"schema_version\": \"arkhe-acal-epistemic-vectors-v1\",\n" ++
  "  \"source\": \"lean-llm-agi/AcalEpistemic.lean\",\n" ++
  "  \"vector_count\": " ++ toString rows.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" rows ++ "\n" ++
  "  ]\n" ++
  "}\n"

end AcalEpistemic

def main : IO Unit :=
  IO.print AcalEpistemic.renderAcalVectorsJson
