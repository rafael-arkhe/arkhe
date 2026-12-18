/-
  AcalEpistemic.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-ACAL-EPISTEMIC-v1.0-2026-12-18

  Formalização estrutural em Lean 4 (zero Mathlib, zero `noncomputable`, zero `sorry`,
  zero `axiom`) da disciplina epistêmica `τ` (`HIPÓTESE` -> `CONFIRMADO`), proveniência
  (`InMemorySimulation` vs. `HardwareAttested`) e máscara de 4 lesões ACAL
  (`Metacognition`, `Broadcast`, `AttentionSchema`, `ProcessSelfModel`).

  Restrição epistêmica estrita: nenhuma declaração ou axioma sobre qualia ou
  experiência subjetiva é introduzida; todos os teoremas cobrem exclusivamente
  propriedades estruturais e fail-closed espelhadas bit a bit na fronteira WASM
  (`arkhe-verify-core` / `arkhe-verify-wasm`).
-/
import Init

namespace AcalEpistemic

-- ============================================================================
-- 1. CÓDIGOS DETERMINÍSTICOS DE VEREDITO (C ABI / WASM `uint8_t`)
-- ============================================================================

def CODE_OK : UInt8 := 0
def CODE_ERR_ACAL_INVALID_TAU : UInt8 := 27
def CODE_ERR_ACAL_INVALID_PROVENANCE : UInt8 := 28
def CODE_ERR_ACAL_UNKNOWN_LESION_BITS : UInt8 := 29
def CODE_ERR_ACAL_LESION_ACTIVE : UInt8 := 30
def CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH : UInt8 := 31

-- ============================================================================
-- 2. TAGS CANÔNICOS E MÁSCARA DE LESÕES ACAL
-- ============================================================================

def TAU_CONFIRMADO : UInt8 := 0
def TAU_REPORTADO : UInt8 := 1
def TAU_DERIVADO : UInt8 := 2
def TAU_HIPOTESE : UInt8 := 3
def TAU_NAO_ENCONTRADO : UInt8 := 4

def PROV_IN_MEMORY_SIMULATION : UInt8 := 0
def PROV_HARDWARE_ATTESTED : UInt8 := 1

def LESION_BIT_METACOGNITION : UInt8 := 0x01
def LESION_BIT_BROADCAST : UInt8 := 0x02
def LESION_BIT_ATTENTION_SCHEMA : UInt8 := 0x04
def LESION_BIT_PROCESS_SELF_MODEL : UInt8 := 0x08
def LESION_MASK_VALID : UInt8 := 0x0F
def LESION_MASK_UNKNOWN : UInt8 := 0xF0

-- ============================================================================
-- 3. TIPOS DE DOMÍNIO (`TauLabel`, `Provenance`, `LesionMask`)
-- ============================================================================

/-- Rótulo epistêmico explícito (`τ`) associado a uma telemetria ou asserção ACAL. -/
inductive TauLabel where
  | Confirmado
  | Reportado
  | Derivado
  | Hipotese
  | NaoEncontrado
  deriving DecidableEq, Repr

/-- Proveniência estrutural da evidência ACAL:
    - `InMemorySimulation`: simulação determinística em memória (restrita a `DERIVADO | HIPÓTESE`);
    - `HardwareAttested hasNonEmptyDigest`: atestação criptográfica de hardware com digest não vazio. -/
inductive Provenance where
  | InMemorySimulation
  | HardwareAttested (hasNonEmptyDigest : Bool)
  deriving DecidableEq, Repr

/-- Máscara de bits das 4 lesões ablatáveis ACAL (`0x01..0x08`); bits superiores (`0xF0`)
    são inválidos e rejeitados em modo fail-closed. -/
structure LesionMask where
  bits : UInt8
  deriving DecidableEq, Repr

namespace TauLabel

def toUInt8 : TauLabel → UInt8
  | .Confirmado => TAU_CONFIRMADO
  | .Reportado => TAU_REPORTADO
  | .Derivado => TAU_DERIVADO
  | .Hipotese => TAU_HIPOTESE
  | .NaoEncontrado => TAU_NAO_ENCONTRADO

def ofUInt8? (tag : UInt8) : Option TauLabel :=
  if tag == TAU_CONFIRMADO then some .Confirmado
  else if tag == TAU_REPORTADO then some .Reportado
  else if tag == TAU_DERIVADO then some .Derivado
  else if tag == TAU_HIPOTESE then some .Hipotese
  else if tag == TAU_NAO_ENCONTRADO then some .NaoEncontrado
  else none

end TauLabel

namespace Provenance

def ofRaw? (provTag hasDigest : UInt8) : Option Provenance :=
  if hasDigest > 1 then
    none
  else if provTag == PROV_IN_MEMORY_SIMULATION then
    some .InMemorySimulation
  else if provTag == PROV_HARDWARE_ATTESTED then
    some (.HardwareAttested (hasDigest == 1))
  else
    none

end Provenance

namespace LesionMask

def none : LesionMask := ⟨0⟩
def metacognition : LesionMask := ⟨LESION_BIT_METACOGNITION⟩
def broadcast : LesionMask := ⟨LESION_BIT_BROADCAST⟩
def attentionSchema : LesionMask := ⟨LESION_BIT_ATTENTION_SCHEMA⟩
def processSelfModel : LesionMask := ⟨LESION_BIT_PROCESS_SELF_MODEL⟩

@[inline]
def hasUnknownBits (m : LesionMask) : Bool :=
  (m.bits &&& LESION_MASK_UNKNOWN) != 0

@[inline]
def hasActiveLesion (m : LesionMask) : Bool :=
  (m.bits &&& LESION_MASK_VALID) != 0

end LesionMask

-- ============================================================================
-- 4. FUNÇÃO DECIDÍVEL DE VALIDAÇÃO E PONTO DE ENTRADA C ABI (`@[export]`)
-- ============================================================================

/-- Função decidível de validação da disciplina epistêmica `τ` e ablação ACAL:
    1. Rejeita bits desconhecidos na máscara de lesão (`0xF0`) -> `29`;
    2. Rejeita qualquer bit de lesão ativo (`0x01..0x08`) -> `30` (fail-closed);
    3. Em `InMemorySimulation`, permite apenas `Derivado` ou `Hipotese` -> caso contrário `31`;
    4. Em `HardwareAttested hasDigest`, exige `hasDigest = true` -> caso contrário `31`. -/
def validateAcalTau (tau : TauLabel) (prov : Provenance) (lesions : LesionMask) : UInt8 :=
  if lesions.hasUnknownBits then
    CODE_ERR_ACAL_UNKNOWN_LESION_BITS
  else if lesions.hasActiveLesion then
    CODE_ERR_ACAL_LESION_ACTIVE
  else
    match prov with
    | .InMemorySimulation =>
      match tau with
      | .Derivado | .Hipotese => CODE_OK
      | .Confirmado | .Reportado | .NaoEncontrado => CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH
    | .HardwareAttested hasNonEmptyDigest =>
      if hasNonEmptyDigest then CODE_OK else CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH

/-- Ponto de entrada C ABI exportado para paridade FFI/WASM (`uint8_t`).
    Precedência determinística fail-closed:
    1. `tau_tag` válido (`0..=4`) -> senão `27`;
    2. `prov_tag` (`0..=1`) e `has_attestation_digest` (`0..=1`) válidos -> senão `28`;
    3. Delegação exata para `validateAcalTau`. -/
@[export arkhe_agi_validate_acal_tau]
def validateAcalTauC
    (tau_tag prov_tag has_attestation_digest lesion_mask : UInt8) : UInt8 :=
  match TauLabel.ofUInt8? tau_tag with
  | none => CODE_ERR_ACAL_INVALID_TAU
  | some tau =>
    match Provenance.ofRaw? prov_tag has_attestation_digest with
    | none => CODE_ERR_ACAL_INVALID_PROVENANCE
    | some prov => validateAcalTau tau prov ⟨lesion_mask⟩

-- ============================================================================
-- 5. TEOREMAS ESTRUTURAIS FAIL-CLOSED (ZERO `sorry`, ZERO `axiom`)
-- ============================================================================

private theorem u8_zero_of_masks_zero (b : UInt8)
    (hHi : (b &&& LESION_MASK_UNKNOWN) = 0)
    (hLo : (b &&& LESION_MASK_VALID) = 0) :
    b = 0 := by
  apply UInt8.eq_of_toBitVec_eq
  have hHiBv : b.toBitVec &&& (0xF0#8 : BitVec 8) = 0#8 :=
    congrArg UInt8.toBitVec hHi
  have hLoBv : b.toBitVec &&& (0x0F#8 : BitVec 8) = 0#8 :=
    congrArg UInt8.toBitVec hLo
  have hOr : (b.toBitVec &&& (0xF0#8 : BitVec 8)) ||| (b.toBitVec &&& (0x0F#8 : BitVec 8)) = 0#8 := by
    rw [hHiBv, hLoBv]
    rfl
  rw [← BitVec.and_or_distrib_left] at hOr
  have hAll : ((0xF0#8 : BitVec 8) ||| (0x0F#8 : BitVec 8)) = BitVec.allOnes 8 := by rfl
  rw [hAll, BitVec.and_allOnes] at hOr
  exact hOr

/-- Qualquer estado aprovado por `validateAcalTau` possui obrigatoriamente máscara
    de lesão nula (`lesions.bits = 0`). -/
theorem validateAcalTau_ok_implies_no_lesion
    (tau : TauLabel) (prov : Provenance) (lesions : LesionMask)
    (h : validateAcalTau tau prov lesions = CODE_OK) :
    lesions.bits = 0 := by
  unfold validateAcalTau LesionMask.hasUnknownBits LesionMask.hasActiveLesion at h
  split at h
  · cases h
  · rename_i hHi
    split at h
    · cases h
    · rename_i hLo
      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hHi hLo
      exact u8_zero_of_masks_zero lesions.bits hHi hLo

/-- Invariante estrutural de disciplina `τ`: nenhuma promoção para `CONFIRMADO`
    é aceita sem atestação de hardware com digest não vazio (`HardwareAttested true`). -/
theorem no_hypothesis_promotion_without_hardware_attestation
    (prov : Provenance) (lesions : LesionMask)
    (h : validateAcalTau TauLabel.Confirmado prov lesions = CODE_OK) :
    prov = Provenance.HardwareAttested true ∧ lesions.bits = 0 := by
  have hNoLesion : lesions.bits = 0 :=
    validateAcalTau_ok_implies_no_lesion TauLabel.Confirmado prov lesions h
  unfold validateAcalTau at h
  have hHi : lesions.hasUnknownBits = false := by
    unfold LesionMask.hasUnknownBits
    rw [hNoLesion]
    rfl
  have hLo : lesions.hasActiveLesion = false := by
    unfold LesionMask.hasActiveLesion
    rw [hNoLesion]
    rfl
  rw [hHi, hLo] at h
  cases prov with
  | InMemorySimulation => cases h
  | HardwareAttested hasDigest =>
    cases hasDigest with
    | false => cases h
    | true => exact ⟨rfl, hNoLesion⟩

/-- Corolário direto: simulação em memória nunca pode produzir veredito `CODE_OK`
    para `CONFIRMADO`, independentemente da máscara de lesão. -/
theorem in_memory_simulation_never_confirms (lesions : LesionMask) :
    validateAcalTau TauLabel.Confirmado Provenance.InMemorySimulation lesions ≠ CODE_OK := by
  intro h
  have ⟨hProv, _⟩ :=
    no_hypothesis_promotion_without_hardware_attestation Provenance.InMemorySimulation lesions h
  cases hProv

/-- Invariante estrutural fail-closed de ablação ACAL: qualquer bit de lesão ativo
    (ou bit desconhecido na máscara) bloqueia promoção e autorização (`≠ CODE_OK`). -/
theorem lesioned_state_cannot_confirm
    (tau : TauLabel) (prov : Provenance) (lesions : LesionMask)
    (hLesioned : lesions.bits ≠ 0) :
    validateAcalTau tau prov lesions ≠ CODE_OK := by
  intro hOk
  exact hLesioned (validateAcalTau_ok_implies_no_lesion tau prov lesions hOk)

/-- Correção completa de `validateAcalTau`: `CODE_OK` implica ausência de lesão e
    compatibilidade estrutural estrita entre `prov` e `tau`. -/
theorem validateAcalTau_sound
    (tau : TauLabel) (prov : Provenance) (lesions : LesionMask)
    (h : validateAcalTau tau prov lesions = CODE_OK) :
    lesions.bits = 0 ∧
      ((prov = Provenance.InMemorySimulation ∧
          (tau = TauLabel.Derivado ∨ tau = TauLabel.Hipotese)) ∨
        prov = Provenance.HardwareAttested true) := by
  have hNoLesion := validateAcalTau_ok_implies_no_lesion tau prov lesions h
  unfold validateAcalTau at h
  have hHi : lesions.hasUnknownBits = false := by
    unfold LesionMask.hasUnknownBits
    rw [hNoLesion]
    rfl
  have hLo : lesions.hasActiveLesion = false := by
    unfold LesionMask.hasActiveLesion
    rw [hNoLesion]
    rfl
  rw [hHi, hLo] at h
  cases prov with
  | InMemorySimulation =>
    cases tau with
    | Confirmado => cases h
    | Reportado => cases h
    | Derivado => exact ⟨hNoLesion, Or.inl ⟨rfl, Or.inl rfl⟩⟩
    | Hipotese => exact ⟨hNoLesion, Or.inl ⟨rfl, Or.inr rfl⟩⟩
    | NaoEncontrado => cases h
  | HardwareAttested hasDigest =>
    cases hasDigest with
    | false => cases h
    | true => exact ⟨hNoLesion, Or.inr rfl⟩

/-- Correção da fronteira C ABI: qualquer máscara de lesão não nula é rejeitada
    em modo fail-closed por `validateAcalTauC`. -/
theorem validateAcalTauC_rejects_any_lesion
    (tau_tag prov_tag has_digest lesion_mask : UInt8)
    (hLesioned : lesion_mask ≠ 0) :
    validateAcalTauC tau_tag prov_tag has_digest lesion_mask ≠ CODE_OK := by
  intro hOk
  unfold validateAcalTauC at hOk
  cases hTau : TauLabel.ofUInt8? tau_tag with
  | none =>
    rw [hTau] at hOk
    cases hOk
  | some tau =>
    rw [hTau] at hOk
    cases hProv : Provenance.ofRaw? prov_tag has_digest with
    | none =>
      rw [hProv] at hOk
      cases hOk
    | some prov =>
      rw [hProv] at hOk
      exact lesioned_state_cannot_confirm tau prov ⟨lesion_mask⟩ hLesioned hOk

/-- Correção da fronteira C ABI para `CONFIRMADO`: exige `PROV_HARDWARE_ATTESTED`,
    `has_digest = 1` e `lesion_mask = 0`. -/
theorem validateAcalTauC_confirmado_requires_hardware_attestation
    (prov_tag has_digest lesion_mask : UInt8)
    (hOk : validateAcalTauC TAU_CONFIRMADO prov_tag has_digest lesion_mask = CODE_OK) :
    prov_tag = PROV_HARDWARE_ATTESTED ∧ has_digest = 1 ∧ lesion_mask = 0 := by
  unfold validateAcalTauC at hOk
  have hTau : TauLabel.ofUInt8? TAU_CONFIRMADO = some TauLabel.Confirmado := by decide
  rw [hTau] at hOk
  cases hProv : Provenance.ofRaw? prov_tag has_digest with
  | none =>
    rw [hProv] at hOk
    cases hOk
  | some prov =>
    rw [hProv] at hOk
    have ⟨hEq, hMask⟩ :=
      no_hypothesis_promotion_without_hardware_attestation prov ⟨lesion_mask⟩ hOk
    subst hEq
    unfold Provenance.ofRaw? at hProv
    split at hProv
    · cases hProv
    · rename_i hDigLe
      split at hProv
      · cases hProv
      · split at hProv
        · rename_i hTag
          simp only [Option.some.injEq, Provenance.HardwareAttested.injEq] at hProv
          simp only [beq_iff_eq] at hTag hProv
          exact ⟨hTag, hProv, hMask⟩
        · cases hProv

end AcalEpistemic
