/-
  AcalEpistemic.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-ACAL-EPISTEMIC-v1.0-2026-12-18

  Formalização estrutural pura em Lean 4 (zero Mathlib, zero `noncomputable`,
  zero `sorry`, zero `axiom`) da disciplina epistêmica `τ` (`HIPÓTESE` -> `CONFIRMADO`),
  proveniência (`InMemorySimulation` vs. `HardwareAttested`) e ablação fail-closed
  das 4 lesões ACAL (`Metacognition`, `Broadcast`, `AttentionSchema`, `ProcessSelfModel`):
  - Espelha `AcalProvenance::validate_tau` e `AcalLesionMode` de
    `cognition/arkhe-cognition-bridge/src/acal.rs` (contrato `acal_epistemic_vectors.json`);
  - Espelha bit a bit a fronteira C ABI / WASM (`arkhe-verify-core` / `arkhe-verify-wasm`,
    `arkhe_agi_validate_acal_tau`, suíte `validate_acal_tau` em `agi_kernel_vectors.json`).

  Restrição epistêmica estrita: nenhuma declaração ou axioma sobre qualia ou
  experiência subjetiva é introduzida; todos os teoremas cobrem exclusivamente
  propriedades estruturais e funcionais verificáveis.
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

-- ============================================================================
-- 6. TIPOS CANÔNICOS (PARIDADE 1:1 COM `arkhe-cognition-bridge/src/acal.rs`)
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
  | runtimeHttpObserved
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
  | errRuntimeHttpDisallowsTau
  | errInvalidAttestationDigest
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
  | .runtimeHttpObserved => "runtime_http_observed"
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
  | .errRuntimeHttpDisallowsTau => "ERR_RUNTIME_HTTP_DISALLOWS_TAU"
  | .errInvalidAttestationDigest => "ERR_INVALID_ATTESTATION_DIGEST"
  | .errLesionActive => "ERR_LESION_ACTIVE"

def AcalVerdict.isOk : AcalVerdict → Bool
  | .ok => true
  | _ => false

-- ============================================================================
-- 3. PREDICADOS COMPUTÁVEIS FAIL-CLOSED
-- ============================================================================

private def trimChars (cs : List Char) : List Char :=
  ((cs.dropWhile Char.isWhitespace).reverse.dropWhile Char.isWhitespace).reverse

private def stripPrefixChars (pfx cs : List Char) : Option (List Char) :=
  match pfx, cs with
  | [], rest => some rest
  | p :: ps, c :: cs' => if p == c then stripPrefixChars ps cs' else none
  | _ :: _, [] => none

private def stripDigestPrefix (cs : List Char) : List Char :=
  match stripPrefixChars "sha256:".toList cs with
  | some rest => rest
  | none =>
    match stripPrefixChars "blake3:".toList cs with
    | some rest => rest
    | none =>
      match stripPrefixChars "0x".toList cs with
      | some rest => rest
      | none => cs

private def isHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

/-- Valida estritamente um digest de atestação de hardware de 32 bytes (64 caracteres
    hexadecimais) não-zero, aceitando opcionalmente os prefixos `sha256:`, `blake3:`
    ou `0x` após remoção de espaços nas extremidades (paridade 1:1 com
    `AcalAttestationRef::parse_hex` em `arkhe-chain`). -/
def isValidAttestationDigest (digest : String) : Bool :=
  let trimmed := trimChars digest.toList
  let hexChars := stripDigestPrefix trimmed
  hexChars.length == 64 &&
    hexChars.all isHexChar &&
    hexChars.any (fun c => c != '0')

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
  | .runtimeHttpObserved =>
    match tauStatus with
    | .derivado => .ok
    | .reportado => .ok
    | .hipotese => .ok
    | _ => .errRuntimeHttpDisallowsTau
  | .hardwareAttested digest =>
    if isValidAttestationDigest digest then
      .ok
    else
      .errInvalidAttestationDigest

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

/-- `RuntimeHttpObserved` (sem atestação criptográfica TEE/SGX) nunca pode emitir `CONFIRMADO`. -/
theorem runtimeHttpObserved_rejects_confirmado :
    validateTau .runtimeHttpObserved .confirmado = .errRuntimeHttpDisallowsTau := by
  rfl

/-- Testemunha negativa `decide`: `RuntimeHttpObserved` rejeita `CONFIRMADO` (`≠ .ok`). -/
theorem runtimeHttpObserved_confirmado_not_ok :
    validateTau .runtimeHttpObserved .confirmado ≠ .ok := by
  decide

/-- `RuntimeHttpObserved` nunca pode emitir `NÃO ENCONTRADO`. -/
theorem runtimeHttpObserved_rejects_naoEncontrado :
    validateTau .runtimeHttpObserved .naoEncontrado = .errRuntimeHttpDisallowsTau := by
  rfl

/-- Caracterização exata: `RuntimeHttpObserved` aceita exclusivamente
    `DERIVADO`, `REPORTADO` ou `HIPÓTESE`. -/
theorem runtimeHttpObserved_only_allows_derivado_reportado_or_hipotese (tauStatus : AcalTauLabel) :
    validateTau .runtimeHttpObserved tauStatus = .ok ↔
      (tauStatus = .derivado ∨ tauStatus = .reportado ∨ tauStatus = .hipotese) := by
  cases tauStatus <;> simp [validateTau]

/-- `HardwareAttested` com digest inválido (vazio, espaços, truncado, não-hex ou zerado)
    é rejeitado para todo rótulo `τ`. -/
theorem hardwareAttested_invalid_digest_rejected
    (digest : String)
    (hInvalid : isValidAttestationDigest digest = false)
    (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested digest) tauStatus = .errInvalidAttestationDigest := by
  simp [validateTau, hInvalid]

/-- Caso concreto de fronteira: string vazia em `HardwareAttested` é sempre rejeitada. -/
theorem hardwareAttested_literal_empty_rejected (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested "") tauStatus = .errInvalidAttestationDigest := by
  have h : isValidAttestationDigest "" = false := by decide
  exact hardwareAttested_invalid_digest_rejected "" h tauStatus

/-- Caso concreto de fronteira: string contendo apenas espaços em `HardwareAttested` é rejeitada. -/
theorem hardwareAttested_whitespace_only_rejected (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested "   ") tauStatus = .errInvalidAttestationDigest := by
  have h : isValidAttestationDigest "   " = false := by decide
  exact hardwareAttested_invalid_digest_rejected "   " h tauStatus

/-- Testemunha negativa `decide`: digest truncado (16-hex) `"sha256:abcdef0123456789"`
    é rejeitado por `isValidAttestationDigest` e bloqueado em `validateTau`. -/
theorem hardwareAttested_truncated_16hex_rejected :
    isValidAttestationDigest "sha256:abcdef0123456789" = false ∧
      validateTau (.hardwareAttested "sha256:abcdef0123456789") .confirmado ≠ .ok := by
  decide

/-- Testemunha negativa `decide`: digest de 64 zeros `"sha256:0000...0000"`
    é rejeitado por `isValidAttestationDigest` e bloqueado em `validateTau`. -/
theorem hardwareAttested_all_zero_64hex_rejected :
    isValidAttestationDigest "sha256:0000000000000000000000000000000000000000000000000000000000000000" = false ∧
      validateTau
        (.hardwareAttested "sha256:0000000000000000000000000000000000000000000000000000000000000000")
        .confirmado ≠ .ok := by
  decide

/-- `HardwareAttested` com digest hexadecimal de 64 caracteres não-zero é aceito
    para qualquer rótulo `τ`. -/
theorem hardwareAttested_valid_64hex_digest_accepted
    (digest : String)
    (hValid : isValidAttestationDigest digest = true)
    (tauStatus : AcalTauLabel) :
    validateTau (.hardwareAttested digest) tauStatus = .ok := by
  simp [validateTau, hValid]

/-- `CONFIRMADO` exige obrigatoriamente proveniência `HardwareAttested` com digest
    hexadecimal de 64 caracteres (32 bytes) não-zero. -/
theorem confirmado_requires_valid_64hex_hardware_attestation (provenance : AcalProvenance) :
    validateTau provenance .confirmado = .ok ↔
      ∃ digest, provenance = .hardwareAttested digest ∧ isValidAttestationDigest digest = true := by
  cases provenance with
  | inMemorySimulation =>
    simp [validateTau]
  | runtimeHttpObserved =>
    simp [validateTau]
  | hardwareAttested digest =>
    cases h : isValidAttestationDigest digest <;> simp [validateTau, h]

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
  | errRuntimeHttpDisallowsTau =>
    simp
  | errInvalidAttestationDigest =>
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
    com digest hexadecimal de 64 caracteres não-zero E nenhuma lesão ACAL ativa. -/
theorem confirmado_coupling_requires_attested_and_intact
    (provenance : AcalProvenance)
    (lesionMode : AcalLesionMode) :
    validateCoupling provenance .confirmado lesionMode = .ok ↔
      (∃ digest, provenance = .hardwareAttested digest ∧ isValidAttestationDigest digest = true) ∧
        lesionMode = .none := by
  rw [coupling_ok_iff_tau_ok_and_no_lesion, confirmado_requires_valid_64hex_hardware_attestation]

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
  , { caseId := "runtime_http_observed"
      provenance := .runtimeHttpObserved
      digestJson := Option.none }
  , { caseId := "hardware_attested_empty_digest"
      provenance := .hardwareAttested ""
      digestJson := Option.some "" }
  , { caseId := "hardware_attested_whitespace_digest"
      provenance := .hardwareAttested "   "
      digestJson := Option.some "   " }
  , { caseId := "hardware_attested_truncated_digest"
      provenance := .hardwareAttested "sha256:abcdef0123456789"
      digestJson := Option.some "sha256:abcdef0123456789" }
  , { caseId := "hardware_attested_zero_digest"
      provenance := .hardwareAttested "sha256:0000000000000000000000000000000000000000000000000000000000000000"
      digestJson := Option.some "sha256:0000000000000000000000000000000000000000000000000000000000000000" }
  , { caseId := "hardware_attested_valid_digest"
      provenance := .hardwareAttested "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      digestJson := Option.some "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" }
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
