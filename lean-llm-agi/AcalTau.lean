/-
  AcalTau.lean
  SPDX-License-Identifier: MIT

  Formalização estrutural da disciplina epistemológica `τ` e dos pré-requisitos
  de ablação do protocolo ACAL (sem axiomas fenomenais e sem dependência de Mathlib).

  Espelha diretamente o contrato Rust/Python de `acal-ipc/v2`:
  - `TauEpistemicStatus` (5 rótulos canônicos da disciplina `τ`);
  - `AcalProvenance` (`inMemorySimulation` vs. `hardwareAttested`);
  - `AcalProvenance.validateTau` em modo estritamente fail-closed;
  - piso mínimo de seeds determinísticas (`minBaselineSeeds = 20`) e
    configuração canônica (`canonicalBaselineSeeds = 32`).
-/

namespace Arkhe.AcalTau

/-- Classificação epistemológica explícita (disciplina `τ`) associada a métricas,
    limiares e telemetria ACAL. -/
inductive TauEpistemicStatus where
  | confirmado
  | reportado
  | derivado
  | hipotese
  | naoEncontrado
  deriving Repr, DecidableEq, BEq

namespace TauEpistemicStatus

/-- Rótulo textual canônico (em `pt-BR`) da disciplina `τ`. -/
def asLabel : TauEpistemicStatus → String
  | .confirmado    => "CONFIRMADO"
  | .reportado     => "REPORTADO"
  | .derivado      => "DERIVADO"
  | .hipotese      => "HIPÓTESE"
  | .naoEncontrado => "NÃO ENCONTRADO"

end TauEpistemicStatus

/-- Proveniência estrutural obrigatória da telemetria ACAL no envelope `acal-ipc/v2`.
    Separa telemetria simulada em memória de medições com atestação de hardware. -/
inductive AcalProvenance where
  /-- Telemetria produzida por simulação determinística em memória.
      Nunca pode carregar `TauEpistemicStatus.confirmado`. -/
  | inMemorySimulation
  /-- Telemetria respaldada por atestação criptográfica de hardware com digest não vazio. -/
  | hardwareAttested (attestationDigest : String)
  deriving Repr, DecidableEq, BEq

/-- Número mínimo obrigatório de seeds determinísticas para derivação estatística
    multi-seed do baseline ACAL (`n >= 20`). -/
def minBaselineSeeds : Nat := 20

/-- Número canônico de seeds determinísticas usado no baseline reproduzível (`n = 32`). -/
def canonicalBaselineSeeds : Nat := 32

/-- Versão canônica do esquema IPC cross-language ACAL. -/
def acalIpcSchemaVersion : String := "acal-ipc/v2"

/-- Verifica se uma cadeia de caracteres contém ao menos um caractere não-espaço. -/
def hasNonWhitespaceChar (s : String) : Bool :=
  s.toList.any (fun c => !c.isWhitespace)

namespace AcalProvenance

/-- Identificador textual canônico da proveniência no envelope `acal-ipc/v2`. -/
def asLabel : AcalProvenance → String
  | .inMemorySimulation => "in_memory_simulation"
  | .hardwareAttested _ => "hardware_attested"

/-- Valida a compatibilidade epistemológica (`τ`) com a proveniência declarada
    em modo estritamente fail-closed:
    - `inMemorySimulation` aceita apenas `derivado` ou `hipotese`;
    - `hardwareAttested digest` exige `digest` não vazio (após ignorar espaços). -/
def validateTau (provenance : AcalProvenance) (tauStatus : TauEpistemicStatus) : Bool :=
  match provenance with
  | .inMemorySimulation =>
    match tauStatus with
    | .derivado | .hipotese => true
    | .confirmado | .reportado | .naoEncontrado => false
  | .hardwareAttested digest =>
    hasNonWhitespaceChar digest

end AcalProvenance

/-- Verifica o requisito estrutural mínimo de seeds determinísticas (`n >= 20`). -/
def hasSufficientSeeds (seedCount : Nat) : Bool :=
  decide (minBaselineSeeds ≤ seedCount)

/-- Valida conjuntamente proveniência, rótulo `τ` e quantidade de seeds em modo fail-closed. -/
def isValidAcalClaim
    (provenance : AcalProvenance)
    (tauStatus : TauEpistemicStatus)
    (seedCount : Nat) : Bool :=
  provenance.validateTau tauStatus && hasSufficientSeeds seedCount

-- ============================================================================
-- TEOREMAS ESTRUTURAIS FAIL-CLOSED (SEM AXIOMAS FENOMENAIS, ZERO `sorry`)
-- ============================================================================

/-- Regra fail-closed central: simulação em memória NUNCA pode emitir `CONFIRMADO`. -/
theorem inMemory_confirmado_rejected :
    AcalProvenance.validateTau .inMemorySimulation .confirmado = false := by
  decide

/-- Simulação em memória rejeita `REPORTADO` em modo fail-closed. -/
theorem inMemory_reportado_rejected :
    AcalProvenance.validateTau .inMemorySimulation .reportado = false := by
  decide

/-- Simulação em memória rejeita `NÃO ENCONTRADO` em modo fail-closed. -/
theorem inMemory_naoEncontrado_rejected :
    AcalProvenance.validateTau .inMemorySimulation .naoEncontrado = false := by
  decide

/-- Simulação em memória aceita `DERIVADO`. -/
theorem inMemory_derivado_accepted :
    AcalProvenance.validateTau .inMemorySimulation .derivado = true := by
  decide

/-- Simulação em memória aceita `HIPÓTESE`. -/
theorem inMemory_hipotese_accepted :
    AcalProvenance.validateTau .inMemorySimulation .hipotese = true := by
  decide

/-- Caracterização exata: `inMemorySimulation` é válido se, e somente se,
    o rótulo `τ` for `DERIVADO` ou `HIPÓTESE`. -/
theorem inMemory_only_derivado_or_hipotese (tauStatus : TauEpistemicStatus) :
    AcalProvenance.validateTau .inMemorySimulation tauStatus = true ↔
      (tauStatus = .derivado ∨ tauStatus = .hipotese) := by
  cases tauStatus <;> decide

/-- Atestação de hardware com digest vazio falha fechado para qualquer rótulo `τ`. -/
theorem hardware_empty_digest_rejected (tauStatus : TauEpistemicStatus) :
    AcalProvenance.validateTau (.hardwareAttested "") tauStatus = false := by
  cases tauStatus <;> decide

/-- Atestação de hardware com digest composto apenas por espaços falha fechado. -/
theorem hardware_whitespace_digest_rejected (tauStatus : TauEpistemicStatus) :
    AcalProvenance.validateTau (.hardwareAttested "   ") tauStatus = false := by
  cases tauStatus <;> decide

/-- Atestação de hardware com digest não vazio é aceita para qualquer rótulo `τ`. -/
theorem hardware_nonempty_digest_accepted
    (digest : String)
    (tauStatus : TauEpistemicStatus)
    (h_nonempty : hasNonWhitespaceChar digest = true) :
    AcalProvenance.validateTau (.hardwareAttested digest) tauStatus = true := by
  simpa [AcalProvenance.validateTau] using h_nonempty

/-- Nenhum estado pode atingir `CONFIRMADO` sem proveniência `hardwareAttested`
    com `attestationDigest` não vazio (sem promoção indevida de simulação em memória). -/
theorem confirmado_requires_hardware_attested (provenance : AcalProvenance) :
    AcalProvenance.validateTau provenance .confirmado = true →
      ∃ digest, provenance = .hardwareAttested digest ∧ hasNonWhitespaceChar digest = true := by
  cases provenance with
  | inMemorySimulation =>
    intro h
    simp [AcalProvenance.validateTau] at h
  | hardwareAttested digest =>
    intro h
    exact ⟨digest, rfl, by simpa [AcalProvenance.validateTau] using h⟩

/-- Qualquer experimento com menos de 20 seeds (`n < minBaselineSeeds`) falha fechado. -/
theorem insufficient_seeds_rejected (n : Nat) (h : n < minBaselineSeeds) :
    hasSufficientSeeds n = false := by
  unfold hasSufficientSeeds
  exact decide_eq_false (Nat.not_le.mpr h)

/-- O piso exato `n = 20` satisfaz o requisito mínimo de seeds. -/
theorem min_baseline_seeds_sufficient :
    hasSufficientSeeds minBaselineSeeds = true := by
  decide

/-- A configuração canônica (`n = 32`) satisfaz o requisito mínimo de seeds (`32 >= 20`). -/
theorem canonical_seeds_sufficient :
    hasSufficientSeeds canonicalBaselineSeeds = true := by
  decide

/-- Qualquer reivindicação ACAL com `inMemorySimulation + CONFIRMADO` é rejeitada
    independentemente da quantidade de seeds `n`. -/
theorem acal_claim_fail_closed_in_memory_confirmado (n : Nat) :
    isValidAcalClaim .inMemorySimulation .confirmado n = false := by
  simp [isValidAcalClaim, AcalProvenance.validateTau]

/-- Toda reivindicação ACAL válida exige simultaneamente `validateTau = true` e `n >= 20`. -/
theorem acal_claim_requires_min_seeds
    (provenance : AcalProvenance)
    (tauStatus : TauEpistemicStatus)
    (n : Nat)
    (h : isValidAcalClaim provenance tauStatus n = true) :
    provenance.validateTau tauStatus = true ∧ minBaselineSeeds ≤ n := by
  unfold isValidAcalClaim hasSufficientSeeds at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h

-- ============================================================================
-- TESTEMUNHAS DE NÃO-VACUIDADE E CONTRAEXEMPLOS EXECUTÁVEIS
-- ============================================================================

/-- Testemunha concreta de satisfatibilidade de uma reivindicação ACAL válida:
    existe proveniência `hardwareAttested` com digest não vazio, rótulo `CONFIRMADO`
    e contagem canônica de seeds (`canonicalBaselineSeeds = 32`) satisfazendo
    simultaneamente `isValidAcalClaim = true`, `validateTau = true` e `minBaselineSeeds ≤ n`. -/
theorem acal_claim_valid_witness :
    ∃ (provenance : AcalProvenance) (tauStatus : TauEpistemicStatus) (seedCount : Nat),
      isValidAcalClaim provenance tauStatus seedCount = true ∧
      provenance.validateTau tauStatus = true ∧
      minBaselineSeeds ≤ seedCount := by
  refine ⟨.hardwareAttested "sha256:attestation-witness-v2", .confirmado, canonicalBaselineSeeds,
    ?_, ?_, ?_⟩
  · decide
  · decide
  · decide

/-- Contraexemplo executável: telemetria `inMemorySimulation` marcada como `CONFIRMADO`
    é rejeitada em modo fail-closed mesmo com a quantidade canônica de seeds (`n = 32`). -/
theorem acal_in_memory_confirmado_counterexample :
    isValidAcalClaim .inMemorySimulation .confirmado canonicalBaselineSeeds = false := by
  decide

/-- Contraexemplo executável: mesmo com proveniência `hardwareAttested` válida e rótulo
    `CONFIRMADO`, uma execução com `19` seeds (`< minBaselineSeeds = 20`) é rejeitada. -/
theorem acal_insufficient_seeds_counterexample :
    isValidAcalClaim (.hardwareAttested "sha256:attestation-witness-v2") .confirmado 19 = false := by
  decide

end Arkhe.AcalTau
