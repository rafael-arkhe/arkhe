-- =============================================================================
-- ExactInequalities.lean — Núcleo formal da Termodinâmica de Informação (BLOCO 485)
-- Catedral OS (invariantes: Gap-1, Loopseal-3)
-- Status: VERIFIED (`import Init` apenas, zero `sorry`, zero axiomas customizados).
--
-- Sem campos `Prop` embutidos: o limite de Landauer e a monotonicidade do ledger
-- são verificados por funções executáveis que espelham `thermodynamics_kernel.c`
-- e `thermodynamics_simulator.py`, com teoremas de solidez provados.
-- =============================================================================

import Init

namespace Thermodynamics

/- ---------------------------------------------------------------------------
   1. TIPOS E FUNÇÕES EXECUTÁVEIS (espelham thermodynamics_kernel.c / _simulator.py)
---------------------------------------------------------------------------- -/

structure WorkStep where
  energyCut : Nat        -- corte de energia dedicado à etapa
  bitsErased : Nat       -- bits apagados na etapa (unidades do ledger Landauer)
deriving Repr, BEq

structure ThermoLedger where
  steps : List WorkStep
  totalEnergy : Nat
  totalBits : Nat
  landauerBreach : Bool
deriving Repr, BEq

/-- Validador executável da 2ª lei (Landauer) para uma etapa individual:
    `energyCut ≥ bitsErased`. -/
def validateStep (s : WorkStep) : Bool :=
  decide (s.bitsErased ≤ s.energyCut)

/-- Ledger vazio inicial. -/
def emptyLedger : ThermoLedger :=
  { steps := [], totalEnergy := 0, totalBits := 0, landauerBreach := false }

/-- Acumula uma etapa no ledger (espelho de `thermo_add` em `thermodynamics_kernel.c`). -/
def addStep (l : ThermoLedger) (s : WorkStep) : ThermoLedger :=
  { steps := l.steps ++ [s]
    totalEnergy := l.totalEnergy + s.energyCut
    totalBits := l.totalBits + s.bitsErased
    landauerBreach := l.landauerBreach || !validateStep s }

/-- Soma acumulada dos cortes de energia (Loopseal-3). -/
def cumulativeCuts (steps : List WorkStep) : Nat :=
  (steps.map WorkStep.energyCut).sum

/-- Soma acumulada dos bits apagados. -/
def cumulativeBits (steps : List WorkStep) : Nat :=
  (steps.map WorkStep.bitsErased).sum

/-- Validador executável do ledger completo: sem violação de Landauer, totais
    consistentes com a lista de etapas e `totalBits ≤ totalEnergy`. -/
def validateLedger (l : ThermoLedger) : Bool :=
  !l.landauerBreach &&
  decide (l.totalEnergy = cumulativeCuts l.steps) &&
  decide (l.totalBits = cumulativeBits l.steps) &&
  decide (l.totalBits ≤ l.totalEnergy)

/- ---------------------------------------------------------------------------
   2. TEOREMAS DE SOLIDEZ E CONSERVAÇÃO
---------------------------------------------------------------------------- -/

/-- Solidez do validador de etapa: `validateStep s = true` implica `s.energyCut ≥ s.bitsErased`. -/
theorem landauer_erasure_cost (s : WorkStep) (hv : validateStep s = true) :
    s.energyCut ≥ s.bitsErased := by
  unfold validateStep at hv
  simp only [decide_eq_true_eq] at hv
  exact hv

/-- Toda violação de Landauer (`energyCut < bitsErased`) é sinalizada por `addStep`. -/
theorem addStep_detects_breach (l : ThermoLedger) (s : WorkStep)
    (hb : s.energyCut < s.bitsErased) :
    (addStep l s).landauerBreach = true := by
  unfold addStep validateStep
  have hfalse : decide (s.bitsErased ≤ s.energyCut) = false := by
    simp only [decide_eq_false_iff_not]
    omega
  simp [hfalse]

/-- Lema auxiliar: `cumulativeCuts` é aditiva ao anexar uma etapa na cauda. -/
theorem cumulativeCuts_append_singleton (steps : List WorkStep) (s : WorkStep) :
    cumulativeCuts (steps ++ [s]) = cumulativeCuts steps + s.energyCut := by
  unfold cumulativeCuts
  simp [List.map_append, List.sum_append]

/-- Lema auxiliar: `cumulativeBits` é aditiva ao anexar uma etapa na cauda. -/
theorem cumulativeBits_append_singleton (steps : List WorkStep) (s : WorkStep) :
    cumulativeBits (steps ++ [s]) = cumulativeBits steps + s.bitsErased := by
  unfold cumulativeBits
  simp [List.map_append, List.sum_append]

/-- Teorema central: anexar uma etapa válida a um ledger válido preserva `validateLedger = true`. -/
theorem addStep_preserves_valid (l : ThermoLedger) (s : WorkStep)
    (hl : validateLedger l = true)
    (hs : validateStep s = true) :
    validateLedger (addStep l s) = true := by
  unfold validateLedger at hl
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hl
  rcases hl with ⟨⟨⟨hnoBreach, hE⟩, hB⟩, hLE⟩
  have hStep : s.bitsErased ≤ s.energyCut := landauer_erasure_cost s hs
  unfold validateLedger addStep
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq]
  refine ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩
  · simp [hnoBreach, hs]
  · rw [cumulativeCuts_append_singleton, hE]
  · rw [cumulativeBits_append_singleton, hB]
  · exact Nat.add_le_add hLE hStep

/-- Monotonicidade do ledger: adicionar uma etapa nunca diminui a energia acumulada. -/
theorem addStep_energy_monotone (l : ThermoLedger) (s : WorkStep) :
    l.totalEnergy ≤ (addStep l s).totalEnergy := by
  unfold addStep
  exact Nat.le_add_right l.totalEnergy s.energyCut

/-- Monotonicidade da soma ao concatenar listas de cortes. -/
theorem ledger_monotone (xs ys : List Nat) :
    xs.sum ≤ (xs ++ ys).sum := by
  rw [List.sum_append]
  exact Nat.le_add_right xs.sum ys.sum

/-- Corolário aritmético exato (espelha `thermo_mean_div_le_self` em `thermodynamics_kernel.c`):
    `(a + b) / 2 ≤ a + b`. -/
theorem mean_div_le_self (a b : Nat) : (a + b) / 2 ≤ a + b := by
  exact Nat.div_le_self (a + b) 2

/- ---------------------------------------------------------------------------
   3. TESTEMUNHAS CONSTRUTIVAS
---------------------------------------------------------------------------- -/

def sampleWorkStep : WorkStep where
  energyCut := 64
  bitsErased := 32

theorem empty_ledger_valid : validateLedger emptyLedger = true := by
  decide

theorem sample_step_valid : validateStep sampleWorkStep = true := by
  decide

end Thermodynamics
