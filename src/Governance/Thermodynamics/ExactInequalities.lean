-- =============================================================================
-- ExactInequalities.lean — Núcleo formal executável de Termodinâmica (BLOCO 485)
-- Catedral OS (invariantes: Gap-1, Loopseal-3)
-- Status: VERIFIED (`import Init` apenas, zero `sorry`, zero axiomas customizados,
--   zero campos `Prop` embutidos).
-- =============================================================================

import Init

namespace Thermodynamics

/- ---------------------------------------------------------------------------
   1. TIPOS DO CONTRATO (dados puros, sem campos Prop embutidos)
---------------------------------------------------------------------------- -/

structure Workbench where
  energyCut : Nat   -- corte de energia dedicado à etapa
  bitsErased : Nat  -- bits apagados na etapa (Landauer: energyCut ≥ bitsErased)
deriving DecidableEq, Repr

/-- Predicado formal do limite de Landauer (2ª lei). -/
def ValidWorkbench (w : Workbench) : Prop :=
  w.energyCut ≥ w.bitsErased

/-- Ledger acumulado dos cortes (Loopseal-3: rastro completo por etapa). -/
def cumulativeCuts (steps : List Nat) : Nat := steps.sum

/- ---------------------------------------------------------------------------
   2. VALIDADORES EXECUTÁVEIS E PONTOS DE ENTRADA C (`@[export]`)
---------------------------------------------------------------------------- -/

def validateLandauer (w : Workbench) : Bool :=
  decide (w.bitsErased ≤ w.energyCut)

/-- Verifica 2ª lei (Landauer): `energy_cut ≥ bits_erased`. -/
@[export arkhe_thermo_validate_landauer]
def validateLandauerC (energy_cut bits_erased : UInt64) : Bool :=
  bits_erased ≤ energy_cut

/-- Verifica acumulação monotônica sem overflow em `uint64_t`:
    `prev_total + energy_cut ≥ prev_total`. -/
@[export arkhe_thermo_validate_monotonic_step]
def validateMonotonicStepC (prev_total energy_cut : UInt64) : Bool :=
  prev_total ≤ prev_total + energy_cut

/-- Corolário aritmético em `uint64_t`: sem overflow na soma e `(a + b) / 2 ≤ a + b`. -/
@[export arkhe_thermo_mean_div_le_self]
def meanDivLeSelfC (a b : UInt64) : Bool :=
  let sum := a + b
  (a ≤ sum) && (sum / 2 ≤ sum)

/- ---------------------------------------------------------------------------
   3. TEOREMAS DE CORREÇÃO (SOUNDNESS) E DESIGUALDADES EXATAS
---------------------------------------------------------------------------- -/

theorem validateLandauer_sound (w : Workbench) :
    validateLandauer w = true ↔ ValidWorkbench w := by
  unfold validateLandauer ValidWorkbench
  simp [decide_eq_true_eq]

theorem validateLandauerC_sound (energy_cut bits_erased : UInt64) :
    validateLandauerC energy_cut bits_erased = true ↔
      bits_erased.toNat ≤ energy_cut.toNat := by
  unfold validateLandauerC
  simp [UInt64.le_iff_toNat_le]

theorem validateMonotonicStepC_sound (prev_total energy_cut : UInt64) :
    validateMonotonicStepC prev_total energy_cut = true ↔
      prev_total.toNat + energy_cut.toNat < UInt64.size := by
  unfold validateMonotonicStepC
  simp only [decide_eq_true_eq, UInt64.le_iff_toNat_le, UInt64.toNat_add]
  have hp : prev_total.toNat < 2 ^ 64 := prev_total.toBitVec.isLt
  have he : energy_cut.toNat < 2 ^ 64 := energy_cut.toBitVec.isLt
  have hsize : UInt64.size = 2 ^ 64 := rfl
  rw [hsize]
  omega

theorem landauer_erasure_cost (w : Workbench) (hv : validateLandauer w = true) :
    w.energyCut ≥ w.bitsErased :=
  (validateLandauer_sound w).mp hv

theorem energy_cut_nonneg (w : Workbench) : 0 ≤ w.energyCut :=
  Nat.zero_le w.energyCut

theorem bits_erased_nonneg (w : Workbench) : 0 ≤ w.bitsErased :=
  Nat.zero_le w.bitsErased

theorem cumulative_cuts_nonneg (steps : List Nat) : 0 ≤ cumulativeCuts steps :=
  Nat.zero_le (cumulativeCuts steps)

theorem ledger_monotone (xs ys : List Nat) :
    cumulativeCuts xs ≤ cumulativeCuts (xs ++ ys) := by
  unfold cumulativeCuts
  rw [List.sum_append]
  exact Nat.le_add_right xs.sum ys.sum

theorem mean_div_le_self (a b : Nat) : (a + b) / 2 ≤ a + b :=
  Nat.div_le_self (a + b) 2

def sampleWorkbench : Workbench :=
  { energyCut := 8, bitsErased := 4 }

theorem sample_workbench_valid : validateLandauer sampleWorkbench = true := by
  decide

end Thermodynamics
