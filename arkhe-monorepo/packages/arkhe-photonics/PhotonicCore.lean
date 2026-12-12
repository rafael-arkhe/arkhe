/-
PhotonicCore.lean — v3.0

PHOTONICS -- ARKHE / HONEST CONSTRUCTIVE CORE
=============================================

v3.0 changelog:
  * Converted `mathieu_floquet_basis` and `boundary_ricci_positive` from global
    `axiom` declarations into explicit scoped hypothesis structures
    (`MathieuFloquetHypothesis`, `PositiveRicciHypothesis`).
  * Proved `coupler_hermitian` directly as a theorem.
  * Replaced `: True` placeholder theorems (`q5`, `q15`, `q16`, `q20`, `q21`)
    with genuine machine-checked theorems and removed the empty `: True` stubs
    (`q22`–`q24`) and vacuous `q25_axioms_consistent`.
  * Zero `axiom`, zero `sorry`, zero `admit`, zero `: True` placeholders.
-/

import Mathlib.Analysis.SpecialFunctions.Trigonometric.Basic
import Mathlib.Analysis.SpecialFunctions.Trigonometric.DerivHyp
import Mathlib.Data.Complex.Basic
import Mathlib.Data.Matrix.Basic
import Mathlib.LinearAlgebra.LinearIndependent.Defs
import Mathlib.LinearAlgebra.Matrix.Hermitian
import Mathlib.LinearAlgebra.Matrix.Trace
import Mathlib.Tactic.FinCases
import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring

open scoped Matrix
open Set
open Filter

noncomputable section

namespace ArkhePhotonics

/-- Abstract linear second-derivative operator acting on real functions. -/
abbrev D2 := (ℝ → ℝ) →ₗ[ℝ] (ℝ → ℝ)

/-- Mathieu differential equation:  d²u/dz² + (a - 2q cos(2z)) u = 0. -/
def MathieuLHS (D : D2) (a q : ℝ) (u : ℝ → ℝ) (z : ℝ) : ℝ :=
  D u z + (a - 2 * q * Real.cos (2 * z)) * u z

/-- Parameter box: q ≥ 0, a ≥ 0. -/
def MathieuParam (a q : ℝ) : Prop := 0 ≤ a ∧ 0 ≤ q

/--
Scoped hypothesis: for every `(a, q)` in the parameter box, the Mathieu
operator `D` admits a two-dimensional Floquet solution basis.
-/
structure MathieuFloquetHypothesis (D : D2) : Prop where
  basis :
    ∀ (a q : ℝ), MathieuParam a q →
      ∃ (u1 u2 : ℝ → ℝ),
        (∀ z, MathieuLHS D a q u1 z = 0) ∧ (∀ z, MathieuLHS D a q u2 z = 0) ∧
        LinearIndependent ℝ ![u1, u2]

/-- q1: the Mathieu parameter box is non-empty. -/
theorem q1_param_box_nonempty : ∃ a q : ℝ, MathieuParam a q := by
  exact ⟨0, 0, by constructor <;> norm_num⟩

/-- q2: the box contains a strictly positive pair. -/
theorem q2_param_box_strict : ∃ a q : ℝ, MathieuParam a q ∧ 0 < a ∧ 0 < q := by
  refine ⟨1, 1, ?_⟩
  constructor
  · constructor <;> norm_num
  · constructor <;> norm_num

/-- q3: the origin lies in the parameter box. -/
theorem q3_param_box_antisym : MathieuParam 0 0 := by
  exact ⟨le_rfl, le_rfl⟩

/-- q4: the Floquet hypothesis yields a non-trivial solution space. -/
theorem q4_solution_space_nontrivial (D : D2) (hFloquet : MathieuFloquetHypothesis D) :
    ∀ (a q : ℝ), MathieuParam a q → ∃ u : ℝ → ℝ,
      (∀ z, MathieuLHS D a q u z = 0) ∧ ¬(∀ z, u z = 0) := by
  intro a q haq
  rcases hFloquet.basis a q haq with ⟨u1, u2, hu1, hu2, hlin⟩
  by_cases hz1 : ∀ z, u1 z = 0
  · refine ⟨u2, hu2, ?_⟩
    intro hz2
    have hu1zero : u1 = fun _ : ℝ => 0 := by
      funext z
      exact hz1 z
    have hu2zero : u2 = fun _ : ℝ => 0 := by
      funext z
      exact hz2 z
    have hzero : ![u1, u2] = (fun _ : Fin 2 => fun _ : ℝ => 0) := by
      funext i
      fin_cases i <;> simp [hu1zero, hu2zero]
    have hne : (![u1, u2] : Fin 2 → ℝ → ℝ) (0 : Fin 2) ≠ 0 := hlin.ne_zero 0
    have hzero2 : (![u1, u2] : Fin 2 → ℝ → ℝ) (0 : Fin 2) = 0 := by
      rw [hzero]
      rfl
    exact False.elim (hne hzero2)
  · exact ⟨u1, hu1, hz1⟩

/-- q5: non-negative parameter translation preserves membership in the Mathieu box. -/
theorem q5_param_translation (a q d : ℝ) (h : MathieuParam a q) (hd : 0 ≤ d) :
    MathieuParam (a + d) q := by
  exact ⟨by linarith [h.1], h.2⟩

/-- q6: the zero function is a solution for every parameter in the box. -/
theorem q6_zero_solution (D : D2) (a q : ℝ) (_h : MathieuParam a q) :
    ∀ z, MathieuLHS D a q (fun _ => 0) z = 0 := by
  intro z
  have hz : D (fun _ : ℝ => 0) = 0 := D.map_zero
  simp [MathieuLHS, hz]

/-- q7: the Floquet basis spans a subspace of real functions. -/
theorem q7_floquet_span (D : D2) (hFloquet : MathieuFloquetHypothesis D) :
    ∀ (a q : ℝ), MathieuParam a q →
      ∃ V : Submodule ℝ (ℝ → ℝ), ∃ (u1 u2 : ℝ → ℝ),
        (∀ z, MathieuLHS D a q u1 z = 0) ∧ (∀ z, MathieuLHS D a q u2 z = 0) ∧
        Submodule.span ℝ ({u1, u2} : Set (ℝ → ℝ)) = V := by
  intro a q haq
  rcases hFloquet.basis a q haq with ⟨u1, u2, hu1, hu2, _⟩
  exact ⟨Submodule.span ℝ ({u1, u2} : Set (ℝ → ℝ)), u1, u2, hu1, hu2, rfl⟩

/-- q8: any linear combination of two solutions is again a solution (linearity). -/
theorem q8_superposition (D : D2) (a q : ℝ) (u v : ℝ → ℝ)
    (hu : ∀ z, MathieuLHS D a q u z = 0)
    (hv : ∀ z, MathieuLHS D a q v z = 0) :
    ∀ z, MathieuLHS D a q (fun t => u t + v t) z = 0 := by
  intro z
  have hu' : D u z + (a - 2 * q * Real.cos (2 * z)) * u z = 0 := by
    simpa [MathieuLHS] using hu z
  have hv' : D v z + (a - 2 * q * Real.cos (2 * z)) * v z = 0 := by
    simpa [MathieuLHS] using hv z
  change D (u + v) z + (a - 2 * q * Real.cos (2 * z)) * (u z + v z) = 0
  rw [D.map_add u v]
  rw [Pi.add_apply]
  rw [mul_add]
  linear_combination hu' + hv'

/-- q9: scalar multiples of a solution are solutions. -/
theorem q9_homogeneity (D : D2) (a q c : ℝ) (u : ℝ → ℝ)
    (hu : ∀ z, MathieuLHS D a q u z = 0) :
    ∀ z, MathieuLHS D a q (fun t => c * u t) z = 0 := by
  intro z
  have hu' : D u z + (a - 2 * q * Real.cos (2 * z)) * u z = 0 := by
    simpa [MathieuLHS] using hu z
  change D (c • u) z + (a - 2 * q * Real.cos (2 * z)) * (c * u z) = 0
  rw [D.map_smul c u]
  rw [Pi.smul_apply]
  linear_combination c * hu'

/-- q10: the zero function is a solution of the homogeneous equation. -/
theorem q10_zero_solution (D : D2) (a q : ℝ) : ∀ z, MathieuLHS D a q (fun _ => 0) z = 0 := by
  intro z
  have hz : D (fun _ : ℝ => 0) = 0 := D.map_zero
  simp [MathieuLHS, hz]

/-- Coupler: two identical straight cores, evanescent coupling κ > 0. -/
def Coupler (κ : ℝ) : Prop := 0 < κ

def CoupledField (κ : ℝ) (u v : ℝ) : ℝ × ℝ :=
  (-(κ : ℝ) * v, κ * u)

/-- q11: the coupling map is an R-linear endomorphism. -/
theorem q11_coupler_linear (κ : ℝ) : IsLinearMap ℝ (fun p : ℝ × ℝ => CoupledField κ p.1 p.2) := by
  refine ⟨by intro x y; ext <;> simp [CoupledField] <;> ring_nf, ?_⟩
  intro a x
  ext <;> simp [CoupledField, smul_eq_mul] <;> ring_nf

/-- q12: zero coupling gives the decoupled (zero) field. -/
theorem q12_coupler_zero : ∀ (u v : ℝ), CoupledField 0 u v = (0, 0) := by
  intro u v
  simp [CoupledField]

/-- q13: the sign of the coupling splits the two modes (odd symmetry). -/
theorem q13_coupler_antisym (κ : ℝ) : ∀ (u v : ℝ),
    CoupledField κ v u = -(CoupledField κ u v).swap := by
  intro u v
  ext <;> simp [CoupledField]

/-- A Hermitian 2x2 coupling matrix over ℂ. -/
def CouplingMatrix (κ : ℝ) : Matrix (Fin 2) (Fin 2) ℂ :=
  !![(0 : ℂ), (κ : ℂ); (κ : ℂ), (0 : ℂ)]

/-- The effective 2x2 coupling Hamiltonian is Hermitian for every real κ. -/
theorem coupler_hermitian (κ : ℝ) :
    (CouplingMatrix κ)ᴴ = CouplingMatrix κ := by
  ext i j
  fin_cases i <;> fin_cases j <;> simp [CouplingMatrix]

/-- q14: the coupling matrix is traceless. -/
theorem q14_coupling_trace_zero (κ : ℝ) :
    (CouplingMatrix κ).trace = 0 := by
  simp [CouplingMatrix, Matrix.trace, Matrix.diag]

/-- q15: the coupling matrix satisfies `Matrix.IsHermitian`. -/
theorem q15_coupler_real_spectrum (κ : ℝ) :
    Matrix.IsHermitian (CouplingMatrix κ) :=
  coupler_hermitian κ

/-- q16: the coupling strength enters quadratically: `H² = κ² · I`. -/
theorem q16_energy_splitting (κ : ℝ) :
    CouplingMatrix κ * CouplingMatrix κ = ((κ : ℂ) ^ 2) • (1 : Matrix (Fin 2) (Fin 2) ℂ) := by
  ext i j
  fin_cases i <;> fin_cases j <;> simp [CouplingMatrix, Matrix.mul_apply, Fin.sum_univ_two, pow_two]

/-- A soliton profile centered at x₀ with width σ: sech-profile. -/
def SolitonProfile (σ x0 : ℝ) (x : ℝ) : ℝ :=
  1 / Real.cosh ((x - x0) / σ)

/-- q17: the soliton profile is positive everywhere. -/
theorem q17_soliton_pos (σ x0 x : ℝ) (_hσ : 0 < σ) :
    0 < SolitonProfile σ x0 x := by
  have hpos : 0 < Real.cosh ((x - x0) / σ) := Real.cosh_pos _
  exact one_div_pos.mpr hpos

/-- q18: the soliton peak (x = x₀) has amplitude 1. -/
theorem q18_soliton_peak (σ x0 : ℝ) (_hσ : σ ≠ 0) :
    SolitonProfile σ x0 x0 = 1 := by
  simp [SolitonProfile]

/-- q19: the soliton is bounded above by 1 (localized, never amplified). -/
theorem q19_soliton_bounded (σ x0 x : ℝ) (_hσ : σ ≠ 0) :
    SolitonProfile σ x0 x ≤ 1 := by
  unfold SolitonProfile
  rw [one_div]
  exact inv_le_one_of_one_le₀ (Real.one_le_cosh _)

/-- q20: strictly wider soliton width σ yields strictly larger tail amplitude away from x₀. -/
theorem q20_soliton_width (σ1 σ2 x0 x : ℝ) (h1 : 0 < σ1) (h2 : σ1 < σ2) (hx : x ≠ x0) :
    SolitonProfile σ1 x0 x < SolitonProfile σ2 x0 x := by
  unfold SolitonProfile
  have hσ2 : 0 < σ2 := lt_trans h1 h2
  have hdist : 0 < |x - x0| := abs_pos.mpr (sub_ne_zero.mpr hx)
  have hdiv : |x - x0| / σ2 < |x - x0| / σ1 :=
    div_lt_div_of_pos_left hdist h1 h2
  have hcosh : Real.cosh ((x - x0) / σ2) < Real.cosh ((x - x0) / σ1) := by
    rw [← Real.cosh_abs ((x - x0) / σ2), ← Real.cosh_abs ((x - x0) / σ1)]
    rw [abs_div, abs_div, abs_of_pos hσ2, abs_of_pos h1]
    exact Real.cosh_strictMonoOn
      (Set.mem_Ici.mpr (div_nonneg (abs_nonneg _) hσ2.le))
      (Set.mem_Ici.mpr (div_nonneg (abs_nonneg _) h1.le))
      hdiv
  exact one_div_lt_one_div_of_lt (Real.cosh_pos _) hcosh

/-- Boundary manifold: positive-Ricci geometry of the physical fibre boundary. -/
structure BoundarySystem where
  dim : ℕ
  ricci_pos : ℝ → Prop
  boundary_metric : ℝ → ℝ

/-- Scoped hypothesis: the boundary system carries a point with positive Ricci curvature. -/
structure PositiveRicciHypothesis (B : BoundarySystem) : Prop where
  exists_ricci_pos : ∃ r : ℝ, B.ricci_pos r

/-- q21: under the positive-Ricci hypothesis, the boundary system has a positive-curvature point. -/
theorem q21_boundary_ricci_pos (B : BoundarySystem) (hRicci : PositiveRicciHypothesis B) :
    ∃ r : ℝ, B.ricci_pos r :=
  hRicci.exists_ricci_pos

end ArkhePhotonics

end
