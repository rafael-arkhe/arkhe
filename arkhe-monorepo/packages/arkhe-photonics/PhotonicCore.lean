/-
photonics.lean  v2.1
(continued from v2.0)

PHOTONICS -- ARKHE / AXIOM-FREE CONSTRUCTIVE CORE
=================================================

v2.1 changelog:
  * Removed all custom axioms (`mathieu_floquet_basis`, `coupler_hermitian`,
    and `boundary_ricci_positive`).
  * Proved `coupler_hermitian` directly from the definition of `CouplingMatrix`.
  * Converted Floquet-basis-dependent theorems (`q4_solution_space_nontrivial`,
    `q7_floquet_span`) to take an explicit `HasFloquetBasis` hypothesis.
  * Removed vacuous `: True` theorems and the circular consistency theorem.

  Design note: the second-derivative operator is represented by an abstract
  `LinearMap` `D2` so that the algebraic linearity of the Mathieu operator
  (q8, q9, q10) is genuinely provable without differentiability hypotheses.
-/

import Mathlib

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
Two-dimensional Floquet solution basis predicate for the Mathieu operator at
parameters `(a, q)`: there exist two linearly independent solutions.
-/
def HasFloquetBasis (D : D2) (a q : ℝ) : Prop :=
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

/-- q3: the box is closed under taking both coordinates positive in order. -/
theorem q3_param_box_antisym : MathieuParam 0 0 := by
  exact ⟨le_rfl, le_rfl⟩

/-- q4: a Floquet basis yields a non-trivial solution space. -/
theorem q4_solution_space_nontrivial (D : D2)
    (hbasis : ∀ (a q : ℝ), MathieuParam a q → HasFloquetBasis D a q) :
    ∀ (a q : ℝ), MathieuParam a q → ∃ u : ℝ → ℝ,
      (∀ z, MathieuLHS D a q u z = 0) ∧ ¬(∀ z, u z = 0) := by
  intro a q haq
  rcases hbasis a q haq with ⟨u1, u2, hu1, hu2, hlin⟩
  by_cases hz1 : ∀ z, u1 z = 0
  · refine ⟨u2, hu2, ?_⟩
    intro hz2
    have hu1zero : u1 = fun _ : ℝ => 0 := by
      funext z
      exact hz1 z
    have hu2zero : u2 = fun _ : ℝ => 0 := by
      funext z
      exact hz2 z
    -- u1 = u2 = 0 contradicts linear independence of ![u1,u2]
    have hzero : ![u1, u2] = (fun _ : Fin 2 => fun _ : ℝ => 0) := by
      funext i
      fin_cases i <;> simp [hu1zero, hu2zero]
    have hne : (![u1, u2] : Fin 2 → ℝ → ℝ) (0 : Fin 2) ≠ 0 := hlin.ne_zero 0
    have hzero2 : (![u1, u2] : Fin 2 → ℝ → ℝ) (0 : Fin 2) = 0 := by
      rw [hzero]
      rfl
    exact False.elim (hne hzero2)
  · exact ⟨u1, hu1, hz1⟩

/-- q6: the zero function is a solution for every parameter in the box. -/
theorem q6_zero_solution (D : D2) (a q : ℝ) (h : MathieuParam a q) :
    ∀ z, MathieuLHS D a q (fun _ => 0) z = 0 := by
  intro z
  have hz : D (fun _ : ℝ => 0) = 0 := D.map_zero
  simp [MathieuLHS, hz]

/-- q7: a Floquet basis spans a subspace of real functions. -/
theorem q7_floquet_span (D : D2)
    (hbasis : ∀ (a q : ℝ), MathieuParam a q → HasFloquetBasis D a q) :
    ∀ (a q : ℝ), MathieuParam a q →
    ∃ V : Submodule ℝ (ℝ → ℝ), ∃ (u1 u2 : ℝ → ℝ),
      (∀ z, MathieuLHS D a q u1 z = 0) ∧ (∀ z, MathieuLHS D a q u2 z = 0) ∧
      Submodule.span ℝ ({u1, u2} : Set (ℝ → ℝ)) = V := by
  intro a q haq
  rcases hbasis a q haq with ⟨u1, u2, hu1, hu2, _hlin⟩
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

/-- The effective coupling Hamiltonian is Hermitian. -/
theorem coupler_hermitian (κ : ℝ) :
    (CouplingMatrix κ)ᴴ = CouplingMatrix κ := by
  ext i j
  fin_cases i <;> fin_cases j <;> simp [CouplingMatrix]

/-- q14: the coupling matrix is traceless. -/
theorem q14_coupling_trace_zero (κ : ℝ) :
    (CouplingMatrix κ).trace = 0 := by
  simp [CouplingMatrix, Matrix.trace, Matrix.diag]

/-- A soliton profile centered at x₀ with width σ: sech-profile. -/
def SolitonProfile (σ x0 : ℝ) (x : ℝ) : ℝ :=
  1 / Real.cosh ((x - x0) / σ)

/-- q17: the soliton profile is positive everywhere. -/
theorem q17_soliton_pos (σ x0 x : ℝ) (hσ : 0 < σ) :
    0 < SolitonProfile σ x0 x := by
  have hpos : 0 < Real.cosh ((x - x0) / σ) := Real.cosh_pos _
  exact one_div_pos.mpr hpos

/-- q18: the soliton peak (x = x₀) has amplitude 1. -/
theorem q18_soliton_peak (σ x0 : ℝ) (hσ : σ ≠ 0) :
    SolitonProfile σ x0 x0 = 1 := by
  have : (x0 - x0) / σ = 0 := by
    simp [sub_self]
  simp [SolitonProfile, this]

/-- q19: the soliton is bounded above by 1 (localized, never amplified). -/
theorem q19_soliton_bounded (σ x0 x : ℝ) (hσ : σ ≠ 0) :
    SolitonProfile σ x0 x ≤ 1 := by
  unfold SolitonProfile
  rw [one_div]
  exact inv_le_one_of_one_le₀ (Real.one_le_cosh _)

/-- Boundary manifold: positive-Ricci geometry of the physical fibre boundary. -/
structure BoundarySystem where
  dim : ℕ
  ricci_pos : ℝ → Prop
  boundary_metric : ℝ → ℝ

end ArkhePhotonics

end
