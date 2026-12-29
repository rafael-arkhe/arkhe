/- band_iso — concrete finite-lattice instantiation (verified by `lake build`). -/
import band_iso_core

namespace Instance

/-- A finite ring of 3 sites — the ideal lattice / rectangle domain. -/
abbrev FinN : Type := Fin 3

/-- Discrete congruence on the ring site: `a ~ b` iff `a = b`. -/
def discrete : Setoid FinN where
  r := fun a b => a = b
  iseqv := by
    refine ⟨?_, ?_, ?_⟩
    · intro a; rfl
    · intro a b h; exact h.symm
    · intro a b c hab hbc; exact hab.trans hbc

/-- hcov : every site `x` is the image of the representative `x` itself. -/
theorem hcov : forall x : FinN, exists d : FinN, discrete.r d x := by
  intro x
  exact ⟨x, rfl⟩

/-- hfaith : the restricted seam relation IS the discrete congruence. -/
theorem hfaith : forall a b : FinN, discrete.r a b <-> discrete.r a b := by
  intro a b
  rfl

/--
  The band isomorphism on the 3-lattice, both hypotheses fully discharged by
  computation (no `omega`, no `native_decide`, no Mathlib).
-/
noncomputable def bandIsoLattice : Band.Iso (Quotient discrete) (Quotient discrete) :=
  Band.bandIso discrete discrete (fun a => a) hcov hfaith

end Instance