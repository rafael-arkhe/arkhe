import Init

/-!
# BLOCO 507 — Alicerce Metatrônico
Contrato formal executável do Cubo de Metatron (modelo Nat-escalado em milionésimos).
* Sem Mathlib, zero `sorry`, zero axiomas customizados, zero campos `Prop` embutidos.
* Validadores decidíveis e exportados via `@[export]` para integração em C/Python.
-/

def METATRON_UNIT_SCALE : Nat := 1_000_000

structure MetatronCube where
  handover_millionths : Nat
  norm_millionths : Nat
  steps : Nat
deriving DecidableEq, Repr

/-- Predicado formal de estado válido do Cubo de Metatron:
    probabilidade de handover em `[0, 1]` e norma unitária exata (`1_000_000`). -/
def ValidCube (c : MetatronCube) : Prop :=
  c.handover_millionths ≤ METATRON_UNIT_SCALE ∧
  c.norm_millionths = METATRON_UNIT_SCALE

/-- Relação de evolução unitária de `k` passos: conserva a norma e avança `steps`. -/
def Evolves (c c' : MetatronCube) (k : Nat) : Prop :=
  ValidCube c ∧ ValidCube c' ∧
  c'.norm_millionths = c.norm_millionths ∧
  c'.steps = c.steps + k

/- ---------------------------------------------------------------------------
   1. VALIDADORES EXECUTÁVEIS E PONTOS DE ENTRADA C (`@[export]`)
---------------------------------------------------------------------------- -/

def validateCube (c : MetatronCube) : Bool :=
  decide (c.handover_millionths ≤ METATRON_UNIT_SCALE) &&
  decide (c.norm_millionths = METATRON_UNIT_SCALE)

def validateEvolution (c c' : MetatronCube) (k : Nat) : Bool :=
  validateCube c &&
  validateCube c' &&
  decide (c'.norm_millionths = c.norm_millionths) &&
  decide (c'.steps = c.steps + k)

/-- Valida estado do Cubo de Metatron (`handover ≤ 1_000_000` e `norm == 1_000_000`). -/
@[export arkhe_metatron_validate_cube]
def validateCubeC (handover_millionths norm_millionths : UInt64) : Bool :=
  (handover_millionths ≤ 1_000_000) && (norm_millionths == 1_000_000)

/-- Valida evolução unitária de `k` passos (sem overflow em `steps_before + k`). -/
@[export arkhe_metatron_validate_evolution]
def validateEvolutionC
    (handover_before norm_before steps_before : UInt64)
    (handover_after norm_after steps_after k : UInt64) : Bool :=
  validateCubeC handover_before norm_before &&
  validateCubeC handover_after norm_after &&
  (norm_after == norm_before) &&
  (steps_before ≤ steps_after) &&
  (steps_after - steps_before == k)

/- ---------------------------------------------------------------------------
   2. TEOREMAS DE CORREÇÃO (SOUNDNESS) E INVARIANTES
---------------------------------------------------------------------------- -/

theorem validateCube_sound (c : MetatronCube) :
    validateCube c = true ↔ ValidCube c := by
  unfold validateCube ValidCube
  simp [Bool.and_eq_true, decide_eq_true_eq]

theorem validateEvolution_sound (c c' : MetatronCube) (k : Nat) :
    validateEvolution c c' k = true ↔ Evolves c c' k := by
  unfold validateEvolution Evolves
  simp [Bool.and_eq_true, decide_eq_true_eq, validateCube_sound, and_assoc]

theorem validateCubeC_sound (handover_millionths norm_millionths : UInt64) :
    validateCubeC handover_millionths norm_millionths = true ↔
      handover_millionths.toNat ≤ METATRON_UNIT_SCALE ∧
      norm_millionths.toNat = METATRON_UNIT_SCALE := by
  unfold validateCubeC METATRON_UNIT_SCALE
  simp only [Bool.and_eq_true, decide_eq_true_eq, UInt64.le_iff_toNat_le, beq_iff_eq]
  constructor
  · rintro ⟨h1, h2⟩
    exact ⟨h1, by rw [h2]; rfl⟩
  · rintro ⟨h1, h2⟩
    refine ⟨h1, UInt64.toNat_inj.mp ?_⟩
    simpa using h2

theorem psi0_probability_domain (c : MetatronCube) (hv : validateCube c = true) :
    c.handover_millionths ≤ METATRON_UNIT_SCALE :=
  ((validateCube_sound c).mp hv).1

theorem norm_unit_scaled (c : MetatronCube) (hv : validateCube c = true) :
    c.norm_millionths = METATRON_UNIT_SCALE :=
  ((validateCube_sound c).mp hv).2

theorem unitary_norm_conservation (c c' : MetatronCube) (k : Nat)
    (h : validateEvolution c c' k = true) :
    c'.norm_millionths = c.norm_millionths :=
  ((validateEvolution_sound c c' k).mp h).2.2.1

theorem handover_is_nonnegative (c : MetatronCube) : 0 ≤ c.handover_millionths :=
  Nat.zero_le _

theorem handover_at_most_norm (c : MetatronCube) (hv : validateCube c = true) :
    c.handover_millionths ≤ c.norm_millionths := by
  rw [norm_unit_scaled c hv]
  exact psi0_probability_domain c hv

theorem steps_monotone_under_evolution (c c' : MetatronCube) (k : Nat)
    (h : validateEvolution c c' k = true) :
    c.steps ≤ c'.steps := by
  have hsteps := ((validateEvolution_sound c c' k).mp h).2.2.2
  rw [hsteps]
  exact Nat.le_add_right c.steps k

theorem conserved_norm_is_unit (c c' : MetatronCube) (k : Nat)
    (h : validateEvolution c c' k = true) :
    c'.norm_millionths = METATRON_UNIT_SCALE :=
  ((validateEvolution_sound c c' k).mp h).2.1.2

theorem handover_bounded_after_evolution (c c' : MetatronCube) (k : Nat)
    (h : validateEvolution c c' k = true) :
    c'.handover_millionths ≤ METATRON_UNIT_SCALE :=
  ((validateEvolution_sound c c' k).mp h).2.1.1

def sampleMetatronCube : MetatronCube :=
  { handover_millionths := 500_000, norm_millionths := 1_000_000, steps := 1 }

theorem sample_cube_valid : validateCube sampleMetatronCube = true := by
  decide
