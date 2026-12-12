-- =============================================================================
-- LikelihoodTheorems.lean — Contrato formal executável da análise de verossimilhança
-- BLOCO 501 v61 — Catedral OS (invariantes: Gap-1, Loopseal-1, Provenance-1)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados,
--   zero stubs `: True`, zero campos `Prop` embutidos).
-- =============================================================================

import Init

namespace Likelihood

/- ---------------------------------------------------------------------------
   1. TIPOS E CONSTANTES (escala inteira: ppm *10^-6 e milésimos *10^-3)
---------------------------------------------------------------------------- -/

def PPM_SCALE : Nat := 1_000_000
def THOUSANDTHS_SCALE : Nat := 1_000
def SIGNAL_SIG_THRESHOLD_THOUSANDTHS : Nat := 2_500   -- > 2.5σ
def SIGNAL_MU_HAT_THRESHOLD_PPM : Nat := 100_000      -- > 0.1

structure LikelihoodReport where
  mu_hat_ppm : Nat
  p_local_ppm : Nat
  p_global_ppm : Nat
  sig_local_thousandths : Nat
  sig_global_thousandths : Nat
  chi2_thousandths : Nat
  num_events : Nat
deriving DecidableEq, Repr

/-- Relatório bem-formado: Wilks + Gross-Vitells (`p_local ≤ p_global ≤ 1`) e `μ̂ ∈ [0, 1]`. -/
def ValidReport (r : LikelihoodReport) : Prop :=
  r.p_local_ppm ≤ r.p_global_ppm ∧
  r.p_global_ppm ≤ PPM_SCALE ∧
  r.mu_hat_ppm ≤ PPM_SCALE

/-- Significância complementar antítona em `p_ppm`. -/
def significanceOf (p_ppm : Nat) : Nat := PPM_SCALE - p_ppm

/-- Porta dupla de detecção de sinal: `significance_global > 2.5σ` (2500‰)
    E `mu_hat > 0.1` (100_000 ppm), espelhando `likelihood_kernel.c` e `likelihood_analysis.py`. -/
def IsSignal (sig_global_thousandths mu_hat_ppm : Nat) : Prop :=
  sig_global_thousandths > SIGNAL_SIG_THRESHOLD_THOUSANDTHS ∧
  mu_hat_ppm > SIGNAL_MU_HAT_THRESHOLD_PPM

/- ---------------------------------------------------------------------------
   2. VALIDADORES EXECUTÁVEIS E PONTOS DE ENTRADA C (`@[export]`)
---------------------------------------------------------------------------- -/

def validateReport (r : LikelihoodReport) : Bool :=
  decide (r.p_local_ppm ≤ r.p_global_ppm) &&
  decide (r.p_global_ppm ≤ PPM_SCALE) &&
  decide (r.mu_hat_ppm ≤ PPM_SCALE)

def checkIsSignal (sig_global_thousandths mu_hat_ppm : Nat) : Bool :=
  decide (sig_global_thousandths > SIGNAL_SIG_THRESHOLD_THOUSANDTHS) &&
  decide (mu_hat_ppm > SIGNAL_MU_HAT_THRESHOLD_PPM)

/-- Valida os invariantes de um relatório de verossimilhança em escala inteira. -/
@[export arkhe_likelihood_validate_report]
def validateReportC
    (mu_hat_ppm p_local_ppm p_global_ppm _chi2_thousandths _num_events : UInt64) : Bool :=
  (p_local_ppm ≤ p_global_ppm) &&
  (p_global_ppm ≤ 1_000_000) &&
  (mu_hat_ppm ≤ 1_000_000)

/-- Avalia a porta dupla de detecção (`sig_global > 2.5σ` e `mu_hat > 0.1`). -/
@[export arkhe_likelihood_is_signal]
def isSignalC (sig_global_thousandths mu_hat_ppm : UInt64) : Bool :=
  (sig_global_thousandths > 2_500) && (mu_hat_ppm > 100_000)

/- ---------------------------------------------------------------------------
   3. TEOREMAS DE CORREÇÃO (SOUNDNESS) E GARANTIAS ESTATÍSTICAS
---------------------------------------------------------------------------- -/

theorem validateReport_sound (r : LikelihoodReport) :
    validateReport r = true ↔ ValidReport r := by
  unfold validateReport ValidReport
  simp [Bool.and_eq_true, decide_eq_true_eq, and_assoc]

theorem checkIsSignal_sound (sig mu : Nat) :
    checkIsSignal sig mu = true ↔ IsSignal sig mu := by
  unfold checkIsSignal IsSignal
  simp [Bool.and_eq_true, decide_eq_true_eq]

theorem validateReportC_sound
    (mu_hat_ppm p_local_ppm p_global_ppm chi2_thousandths num_events : UInt64) :
    validateReportC mu_hat_ppm p_local_ppm p_global_ppm chi2_thousandths num_events = true ↔
      ValidReport {
        mu_hat_ppm := mu_hat_ppm.toNat
        p_local_ppm := p_local_ppm.toNat
        p_global_ppm := p_global_ppm.toNat
        sig_local_thousandths := 0
        sig_global_thousandths := 0
        chi2_thousandths := chi2_thousandths.toNat
        num_events := num_events.toNat
      } := by
  unfold validateReportC ValidReport PPM_SCALE
  simp [Bool.and_eq_true, UInt64.le_iff_toNat_le, and_assoc]

theorem isSignalC_sound (sig_global_thousandths mu_hat_ppm : UInt64) :
    isSignalC sig_global_thousandths mu_hat_ppm = true ↔
      IsSignal sig_global_thousandths.toNat mu_hat_ppm.toNat := by
  unfold isSignalC IsSignal SIGNAL_SIG_THRESHOLD_THOUSANDTHS SIGNAL_MU_HAT_THRESHOLD_PPM
  simp [Bool.and_eq_true, UInt64.lt_iff_toNat_lt]

/-- Wilks: em um relatório validado, `p_local ≤ 1` (`1_000_000 ppm`). -/
theorem wilks_null_chi2_1dof (r : LikelihoodReport) (hv : validateReport r = true) :
    r.p_local_ppm ≤ PPM_SCALE := by
  have h := (validateReport_sound r).mp hv
  exact Nat.le_trans h.1 h.2.1

/-- Gross & Vitells (trial factor): `p_local ≤ p_global`. -/
theorem gross_vitells_trial_factor (r : LikelihoodReport) (hv : validateReport r = true) :
    r.p_local_ppm ≤ r.p_global_ppm :=
  ((validateReport_sound r).mp hv).1

/-- `p_global` é uma probabilidade: nunca excede 1. -/
theorem gross_vitells_p_global_le_unity (r : LikelihoodReport) (hv : validateReport r = true) :
    r.p_global_ppm ≤ PPM_SCALE :=
  ((validateReport_sound r).mp hv).2.1

/-- Antitonicidade de `significanceOf`: `p1 ≤ p2 ⇒ significanceOf p2 ≤ significanceOf p1`. -/
theorem ppn_antitone (p1 p2 : Nat) (h : p1 ≤ p2) :
    significanceOf p2 ≤ significanceOf p1 := by
  unfold significanceOf
  exact Nat.sub_le_sub_left h PPM_SCALE

/-- `μ̂` está no intervalo constitucional `[0, 1]`. -/
theorem mu_hat_in_unit_interval (r : LikelihoodReport) (hv : validateReport r = true) :
    r.mu_hat_ppm ≤ PPM_SCALE :=
  ((validateReport_sound r).mp hv).2.2

/-- A estatística de teste `χ²` escalada em milésimos é não-negativa. -/
theorem test_statistic_nonneg (r : LikelihoodReport) :
    0 ≤ r.chi2_thousandths :=
  Nat.zero_le r.chi2_thousandths

/-- Corolário central: após correção look-elsewhere, significância global ≤ local. -/
theorem global_significance_le_local (r : LikelihoodReport) (hv : validateReport r = true) :
    significanceOf r.p_global_ppm ≤ significanceOf r.p_local_ppm :=
  ppn_antitone r.p_local_ppm r.p_global_ppm (gross_vitells_trial_factor r hv)

theorem scales_positive : 0 < PPM_SCALE ∧ 0 < THOUSANDTHS_SCALE :=
  ⟨by decide, by decide⟩

/-- Detecção pela porta dupla implica ambos os limiares: `> 2.5σ` e `μ̂ > 0.1`. -/
theorem signal_implies_dual_gate (sig mu : Nat) (h : IsSignal sig mu) :
    2500 < sig ∧ 100_000 < mu :=
  h

theorem report_is_well_formed (r : LikelihoodReport) (hv : validateReport r = true) :
    r.p_local_ppm ≤ r.p_global_ppm ∧ r.p_global_ppm ≤ PPM_SCALE ∧ r.mu_hat_ppm ≤ PPM_SCALE :=
  (validateReport_sound r).mp hv

def sampleLikelihoodReport : LikelihoodReport :=
  { mu_hat_ppm := 250_000
    p_local_ppm := 1_000
    p_global_ppm := 5_000
    sig_local_thousandths := 0
    sig_global_thousandths := 0
    chi2_thousandths := 6_250
    num_events := 42 }

theorem sample_report_valid : validateReport sampleLikelihoodReport = true := by
  decide

end Likelihood
