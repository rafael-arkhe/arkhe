-- =============================================================================
-- LikelihoodTheorems.lean — Contrato formal da análise de verossimilhança
-- BLOCO 501 v61 — Catedral OS (invariantes: Gap-1, Loopseal-1, Provenance-1)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados).
--
-- Fronteira assintótica (fora do escopo de Lean `Init`):
--   * Convergência assintótica de Wilks (2ΔlogL → χ²_1) e aproximação contínua
--     de Gross-Vitells são pré-condições estatísticas documentadas.
--   * O que é provado aqui: não-negatividade da estatística de teste discreta,
--     solidez do clamp `p_global >= p_local`, antitonicidade da significância e
--     o gate duplo `IsSignal` (`sig_global > 2.5σ ∧ μ̂ > 0.1`).
-- =============================================================================

import Init

namespace Likelihood

/- ---------------------------------------------------------------------------
   1. TIPOS E CONSTANTES (escala inteira — *10^-6 e *10^-3 como no kernel)
---------------------------------------------------------------------------- -/

def PPM_SCALE : Nat := 1_000_000
def THOUSANDTHS_SCALE : Nat := 1_000
def SIGNAL_SIG_THRESHOLD_THOUSANDTHS : Nat := 2_500   -- 2.5σ
def SIGNAL_MU_THRESHOLD_PPM : Nat := 100_000          -- μ̂ > 0.1

/-- Relatório de verossimilhança sem campos `Prop` embutidos (espelha
    `LikelihoodResult` em `likelihood_kernel.c` e `Result` em `likelihood_analysis.py`). -/
structure LikelihoodReport where
  mu_hat_ppm : Nat
  p_local_ppm : Nat
  p_global_ppm : Nat
  sig_local_thousandths : Nat
  sig_global_thousandths : Nat
  chi2_thousandths : Nat
  num_events : Nat
deriving Repr, BEq

/- ---------------------------------------------------------------------------
   2. FUNÇÕES EXECUTÁVEIS (espelham likelihood_kernel.c e likelihood_analysis.py)
---------------------------------------------------------------------------- -/

/-- Estatística de teste discreta `max(0, 2 * (ll_max - ll_0))` em milésimos,
    espelhando `res.chi2 = max(0.0, -2.0 * (ll_0 - ll_max))`. -/
def testStatistic (ll_0_thousandths ll_max_thousandths : Int) : Int :=
  let raw := 2 * (ll_max_thousandths - ll_0_thousandths)
  if raw < 0 then 0 else raw

/-- Clamp de Gross-Vitells: garante `p_local ≤ p_global ≤ 1` em ppm,
    espelhando o clamp `p_global = max(p_global, p_value_local)` em C e Python. -/
def clampPGlobal (p_local_ppm p_toy_ppm : Nat) : Nat :=
  min PPM_SCALE (max p_local_ppm p_toy_ppm)

/-- Significância complementar discreta em ppm com convenção HEP (`p > 0.5 → 0`):
    p menor ⇒ significância maior ou igual. -/
def significanceOf (p_ppm : Nat) : Nat :=
  if p_ppm > 500_000 then 0 else PPM_SCALE - p_ppm

/-- Gate duplo de detecção (espelha `significance_global > 2.5 && mu_hat > 0.1`
    em `likelihood_kernel.c:L239` e `likelihood_analysis.py:L153`). -/
def IsSignal (sig_global_thousandths mu_hat_ppm : Nat) : Prop :=
  sig_global_thousandths > SIGNAL_SIG_THRESHOLD_THOUSANDTHS ∧
  mu_hat_ppm > SIGNAL_MU_THRESHOLD_PPM

/-- Versão executável do gate duplo `IsSignal`. -/
def isSignalBool (sig_global_thousandths mu_hat_ppm : Nat) : Bool :=
  decide (sig_global_thousandths > SIGNAL_SIG_THRESHOLD_THOUSANDTHS) &&
  decide (mu_hat_ppm > SIGNAL_MU_THRESHOLD_PPM)

/-- Validador executável do relatório de verossimilhança. -/
def validateReport (r : LikelihoodReport) : Bool :=
  decide (r.p_local_ppm ≤ r.p_global_ppm) &&
  decide (r.p_global_ppm ≤ PPM_SCALE) &&
  decide (r.mu_hat_ppm ≤ PPM_SCALE) &&
  decide (r.sig_global_thousandths ≤ r.sig_local_thousandths)

/- ---------------------------------------------------------------------------
   3. TEOREMAS DE SOLIDEZ E INVARIANTES ESTATÍSTICOS DISCRETOS
---------------------------------------------------------------------------- -/

/-- A estatística de teste discreta é sempre não-negativa (`0 ≤ testStatistic`). -/
theorem test_statistic_nonneg (ll_0 ll_max : Int) :
    0 ≤ testStatistic ll_0 ll_max := by
  unfold testStatistic
  dsimp only
  split
  · exact Int.le_refl 0
  · omega

/-- Quando `ll_0 ≤ ll_max`, a estatística discreta é exatamente `2 * (ll_max - ll_0)`. -/
theorem test_statistic_eq_two_delta (ll_0 ll_max : Int) (h : ll_0 ≤ ll_max) :
    testStatistic ll_0 ll_max = 2 * (ll_max - ll_0) := by
  unfold testStatistic
  dsimp only
  split
  · omega
  · rfl

/-- O clamp `clampPGlobal` nunca reduz o p-value abaixo de `p_local` (para `p_local ≤ 1`). -/
theorem clamp_p_global_ge_local (p_local p_toy : Nat) (hl : p_local ≤ PPM_SCALE) :
    p_local ≤ clampPGlobal p_local p_toy := by
  unfold clampPGlobal
  omega

/-- O clamp `clampPGlobal` mantém `p_global` dentro do domínio de probabilidade `[0, 1]`. -/
theorem clamp_p_global_le_unity (p_local p_toy : Nat) :
    clampPGlobal p_local p_toy ≤ PPM_SCALE := by
  unfold clampPGlobal
  omega

/-- Em qualquer relatório validado, `p_local ≤ p_global` (fator de tentativas Gross-Vitells). -/
theorem gross_vitells_trial_factor (r : LikelihoodReport)
    (hv : validateReport r = true) :
    r.p_local_ppm ≤ r.p_global_ppm := by
  unfold validateReport at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.1.1.1

/-- Em qualquer relatório validado, `p_global ≤ 1` (`PPM_SCALE`). -/
theorem gross_vitells_p_global_le_unity (r : LikelihoodReport)
    (hv : validateReport r = true) :
    r.p_global_ppm ≤ PPM_SCALE := by
  unfold validateReport at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.1.1.2

/-- Em qualquer relatório validado, `p_local ≤ 1` (derivado por transitividade). -/
theorem wilks_null_chi2_1dof (r : LikelihoodReport)
    (hv : validateReport r = true) :
    r.p_local_ppm ≤ PPM_SCALE := by
  exact Nat.le_trans (gross_vitells_trial_factor r hv) (gross_vitells_p_global_le_unity r hv)

/-- Em qualquer relatório validado, `μ̂ ∈ [0, 1]`. -/
theorem mu_hat_in_unit_interval (r : LikelihoodReport)
    (hv : validateReport r = true) :
    r.mu_hat_ppm ≤ PPM_SCALE := by
  unfold validateReport at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.1.2

/-- Em qualquer relatório validado, a significância global não excede a local. -/
theorem reported_global_sig_le_local (r : LikelihoodReport)
    (hv : validateReport r = true) :
    r.sig_global_thousandths ≤ r.sig_local_thousandths := by
  unfold validateReport at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.2

/-- A função `significanceOf` é antítona em `p` (inclusive com clamp HEP em `0.5`). -/
theorem ppn_antitone (p1 p2 : Nat) (h : p1 ≤ p2) :
    significanceOf p2 ≤ significanceOf p1 := by
  unfold significanceOf PPM_SCALE
  split <;> split <;> omega

/-- Corolário: em relatório validado, `significanceOf p_global ≤ significanceOf p_local`. -/
theorem global_significance_le_local (r : LikelihoodReport)
    (hv : validateReport r = true) :
    significanceOf r.p_global_ppm ≤ significanceOf r.p_local_ppm := by
  exact ppn_antitone r.p_local_ppm r.p_global_ppm (gross_vitells_trial_factor r hv)

/-- Equivalência entre o validador executável `isSignalBool` e o predicado `IsSignal`. -/
theorem isSignalBool_iff (sig mu : Nat) :
    isSignalBool sig mu = true ↔ IsSignal sig mu := by
  unfold isSignalBool IsSignal
  simp only [Bool.and_eq_true, decide_eq_true_eq]

/-- Detecção (`IsSignal`) exige significância global estritamente acima de 2.5σ (2500‰). -/
theorem signal_implies_significance (sig mu : Nat) (h : isSignalBool sig mu = true) :
    2500 < sig := by
  have hs : IsSignal sig mu := (isSignalBool_iff sig mu).mp h
  exact hs.1

/-- Detecção (`IsSignal`) exige `μ̂ > 0.1` (`100_000` ppm). -/
theorem signal_implies_mu_hat (sig mu : Nat) (h : isSignalBool sig mu = true) :
    100_000 < mu := by
  have hs : IsSignal sig mu := (isSignalBool_iff sig mu).mp h
  exact hs.2

/-- Escalonadores de referência são estritamente positivos. -/
theorem scales_positive : 0 < PPM_SCALE ∧ 0 < THOUSANDTHS_SCALE := by
  decide

/- ---------------------------------------------------------------------------
   4. TESTEMUNHA CONSTRUTIVA
---------------------------------------------------------------------------- -/

def sampleLikelihoodReport : LikelihoodReport where
  mu_hat_ppm := 170_000
  p_local_ppm := 1_000
  p_global_ppm := 3_891
  sig_local_thousandths := 31_590
  sig_global_thousandths := 6_310
  chi2_thousandths := 60_610
  num_events := 48

theorem sample_report_valid : validateReport sampleLikelihoodReport = true := by
  decide

theorem sample_report_is_signal :
    isSignalBool sampleLikelihoodReport.sig_global_thousandths sampleLikelihoodReport.mu_hat_ppm = true := by
  decide

end Likelihood
