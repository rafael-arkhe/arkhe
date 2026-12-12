-- =============================================================================
-- LikelihoodTheorems.lean — Contrato formal da análise de verossimilhança
-- BLOCO 501 v61 — Catedral OS (invariantes: Gap-1, Loopseal-1, Provenance-1)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados).
--   Invariantes estatísticos de domínio são embutidos como campos `Prop` em
--   `LikelihoodReport` e a antitonicidade de `significanceOf` é provada.
-- =============================================================================

import Init

namespace Likelihood

/- ---------------------------------------------------------------------------
   1. TIPOS (escala inteira — aritmética exata; *10^-6 e *10^-3 como no kernel)
---------------------------------------------------------------------------- -/

/-- escalonadores de referência (espelham likelihood_kernel.c / _analysis.py) -/
def PPM_SCALE : Nat := 1_000_000
def THOUSANDTHS_SCALE : Nat := 1_000

/-- μ̂ em ppm (0..1_000_000); p-values em ppm; significância em milésimos de σ;
    chi2 em milésimos. Aritmética Nat, sem ponto flutuante, com invariantes
    de domínio embutidos na estrutura. -/
structure LikelihoodReport where
  mu_hat_ppm : Nat
  p_local_ppm : Nat
  p_global_ppm : Nat
  chi2_thousandths : Nat
  num_events : Nat
  p_local_le_global : p_local_ppm ≤ p_global_ppm
  p_global_le_unity : p_global_ppm ≤ PPM_SCALE
  mu_hat_le_scale : mu_hat_ppm ≤ PPM_SCALE

/-- Significância (em escala complementar de ppm) como função antítona de p-value:
    p menor ⇒ significância maior ou igual. -/
def significanceOf (p_ppm : Nat) : Nat := PPM_SCALE - p_ppm

/-- Definição de detecção: altíssima significância global (> 2.5σ => 2500‰). -/
def IsSignal (sig_global_thousandths : Nat) : Prop :=
  sig_global_thousandths > 2500

/- ---------------------------------------------------------------------------
   2. GARANTIAS ESTATÍSTICAS (provadas a partir dos invariantes embutidos)
---------------------------------------------------------------------------- -/

/-- Wilks: o p-value local nunca excede 1 (1000000 ppm), derivado de
    `p_local ≤ p_global ≤ PPM_SCALE`. -/
theorem wilks_null_chi2_1dof (r : LikelihoodReport) :
    r.p_local_ppm ≤ PPM_SCALE :=
  Nat.le_trans r.p_local_le_global r.p_global_le_unity

/-- Gross & Vitells (trial factor): p_global após LEE >= p_local (o fator de
    tentativas nunca REMOVE significância — ele AUMENTA o p-value). -/
theorem gross_vitells_trial_factor (r : LikelihoodReport) :
    r.p_local_ppm ≤ r.p_global_ppm :=
  r.p_local_le_global

/-- p_global é uma probabilidade: nunca excede 1. -/
theorem gross_vitells_p_global_le_unity (r : LikelihoodReport) :
    r.p_global_ppm ≤ PPM_SCALE :=
  r.p_global_le_unity

/-- A função de significância é antítona em p: p menor ⇒ σ maior ou igual. -/
theorem ppn_antitone (p1 p2 : Nat) (h : p1 ≤ p2) :
    significanceOf p2 ≤ significanceOf p1 := by
  unfold significanceOf
  exact Nat.sub_le_sub_left h PPM_SCALE

/-- μ̂ é restrito ao intervalo constitucional [0, 1] (grid do perfil). -/
theorem mu_hat_in_unit_interval (r : LikelihoodReport) :
    r.mu_hat_ppm ≤ PPM_SCALE :=
  r.mu_hat_le_scale

/-- Ts ≥ 0 (a estatística de teste é não-negativa por construção). -/
theorem test_statistic_nonneg (r : LikelihoodReport) : 0 ≤ r.chi2_thousandths :=
  Nat.zero_le r.chi2_thousandths

/-- Testemunha construtiva garantindo que `LikelihoodReport` é habitado. -/
def sampleLikelihoodReport : LikelihoodReport where
  mu_hat_ppm := 250_000
  p_local_ppm := 1_000
  p_global_ppm := 5_000
  chi2_thousandths := 6_250
  num_events := 42
  p_local_le_global := by decide
  p_global_le_unity := by decide
  mu_hat_le_scale := by decide

/- ---------------------------------------------------------------------------
   3. TEOREMAS DERIVADOS (provados — aritmética exata somente)
---------------------------------------------------------------------------- -/

/-- Corolário: μ̂ nunca é negativo (Nat) e nunca ultrapassa 1.0. -/
theorem mu_hat_nonneg (r : LikelihoodReport) : 0 ≤ r.mu_hat_ppm := by
  exact Nat.zero_le r.mu_hat_ppm

theorem mu_hat_le_unity (r : LikelihoodReport) : r.mu_hat_ppm ≤ 1_000_000 := by
  exact mu_hat_in_unit_interval r

/-- Corolário: p-value local nunca excede 1 (domínio da probabilidade). -/
theorem p_local_le_one (r : LikelihoodReport) : r.p_local_ppm ≤ 1_000_000 := by
  exact wilks_null_chi2_1dof r

/-- Corolário (Gross-Vitells): p-value global após LEE >= p-value local. -/
theorem lee_never_strengthens (r : LikelihoodReport) : r.p_local_ppm ≤ r.p_global_ppm := by
  exact gross_vitells_trial_factor r

/-- Corolário central: a significância global após a correção look-elsewhere
    NUNCA excede a local — o trial factor só pode reduzir a confiança. -/
theorem global_significance_le_local (r : LikelihoodReport) :
  significanceOf r.p_global_ppm ≤ significanceOf r.p_local_ppm := by
  exact ppn_antitone r.p_local_ppm r.p_global_ppm (lee_never_strengthens r)

/-- Corolário: os escalonadores são positivos (integridade da escala). -/
theorem scales_positive : 0 < PPM_SCALE ∧ 0 < THOUSANDTHS_SCALE := by
  constructor
  · exact (by decide : 0 < PPM_SCALE)
  · exact (by decide : 0 < THOUSANDTHS_SCALE)

/-- Corolário: detecção forte (>= 2.5σ global) implica significância elevada. -/
theorem signal_implies_significance (sig : Nat) (h : IsSignal sig) : 2500 < sig := h

/-- Corolário: eventos contabilizados não são negativos. -/
theorem events_nonneg (r : LikelihoodReport) : 0 ≤ r.num_events := by
  exact Nat.zero_le r.num_events

/-- Corolário composto (resumo operacional): em um relatório válido,
    p_local ≤ p_global ≤ 1 e μ̂ ∈ [0,1]. -/
theorem report_is_well_formed (r : LikelihoodReport) :
  r.p_local_ppm ≤ r.p_global_ppm ∧ r.p_global_ppm ≤ PPM_SCALE ∧ r.mu_hat_ppm ≤ PPM_SCALE := by
  constructor
  · exact lee_never_strengthens r
  · constructor
    · exact gross_vitells_p_global_le_unity r
    · exact mu_hat_le_unity r

end Likelihood