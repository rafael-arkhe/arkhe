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

/-- Definição de detecção (portão duplo, espelhando `likelihood_kernel.c` e
    `likelihood_analysis.py`): significância global > 2.5σ (2500‰) e
    μ̂ > 0.1 (100_000 ppm). -/
def IsSignal (sig_global_thousandths mu_hat_ppm : Nat) : Prop :=
  sig_global_thousandths > 2500 ∧ mu_hat_ppm > 100_000

/- ---------------------------------------------------------------------------
   2. PROPRIEDADES ARITMÉTICAS E TESTEMUNHA CONSTRUTIVA
   Nota: hipóteses assintóticas (Wilks, Gross-Vitells) são registradas como
   premissas externas em `src/Governance/ASSUMPTIONS.md`.
---------------------------------------------------------------------------- -/

/-- A função de significância é antítona em p: p menor ⇒ σ maior ou igual. -/
theorem ppn_antitone (p1 p2 : Nat) (h : p1 ≤ p2) :
    significanceOf p2 ≤ significanceOf p1 := by
  unfold significanceOf
  exact Nat.sub_le_sub_left h PPM_SCALE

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

/-- Corolário: μ̂ nunca é negativo (Nat). -/
theorem mu_hat_nonneg (r : LikelihoodReport) : 0 ≤ r.mu_hat_ppm := by
  exact Nat.zero_le r.mu_hat_ppm

/-- Corolário: p-value local nunca excede 1 (transitividade de `p_local ≤ p_global ≤ 1`). -/
theorem p_local_le_one (r : LikelihoodReport) : r.p_local_ppm ≤ 1_000_000 := by
  exact Nat.le_trans r.p_local_le_global r.p_global_le_unity

/-- Corolário central: a significância global após a correção look-elsewhere
    NUNCA excede a local — o trial factor só pode reduzir a confiança. -/
theorem global_significance_le_local (r : LikelihoodReport) :
  significanceOf r.p_global_ppm ≤ significanceOf r.p_local_ppm := by
  exact ppn_antitone r.p_local_ppm r.p_global_ppm r.p_local_le_global

/-- Corolário: os escalonadores são positivos (integridade da escala). -/
theorem scales_positive : 0 < PPM_SCALE ∧ 0 < THOUSANDTHS_SCALE := by
  constructor
  · exact (by decide : 0 < PPM_SCALE)
  · exact (by decide : 0 < THOUSANDTHS_SCALE)

/-- Corolário: detecção forte implica significância global > 2.5σ e μ̂ > 0.1. -/
theorem signal_implies_thresholds (sig mu_hat_ppm : Nat)
    (h : IsSignal sig mu_hat_ppm) : 2500 < sig ∧ 100_000 < mu_hat_ppm :=
  h

/-- Corolário: detecção forte implica força de sinal estritamente positiva. -/
theorem signal_implies_positive_mu (sig mu_hat_ppm : Nat)
    (h : IsSignal sig mu_hat_ppm) : 0 < mu_hat_ppm :=
  Nat.lt_trans (by decide) h.2

/-- Corolário: eventos contabilizados não são negativos. -/
theorem events_nonneg (r : LikelihoodReport) : 0 ≤ r.num_events := by
  exact Nat.zero_le r.num_events

end Likelihood