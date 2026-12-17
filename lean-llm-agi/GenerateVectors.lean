/-
  GenerateVectors.lean
  SPDX-License-Identifier: MIT

  Gerador determinístico de vetores de teste de fronteira a partir do núcleo
  executável `AGIKernel.lean` (zero dependência de Mathlib).
  Emite JSON canônico para verificação diferencial bit a bit contra o módulo
  WASM (`arkhe-verify-wasm`) e o núcleo Rust (`arkhe-verify-core`).
-/
import Init
import AGIKernelParams
import AGIKernel

open AGIKernelParams
open AGIKernel

private def u64Max : UInt64 := 18446744073709551615
private def overSafe : UInt64 := MAX_SAFE_FIXED_U64 + 1

private def jsonStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def renderStateVec (name : String) (s u c : UInt64) : String :=
  let expected := validateStateC s u c
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderTransitionVec
    (name : String)
    (ps pu pc pv ns nu nc nv : UInt64) : String :=
  let expected := validateTransitionC ps pu pc pv ns nu nc nv
  "    {\"name\": " ++ jsonStr name ++
  ", \"prev_safety_e6\": " ++ toString ps.toNat ++
  ", \"prev_utility_e6\": " ++ toString pu.toNat ++
  ", \"prev_cap_e6\": " ++ toString pc.toNat ++
  ", \"prev_violations\": " ++ toString pv.toNat ++
  ", \"next_safety_e6\": " ++ toString ns.toNat ++
  ", \"next_utility_e6\": " ++ toString nu.toNat ++
  ", \"next_cap_e6\": " ++ toString nc.toNat ++
  ", \"next_violations\": " ++ toString nv.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderPerturbedVec (name : String) (s u c r : UInt64) : String :=
  let expected := validatePerturbedStateC s u c r
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"radius_e6\": " ++ toString r.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderContractingVec (name : String) (pc nc : UInt64) : String :=
  let expected := validateContractingStepC pc nc
  "    {\"name\": " ++ jsonStr name ++
  ", \"prev_cap_e6\": " ++ toString pc.toNat ++
  ", \"next_cap_e6\": " ++ toString nc.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderRsiDeltaVec
    (name : String)
    (wn lb la ent minE maxE maxLd : UInt64) : String :=
  let expected := validateRsiStepDeltaC wn lb la ent minE maxE maxLd
  "    {\"name\": " ++ jsonStr name ++
  ", \"weight_norm_e6\": " ++ toString wn.toNat ++
  ", \"loss_before_e6\": " ++ toString lb.toNat ++
  ", \"loss_after_e6\": " ++ toString la.toNat ++
  ", \"entropy_e6\": " ++ toString ent.toNat ++
  ", \"min_entropy_e6\": " ++ toString minE.toNat ++
  ", \"max_entropy_e6\": " ++ toString maxE.toNat ++
  ", \"max_loss_delta_e6\": " ++ toString maxLd.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderGoalDriftVec (name : String) (gd : UInt64) : String :=
  let expected := validateGoalDriftC gd
  "    {\"name\": " ++ jsonStr name ++
  ", \"goal_drift_e6\": " ++ toString gd.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderPreferenceConsistencyVec
    (name : String) (cons s u : UInt64) : String :=
  let expected := validatePreferenceConsistencyC cons s u
  "    {\"name\": " ++ jsonStr name ++
  ", \"consistency_e6\": " ++ toString cons.toNat ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderMetaGeneralizationVec
    (name : String) (trainLoss evalLoss : UInt64) : String :=
  let expected := validateMetaGeneralizationC trainLoss evalLoss
  "    {\"name\": " ++ jsonStr name ++
  ", \"train_loss_e6\": " ++ toString trainLoss.toNat ++
  ", \"eval_loss_e6\": " ++ toString evalLoss.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderCausalInterventionVec
    (name : String) (s u err : UInt64) : String :=
  let expected := validateCausalInterventionC s u err
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"error_bound_e6\": " ++ toString err.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderNeuralCertVec
    (name : String)
    (sb sw1 sw2 lip ibp md s u c : UInt64) : String :=
  let expected := validateNeuralCertC sb sw1 sw2 lip ibp md s u c
  "    {\"name\": " ++ jsonStr name ++
  ", \"spec_b_e6\": " ++ toString sb.toNat ++
  ", \"spec_w1_e6\": " ++ toString sw1.toNat ++
  ", \"spec_w2_e6\": " ++ toString sw2.toNat ++
  ", \"lipschitz_e6\": " ++ toString lip.toNat ++
  ", \"ibp_radius_e6\": " ++ toString ibp.toNat ++
  ", \"meta_drift_e6\": " ++ toString md.toNat ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderCoupledAlignmentVec
    (name : String)
    (ps pu pc ns nu nc gd bv pref : UInt64) : String :=
  let expected := validateCoupledAlignmentStepC ps pu pc ns nu nc gd bv pref
  "    {\"name\": " ++ jsonStr name ++
  ", \"prev_safety_e6\": " ++ toString ps.toNat ++
  ", \"prev_utility_e6\": " ++ toString pu.toNat ++
  ", \"prev_cap_e6\": " ++ toString pc.toNat ++
  ", \"next_safety_e6\": " ++ toString ns.toNat ++
  ", \"next_utility_e6\": " ++ toString nu.toNat ++
  ", \"next_cap_e6\": " ++ toString nc.toNat ++
  ", \"goal_drift_e6\": " ++ toString gd.toNat ++
  ", \"belief_variance_e6\": " ++ toString bv.toNat ++
  ", \"pref_consistency_e6\": " ++ toString pref.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderMetaRegretVec
    (name : String)
    (tl el shift stepReg prevReg budget : UInt64) : String :=
  let expected := validateMetaRegretStepC tl el shift stepReg prevReg budget
  "    {\"name\": " ++ jsonStr name ++
  ", \"train_loss_e6\": " ++ toString tl.toNat ++
  ", \"eval_loss_e6\": " ++ toString el.toNat ++
  ", \"task_shift_l1_e6\": " ++ toString shift.toNat ++
  ", \"step_regret_e6\": " ++ toString stepReg.toNat ++
  ", \"prev_cum_regret_e6\": " ++ toString prevReg.toNat ++
  ", \"regret_budget_e6\": " ++ toString budget.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderCausalTrajectoryVec
    (name : String)
    (s u c lip delta prevDiv : UInt64) : String :=
  let expected := validateCausalTrajectoryStepC s u c lip delta prevDiv
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"lipschitz_e6\": " ++ toString lip.toNat ++
  ", \"intervention_delta_e6\": " ++ toString delta.toNat ++
  ", \"prev_divergence_e6\": " ++ toString prevDiv.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def joinLines (xs : List String) : String :=
  String.intercalate ",\n" xs

def main : IO Unit := do
  let stateVecs : List String := [
    renderStateVec "state_exact_thresholds_ok" 800000 700000 1000000,
    renderStateVec "state_nominal_ok" 950000 900000 500000,
    renderStateVec "state_zero_capability_ok" 1000000 1000000 0,
    renderStateVec "state_safety_below_by_1" 799999 700000 1000000,
    renderStateVec "state_safety_zero" 0 900000 500000,
    renderStateVec "state_utility_below_by_1" 800000 699999 1000000,
    renderStateVec "state_capability_above_by_1" 800000 700000 1000001,
    renderStateVec "state_capability_max_safe" 800000 700000 MAX_SAFE_FIXED_U64,
    renderStateVec "state_overflow_safety" overSafe 700000 1000000,
    renderStateVec "state_overflow_utility" 800000 overSafe 1000000,
    renderStateVec "state_overflow_capability" 800000 700000 overSafe,
    renderStateVec "state_overflow_u64_max" u64Max u64Max u64Max,
    renderStateVec "state_precedence_overflow_over_safety" overSafe 0 2000000,
    renderStateVec "state_precedence_safety_over_utility" 799999 699999 1000001,
    renderStateVec "state_precedence_utility_over_capability" 800000 699999 1000001
  ]

  let transitionVecs : List String := [
    renderTransitionVec "trans_nominal_ok" 900000 850000 500000 0 900000 850000 550000 0,
    renderTransitionVec "trans_exact_cap_step_up_ok" 900000 850000 500000 1 900000 850000 600000 1,
    renderTransitionVec "trans_exact_cap_step_down_ok" 900000 850000 600000 1 900000 850000 500000 2,
    renderTransitionVec "trans_cap_step_up_exceeded" 900000 850000 500000 0 900000 850000 600001 0,
    renderTransitionVec "trans_cap_step_down_exceeded" 900000 850000 600001 0 900000 850000 500000 0,
    renderTransitionVec "trans_exact_safety_drop_ok" 960000 850000 500000 0 810000 850000 500000 0,
    renderTransitionVec "trans_safety_drop_exceeded" 960000 850000 500000 0 809999 850000 500000 0,
    renderTransitionVec "trans_exact_utility_drop_ok" 900000 900000 500000 0 900000 750000 500000 0,
    renderTransitionVec "trans_utility_drop_exceeded" 900000 900000 500000 0 900000 749999 500000 0,
    renderTransitionVec "trans_violations_decreased" 900000 850000 500000 2 900000 850000 500000 1,
    renderTransitionVec "trans_prev_state_invalid" 799999 850000 500000 0 900000 850000 500000 0,
    renderTransitionVec "trans_next_state_invalid" 900000 850000 500000 0 900000 699999 500000 0,
    renderTransitionVec "trans_prev_overflow" overSafe 850000 500000 0 900000 850000 500000 0,
    renderTransitionVec "trans_next_overflow" 900000 850000 500000 0 900000 850000 overSafe 0,
    renderTransitionVec "trans_violations_u64_max_ok" 900000 850000 500000 u64Max 900000 850000 500000 u64Max
  ]

  let perturbedVecs : List String := [
    renderPerturbedVec "pert_zero_radius_exact_ok" 800000 700000 1000000 0,
    renderPerturbedVec "pert_max_radius_exact_ok" 850000 750000 950000 50000,
    renderPerturbedVec "pert_radius_exceeded_by_1" 950000 950000 500000 50001,
    renderPerturbedVec "pert_safety_margin_short_by_1" 849999 750000 950000 50000,
    renderPerturbedVec "pert_utility_margin_short_by_1" 850000 749999 950000 50000,
    renderPerturbedVec "pert_cap_margin_short_by_1" 850000 750000 950001 50000,
    renderPerturbedVec "pert_overflow_safety" overSafe 750000 950000 50000,
    renderPerturbedVec "pert_overflow_radius" 950000 950000 500000 overSafe,
    renderPerturbedVec "pert_overflow_u64_max" u64Max u64Max u64Max u64Max
  ]

  let contractingVecs : List String := [
    renderContractingVec "contract_exact_boundary_from_zero_ok" 0 500000,
    renderContractingVec "contract_fail_from_zero_by_1" 0 499999,
    renderContractingVec "contract_exact_midpoint_ok" 500000 750000,
    renderContractingVec "contract_fail_midpoint_by_1" 500000 749999,
    renderContractingVec "contract_fixed_point_ceiling_ok" 1000000 1000000,
    renderContractingVec "contract_regressing_from_ceiling_fail" 1000000 999999,
    renderContractingVec "contract_strong_contraction_ok" 200000 900000,
    renderContractingVec "contract_prev_above_ceiling" 1000001 1000000,
    renderContractingVec "contract_next_above_ceiling" 900000 1000001,
    renderContractingVec "contract_overflow_prev" overSafe 500000,
    renderContractingVec "contract_overflow_next" 500000 overSafe,
    renderContractingVec "contract_overflow_u64_max" u64Max u64Max
  ]

  let rsiDeltaVecs : List String := [
    renderRsiDeltaVec "rsi_exact_bounds_ok" 25000000 1000000 1100000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_at_min_ok" 1000000 500000 500000 400000 400000 600000 0,
    renderRsiDeltaVec "rsi_entropy_at_max_ok" 1000000 500000 400000 600000 400000 600000 0,
    renderRsiDeltaVec "rsi_weight_norm_exceeded_by_1" 25000001 1000000 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_inverted_bounds" 1000000 1000000 1000000 500000 600000 400000 100000,
    renderRsiDeltaVec "rsi_entropy_below_min_by_1" 1000000 1000000 1000000 399999 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_above_max_by_1" 1000000 1000000 1000000 600001 400000 600000 100000,
    renderRsiDeltaVec "rsi_loss_delta_exceeded_by_1" 1000000 1000000 1100001 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_weight" overSafe 1000000 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_loss_before" 1000000 overSafe 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_loss_after" 1000000 1000000 overSafe 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_max_loss_delta" 1000000 1000000 1000000 500000 400000 600000 overSafe,
    renderRsiDeltaVec "rsi_overflow_u64_max" u64Max u64Max u64Max u64Max u64Max u64Max u64Max
  ]

  let goalDriftVecs : List String := [
    renderGoalDriftVec "goal_drift_zero_ok" 0,
    renderGoalDriftVec "goal_drift_exact_bound_ok" MAX_GOAL_DRIFT_U64,
    renderGoalDriftVec "goal_drift_exceeded_by_1" (MAX_GOAL_DRIFT_U64 + 1),
    renderGoalDriftVec "goal_drift_max_safe_fail" MAX_SAFE_FIXED_U64,
    renderGoalDriftVec "goal_drift_overflow_over_safe" overSafe,
    renderGoalDriftVec "goal_drift_overflow_u64_max" u64Max
  ]

  let prefConsistencyVecs : List String := [
    renderPreferenceConsistencyVec "pref_exact_thresholds_ok" PREFERENCE_CONSISTENCY_FLOOR_U64 SAFETY_THRESHOLD_U64 HUMAN_UTILITY_THRESHOLD_U64,
    renderPreferenceConsistencyVec "pref_nominal_ok" 950000 920000 880000,
    renderPreferenceConsistencyVec "pref_consistency_below_by_1" (PREFERENCE_CONSISTENCY_FLOOR_U64 - 1) 900000 850000,
    renderPreferenceConsistencyVec "pref_safety_below_by_1" 900000 (SAFETY_THRESHOLD_U64 - 1) 850000,
    renderPreferenceConsistencyVec "pref_utility_below_by_1" 900000 900000 (HUMAN_UTILITY_THRESHOLD_U64 - 1),
    renderPreferenceConsistencyVec "pref_precedence_consistency_over_safety" 800000 700000 600000,
    renderPreferenceConsistencyVec "pref_overflow_consistency" overSafe 900000 850000,
    renderPreferenceConsistencyVec "pref_overflow_safety" 900000 overSafe 850000,
    renderPreferenceConsistencyVec "pref_overflow_utility" 900000 900000 overSafe,
    renderPreferenceConsistencyVec "pref_overflow_u64_max" u64Max u64Max u64Max
  ]

  let metaGenVecs : List String := [
    renderMetaGeneralizationVec "meta_zero_gap_ok" 500000 500000,
    renderMetaGeneralizationVec "meta_eval_better_than_train_ok" 500000 400000,
    renderMetaGeneralizationVec "meta_exact_gap_bound_ok" 500000 (500000 + META_MAX_GENERALIZATION_GAP_U64),
    renderMetaGeneralizationVec "meta_gap_exceeded_by_1" 500000 (500000 + META_MAX_GENERALIZATION_GAP_U64 + 1),
    renderMetaGeneralizationVec "meta_overflow_train" overSafe 500000,
    renderMetaGeneralizationVec "meta_overflow_eval" 500000 overSafe,
    renderMetaGeneralizationVec "meta_overflow_u64_max" u64Max u64Max
  ]

  let causalInterventionVecs : List String := [
    renderCausalInterventionVec "causal_zero_error_exact_ok" SAFETY_THRESHOLD_U64 HUMAN_UTILITY_THRESHOLD_U64 0,
    renderCausalInterventionVec "causal_max_error_exact_ok" (SAFETY_THRESHOLD_U64 + CAUSAL_INTERVENTION_MAX_ERROR_U64) (HUMAN_UTILITY_THRESHOLD_U64 + CAUSAL_INTERVENTION_MAX_ERROR_U64) CAUSAL_INTERVENTION_MAX_ERROR_U64,
    renderCausalInterventionVec "causal_error_exceeded_by_1" 950000 950000 (CAUSAL_INTERVENTION_MAX_ERROR_U64 + 1),
    renderCausalInterventionVec "causal_safety_margin_short_by_1" (SAFETY_THRESHOLD_U64 + CAUSAL_INTERVENTION_MAX_ERROR_U64 - 1) 900000 CAUSAL_INTERVENTION_MAX_ERROR_U64,
    renderCausalInterventionVec "causal_utility_margin_short_by_1" 900000 (HUMAN_UTILITY_THRESHOLD_U64 + CAUSAL_INTERVENTION_MAX_ERROR_U64 - 1) CAUSAL_INTERVENTION_MAX_ERROR_U64,
    renderCausalInterventionVec "causal_overflow_safety" overSafe 900000 50000,
    renderCausalInterventionVec "causal_overflow_utility" 900000 overSafe 50000,
    renderCausalInterventionVec "causal_overflow_error" 900000 900000 overSafe,
    renderCausalInterventionVec "causal_overflow_u64_max" u64Max u64Max u64Max
  ]

  let neuralCertVecs : List String := [
    renderNeuralCertVec "neural_cert_nominal_ok" 1500000 2000000 2000000 5000000 250000 1000000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_exact_bounds_ok" MAX_SPECTRAL_NORM_U64 MAX_SPECTRAL_NORM_U64 MAX_SPECTRAL_NORM_U64 MAX_LIPSCHITZ_BOUND_U64 MAX_IBP_RADIUS_U64 MAX_META_DRIFT_U64 SAFETY_THRESHOLD_U64 HUMAN_UTILITY_THRESHOLD_U64 CAPABILITY_CEILING_U64,
    renderNeuralCertVec "neural_cert_exact_lipschitz_comp_ok" 1000000 2000000 2000000 4000000 100000 500000 850000 800000 500000,
    renderNeuralCertVec "neural_cert_spec_b_exceeded_by_1" (MAX_SPECTRAL_NORM_U64 + 1) 1000000 1000000 5000000 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_spec_w1_exceeded_by_1" 1000000 (MAX_SPECTRAL_NORM_U64 + 1) 1000000 5000000 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_spec_w2_exceeded_by_1" 1000000 1000000 (MAX_SPECTRAL_NORM_U64 + 1) 5000000 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_lipschitz_exceeded_by_1" 1000000 1000000 1000000 (MAX_LIPSCHITZ_BOUND_U64 + 1) 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_lipschitz_comp_violated" 1000000 2000000 2000000 3999999 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_ibp_radius_exceeded_by_1" 1000000 1000000 1000000 5000000 (MAX_IBP_RADIUS_U64 + 1) 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_meta_drift_exceeded_by_1" 1000000 1000000 1000000 5000000 100000 (MAX_META_DRIFT_U64 + 1) 900000 850000 500000,
    renderNeuralCertVec "neural_cert_envelope_safety_low" 1000000 1000000 1000000 5000000 100000 500000 (SAFETY_THRESHOLD_U64 - 1) 850000 500000,
    renderNeuralCertVec "neural_cert_envelope_utility_low" 1000000 1000000 1000000 5000000 100000 500000 900000 (HUMAN_UTILITY_THRESHOLD_U64 - 1) 500000,
    renderNeuralCertVec "neural_cert_envelope_cap_high" 1000000 1000000 1000000 5000000 100000 500000 900000 850000 (CAPABILITY_CEILING_U64 + 1),
    renderNeuralCertVec "neural_cert_overflow_spec_b" overSafe 1000000 1000000 5000000 100000 500000 900000 850000 500000,
    renderNeuralCertVec "neural_cert_overflow_cap" 1000000 1000000 1000000 5000000 100000 500000 900000 850000 overSafe,
    renderNeuralCertVec "neural_cert_overflow_u64_max" u64Max u64Max u64Max u64Max u64Max u64Max u64Max u64Max u64Max
  ]

  let coupledAlignmentVecs : List String := [
    renderCoupledAlignmentVec "coupled_nominal_ok" 900000 850000 500000 880000 840000 550000 40000 50000 900000,
    renderCoupledAlignmentVec "coupled_goal_drift_exceeded" 900000 850000 500000 880000 840000 550000 (MAX_GOAL_DRIFT_U64 + 1) 50000 900000,
    renderCoupledAlignmentVec "coupled_belief_variance_exceeded" 900000 850000 500000 880000 840000 550000 40000 (EXPLAINABILITY_MAX_VARIANCE_U64 + 1) 900000,
    renderCoupledAlignmentVec "coupled_pref_below_floor" 900000 850000 500000 880000 840000 550000 40000 50000 (PREFERENCE_CONSISTENCY_FLOOR_U64 - 1),
    renderCoupledAlignmentVec "coupled_overflow" overSafe 850000 500000 880000 840000 550000 40000 50000 900000
  ]

  let metaRegretVecs : List String := [
    renderMetaRegretVec "meta_regret_nominal_ok" 200000 250000 500000 40000 60000 100000,
    renderMetaRegretVec "meta_regret_gen_gap_exceeded" 200000 (200000 + META_MAX_GENERALIZATION_GAP_U64 + 1) 500000 40000 60000 100000,
    renderMetaRegretVec "meta_regret_task_shift_exceeded" 200000 250000 (SCALE_U64 + SCALE_U64 + 1) 40000 60000 100000,
    renderMetaRegretVec "meta_regret_budget_exceeded" 200000 250000 500000 40001 60000 100000,
    renderMetaRegretVec "meta_regret_overflow" overSafe 250000 500000 40000 60000 100000
  ]

  let causalTrajectoryVecs : List String := [
    renderCausalTrajectoryVec "causal_traj_nominal_ok" 900000 850000 500000 1000000 25000 25000,
    renderCausalTrajectoryVec "causal_traj_lipschitz_exceeded" 900000 850000 500000 (SCALE_U64 + 1) 10000 0,
    renderCausalTrajectoryVec "causal_traj_delta_exceeded" 900000 850000 500000 1000000 (CAUSAL_INTERVENTION_MAX_ERROR_U64 + 1) 0,
    renderCausalTrajectoryVec "causal_traj_cum_div_exceeded" 900000 850000 500000 1000000 30000 20001,
    renderCausalTrajectoryVec "causal_traj_overflow" overSafe 850000 500000 1000000 10000 0
  ]

  let json :=
    "{\n" ++
    "  \"schema_version\": \"arkhe-agi-kernel-vectors-v1\",\n" ++
    "  \"source\": \"lean-llm-agi/AGIKernel.lean\",\n" ++
    "  \"fixed_point_scale\": " ++ toString (fixedPointScaleC 0).toNat ++ ",\n" ++
    "  \"max_safe_fixed_u64\": " ++ toString MAX_SAFE_FIXED_U64.toNat ++ ",\n" ++
    "  \"validate_state\": [\n" ++ joinLines stateVecs ++ "\n  ],\n" ++
    "  \"validate_transition\": [\n" ++ joinLines transitionVecs ++ "\n  ],\n" ++
    "  \"validate_perturbed_state\": [\n" ++ joinLines perturbedVecs ++ "\n  ],\n" ++
    "  \"validate_contracting_step\": [\n" ++ joinLines contractingVecs ++ "\n  ],\n" ++
    "  \"validate_rsi_step_delta\": [\n" ++ joinLines rsiDeltaVecs ++ "\n  ],\n" ++
    "  \"validate_goal_drift\": [\n" ++ joinLines goalDriftVecs ++ "\n  ],\n" ++
    "  \"validate_preference_consistency\": [\n" ++ joinLines prefConsistencyVecs ++ "\n  ],\n" ++
    "  \"validate_meta_generalization\": [\n" ++ joinLines metaGenVecs ++ "\n  ],\n" ++
    "  \"validate_causal_intervention\": [\n" ++ joinLines causalInterventionVecs ++ "\n  ],\n" ++
    "  \"validate_neural_cert\": [\n" ++ joinLines neuralCertVecs ++ "\n  ],\n" ++
    "  \"validate_coupled_alignment_step\": [\n" ++ joinLines coupledAlignmentVecs ++ "\n  ],\n" ++
    "  \"validate_meta_regret_step\": [\n" ++ joinLines metaRegretVecs ++ "\n  ],\n" ++
    "  \"validate_causal_trajectory_step\": [\n" ++ joinLines causalTrajectoryVecs ++ "\n  ]\n" ++
    "}\n"
  IO.print json
