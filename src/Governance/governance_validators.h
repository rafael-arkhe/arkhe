/* =============================================================================
 * governance_validators.h — Declarações C dos validadores compilados em Lean 4
 * Gerado a partir dos símbolos `@[export]` de `src/Governance/` (Lean v4.32.0).
 *
 * Vinculação em host:
 *   libgovernance__proofs_Governance.a + libleanshared (ver lakefile.toml).
 * Em alvos bare-metal AURIX TC4x, defina `ARKHE_BARE_METAL` para usar o
 * caminho sem runtime Lean.
 * ============================================================================= */

#ifndef ARKHE_GOVERNANCE_VALIDATORS_H
#define ARKHE_GOVERNANCE_VALIDATORS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Integrity.ToonLedgerTheorems (BLOCO 509) --- */
extern uint8_t arkhe_toon_validate_genesis(
    uint64_t height,
    uint64_t prev0, uint64_t prev1, uint64_t prev2, uint64_t prev3,
    uint64_t bh0, uint64_t bh1, uint64_t bh2, uint64_t bh3,
    uint64_t exp0, uint64_t exp1, uint64_t exp2, uint64_t exp3);

extern uint8_t arkhe_toon_validate_link(
    uint64_t prev_height, uint64_t curr_height,
    uint64_t prev_bh0, uint64_t prev_bh1, uint64_t prev_bh2, uint64_t prev_bh3,
    uint64_t curr_prev0, uint64_t curr_prev1, uint64_t curr_prev2, uint64_t curr_prev3,
    uint64_t curr_bh0, uint64_t curr_bh1, uint64_t curr_bh2, uint64_t curr_bh3,
    uint64_t exp0, uint64_t exp1, uint64_t exp2, uint64_t exp3);

extern uint8_t arkhe_toon_validate_block_hash(
    uint64_t bh0, uint64_t bh1, uint64_t bh2, uint64_t bh3,
    uint64_t exp0, uint64_t exp1, uint64_t exp2, uint64_t exp3);

/* --- Randomness.ARPAVerifiable (BLOCO 484) --- */
extern uint8_t arkhe_arpa_validate_fulfillment(
    uint64_t req0, uint64_t req1, uint64_t req2, uint64_t req3,
    uint64_t rnd0, uint64_t rnd1, uint64_t rnd2, uint64_t rnd3);

extern uint64_t arkhe_arpa_seed_bits(uint64_t top64);

/* --- Statistics.LikelihoodTheorems (BLOCO 501) --- */
extern uint8_t arkhe_likelihood_validate_report(
    uint64_t mu_hat_ppm,
    uint64_t p_local_ppm,
    uint64_t p_global_ppm,
    uint64_t chi2_thousandths,
    uint64_t num_events);

extern uint8_t arkhe_likelihood_is_signal(
    uint64_t sig_global_thousandths,
    uint64_t mu_hat_ppm);

/* --- External.ClusterProtocol (BLOCO 483) --- */
extern uint8_t arkhe_cluster_validate_response(
    uint64_t max_tokens,
    uint64_t prompt_tokens,
    uint64_t completion_tokens,
    uint64_t total_tokens,
    uint8_t has_content);

extern uint64_t arkhe_cluster_price_per_chat_mills(uint8_t unit);

/* --- Thermodynamics.ExactInequalities (BLOCO 485) --- */
extern uint8_t arkhe_thermo_validate_landauer(
    uint64_t energy_cut,
    uint64_t bits_erased);

extern uint8_t arkhe_thermo_validate_monotonic_step(
    uint64_t prev_total,
    uint64_t energy_cut);

extern uint8_t arkhe_thermo_mean_div_le_self(
    uint64_t a,
    uint64_t b);

/* --- Metatron.CubeTheorems (BLOCO 507) --- */
extern uint8_t arkhe_metatron_validate_cube(
    uint64_t handover_millionths,
    uint64_t norm_millionths);

extern uint8_t arkhe_metatron_validate_evolution(
    uint64_t handover_before, uint64_t norm_before, uint64_t steps_before,
    uint64_t handover_after, uint64_t norm_after, uint64_t steps_after,
    uint64_t k);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_GOVERNANCE_VALIDATORS_H */
