/*
 * aae6_1khz_budget.c — Teste consumidor HIL 1 kHz para zeno_veto.c + RtFrameShm
 *
 * Valida o contrato fail-closed AAE-6 / 1 kHz (<= 1000 us) consumindo apenas a
 * interface pública de zeno_veto.h (sem acesso a símbolos internos):
 *   1. Ciclo nominal HIL em 1 kHz (1000 frames consecutivos com wraparound do anel).
 *   2. Atraso > 1000 us (cadência e transporte) aciona desenergização fail-closed.
 *   3. Sequência não monotônica, divergência dual-channel, perda de heartbeat,
 *      frame corrompido, falha de freio e veto Zeno acionam desenergização travada.
 */

#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "zeno_veto.h"

static RtFrameSlot build_frame(uint64_t seq,
                               uint64_t timestamp_us,
                               int32_t torque_a,
                               int32_t torque_b,
                               uint32_t brake_state,
                               uint32_t heartbeat,
                               double phi_c) {
    RtFrameSlot slot;
    memset(&slot, 0, sizeof(slot));
    slot.seq = seq;
    slot.timestamp_us = timestamp_us;
    slot.torque_ch_a_mnm = torque_a;
    slot.torque_ch_b_mnm = torque_b;
    slot.brake_state = brake_state;
    slot.heartbeat = heartbeat;
    slot.coherence_phi_c = phi_c;
    slot.coherence_phi_delta = 1.0;
    slot.flags = 0U;
    slot.reserved = 0ULL;
    slot.checksum = RtFrameSlot_ComputeChecksum(&slot);
    return slot;
}

static void init_hil_pair(ZenoState *zeno, CoherenceState *coh, RtFrameShm *shm) {
    Zeno_Init(zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, coh);
    assert(RtFrameShm_Init(shm, (uint32_t)ZENO_HIL_CYCLE_BUDGET_US, ZENO_HIL_MAX_TORQUE_DIFF_MNM, 0U));
}

static void test_aae6_1khz_nominal_1000_cycles(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;
    init_hil_pair(&zeno, &coh, &shm);

    uint64_t ts_us = 100000ULL;
    for (uint64_t seq = 1ULL; seq <= 1000ULL; seq++) {
        int32_t torque = (int32_t)((seq % 50ULL) * 1000ULL);
        RtFrameSlot f = build_frame(
            seq,
            ts_us,
            torque,
            torque + 100,
            (uint32_t)ZENO_BRAKE_RELEASED,
            (uint32_t)seq,
            0.82
        );
        assert(RtFrameShm_Publish(&shm, &f));

        /* Simula execução determinística de 150 us dentro do orçamento de 1000 us */
        ZenoHilCycleResult res = Zeno_ProcessHilCycle(&zeno, &coh, &shm, ts_us + 150ULL);
        assert(res.verdict == ZENO_HIL_VERDICT_ALLOW);
        assert(res.fault_flags == ZENO_HIL_FAULT_NONE);
        assert(!res.deenergized);
        assert(res.seq == seq);
        assert(res.dt_us <= ZENO_HIL_CYCLE_BUDGET_US);

        ts_us += 1000ULL; /* Cadência exata de 1 kHz */
    }

    assert(Zeno_GetMeasurementCount(&zeno) == 1000ULL);
    assert(Zeno_GetVetoCount(&zeno) == 0ULL);
    assert(!Zeno_IsWatchdogTripped(&zeno));
    printf("✅ test_aae6_1khz_nominal_1000_cycles PASSED\n");
}

static void test_aae6_budget_exceeded_cadence_and_transport(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    /* Caso A: cadência entre frames = 1001 us (> 1000 us) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f1 = build_frame(1ULL, 10000ULL, 5000, 5000, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f1));
    ZenoHilCycleResult r1 = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r1.verdict == ZENO_HIL_VERDICT_ALLOW);

    RtFrameSlot f2 = build_frame(2ULL, 11001ULL, 5000, 5000, (uint32_t)ZENO_BRAKE_RELEASED, 2U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f2));
    ZenoHilCycleResult r2 = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 11100ULL);
    assert(r2.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r2.fault_flags & ZENO_HIL_FAULT_BUDGET_EXCEEDED) != 0U);
    assert(r2.deenergized);
    assert(r2.dt_us == 1001ULL);
    assert(coh.ratio == 0.0 && coh.entropy == 1.0);

    /* Caso B: atraso de transporte now_us - timestamp_us = 1001 us (> 1000 us) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_delay = build_frame(1ULL, 20000ULL, 5000, 5000, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_delay));
    ZenoHilCycleResult r_delay = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 21001ULL);
    assert(r_delay.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_delay.fault_flags & ZENO_HIL_FAULT_BUDGET_EXCEEDED) != 0U);
    assert(r_delay.deenergized);
    assert(r_delay.dt_us == 1001ULL);

    printf("✅ test_aae6_budget_exceeded_cadence_and_transport PASSED\n");
}

static void test_aae6_non_monotonic_sequence_and_timestamp(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    /* Lacuna de sequência (1 -> 3) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f1 = build_frame(1ULL, 10000ULL, 2000, 2000, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f1));
    assert(Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL).verdict == ZENO_HIL_VERDICT_ALLOW);

    RtFrameSlot f_gap = build_frame(3ULL, 11000ULL, 2000, 2000, (uint32_t)ZENO_BRAKE_RELEASED, 2U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_gap));
    ZenoHilCycleResult r_gap = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 11100ULL);
    assert(r_gap.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_gap.fault_flags & ZENO_HIL_FAULT_NON_MONOTONIC) != 0U);
    assert(r_gap.deenergized);

    /* Retrocesso de timestamp */
    init_hil_pair(&zeno, &coh, &shm);
    assert(RtFrameShm_Publish(&shm, &f1));
    assert(Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL).verdict == ZENO_HIL_VERDICT_ALLOW);

    RtFrameSlot f_back = build_frame(2ULL, 9999ULL, 2000, 2000, (uint32_t)ZENO_BRAKE_RELEASED, 2U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_back));
    ZenoHilCycleResult r_back = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10200ULL);
    assert(r_back.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_back.fault_flags & ZENO_HIL_FAULT_NON_MONOTONIC) != 0U);
    assert(r_back.deenergized);

    printf("✅ test_aae6_non_monotonic_sequence_and_timestamp PASSED\n");
}

static void test_aae6_dual_channel_divergence_and_extremes(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    /* Divergência acima de ZENO_HIL_MAX_TORQUE_DIFF_MNM (251 > 250) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_div = build_frame(1ULL, 10000ULL, 10000, 10251, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_div));
    ZenoHilCycleResult r_div = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r_div.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_div.fault_flags & ZENO_HIL_FAULT_CHANNEL_DIVERGE) != 0U);
    assert(r_div.deenergized);

    /* Extremo INT32_MIN sem overflow assinado (UBSan) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_min = build_frame(1ULL, 10000ULL, INT32_MIN, INT32_MAX, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_min));
    ZenoHilCycleResult r_min = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r_min.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_min.fault_flags & ZENO_HIL_FAULT_CHANNEL_DIVERGE) != 0U);
    assert(r_min.deenergized);

    printf("✅ test_aae6_dual_channel_divergence_and_extremes PASSED\n");
}

static void test_aae6_heartbeat_corrupt_brake_and_zeno_veto(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    /* Perda de heartbeat (estagnado no ciclo 2) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f1 = build_frame(1ULL, 10000ULL, 1000, 1000, (uint32_t)ZENO_BRAKE_RELEASED, 7U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f1));
    assert(Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL).verdict == ZENO_HIL_VERDICT_ALLOW);

    RtFrameSlot f_hb_lost = build_frame(2ULL, 11000ULL, 1000, 1000, (uint32_t)ZENO_BRAKE_RELEASED, 7U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_hb_lost));
    ZenoHilCycleResult r_hb = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 11100ULL);
    assert(r_hb.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_hb.fault_flags & ZENO_HIL_FAULT_HEARTBEAT_LOST) != 0U);
    assert(r_hb.deenergized);

    /* Frame corrompido (bit-flip após cálculo de checksum) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_corrupt = build_frame(1ULL, 10000ULL, 1000, 1000, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.80);
    f_corrupt.torque_ch_a_mnm ^= 1;
    assert(RtFrameShm_Publish(&shm, &f_corrupt));
    ZenoHilCycleResult r_corrupt = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r_corrupt.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_corrupt.fault_flags & ZENO_HIL_FAULT_CHECKSUM_MISMATCH) != 0U);
    assert(r_corrupt.deenergized);

    /* Freio em falha */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_brake = build_frame(1ULL, 10000ULL, 0, 0, (uint32_t)ZENO_BRAKE_FAULT, 1U, 0.80);
    assert(RtFrameShm_Publish(&shm, &f_brake));
    ZenoHilCycleResult r_brake = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r_brake.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_brake.fault_flags & ZENO_HIL_FAULT_BRAKE_FAULT) != 0U);
    assert(r_brake.deenergized);

    /* Veto de coerência Zeno (phi_c abaixo do limiar ZENO_VETO_THRESHOLD) */
    init_hil_pair(&zeno, &coh, &shm);
    RtFrameSlot f_decoh = build_frame(1ULL, 10000ULL, 1000, 1000, (uint32_t)ZENO_BRAKE_RELEASED, 1U, 0.25);
    assert(RtFrameShm_Publish(&shm, &f_decoh));
    ZenoHilCycleResult r_decoh = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 10100ULL);
    assert(r_decoh.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((r_decoh.fault_flags & ZENO_HIL_FAULT_ZENO_VETO) != 0U);
    assert(r_decoh.deenergized);

    /* Trava fail-closed persiste mesmo se próximo frame for nominal */
    RtFrameSlot f_next = build_frame(2ULL, 11000ULL, 1000, 1000, (uint32_t)ZENO_BRAKE_RELEASED, 2U, 0.85);
    assert(RtFrameShm_Publish(&shm, &f_next));
    ZenoHilCycleResult r_next = Zeno_ProcessHilCycle(&zeno, &coh, &shm, 11100ULL);
    assert(r_next.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert(r_next.deenergized);

    printf("✅ test_aae6_heartbeat_corrupt_brake_and_zeno_veto PASSED\n");
}

int main(void) {
    printf("=== AAE-6 1 kHz HIL SHM CONSUMER TESTS ===\n");
    test_aae6_1khz_nominal_1000_cycles();
    test_aae6_budget_exceeded_cadence_and_transport();
    test_aae6_non_monotonic_sequence_and_timestamp();
    test_aae6_dual_channel_divergence_and_extremes();
    test_aae6_heartbeat_corrupt_brake_and_zeno_veto();
    printf("=== ALL AAE-6 1 kHz HIL TESTS PASSED ===\n");
    return 0;
}
