/*
 * fuzz_safety_kernels.c — Alvo libFuzzer e smoke-test determinístico da fronteira C
 *
 * Exercita os kernels de contenção fail-closed em crates/arkhe-safety-kernels-sys/csrc/:
 *   - zeno_veto.c (ZenoState, Zeno_Measure, Zeno_EvaluateVeto, Zeno_VetoBridge,
 *     Zeno_ContinueCycles, Zeno_ExportToProtocol e ring-buffer HIL 1 kHz RtFrameShm)
 *   - observador_primordial.c (PrimordialState, envelopes operacionais, Observe,
 *     Cycle, CycleWithContext, snapshots seqlock e exportação JSON)
 *   - safety_kernel_session.c (SafetyKernelSession_Init, SafetyKernelSession_Step)
 *
 * Modos de compilação:
 *   1. libFuzzer + ASan/UBSan:
 *        clang -std=c11 -Wall -Wextra -Werror -O1 -g \
 *          -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
 *          -Icrates/arkhe-safety-kernels-sys/csrc \
 *          crates/arkhe-safety-kernels-sys/tests/fuzz_safety_kernels.c \
 *          crates/arkhe-safety-kernels-sys/csrc/zeno_veto.c \
 *          crates/arkhe-safety-kernels-sys/csrc/observador_primordial.c \
 *          crates/arkhe-safety-kernels-sys/csrc/safety_kernel_session.c \
 *          -lm -o /tmp/fuzz_safety_kernels
 *   2. Driver determinístico standalone (CI/gcc + ASan/UBSan ou binário endurecido):
 *        gcc ... -DARKHE_FUZZ_STANDALONE_MAIN ...
 */

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "coherence.h"
#include "observador_primordial.h"
#include "safety_kernel_contract.h"
#include "zeno_veto.h"

#define FUZZ_CHECK(cond)                                                               \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "FUZZ INVARIANT FAIL %s:%d: %s\n", __FILE__, __LINE__,     \
                    #cond);                                                            \
            abort();                                                                   \
        }                                                                              \
    } while (0)

typedef struct {
    const uint8_t *data;
    size_t size;
    size_t offset;
} FuzzCursor;

static uint8_t cursor_u8(FuzzCursor *cur) {
    if (cur->offset >= cur->size) {
        return 0U;
    }
    return cur->data[cur->offset++];
}

static uint32_t cursor_u32(FuzzCursor *cur) {
    uint32_t val = 0U;
    if (cur->offset + sizeof(val) <= cur->size) {
        memcpy(&val, cur->data + cur->offset, sizeof(val));
        cur->offset += sizeof(val);
    } else {
        size_t rem = (cur->offset < cur->size) ? (cur->size - cur->offset) : 0U;
        if (rem > 0U) {
            memcpy(&val, cur->data + cur->offset, rem);
            cur->offset = cur->size;
        }
    }
    return val;
}

static int32_t cursor_i32(FuzzCursor *cur) {
    uint32_t raw = cursor_u32(cur);
    int32_t val = 0;
    memcpy(&val, &raw, sizeof(val));
    return val;
}

static uint64_t cursor_u64(FuzzCursor *cur) {
    uint64_t val = 0ULL;
    if (cur->offset + sizeof(val) <= cur->size) {
        memcpy(&val, cur->data + cur->offset, sizeof(val));
        cur->offset += sizeof(val);
    } else {
        size_t rem = (cur->offset < cur->size) ? (cur->size - cur->offset) : 0U;
        if (rem > 0U) {
            memcpy(&val, cur->data + cur->offset, rem);
            cur->offset = cur->size;
        }
    }
    return val;
}

static double cursor_double(FuzzCursor *cur) {
    uint64_t bits = cursor_u64(cur);
    double val = 0.0;
    memcpy(&val, &bits, sizeof(val));
    return val;
}

static CoherenceState cursor_coherence(FuzzCursor *cur) {
    uint8_t mode = cursor_u8(cur) % 4U;
    CoherenceState st;
    if (mode == 0U) {
        /* Bits IEEE-754 arbitrários (inclui NaN, Inf, subnormais e negativos) */
        st.phi_c = cursor_double(cur);
        st.phi_delta = cursor_double(cur);
        st.ratio = cursor_double(cur);
        st.entropy = cursor_double(cur);
    } else if (mode == 1U) {
        /* Estado coerente/decoerente bem-formado no intervalo [0, 1] */
        double ratio = (double)cursor_u32(cur) / (double)UINT32_MAX;
        double phi_delta = 1.0 + ((double)(cursor_u8(cur) % 16U) * 0.25);
        st.phi_delta = phi_delta;
        st.phi_c = ratio * phi_delta;
        st.ratio = ratio;
        st.entropy = 1.0 - ratio;
    } else if (mode == 2U) {
        /* Tentativa de forjamento (ratio/entropy desalinhados de phi_c/phi_delta) */
        st.phi_c = 0.15;
        st.phi_delta = 1.0;
        st.ratio = (double)cursor_u8(cur) / 255.0;
        st.entropy = (double)cursor_u8(cur) / 255.0;
    } else {
        /* Fronteira exata em torno de ZENO_VETO_THRESHOLD (0.608) */
        double delta = ((double)((int32_t)cursor_u8(cur) - 128)) * 0.0005;
        double ratio = ZENO_VETO_THRESHOLD + delta;
        st.phi_c = ratio;
        st.phi_delta = 1.0;
        st.ratio = ratio;
        st.entropy = 1.0 - ratio;
    }
    return st;
}

static void fuzz_zeno_core(FuzzCursor *cur) {
    ZenoState zeno;
    CoherenceState coh;
    double target = cursor_double(cur);
    double tol = cursor_double(cur);
    Zeno_Init(&zeno, target, tol, &coh);

    uint8_t steps = (uint8_t)(1U + (cursor_u8(cur) % 24U));
    for (uint8_t i = 0U; i < steps; i++) {
        CoherenceState sample = cursor_coherence(cur);
        uint32_t dt_us = cursor_u32(cur);
        uint8_t op = cursor_u8(cur) % 5U;

        if (op == 0U) {
            (void)Zeno_Measure(&zeno, &sample, dt_us);
        } else if (op == 1U) {
            SafetyVetoStatus st = Zeno_EvaluateVeto(&zeno, &sample);
            if (st == SAFETY_VETO_FAILED) {
                FUZZ_CHECK(sample.ratio == 0.0 && sample.entropy == 1.0);
            }
        } else if (op == 2U) {
            ZenoVetoContext vctx = { .zeno = &zeno, .dt_us = dt_us };
            ObsVetoStatus st = Zeno_VetoBridge(&vctx, &sample);
            if (st == OBS_VETO_FAILED) {
                FUZZ_CHECK(sample.ratio == 0.0 && sample.entropy == 1.0);
            }
        } else if (op == 3U) {
            uint32_t cycles = (uint32_t)(cursor_u8(cur) % 12U);
            (void)Zeno_ContinueCycles(&zeno, &sample, cycles, dt_us);
        } else {
            char json_buf[384];
            uint32_t req_len = (uint32_t)(cursor_u32(cur) % (uint32_t)(sizeof(json_buf) + 1U));
            uint32_t written = Zeno_ExportToProtocol(&zeno, &sample, json_buf, req_len);
            if (written > 0U) {
                FUZZ_CHECK(written < req_len);
                FUZZ_CHECK(json_buf[written] == '\0');
            } else if (req_len > 0U) {
                FUZZ_CHECK(json_buf[0] == '\0');
            }
        }

        double stab = Zeno_GetStabilizationRate(&zeno);
        double veto_rate = Zeno_GetVetoRate(&zeno, cursor_u32(cur));
        FUZZ_CHECK(isfinite(stab) && stab >= 0.0 && stab <= 1.0);
        FUZZ_CHECK(isfinite(veto_rate) && veto_rate >= 0.0 && veto_rate <= 1.0);
        FUZZ_CHECK(Zeno_GetVetoCount(&zeno) <= Zeno_GetMeasurementCount(&zeno));
        (void)Zeno_IsInZenoRegime(&zeno, &sample);
    }
}

static void fuzz_zeno_hil_shm(FuzzCursor *cur) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    uint32_t budget = 1U + (cursor_u32(cur) % (uint32_t)ZENO_HIL_CYCLE_BUDGET_US);
    int32_t max_diff = (int32_t)(cursor_u32(cur) % (uint32_t)(ZENO_HIL_MAX_TORQUE_ABS_MNM + 1));
    uint32_t max_missed = cursor_u32(cur) % 8U;
    bool init_ok = RtFrameShm_Init(&shm, budget, max_diff, max_missed);
    FUZZ_CHECK(init_ok);

    /* Exercita também parâmetros fora de domínio (devem falhar fechado) */
    RtFrameShm bad_shm;
    FUZZ_CHECK(!RtFrameShm_Init(&bad_shm, 0U, max_diff, max_missed));
    FUZZ_CHECK(!RtFrameShm_Init(&bad_shm, (uint32_t)ZENO_HIL_CYCLE_BUDGET_US + 1U, max_diff, max_missed));
    FUZZ_CHECK(!RtFrameShm_Init(&bad_shm, budget, -1, max_missed));

    bool latched = false;
    uint8_t frames = (uint8_t)(1U + (cursor_u8(cur) % 20U));
    uint64_t ts_base = 10000ULL;

    for (uint8_t i = 0U; i < frames; i++) {
        RtFrameSlot slot;
        memset(&slot, 0, sizeof(slot));

        uint8_t frame_mode = cursor_u8(cur) % 3U;
        if (frame_mode == 0U) {
            /* Frame bruto a partir dos bytes de entrada */
            slot.seq = cursor_u64(cur);
            slot.timestamp_us = cursor_u64(cur);
            slot.torque_ch_a_mnm = cursor_i32(cur);
            slot.torque_ch_b_mnm = cursor_i32(cur);
            slot.brake_state = cursor_u32(cur);
            slot.heartbeat = cursor_u32(cur);
            slot.coherence_phi_c = cursor_double(cur);
            slot.coherence_phi_delta = cursor_double(cur);
            slot.flags = cursor_u32(cur);
            slot.reserved = cursor_u64(cur);
            slot.checksum = cursor_u32(cur);
        } else {
            /* Frame estruturalmente válido com mutação controlada e checksum recalculado */
            slot.seq = (uint64_t)(i + 1U);
            ts_base += (uint64_t)(1U + (cursor_u32(cur) % (budget + 100U)));
            slot.timestamp_us = ts_base;
            int32_t base_torque = (cursor_i32(cur) % 50000);
            int32_t skew = (cursor_i32(cur) % 512);
            slot.torque_ch_a_mnm = base_torque;
            slot.torque_ch_b_mnm = base_torque + skew;
            slot.brake_state = (cursor_u8(cur) % 4U);
            slot.heartbeat = (uint32_t)(i + 1U);
            slot.coherence_phi_c = (frame_mode == 1U) ? 0.80 : cursor_double(cur);
            slot.coherence_phi_delta = 1.0;
            slot.flags = (cursor_u8(cur) == 0xFFU) ? 1U : 0U;
            slot.reserved = 0ULL;
            slot.checksum = RtFrameSlot_ComputeChecksum(&slot);
        }

        (void)RtFrameShm_Publish(&shm, &slot);
        uint64_t now_us = slot.timestamp_us + (uint64_t)(cursor_u32(cur) % (budget + 250U));
        ZenoHilCycleResult res = Zeno_ProcessHilCycle(&zeno, &coh, &shm, now_us);

        if (res.deenergized) {
            FUZZ_CHECK(res.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
            latched = true;
        }
        if (latched) {
            /* Invariante de trava fail-closed: nunca reenergiza após desenergização */
            FUZZ_CHECK(res.deenergized);
            FUZZ_CHECK(res.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
        }
    }
}

static void fuzz_observador_and_session(FuzzCursor *cur) {
    PrimordialState obs;
    ObservadorOperationalEnvelope env;
    if ((cursor_u8(cur) & 1U) == 0U) {
        env = ObservadorPrimordial_DefaultEnvelope();
    } else {
        env.min_time_ms = cursor_double(cur);
        env.max_time_ms = cursor_double(cur);
        env.min_dt_ms = cursor_double(cur);
        env.max_dt_ms = cursor_double(cur);
        env.min_coherence_ratio = cursor_double(cur);
        env.max_coherence_ratio = cursor_double(cur);
    }
    bool env_ok = ObservadorPrimordial_InitWithEnvelope(&obs, &env);
    FUZZ_CHECK(env_ok == ObservadorPrimordial_IsEnvelopeValid(&env));
    if (!env_ok) {
        ObservadorPrimordial_Init(&obs);
    }

    ZenoState zeno;
    CoherenceState init_coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);
    ZenoVetoContext vctx = { .zeno = &zeno, .dt_us = 10U };

    SafetyKernelSession session;
    SafetyKernelSession_Init(&session, cursor_double(cur), cursor_double(cur), &init_coh);

    double t_ms = 0.0;
    uint8_t steps = (uint8_t)(1U + (cursor_u8(cur) % 24U));
    for (uint8_t i = 0U; i < steps; i++) {
        CoherenceState st = cursor_coherence(cur);
        if ((cursor_u8(cur) & 3U) == 0U) {
            t_ms = cursor_double(cur);
        } else {
            t_ms += 1.0 + (double)(cursor_u8(cur) % 50U);
        }

        (void)ObservadorPrimordial_ValidateEnvelopeInput(&env, &st, t_ms, i > 0U, t_ms - 1.0);
        (void)ObservadorPrimordial_Observe(&obs, &st, t_ms);

        CoherenceState cyc1 = ObservadorPrimordial_Cycle(&obs, st, t_ms + 0.5, Zeno_EvaluateVeto, &zeno);
        FUZZ_CHECK(Coherence_IsWellFormed(&cyc1));

        CoherenceState cyc2 = ObservadorPrimordial_CycleWithContext(&obs, st, t_ms + 1.0, Zeno_VetoBridge, &vctx);
        FUZZ_CHECK(Coherence_IsWellFormed(&cyc2));

        double frac = ObservadorPrimordial_GetAwakeFraction(&obs, t_ms + 10.0);
        FUZZ_CHECK(isfinite(frac) && frac >= 0.0 && frac <= 1.0);

        uint32_t obs_c = 0U, awake_c = 0U, asleep_c = 0U;
        double total_awake = 0.0, last_coh = 0.0;
        bool awake = false;
        ObservadorPrimordial_GetStats(&obs, &obs_c, &awake_c, &asleep_c, &total_awake, &last_coh, &awake);
        (void)ObservadorPrimordial_TryGetStats(&obs, &obs_c, &awake_c, &asleep_c, &total_awake, &last_coh, &awake);
        (void)ObservadorPrimordial_IsSustainedAwake(&obs);

        char json_buf[384];
        uint32_t req_len = (uint32_t)(cursor_u32(cur) % (uint32_t)(sizeof(json_buf) + 1U));
        uint32_t n1 = ObservadorPrimordial_ExportToProtocol(&obs, json_buf, req_len);
        if (n1 > 0U) {
            FUZZ_CHECK(n1 < req_len);
            FUZZ_CHECK(json_buf[n1] == '\0');
        } else if (req_len > 0U) {
            FUZZ_CHECK(json_buf[0] == '\0');
        }
        uint32_t n2 = ObservadorPrimordial_TryExportToProtocol(&obs, json_buf, req_len);
        if (n2 > 0U) {
            FUZZ_CHECK(n2 < req_len);
            FUZZ_CHECK(json_buf[n2] == '\0');
        } else if (req_len > 0U) {
            FUZZ_CHECK(json_buf[0] == '\0');
        }

        SafetyStepResult sres = SafetyKernelSession_Step(&session, st, t_ms, cursor_u32(cur) % 200U);
        FUZZ_CHECK(Coherence_IsWellFormed(&sres.state));
        if (sres.halted) {
            FUZZ_CHECK(!sres.is_awake);
            FUZZ_CHECK(sres.state.ratio == 0.0 && sres.state.entropy == 1.0);
        } else {
            FUZZ_CHECK(sres.is_awake && !sres.watchdog_tripped);
        }
        FUZZ_CHECK(SafetyKernelSession_GetVetoCount(&session) <= SafetyKernelSession_GetMeasurementCount(&session));
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL && size > 0U) {
        return 0;
    }

    FuzzCursor cur = { .data = data, .size = size, .offset = 0U };
    uint8_t target = cursor_u8(&cur) % 3U;

    if (target == 0U) {
        fuzz_zeno_core(&cur);
    } else if (target == 1U) {
        fuzz_zeno_hil_shm(&cur);
    } else {
        fuzz_observador_and_session(&cur);
    }
    return 0;
}

#ifdef ARKHE_FUZZ_STANDALONE_MAIN

static uint64_t prng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

int main(void) {
    /* 1. Entradas de borda determinísticas (vazia, 1 byte, padrões extremos 0x00/0xFF) */
    uint8_t empty[1] = { 0U };
    (void)LLVMFuzzerTestOneInput(empty, 0U);

    uint8_t zeros[256];
    uint8_t ones[256];
    memset(zeros, 0x00, sizeof(zeros));
    memset(ones, 0xFF, sizeof(ones));
    for (uint8_t selector = 0U; selector < 3U; selector++) {
        zeros[0] = selector;
        ones[0] = selector;
        (void)LLVMFuzzerTestOneInput(zeros, sizeof(zeros));
        (void)LLVMFuzzerTestOneInput(ones, sizeof(ones));
    }

    /* 2. Corpus pseudoaleatório determinístico (2048 entradas de 1..512 bytes) */
    uint64_t seed = 0x41524B48455F4F53ULL; /* "ARKHE_OS" */
    uint8_t buf[512];
    const uint32_t total_runs = 2048U;
    for (uint32_t run = 0U; run < total_runs; run++) {
        size_t len = (size_t)(1U + (prng_next(&seed) % sizeof(buf)));
        for (size_t i = 0U; i < len; i++) {
            buf[i] = (uint8_t)(prng_next(&seed) & 0xFFU);
        }
        (void)LLVMFuzzerTestOneInput(buf, len);
    }

    printf("✅ fuzz_safety_kernels standalone smoke PASSED (inputs=%u)\n", total_runs + 7U);
    return 0;
}

#endif /* ARKHE_FUZZ_STANDALONE_MAIN */
