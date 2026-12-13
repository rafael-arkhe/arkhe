/*
 * observador_primordial.c — Observador Primordial (Kernel AQ2)
 * Bloco 1193 — O Observador que Testemunha o Estado de Coerência
 * Protocolo: SASC-OBSERVADOR-PRIMORDIAL-2026
 * Plataforma: AURIX TC4x (Infineon)
 * Compilador: Tasking / HighTec
 */

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "coherence.h"
#include "zeno_params.h"
#include "observador_primordial.h"

/* ==========================================================================
 * CONFIGURAÇÃO INTERNA DO OBSERVADOR
 * ========================================================================== */

#define OBSERVADOR_CONSISTENCY_EPS 1e-9                   /* Tolerância de consistência numérica */

static const CoherenceState OBSERVADOR_FAIL_CLOSED_STATE = {
    .phi_c = 0.0,
    .phi_delta = 1.0,
    .ratio = 0.0,
    .entropy = 1.0
};

static bool ObservadorPrimordial_IsStateCoherent(const CoherenceState *state) {
    if (state == NULL) return false;
    if (!isfinite(state->phi_c) ||
        !isfinite(state->phi_delta) ||
        !isfinite(state->ratio) ||
        !isfinite(state->entropy)) {
        return false;
    }
    if (state->phi_delta <= 0.0 ||
        state->phi_c < 0.0 ||
        state->phi_c > state->phi_delta) {
        return false;
    }
    if (state->ratio < ZENO_VETO_THRESHOLD || state->ratio > 1.0) {
        return false;
    }
    if (state->entropy < 0.0 || state->entropy > 1.0) {
        return false;
    }
    double expected_ratio = state->phi_c / state->phi_delta;
    if (!isfinite(expected_ratio) ||
        fabs(state->ratio - expected_ratio) > OBSERVADOR_CONSISTENCY_EPS) {
        return false;
    }
    if (fabs(state->entropy - (1.0 - state->ratio)) > OBSERVADOR_CONSISTENCY_EPS) {
        return false;
    }
    return true;
}

/* ==========================================================================
 * FUNÇÕES DO KERNEL
 * ========================================================================== */

/**
 * @brief Inicializa o observador (O1: requer ponteiro de estado — reentrante)
 * @param obs Estado local do observador
 */
void ObservadorPrimordial_Init(PrimordialState *obs) {
    if (obs == NULL) return;
    memset(obs, 0, sizeof(PrimordialState));
    obs->last_awake_start = NAN;
    OBS_PROCESSING_RELEASE(&obs->is_processing);
}

static bool ObservadorPrimordial_ObserveUnlocked(PrimordialState *obs, const CoherenceState *state, double time_ms) {
    bool coherent = ObservadorPrimordial_IsStateCoherent(state);
    double ratio = coherent ? state->ratio : 0.0;
    double phi_c = isfinite(state->phi_c) ? state->phi_c : 0.0;
    double phi_delta = isfinite(state->phi_delta) ? state->phi_delta : 0.0;
    double safe_time = isfinite(time_ms) ? time_ms : 0.0;

    if (obs->observation_count < UINT32_MAX) {
        obs->observation_count++;
    }
    obs->last_coherence = ratio;

    bool was_awake = obs->was_awake;
    obs->is_awake = coherent;
    obs->was_awake = obs->is_awake;

    if (obs->is_awake && !was_awake) {
        if (obs->awake_count < UINT32_MAX) {
            obs->awake_count++;
        }
        obs->last_awake_start = isfinite(time_ms) ? time_ms : NAN;
    } else if (!obs->is_awake && was_awake) {
        if (obs->asleep_count < UINT32_MAX) {
            obs->asleep_count++;
        }
        if (isfinite(time_ms) && isfinite(obs->last_awake_start) && time_ms >= obs->last_awake_start) {
            double delta = time_ms - obs->last_awake_start;
            if (isfinite(delta) && delta >= 0.0) {
                double next_total = obs->total_awake_time + delta;
                if (isfinite(next_total)) {
                    obs->total_awake_time = next_total;
                }
            }
        }
        obs->last_awake_start = NAN;
    }

    uint32_t ptr = obs->history_ptr % OBSERVADOR_MAX_HISTORY;
    obs->history[ptr].time = safe_time;
    obs->history[ptr].phi_c = phi_c;
    obs->history[ptr].phi_delta = phi_delta;
    obs->history[ptr].ratio = ratio;
    obs->history[ptr].is_awake = obs->is_awake;

    obs->history_ptr = (ptr + 1U) % OBSERVADOR_MAX_HISTORY;
    return obs->is_awake;
}

/**
 * @brief Testemunha o estado de coerência (não o modifica)
 * @param obs Estado local do observador
 * @param state Estado de coerência observado
 * @param time_ms Instante da observação (ms)
 * @return true se o observador está desperto
 */
bool ObservadorPrimordial_Observe(PrimordialState *obs, const CoherenceState *state, double time_ms) {
    if (obs == NULL || state == NULL) return false;
    if (!OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        return false;
    }
    bool awake = ObservadorPrimordial_ObserveUnlocked(obs, state, time_ms);
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return awake;
}

static double ObservadorPrimordial_ComputeAwakeFractionUnlocked(const PrimordialState *obs, double total_time_ms) {
    if (!isfinite(total_time_ms) || total_time_ms <= 0.0) return 0.0;
    if (!isfinite(obs->total_awake_time) || obs->total_awake_time <= 0.0) return 0.0;
    double fraction = obs->total_awake_time / total_time_ms;
    if (!isfinite(fraction) || fraction <= 0.0) return 0.0;
    if (fraction > 1.0) return 1.0;
    return fraction;
}

static bool ObservadorPrimordial_IsSustainedAwakeUnlocked(const PrimordialState *obs) {
    if (obs->observation_count < 100) return false;

    uint32_t base_ptr = obs->history_ptr % OBSERVADOR_MAX_HISTORY;
    for (uint32_t i = 0; i < 100; i++) {
        uint32_t idx = (base_ptr + OBSERVADOR_MAX_HISTORY - 1U - i) % OBSERVADOR_MAX_HISTORY;
        if (!obs->history[idx].is_awake) return false;
    }
    return true;
}

static uint32_t ObservadorPrimordial_FormatProtocolUnlocked(const PrimordialState *obs, char *buffer, uint32_t size) {
    uint32_t obs_count = obs->observation_count;
    uint32_t awake = obs->awake_count;
    uint32_t asleep = obs->asleep_count;
    double awake_time = obs->total_awake_time;
    double last_coh = obs->last_coherence;
    bool awake_flag = obs->is_awake;
    bool sustained = ObservadorPrimordial_IsSustainedAwakeUnlocked(obs);

    if (!isfinite(awake_time) || !isfinite(last_coh)) {
        buffer[0] = '\0';
        return 0;
    }

    int len = snprintf(buffer, size,
        "{\"observation_count\": %lu, "
        "\"awake_count\": %lu, "
        "\"asleep_count\": %lu, "
        "\"total_awake_time\": %.6f, "
        "\"last_coherence\": %.6f, "
        "\"is_awake\": %s, "
        "\"is_sustained\": %s}",
        (unsigned long)obs_count, (unsigned long)awake, (unsigned long)asleep,
        awake_time, last_coh,
        awake_flag ? "true" : "false",
        sustained ? "true" : "false"
    );

    if (len < 0 || (uint32_t)len >= size) {
        buffer[0] = '\0';
        return 0;
    }
    return (uint32_t)len;
}

/* ==========================================================================
 * API V2 SINCRONIZADA (Try-Lock fail-closed e CycleWithContext)
 * ========================================================================== */

bool ObservadorPrimordial_TryGetStats(PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                      uint32_t *asleep_count, double *total_awake_time,
                                      double *last_coherence, bool *is_awake) {
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        if (obs_count != NULL) *obs_count = 0;
        if (awake_count != NULL) *awake_count = 0;
        if (asleep_count != NULL) *asleep_count = 0;
        if (total_awake_time != NULL) *total_awake_time = 0.0;
        if (last_coherence != NULL) *last_coherence = 0.0;
        if (is_awake != NULL) *is_awake = false;
        return false;
    }
    if (obs_count != NULL) *obs_count = obs->observation_count;
    if (awake_count != NULL) *awake_count = obs->awake_count;
    if (asleep_count != NULL) *asleep_count = obs->asleep_count;
    if (total_awake_time != NULL) *total_awake_time = obs->total_awake_time;
    if (last_coherence != NULL) *last_coherence = obs->last_coherence;
    if (is_awake != NULL) *is_awake = obs->is_awake;
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return true;
}

bool ObservadorPrimordial_TryIsAwake(PrimordialState *obs, bool *out_is_awake) {
    if (out_is_awake == NULL) return false;
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        *out_is_awake = false;
        return false;
    }
    *out_is_awake = obs->is_awake;
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return true;
}

bool ObservadorPrimordial_TryGetAwakeFraction(PrimordialState *obs, double total_time_ms,
                                              double *out_fraction) {
    if (out_fraction == NULL) return false;
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        *out_fraction = 0.0;
        return false;
    }
    *out_fraction = ObservadorPrimordial_ComputeAwakeFractionUnlocked(obs, total_time_ms);
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return true;
}

bool ObservadorPrimordial_TryIsSustainedAwake(PrimordialState *obs, bool *out_is_sustained) {
    if (out_is_sustained == NULL) return false;
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        *out_is_sustained = false;
        return false;
    }
    *out_is_sustained = ObservadorPrimordial_IsSustainedAwakeUnlocked(obs);
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return true;
}

uint32_t ObservadorPrimordial_TryExportToProtocol(PrimordialState *obs, char *buffer, uint32_t size) {
    if (buffer == NULL || size == 0) return 0;
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        buffer[0] = '\0';
        return 0;
    }
    uint32_t len = ObservadorPrimordial_FormatProtocolUnlocked(obs, buffer, size);
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return len;
}

CoherenceState ObservadorPrimordial_CycleWithContext(
    PrimordialState *obs,
    CoherenceState state,
    double time_ms,
    ObsVetoStatus (*veto_cb)(void *ctx, CoherenceState *state),
    void *veto_ctx
) {
    if (obs == NULL) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    /* O2: Guarda atômica contra recursão, ISR e concorrência multicore (fail-closed) */
    if (!OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    if (!ObservadorPrimordial_IsStateCoherent(&state)) {
        ObsVetoStatus status = (veto_cb != NULL) ? veto_cb(veto_ctx, &state) : OBS_VETO_FAILED;
        if ((status != OBS_VETO_RESTORED && status != OBS_VETO_ALREADY_COHERENT) ||
            !ObservadorPrimordial_IsStateCoherent(&state)) {
            state = OBSERVADOR_FAIL_CLOSED_STATE;
        }
    }

    /* Observação única do estado final do ciclo */
    ObservadorPrimordial_ObserveUnlocked(obs, &state, time_ms);

    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return state;
}

/* ==========================================================================
 * API LEGADA (DEPRECIADA — SOMENTE SINGLE-THREAD / COMPATIBILIDADE)
 * ========================================================================== */

/* @deprecated Somente single-thread; prefira ObservadorPrimordial_TryIsAwake(). */
bool ObservadorPrimordial_IsAwake(const PrimordialState *obs) {
    if (obs == NULL) return false;
    return obs->is_awake;
}

/* @deprecated Somente single-thread; prefira ObservadorPrimordial_TryGetStats(). */
void ObservadorPrimordial_GetStats(const PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                    uint32_t *asleep_count, double *total_awake_time,
                                    double *last_coherence, bool *is_awake) {
    if (obs == NULL) return;
    if (obs_count != NULL) *obs_count = obs->observation_count;
    if (awake_count != NULL) *awake_count = obs->awake_count;
    if (asleep_count != NULL) *asleep_count = obs->asleep_count;
    if (total_awake_time != NULL) *total_awake_time = obs->total_awake_time;
    if (last_coherence != NULL) *last_coherence = obs->last_coherence;
    if (is_awake != NULL) *is_awake = obs->is_awake;
}

/* @deprecated Somente single-thread; prefira ObservadorPrimordial_TryGetAwakeFraction(). */
double ObservadorPrimordial_GetAwakeFraction(const PrimordialState *obs, double total_time_ms) {
    if (obs == NULL) return 0.0;
    return ObservadorPrimordial_ComputeAwakeFractionUnlocked(obs, total_time_ms);
}

/* @deprecated Somente single-thread; prefira ObservadorPrimordial_TryIsSustainedAwake(). */
bool ObservadorPrimordial_IsSustainedAwake(const PrimordialState *obs) {
    if (obs == NULL) return false;
    return ObservadorPrimordial_IsSustainedAwakeUnlocked(obs);
}

/* @deprecated Incompatível com Zeno_Measure; prefira ObservadorPrimordial_CycleWithContext(). */
CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          bool (*zeno_veto_func)(CoherenceState*)) {
    if (obs == NULL) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    /* O2: Guarda atômica contra recursão, ISR e concorrência multicore (fail-closed) */
    if (!OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    if (!ObservadorPrimordial_IsStateCoherent(&state)) {
        bool veto_ok = (zeno_veto_func != NULL) && zeno_veto_func(&state);
        if (!veto_ok || !ObservadorPrimordial_IsStateCoherent(&state)) {
            state = OBSERVADOR_FAIL_CLOSED_STATE;
        }
    }

    /* Observação única do estado final do ciclo */
    ObservadorPrimordial_ObserveUnlocked(obs, &state, time_ms);

    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return state;
}

/* @deprecated Somente single-thread; prefira ObservadorPrimordial_TryExportToProtocol(). */
uint32_t ObservadorPrimordial_ExportToProtocol(const PrimordialState *obs, char *buffer, uint32_t size) {
    if (obs == NULL || buffer == NULL || size == 0) return 0;
    return ObservadorPrimordial_FormatProtocolUnlocked(obs, buffer, size);
}

/* ==========================================================================
 * TESTES UNITÁRIOS (para validação no AURIX)
 * ========================================================================== */

#ifdef OBSERVADOR_UNIT_TEST

#include <stdlib.h>
#include <float.h>

#define OBS_TEST_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

void test_obs_init(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    OBS_TEST_CHECK(obs.observation_count == 0);
    OBS_TEST_CHECK(obs.awake_count == 0);
    OBS_TEST_CHECK(obs.asleep_count == 0);
    OBS_TEST_CHECK(obs.is_awake == false);
    printf("✅ test_obs_init PASSED\n");
}

void test_obs_observe_awake(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState st = { .phi_c = 0.70, .phi_delta = 1.00, .ratio = 0.70, .entropy = 0.30 };
    bool awake = ObservadorPrimordial_Observe(&obs, &st, 0.0);
    OBS_TEST_CHECK(awake == true);
    OBS_TEST_CHECK(obs.observation_count == 1);
    OBS_TEST_CHECK(obs.awake_count == 1);
    OBS_TEST_CHECK(obs.is_awake == true);
    printf("✅ test_obs_observe_awake PASSED\n");
}

void test_obs_transition(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState st = { .phi_c = 0.70, .phi_delta = 1.00, .ratio = 0.70, .entropy = 0.30 };
    ObservadorPrimordial_Observe(&obs, &st, 0.0);          /* awake */
    st.ratio = 0.40;
    ObservadorPrimordial_Observe(&obs, &st, 10.0);         /* asleep */
    OBS_TEST_CHECK(obs.asleep_count == 1);
    OBS_TEST_CHECK(obs.total_awake_time == 10.0);
    printf("✅ test_obs_transition PASSED\n");
}

void test_obs_sustained_awake(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState st = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    for (int i = 0; i < 150; i++) {
        ObservadorPrimordial_Observe(&obs, &st, (double)i);
    }
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == true);
    printf("✅ test_obs_sustained_awake PASSED\n");
}

static bool veto_returns_false_and_mutates(CoherenceState *st) {
    st->phi_c = 0.90;
    st->phi_delta = 1.00;
    st->ratio = 0.90;
    st->entropy = 0.10;
    return false;
}

static bool veto_returns_true_still_decoherent(CoherenceState *st) {
    st->ratio = 0.50;
    return true;
}

static bool veto_returns_true_nan(CoherenceState *st) {
    st->ratio = NAN;
    return true;
}

static bool veto_restores_coherence(CoherenceState *st) {
    st->phi_c = 0.75;
    st->phi_delta = 1.00;
    st->ratio = 0.75;
    st->entropy = 0.25;
    return true;
}

static PrimordialState *g_reentrant_obs = NULL;
static CoherenceState g_reentrant_result;

static bool veto_reentrant_cycle(CoherenceState *st) {
    CoherenceState inner = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    g_reentrant_result = ObservadorPrimordial_Cycle(g_reentrant_obs, inner, 2.0, NULL);
    st->phi_c = 0.80;
    st->phi_delta = 1.00;
    st->ratio = 0.80;
    st->entropy = 0.20;
    return true;
}

void test_obs_cycle_fail_closed_and_veto(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 };

    /* NULL veto must fail closed and record exactly 1 observation */
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, decoh, 1.0, NULL);
    OBS_TEST_CHECK(out.phi_c == 0.0 && out.phi_delta == 1.0 && out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 1);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(OBS_PROCESSING_IS_SET(&obs.is_processing) == false);

    /* Veto returning false must fail closed even if it mutates state */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 2.0, veto_returns_false_and_mutates);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 2);
    OBS_TEST_CHECK(obs.is_awake == false);

    /* Veto returning true but leaving decoherent or NaN ratio must fail closed */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 3.0, veto_returns_true_still_decoherent);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 3);

    out = ObservadorPrimordial_Cycle(&obs, decoh, 4.0, veto_returns_true_nan);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 4);

    /* Valid veto restoring coherence succeeds with 1 observation */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 5.0, veto_restores_coherence);
    OBS_TEST_CHECK(out.ratio == 0.75);
    OBS_TEST_CHECK(obs.observation_count == 5);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(OBS_PROCESSING_IS_SET(&obs.is_processing) == false);

    printf("✅ test_obs_cycle_fail_closed_and_veto PASSED\n");
}

void test_obs_cycle_reentrancy(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    g_reentrant_obs = &obs;

    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 };
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, decoh, 1.0, veto_reentrant_cycle);

    /* Re-entrant inner call must fail closed without incrementing observation_count */
    OBS_TEST_CHECK(g_reentrant_result.phi_c == 0.0 && g_reentrant_result.phi_delta == 1.0);
    OBS_TEST_CHECK(g_reentrant_result.ratio == 0.0 && g_reentrant_result.entropy == 1.0);
    /* Outer call completes, records once, and clears is_processing */
    OBS_TEST_CHECK(out.ratio == 0.80);
    OBS_TEST_CHECK(obs.observation_count == 1);
    OBS_TEST_CHECK(OBS_PROCESSING_IS_SET(&obs.is_processing) == false);

    printf("✅ test_obs_cycle_reentrancy PASSED\n");
}

void test_obs_cycle_sustained_awake_100(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState coh = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    for (int i = 0; i < 99; i++) {
        ObservadorPrimordial_Cycle(&obs, coh, (double)i, NULL);
        OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == false);
    }
    OBS_TEST_CHECK(obs.observation_count == 99);

    ObservadorPrimordial_Cycle(&obs, coh, 99.0, NULL);
    OBS_TEST_CHECK(obs.observation_count == 100);
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == true);

    printf("✅ test_obs_cycle_sustained_awake_100 PASSED\n");
}

void test_obs_nan_and_clock_rollback(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState coh = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &coh, 100.0) == true);

    /* NaN ratio + clock rollback (40.0 < 100.0) */
    CoherenceState bad = { .phi_c = NAN, .phi_delta = INFINITY, .ratio = NAN, .entropy = NAN };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &bad, 40.0) == false);
    OBS_TEST_CHECK(isfinite(obs.last_coherence) && obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.asleep_count == 1);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);
    OBS_TEST_CHECK(obs.history[1].phi_c == 0.0 && obs.history[1].phi_delta == 0.0);
    OBS_TEST_CHECK(obs.history[1].ratio == 0.0 && obs.history[1].time == 40.0);

    /* Awake again, then transition asleep with NaN timestamp */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &coh, 50.0) == true);
    CoherenceState neg = { .phi_c = 0.10, .phi_delta = 1.00, .ratio = -0.50, .entropy = 0.90 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &neg, NAN) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);
    OBS_TEST_CHECK(obs.history[3].time == 0.0);

    /* GetAwakeFraction rejects NaN, Inf, and non-positive total_time_ms */
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, NAN) == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, INFINITY) == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 0.0) == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, -10.0) == 0.0);

    printf("✅ test_obs_nan_and_clock_rollback PASSED\n");
}

void test_obs_null_pointer_guards(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    CoherenceState coh = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    ObservadorPrimordial_Observe(&obs, &coh, 10.0);

    /* All public APIs must safely handle NULL pointers even under -DNDEBUG */
    ObservadorPrimordial_Init(NULL);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(NULL, &coh, 0.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, NULL, 0.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsAwake(NULL) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(NULL, 10.0) == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(NULL) == false);

    CoherenceState fc = ObservadorPrimordial_Cycle(NULL, coh, 0.0, NULL);
    OBS_TEST_CHECK(fc.phi_c == 0.0 && fc.phi_delta == 1.0 && fc.ratio == 0.0 && fc.entropy == 1.0);

    ObservadorPrimordial_GetStats(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    uint32_t obs_count = 0;
    bool is_awake = false;
    ObservadorPrimordial_GetStats(&obs, &obs_count, NULL, NULL, NULL, NULL, &is_awake);
    OBS_TEST_CHECK(obs_count == 1 && is_awake == true);

    char buf[256];
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(NULL, buf, sizeof(buf)) == 0);
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, NULL, sizeof(buf)) == 0);
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, 0) == 0);
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) > 0);

    printf("✅ test_obs_null_pointer_guards PASSED\n");
}

void test_obs_strict_coherence_oob_and_truncation(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* NaN em phi_c, phi_delta ou entropy deve falhar fechado mesmo com ratio válido */
    CoherenceState nan_phi_c = { .phi_c = NAN, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState nan_phi_d = { .phi_c = 0.80, .phi_delta = NAN, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState nan_ent   = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = NAN };
    CoherenceState zero_den  = { .phi_c = 0.80, .phi_delta = 0.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState over_one  = { .phi_c = 1.50, .phi_delta = 1.0, .ratio = 1.50, .entropy = 0.0 };

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&nan_phi_c) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&nan_phi_d) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&nan_ent) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&zero_den) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&over_one) == false);

    CoherenceState out = ObservadorPrimordial_Cycle(&obs, nan_phi_c, 1.0, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    out = ObservadorPrimordial_Cycle(&obs, over_one, 2.0, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* history_ptr fora dos limites não deve provocar acesso OOB */
    obs.history_ptr = OBSERVADOR_MAX_HISTORY + 999U;
    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 3.0) == true);
    OBS_TEST_CHECK(obs.history_ptr < OBSERVADOR_MAX_HISTORY);

    obs.history_ptr = UINT32_MAX;
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == false);

    /* Truncamento em ExportToProtocol deve limpar o buffer e retornar 0 */
    char tiny[16];
    tiny[0] = 'Z';
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, tiny, sizeof(tiny)) == 0);
    OBS_TEST_CHECK(tiny[0] == '\0');

    printf("✅ test_obs_strict_coherence_oob_and_truncation PASSED\n");
}

void test_obs_threshold_parity_and_consistency(void) {
    /* Paridade na faixa [0.608, 0.618] com ZENO_VETO_THRESHOLD (inclusive) */
    CoherenceState at_threshold = {
        .phi_c = ZENO_VETO_THRESHOLD,
        .phi_delta = 1.0,
        .ratio = ZENO_VETO_THRESHOLD,
        .entropy = 1.0 - ZENO_VETO_THRESHOLD
    };
    CoherenceState in_band = {
        .phi_c = 0.613,
        .phi_delta = 1.0,
        .ratio = 0.613,
        .entropy = 1.0 - 0.613
    };
    CoherenceState at_target = {
        .phi_c = ZENO_TARGET_RATIO,
        .phi_delta = 1.0,
        .ratio = ZENO_TARGET_RATIO,
        .entropy = 1.0 - ZENO_TARGET_RATIO
    };
    CoherenceState below_threshold = {
        .phi_c = ZENO_VETO_THRESHOLD - 1e-4,
        .phi_delta = 1.0,
        .ratio = ZENO_VETO_THRESHOLD - 1e-4,
        .entropy = 1.0 - (ZENO_VETO_THRESHOLD - 1e-4)
    };
    CoherenceState scaled_valid = {
        .phi_c = 1.5,
        .phi_delta = 2.0,
        .ratio = 0.75,
        .entropy = 0.25
    };

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&at_threshold) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&in_band) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&at_target) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&below_threshold) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&scaled_valid) == true);

    /* Estados inconsistentes ou fora dos limites devem ser rejeitados */
    CoherenceState bad_ratio = { .phi_c = 0.70, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState bad_entropy = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.10 };
    CoherenceState neg_phi_c = { .phi_c = -0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState phi_gt_delta = { .phi_c = 1.20, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState neg_entropy = { .phi_c = 1.0, .phi_delta = 1.0, .ratio = 1.0, .entropy = -0.10 };

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&bad_ratio) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&bad_entropy) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&neg_phi_c) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&phi_gt_delta) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&neg_entropy) == false);

    printf("✅ test_obs_threshold_parity_and_consistency PASSED\n");
}

void test_obs_lock_saturation_nan_and_export(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.0, .ratio = 0.20, .entropy = 0.80 };

    /* Contenção de trava em Observe deve falhar fechado sem mutar estado */
    OBS_TEST_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 10.0) == false);
    OBS_TEST_CHECK(obs.observation_count == 0);
    OBS_TEST_CHECK(obs.awake_count == 0);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_PROCESSING_RELEASE(&obs.is_processing);

    /* Timestamp NaN ao despertar mantém last_awake_start como NaN e não soma tempo falso */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, NAN) == true);
    OBS_TEST_CHECK(isnan(obs.last_awake_start));
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &decoh, 50.0) == false);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);
    OBS_TEST_CHECK(isnan(obs.last_awake_start));

    /* Guarda contra overflow não-finito em total_awake_time */
    obs.total_awake_time = DBL_MAX;
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 0.0) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &decoh, DBL_MAX) == false);
    OBS_TEST_CHECK(isfinite(obs.total_awake_time) && obs.total_awake_time == DBL_MAX);

    /* Saturação de contadores uint32_t em UINT32_MAX sem wraparound */
    ObservadorPrimordial_Init(&obs);
    obs.observation_count = UINT32_MAX;
    obs.awake_count = UINT32_MAX;
    obs.asleep_count = UINT32_MAX;
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 1.0) == true);
    OBS_TEST_CHECK(obs.observation_count == UINT32_MAX);
    OBS_TEST_CHECK(obs.awake_count == UINT32_MAX);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &decoh, 2.0) == false);
    OBS_TEST_CHECK(obs.observation_count == UINT32_MAX);
    OBS_TEST_CHECK(obs.asleep_count == UINT32_MAX);

    /* ExportToProtocol falha fechado se total_awake_time ou last_coherence for não-finito */
    char buf[256];
    buf[0] = 'X';
    obs.total_awake_time = NAN;
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) == 0);
    OBS_TEST_CHECK(buf[0] == '\0');

    buf[0] = 'Y';
    obs.total_awake_time = 1.0;
    obs.last_coherence = INFINITY;
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) == 0);
    OBS_TEST_CHECK(buf[0] == '\0');

    printf("✅ test_obs_lock_saturation_nan_and_export PASSED\n");
}

void test_obs_awake_fraction_overflow_and_clamping(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* total_awake_time não-finito ou negativo deve retornar 0.0 */
    obs.total_awake_time = NAN;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);
    obs.total_awake_time = INFINITY;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);
    obs.total_awake_time = -5.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);

    /* Subnormal total_time_ms causando overflow para +Inf deve retornar 0.0 */
    obs.total_awake_time = 10.0;
    double subnormal = DBL_MIN / 1024.0;
    OBS_TEST_CHECK(subnormal > 0.0);
    OBS_TEST_CHECK(!isfinite(obs.total_awake_time / subnormal));
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, subnormal) == 0.0);

    /* Fração > 1.0 deve ser saturada em 1.0; fração válida preservada */
    obs.total_awake_time = 25.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 1.0);
    OBS_TEST_CHECK(fabs(ObservadorPrimordial_GetAwakeFraction(&obs, 50.0) - 0.5) < 1e-12);

    printf("✅ test_obs_awake_fraction_overflow_and_clamping PASSED\n");
}

void test_obs_forged_ratio_rejected(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* Estado incoerente com state->ratio forjado (0.99) deve registrar 0.0 */
    CoherenceState forged = { .phi_c = 0.10, .phi_delta = 1.00, .ratio = 0.99, .entropy = 0.01 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &forged, 5.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.history[0].ratio == 0.0);

    /* Estado coerente seguido de estado forjado com phi_c=NaN deve zerar last_coherence e histórico */
    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 10.0) == true);
    OBS_TEST_CHECK(obs.last_coherence == 0.80);

    CoherenceState forged_nan = { .phi_c = NAN, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &forged_nan, 20.0) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.history[2].ratio == 0.0);

    printf("✅ test_obs_forged_ratio_rejected PASSED\n");
}

void test_obs_try_read_apis_and_contention(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    for (int i = 0; i < 100; i++) {
        OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, (double)i) == true);
    }
    obs.total_awake_time = 50.0;

    /* Leituras sincronizadas sem contenção */
    uint32_t obs_count = 0, awake_count = 0, asleep_count = 0;
    double total_awake = 0.0, last_coh = 0.0, frac = 0.0;
    bool awake = false, sustained = false;
    char buf[256];

    OBS_TEST_CHECK(ObservadorPrimordial_TryGetStats(&obs, &obs_count, &awake_count, &asleep_count,
                                                     &total_awake, &last_coh, &awake) == true);
    OBS_TEST_CHECK(obs_count == 100 && awake_count == 1 && asleep_count == 0);
    OBS_TEST_CHECK(total_awake == 50.0 && last_coh == 0.80 && awake == true);

    OBS_TEST_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == true && awake == true);
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetAwakeFraction(&obs, 100.0, &frac) == true && fabs(frac - 0.5) < 1e-12);
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsSustainedAwake(&obs, &sustained) == true && sustained == true);
    OBS_TEST_CHECK(ObservadorPrimordial_TryExportToProtocol(&obs, buf, sizeof(buf)) > 0);

    /* Sob contenção, todas as APIs Try* devem falhar fechadas */
    OBS_TEST_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);

    obs_count = 999;
    awake = true;
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetStats(&obs, &obs_count, &awake_count, &asleep_count,
                                                     &total_awake, &last_coh, &awake) == false);
    OBS_TEST_CHECK(obs_count == 0 && awake == false);

    awake = true;
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == false && awake == false);

    frac = 0.99;
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetAwakeFraction(&obs, 100.0, &frac) == false && frac == 0.0);

    sustained = true;
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsSustainedAwake(&obs, &sustained) == false && sustained == false);

    buf[0] = 'X';
    OBS_TEST_CHECK(ObservadorPrimordial_TryExportToProtocol(&obs, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    OBS_PROCESSING_RELEASE(&obs.is_processing);

    /* Ponteiros nulos */
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetStats(NULL, &obs_count, NULL, NULL, NULL, NULL, &awake) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsAwake(NULL, &awake) == false && awake == false);
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsAwake(&obs, NULL) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetAwakeFraction(NULL, 10.0, &frac) == false && frac == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_TryGetAwakeFraction(&obs, 10.0, NULL) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsSustainedAwake(NULL, &sustained) == false && sustained == false);
    OBS_TEST_CHECK(ObservadorPrimordial_TryIsSustainedAwake(&obs, NULL) == false);
    buf[0] = 'Y';
    OBS_TEST_CHECK(ObservadorPrimordial_TryExportToProtocol(NULL, buf, sizeof(buf)) == 0 && buf[0] == '\0');
    OBS_TEST_CHECK(ObservadorPrimordial_TryExportToProtocol(&obs, NULL, sizeof(buf)) == 0);
    OBS_TEST_CHECK(ObservadorPrimordial_TryExportToProtocol(&obs, buf, 0) == 0);

    printf("✅ test_obs_try_read_apis_and_contention PASSED\n");
}

typedef struct {
    ObsVetoStatus status_to_return;
    double restore_ratio;
    int call_count;
} MockVetoCtx;

static ObsVetoStatus mock_veto_cb(void *ctx, CoherenceState *st) {
    MockVetoCtx *m = (MockVetoCtx *)ctx;
    if (m == NULL || st == NULL) return OBS_VETO_FAILED;
    m->call_count++;
    if (m->restore_ratio > 0.0) {
        st->phi_c = m->restore_ratio;
        st->phi_delta = 1.0;
        st->ratio = m->restore_ratio;
        st->entropy = 1.0 - m->restore_ratio;
    }
    return m->status_to_return;
}

void test_obs_cycle_with_context(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.0, .ratio = 0.20, .entropy = 0.80 };

    /* obs == NULL falha fechado */
    CoherenceState out = ObservadorPrimordial_CycleWithContext(NULL, decoh, 1.0, mock_veto_cb, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);

    /* veto_cb == NULL falha fechado */
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 1.0, NULL, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* OBS_VETO_FAILED falha fechado mesmo se o callback mutar o estado */
    MockVetoCtx fail_ctx = { .status_to_return = OBS_VETO_FAILED, .restore_ratio = 0.85, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 2.0, mock_veto_cb, &fail_ctx);
    OBS_TEST_CHECK(fail_ctx.call_count == 1);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* OBS_VETO_RESTORED com estado ainda incoerente falha fechado */
    MockVetoCtx bad_restore_ctx = { .status_to_return = OBS_VETO_RESTORED, .restore_ratio = 0.40, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 3.0, mock_veto_cb, &bad_restore_ctx);
    OBS_TEST_CHECK(bad_restore_ctx.call_count == 1);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* OBS_VETO_RESTORED com estado coerente recupera e desperta */
    MockVetoCtx ok_ctx = { .status_to_return = OBS_VETO_RESTORED, .restore_ratio = 0.70, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 4.0, mock_veto_cb, &ok_ctx);
    OBS_TEST_CHECK(ok_ctx.call_count == 1);
    OBS_TEST_CHECK(out.ratio == 0.70 && obs.is_awake == true);

    /* Contenção de trava falha fechado sem invocar callback */
    OBS_TEST_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 5.0, mock_veto_cb, &ok_ctx);
    OBS_TEST_CHECK(ok_ctx.call_count == 1);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_PROCESSING_RELEASE(&obs.is_processing);

    printf("✅ test_obs_cycle_with_context PASSED\n");
}

int main(void) {
    printf("=== OBSERVADOR PRIMORDIAL UNIT TESTS ===\n");
    test_obs_init();
    test_obs_observe_awake();
    test_obs_transition();
    test_obs_sustained_awake();
    test_obs_cycle_fail_closed_and_veto();
    test_obs_cycle_reentrancy();
    test_obs_cycle_sustained_awake_100();
    test_obs_nan_and_clock_rollback();
    test_obs_null_pointer_guards();
    test_obs_strict_coherence_oob_and_truncation();
    test_obs_threshold_parity_and_consistency();
    test_obs_lock_saturation_nan_and_export();
    test_obs_awake_fraction_overflow_and_clamping();
    test_obs_forged_ratio_rejected();
    test_obs_try_read_apis_and_contention();
    test_obs_cycle_with_context();
    printf("=== ALL TESTS PASSED ===\n");
    return 0;
}

#endif /* OBSERVADOR_UNIT_TEST */
