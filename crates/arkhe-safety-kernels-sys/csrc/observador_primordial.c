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
#include "observador_primordial.h"
#include "zeno_params.h"

/* ==========================================================================
 * CONFIGURAÇÃO INTERNA DO OBSERVADOR
 * ========================================================================== */

static const CoherenceState OBSERVADOR_FAIL_CLOSED_STATE = {
    .phi_c = 0.0,
    .phi_delta = 1.0,
    .ratio = 0.0,
    .entropy = 1.0
};

static const ObservadorOperationalEnvelope OBSERVADOR_DEFAULT_ENVELOPE = {
    .min_time_ms = OBSERVADOR_ENVELOPE_MIN_TIME_MS,
    .max_time_ms = OBSERVADOR_ENVELOPE_MAX_TIME_MS,
    .min_dt_ms = OBSERVADOR_ENVELOPE_MIN_DT_MS,
    .max_dt_ms = OBSERVADOR_ENVELOPE_MAX_DT_MS,
    .min_coherence_ratio = OBSERVADOR_ENVELOPE_MIN_COHERENCE_RATIO,
    .max_coherence_ratio = OBSERVADOR_ENVELOPE_MAX_COHERENCE_RATIO
};

ObservadorOperationalEnvelope ObservadorPrimordial_DefaultEnvelope(void) {
    return OBSERVADOR_DEFAULT_ENVELOPE;
}

bool ObservadorPrimordial_IsEnvelopeValid(const ObservadorOperationalEnvelope *envelope) {
    if (envelope == NULL) {
        return false;
    }
    if (!isfinite(envelope->min_time_ms) ||
        !isfinite(envelope->max_time_ms) ||
        !isfinite(envelope->min_dt_ms) ||
        !isfinite(envelope->max_dt_ms) ||
        !isfinite(envelope->min_coherence_ratio) ||
        !isfinite(envelope->max_coherence_ratio)) {
        return false;
    }
    if (envelope->min_time_ms < OBSERVADOR_ENVELOPE_MIN_TIME_MS ||
        envelope->max_time_ms < envelope->min_time_ms ||
        envelope->max_time_ms > OBSERVADOR_ENVELOPE_MAX_TIME_MS) {
        return false;
    }
    if (envelope->min_dt_ms <= 0.0 ||
        envelope->max_dt_ms < envelope->min_dt_ms) {
        return false;
    }
    if (envelope->min_coherence_ratio < OBSERVADOR_ENVELOPE_MIN_COHERENCE_RATIO ||
        envelope->max_coherence_ratio > OBSERVADOR_ENVELOPE_MAX_COHERENCE_RATIO ||
        envelope->min_coherence_ratio > envelope->max_coherence_ratio) {
        return false;
    }
    return true;
}

static bool ObservadorPrimordial_IsTimeInEnvelope(const ObservadorOperationalEnvelope *envelope,
                                                  double time_ms) {
    return isfinite(time_ms) &&
           time_ms >= envelope->min_time_ms &&
           time_ms <= envelope->max_time_ms;
}

static bool ObservadorPrimordial_IsTimingValidUnlocked(const ObservadorOperationalEnvelope *envelope,
                                                       double time_ms,
                                                       bool has_prev_time,
                                                       double prev_time_ms) {
    if (!ObservadorPrimordial_IsTimeInEnvelope(envelope, time_ms)) {
        return false;
    }
    if (has_prev_time) {
        if (!ObservadorPrimordial_IsTimeInEnvelope(envelope, prev_time_ms)) {
            return false;
        }
        double dt_ms = time_ms - prev_time_ms;
        if (!isfinite(dt_ms) ||
            dt_ms < envelope->min_dt_ms ||
            dt_ms > envelope->max_dt_ms) {
            return false;
        }
    }
    return true;
}

static bool ObservadorPrimordial_IsStateCoherentForEnvelope(
    const ObservadorOperationalEnvelope *envelope,
    const CoherenceState *state
) {
    if (!Coherence_IsWellFormed(state)) {
        return false;
    }
    return state->ratio >= envelope->min_coherence_ratio &&
           state->ratio <= envelope->max_coherence_ratio;
}

bool ObservadorPrimordial_ValidateEnvelopeInput(
    const ObservadorOperationalEnvelope *envelope,
    const CoherenceState *state,
    double time_ms,
    bool has_prev_time,
    double prev_time_ms
) {
    if (!ObservadorPrimordial_IsEnvelopeValid(envelope)) {
        return false;
    }
    if (!ObservadorPrimordial_IsStateCoherentForEnvelope(envelope, state)) {
        return false;
    }
    return ObservadorPrimordial_IsTimingValidUnlocked(envelope, time_ms, has_prev_time, prev_time_ms);
}

static bool ObservadorPrimordial_IsStateCoherent(const PrimordialState *obs, const CoherenceState *state) {
    if (obs == NULL || !ObservadorPrimordial_IsEnvelopeValid(&obs->envelope)) {
        return false;
    }
    return ObservadorPrimordial_IsStateCoherentForEnvelope(&obs->envelope, state);
}

static bool ObservadorPrimordial_GetPrevTimeUnlocked(const PrimordialState *obs, double *out_prev_time_ms) {
    if (!obs->has_valid_time) {
        *out_prev_time_ms = OBSERVADOR_ENVELOPE_MIN_TIME_MS;
        return false;
    }
    *out_prev_time_ms = obs->last_valid_time_ms;
    return true;
}

/* ==========================================================================
 * FUNÇÕES DO KERNEL
 * ========================================================================== */

/**
 * @brief Inicializa o observador com um envelope operacional explícito (fail-closed se inválido).
 * @param obs Estado local do observador
 * @param envelope Envelope operacional a armazenar na instância
 * @return true se o envelope é válido e foi armazenado; false em caso contrário
 */
bool ObservadorPrimordial_InitWithEnvelope(
    PrimordialState *obs,
    const ObservadorOperationalEnvelope *envelope
) {
    if (obs == NULL) return false;
    memset(obs, 0, sizeof(PrimordialState));
    obs->last_awake_start = NAN;
    obs->last_valid_time_ms = NAN;
    obs->has_valid_time = false;
    OBS_ATOMIC_INIT(&obs->observation_count, 0U);
    OBS_ATOMIC_INIT(&obs->awake_count, 0U);
    OBS_ATOMIC_INIT(&obs->asleep_count, 0U);
    OBS_ATOMIC_INIT(&obs->total_awake_time, 0.0);
    OBS_ATOMIC_INIT(&obs->last_coherence, 0.0);
    OBS_ATOMIC_INIT(&obs->is_awake, false);
    OBS_ATOMIC_INIT(&obs->history_ptr, 0U);
    for (uint32_t i = 0U; i < OBSERVADOR_MAX_HISTORY; i++) {
        OBS_ATOMIC_INIT(&obs->history[i].is_awake, false);
    }
    OBS_SEQ_INIT(&obs->seq);
    OBS_PROCESSING_RELEASE(&obs->is_processing);

    if (!ObservadorPrimordial_IsEnvelopeValid(envelope)) {
        return false;
    }
    obs->envelope = *envelope;
    return true;
}

/**
 * @brief Inicializa o observador com o envelope operacional padrão canônico (O1: reentrante)
 * @param obs Estado local do observador
 */
void ObservadorPrimordial_Init(PrimordialState *obs) {
    (void)ObservadorPrimordial_InitWithEnvelope(obs, &OBSERVADOR_DEFAULT_ENVELOPE);
}

static bool ObservadorPrimordial_ObserveUnlocked(PrimordialState *obs, const CoherenceState *state, double time_ms) {
    const ObservadorOperationalEnvelope *env = &obs->envelope;
    bool envelope_valid = ObservadorPrimordial_IsEnvelopeValid(env);
    double prev_time_ms = OBSERVADOR_ENVELOPE_MIN_TIME_MS;
    bool has_prev_time = ObservadorPrimordial_GetPrevTimeUnlocked(obs, &prev_time_ms);
    bool time_in_envelope = envelope_valid && ObservadorPrimordial_IsTimeInEnvelope(env, time_ms);
    bool timing_valid = envelope_valid && ObservadorPrimordial_IsTimingValidUnlocked(
        env, time_ms, has_prev_time, prev_time_ms
    );
    bool coherent = envelope_valid && ObservadorPrimordial_ValidateEnvelopeInput(
        env, state, time_ms, has_prev_time, prev_time_ms
    );
    double ratio = coherent ? state->ratio : 0.0;
    double phi_c = isfinite(state->phi_c) ? state->phi_c : 0.0;
    double phi_delta = isfinite(state->phi_delta) ? state->phi_delta : 0.0;
    double safe_time = time_in_envelope
        ? time_ms
        : (envelope_valid ? env->min_time_ms : OBSERVADOR_ENVELOPE_MIN_TIME_MS);

    OBS_SEQ_WRITE_BEGIN(&obs->seq);

    uint32_t obs_count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
    if (obs_count < UINT32_MAX) {
        OBS_ATOMIC_STORE_U32(&obs->observation_count, obs_count + 1U);
    }
    OBS_ATOMIC_STORE_DOUBLE(&obs->last_coherence, ratio);

    bool was_awake = obs->was_awake;
    OBS_ATOMIC_STORE_BOOL(&obs->is_awake, coherent);
    obs->was_awake = coherent;

    if (coherent && !was_awake) {
        uint32_t awake_count = OBS_ATOMIC_LOAD_U32(&obs->awake_count);
        if (awake_count < UINT32_MAX) {
            OBS_ATOMIC_STORE_U32(&obs->awake_count, awake_count + 1U);
        }
        obs->last_awake_start = time_ms;
    } else if (!coherent && was_awake) {
        uint32_t asleep_count = OBS_ATOMIC_LOAD_U32(&obs->asleep_count);
        if (asleep_count < UINT32_MAX) {
            OBS_ATOMIC_STORE_U32(&obs->asleep_count, asleep_count + 1U);
        }
        if (timing_valid && isfinite(obs->last_awake_start) && time_ms >= obs->last_awake_start) {
            double delta = time_ms - obs->last_awake_start;
            if (isfinite(delta) && delta >= 0.0) {
                double next_total = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time) + delta;
                if (isfinite(next_total)) {
                    OBS_ATOMIC_STORE_DOUBLE(&obs->total_awake_time, next_total);
                }
            }
        }
        obs->last_awake_start = NAN;
    }

    if (timing_valid) {
        obs->last_valid_time_ms = time_ms;
        obs->has_valid_time = true;
    }

    uint32_t ptr = OBS_ATOMIC_LOAD_U32(&obs->history_ptr) % OBSERVADOR_MAX_HISTORY;
    obs->history[ptr].time = safe_time;
    obs->history[ptr].phi_c = phi_c;
    obs->history[ptr].phi_delta = phi_delta;
    obs->history[ptr].ratio = ratio;
    OBS_ATOMIC_STORE_BOOL(&obs->history[ptr].is_awake, coherent);

    OBS_ATOMIC_STORE_U32(&obs->history_ptr, (ptr + 1U) % OBSERVADOR_MAX_HISTORY);

    OBS_SEQ_WRITE_END(&obs->seq);
    return coherent;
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

static void ObservadorPrimordial_ZeroStatsOut(uint32_t *obs_count, uint32_t *awake_count,
                                              uint32_t *asleep_count, double *total_awake_time,
                                              double *last_coherence, bool *is_awake) {
    if (obs_count != NULL) *obs_count = 0U;
    if (awake_count != NULL) *awake_count = 0U;
    if (asleep_count != NULL) *asleep_count = 0U;
    if (total_awake_time != NULL) *total_awake_time = 0.0;
    if (last_coherence != NULL) *last_coherence = 0.0;
    if (is_awake != NULL) *is_awake = false;
}

static double ObservadorPrimordial_ComputeAwakeFractionUnlocked(const PrimordialState *obs, double total_time_ms) {
    if (!isfinite(total_time_ms) ||
        total_time_ms <= OBSERVADOR_ENVELOPE_MIN_TIME_MS ||
        total_time_ms > OBSERVADOR_ENVELOPE_MAX_TIME_MS) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    double total_awake = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
    if (!isfinite(total_awake) || total_awake <= OBSERVADOR_ENVELOPE_MIN_TIME_MS) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    double fraction = total_awake / total_time_ms;
    if (!isfinite(fraction) || fraction <= OBSERVADOR_ENVELOPE_MIN_FRACTION) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    if (fraction > OBSERVADOR_ENVELOPE_MAX_FRACTION) {
        return OBSERVADOR_ENVELOPE_MAX_FRACTION;
    }
    return fraction;
}

static bool ObservadorPrimordial_IsSustainedAwakeUnlocked(const PrimordialState *obs) {
    if (OBS_ATOMIC_LOAD_U32(&obs->observation_count) < OBSERVADOR_SUSTAINED_AWAKE_WINDOW) return false;

    uint32_t base_ptr = OBS_ATOMIC_LOAD_U32(&obs->history_ptr) % OBSERVADOR_MAX_HISTORY;
    for (uint32_t i = 0U; i < OBSERVADOR_SUSTAINED_AWAKE_WINDOW; i++) {
        uint32_t idx = (base_ptr + OBSERVADOR_MAX_HISTORY - 1U - i) % OBSERVADOR_MAX_HISTORY;
        if (!OBS_ATOMIC_LOAD_BOOL(&obs->history[idx].is_awake)) return false;
    }
    return true;
}

static uint32_t ObservadorPrimordial_FormatProtocolUnlocked(const PrimordialState *obs, char *buffer, uint32_t size) {
    uint32_t obs_count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
    uint32_t awake = OBS_ATOMIC_LOAD_U32(&obs->awake_count);
    uint32_t asleep = OBS_ATOMIC_LOAD_U32(&obs->asleep_count);
    double awake_time = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
    double last_coh = OBS_ATOMIC_LOAD_DOUBLE(&obs->last_coherence);
    bool awake_flag = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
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
        ObservadorPrimordial_ZeroStatsOut(obs_count, awake_count, asleep_count,
                                          total_awake_time, last_coherence, is_awake);
        return false;
    }
    if (obs_count != NULL) *obs_count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
    if (awake_count != NULL) *awake_count = OBS_ATOMIC_LOAD_U32(&obs->awake_count);
    if (asleep_count != NULL) *asleep_count = OBS_ATOMIC_LOAD_U32(&obs->asleep_count);
    if (total_awake_time != NULL) *total_awake_time = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
    if (last_coherence != NULL) *last_coherence = OBS_ATOMIC_LOAD_DOUBLE(&obs->last_coherence);
    if (is_awake != NULL) *is_awake = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return true;
}

bool ObservadorPrimordial_TryIsAwake(PrimordialState *obs, bool *out_is_awake) {
    if (out_is_awake == NULL) return false;
    if (obs == NULL || !OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        *out_is_awake = false;
        return false;
    }
    *out_is_awake = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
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

    const ObservadorOperationalEnvelope *env = &obs->envelope;
    double prev_time_ms = OBSERVADOR_ENVELOPE_MIN_TIME_MS;
    bool has_prev_time = ObservadorPrimordial_GetPrevTimeUnlocked(obs, &prev_time_ms);
    if (!ObservadorPrimordial_IsEnvelopeValid(env) ||
        !ObservadorPrimordial_IsTimingValidUnlocked(
            env, time_ms, has_prev_time, prev_time_ms)) {
        state = OBSERVADOR_FAIL_CLOSED_STATE;
    } else if (!ObservadorPrimordial_IsStateCoherent(obs, &state)) {
        ObsVetoStatus status = (veto_cb != NULL) ? veto_cb(veto_ctx, &state) : OBS_VETO_FAILED;
        if (status != OBS_VETO_RESTORED || !ObservadorPrimordial_IsStateCoherent(obs, &state)) {
            state = OBSERVADOR_FAIL_CLOSED_STATE;
        }
    }

    /* Observação única do estado final do ciclo; violação de envelope falha fechado */
    if (!ObservadorPrimordial_ObserveUnlocked(obs, &state, time_ms)) {
        state = OBSERVADOR_FAIL_CLOSED_STATE;
    }

    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return state;
}

/* ==========================================================================
 * API ESTÁVEL COM SEQLOCK E CONTRATO COMPARTILHADO (SafetyVetoCallback)
 * ========================================================================== */

bool ObservadorPrimordial_IsAwake(const PrimordialState *obs) {
    if (obs == NULL) return false;
    for (uint32_t attempt = 0U; attempt < OBSERVADOR_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        bool awake = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
        OBS_SEQ_READ_FENCE();
        uint32_t s2 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if (s1 == s2) {
            return awake;
        }
    }
    return false;
}

static bool ObservadorPrimordial_ReadStatsSnapshot(const PrimordialState *obs,
                                                   uint32_t *obs_count,
                                                   uint32_t *awake_count,
                                                   uint32_t *asleep_count,
                                                   double *total_awake_time,
                                                   double *last_coherence,
                                                   bool *is_awake) {
    if (obs == NULL) {
        ObservadorPrimordial_ZeroStatsOut(obs_count, awake_count, asleep_count,
                                          total_awake_time, last_coherence, is_awake);
        return false;
    }
    for (uint32_t attempt = 0U; attempt < OBSERVADOR_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        uint32_t l_obs_count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
        uint32_t l_awake_count = OBS_ATOMIC_LOAD_U32(&obs->awake_count);
        uint32_t l_asleep_count = OBS_ATOMIC_LOAD_U32(&obs->asleep_count);
        double l_total_awake_time = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
        double l_last_coherence = OBS_ATOMIC_LOAD_DOUBLE(&obs->last_coherence);
        bool l_is_awake = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
        OBS_SEQ_READ_FENCE();
        uint32_t s2 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if (s1 == s2) {
            if (obs_count != NULL) *obs_count = l_obs_count;
            if (awake_count != NULL) *awake_count = l_awake_count;
            if (asleep_count != NULL) *asleep_count = l_asleep_count;
            if (total_awake_time != NULL) *total_awake_time = l_total_awake_time;
            if (last_coherence != NULL) *last_coherence = l_last_coherence;
            if (is_awake != NULL) *is_awake = l_is_awake;
            return true;
        }
    }
    ObservadorPrimordial_ZeroStatsOut(obs_count, awake_count, asleep_count,
                                      total_awake_time, last_coherence, is_awake);
    return false;
}

void ObservadorPrimordial_GetStats(const PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                    uint32_t *asleep_count, double *total_awake_time,
                                    double *last_coherence, bool *is_awake) {
    if (obs == NULL) {
        ObservadorPrimordial_ZeroStatsOut(obs_count, awake_count, asleep_count,
                                          total_awake_time, last_coherence, is_awake);
        return;
    }
    (void)ObservadorPrimordial_ReadStatsSnapshot(obs, obs_count, awake_count, asleep_count,
                                                 total_awake_time, last_coherence, is_awake);
}

double ObservadorPrimordial_GetAwakeFraction(const PrimordialState *obs, double total_time_ms) {
    if (obs == NULL ||
        !isfinite(total_time_ms) ||
        total_time_ms <= OBSERVADOR_ENVELOPE_MIN_TIME_MS ||
        total_time_ms > OBSERVADOR_ENVELOPE_MAX_TIME_MS) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    double awake_time = OBSERVADOR_ENVELOPE_MIN_TIME_MS;
    bool ok = false;
    for (uint32_t attempt = 0U; attempt < OBSERVADOR_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        double l_awake_time = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
        OBS_SEQ_READ_FENCE();
        uint32_t s2 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if (s1 == s2) {
            awake_time = l_awake_time;
            ok = true;
            break;
        }
    }
    if (!ok || !isfinite(awake_time) || awake_time < OBSERVADOR_ENVELOPE_MIN_TIME_MS) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    double frac = awake_time / total_time_ms;
    if (!isfinite(frac) || frac < OBSERVADOR_ENVELOPE_MIN_FRACTION) {
        return OBSERVADOR_ENVELOPE_MIN_FRACTION;
    }
    if (frac > OBSERVADOR_ENVELOPE_MAX_FRACTION) {
        return OBSERVADOR_ENVELOPE_MAX_FRACTION;
    }
    return frac;
}

bool ObservadorPrimordial_IsSustainedAwake(const PrimordialState *obs) {
    if (obs == NULL) return false;
    for (uint32_t attempt = 0U; attempt < OBSERVADOR_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        uint32_t count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
        bool sustained = (count >= OBSERVADOR_SUSTAINED_AWAKE_WINDOW);
        if (sustained) {
            uint32_t base_ptr = OBS_ATOMIC_LOAD_U32(&obs->history_ptr) % OBSERVADOR_MAX_HISTORY;
            for (uint32_t i = 0U; i < OBSERVADOR_SUSTAINED_AWAKE_WINDOW; i++) {
                uint32_t idx = (base_ptr + OBSERVADOR_MAX_HISTORY - 1U - i) % OBSERVADOR_MAX_HISTORY;
                if (!OBS_ATOMIC_LOAD_BOOL(&obs->history[idx].is_awake)) {
                    sustained = false;
                    break;
                }
            }
        }
        OBS_SEQ_READ_FENCE();
        uint32_t s2 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if (s1 == s2) {
            return sustained;
        }
    }
    return false;
}

CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          SafetyVetoCallback veto_cb, void *veto_ctx) {
    if (obs == NULL) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    /* O2: Guarda atômica contra recursão, ISR e concorrência multicore (fail-closed) */
    if (!OBS_PROCESSING_TRY_ACQUIRE(&obs->is_processing)) {
        return OBSERVADOR_FAIL_CLOSED_STATE;
    }

    const ObservadorOperationalEnvelope *env = &obs->envelope;
    double prev_time_ms = OBSERVADOR_ENVELOPE_MIN_TIME_MS;
    bool has_prev_time = ObservadorPrimordial_GetPrevTimeUnlocked(obs, &prev_time_ms);
    if (!ObservadorPrimordial_IsEnvelopeValid(env) ||
        !ObservadorPrimordial_IsTimingValidUnlocked(
            env, time_ms, has_prev_time, prev_time_ms)) {
        state = OBSERVADOR_FAIL_CLOSED_STATE;
    } else if (!ObservadorPrimordial_IsStateCoherent(obs, &state)) {
        SafetyVetoStatus status = SAFETY_VETO_FAILED;
        if (veto_cb != NULL) {
            status = veto_cb(veto_ctx, &state);
        }
        if (status != SAFETY_VETO_RECOVERED || !ObservadorPrimordial_IsStateCoherent(obs, &state)) {
            state = OBSERVADOR_FAIL_CLOSED_STATE;
        }
    }

    /* Observação única do estado final do ciclo; violação de envelope falha fechado */
    if (!ObservadorPrimordial_ObserveUnlocked(obs, &state, time_ms)) {
        state = OBSERVADOR_FAIL_CLOSED_STATE;
    }

    OBS_PROCESSING_RELEASE(&obs->is_processing);
    return state;
}

uint32_t ObservadorPrimordial_ExportToProtocol(const PrimordialState *obs, char *buffer, uint32_t size) {
    if (obs == NULL || buffer == NULL || size == 0) return 0;
    uint32_t obs_count = 0U, awake = 0U, asleep = 0U;
    double awake_time = 0.0, last_coh = 0.0;
    bool awake_flag = false, sustained_flag = false;
    bool snapshot_ok = false;

    for (uint32_t attempt = 0U; attempt < OBSERVADOR_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        uint32_t l_obs_count = OBS_ATOMIC_LOAD_U32(&obs->observation_count);
        uint32_t l_awake = OBS_ATOMIC_LOAD_U32(&obs->awake_count);
        uint32_t l_asleep = OBS_ATOMIC_LOAD_U32(&obs->asleep_count);
        double l_awake_time = OBS_ATOMIC_LOAD_DOUBLE(&obs->total_awake_time);
        double l_last_coh = OBS_ATOMIC_LOAD_DOUBLE(&obs->last_coherence);
        bool l_awake_flag = OBS_ATOMIC_LOAD_BOOL(&obs->is_awake);
        bool l_sustained = (l_obs_count >= OBSERVADOR_SUSTAINED_AWAKE_WINDOW);
        if (l_sustained) {
            uint32_t base_ptr = OBS_ATOMIC_LOAD_U32(&obs->history_ptr) % OBSERVADOR_MAX_HISTORY;
            for (uint32_t i = 0U; i < OBSERVADOR_SUSTAINED_AWAKE_WINDOW; i++) {
                uint32_t idx = (base_ptr + OBSERVADOR_MAX_HISTORY - 1U - i) % OBSERVADOR_MAX_HISTORY;
                if (!OBS_ATOMIC_LOAD_BOOL(&obs->history[idx].is_awake)) {
                    l_sustained = false;
                    break;
                }
            }
        }
        OBS_SEQ_READ_FENCE();
        uint32_t s2 = OBS_SEQ_LOAD_ACQUIRE(&obs->seq);
        if (s1 == s2) {
            obs_count = l_obs_count;
            awake = l_awake;
            asleep = l_asleep;
            awake_time = l_awake_time;
            last_coh = l_last_coh;
            awake_flag = l_awake_flag;
            sustained_flag = l_sustained;
            snapshot_ok = true;
            break;
        }
    }

    if (!snapshot_ok || !isfinite(awake_time) || !isfinite(last_coh)) {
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
        sustained_flag ? "true" : "false"
    );

    if (len < 0 || (uint32_t)len >= size) {
        buffer[0] = '\0';
        return 0;
    }
    return (uint32_t)len;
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

static SafetyVetoStatus veto_returns_failed_and_mutates(void *ctx, CoherenceState *st) {
    (void)ctx;
    st->phi_c = 0.90;
    st->phi_delta = 1.00;
    st->ratio = 0.90;
    st->entropy = 0.10;
    return SAFETY_VETO_FAILED;
}

static SafetyVetoStatus veto_returns_no_action_and_mutates(void *ctx, CoherenceState *st) {
    (void)ctx;
    st->phi_c = 0.90;
    st->phi_delta = 1.00;
    st->ratio = 0.90;
    st->entropy = 0.10;
    return SAFETY_VETO_OK_NO_ACTION;
}

static SafetyVetoStatus veto_returns_recovered_still_decoherent(void *ctx, CoherenceState *st) {
    (void)ctx;
    st->ratio = 0.50;
    return SAFETY_VETO_RECOVERED;
}

static SafetyVetoStatus veto_returns_recovered_nan(void *ctx, CoherenceState *st) {
    (void)ctx;
    st->ratio = NAN;
    return SAFETY_VETO_RECOVERED;
}

static SafetyVetoStatus veto_restores_coherence(void *ctx, CoherenceState *st) {
    (void)ctx;
    st->phi_c = 0.75;
    st->phi_delta = 1.00;
    st->ratio = 0.75;
    st->entropy = 0.25;
    return SAFETY_VETO_RECOVERED;
}

static CoherenceState g_reentrant_result;

static SafetyVetoStatus veto_reentrant_cycle(void *ctx, CoherenceState *st) {
    PrimordialState *obs = (PrimordialState *)ctx;
    CoherenceState inner = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    g_reentrant_result = ObservadorPrimordial_Cycle(obs, inner, 2.0, NULL, NULL);
    st->phi_c = 0.80;
    st->phi_delta = 1.00;
    st->ratio = 0.80;
    st->entropy = 0.20;
    return SAFETY_VETO_RECOVERED;
}

void test_obs_cycle_fail_closed_and_veto(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 };

    /* NULL veto must fail closed and record exactly 1 observation */
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, decoh, 1.0, NULL, NULL);
    OBS_TEST_CHECK(out.phi_c == 0.0 && out.phi_delta == 1.0 && out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 1);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(OBS_PROCESSING_IS_SET(&obs.is_processing) == false);

    /* Veto returning SAFETY_VETO_FAILED must fail closed even if it mutates state */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 2.0, veto_returns_failed_and_mutates, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 2);
    OBS_TEST_CHECK(obs.is_awake == false);

    /* Veto returning SAFETY_VETO_OK_NO_ACTION must fail closed even if it mutates state */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 2.5, veto_returns_no_action_and_mutates, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 3);
    OBS_TEST_CHECK(obs.is_awake == false);

    /* Veto returning SAFETY_VETO_RECOVERED but leaving decoherent or NaN ratio must fail closed */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 3.0, veto_returns_recovered_still_decoherent, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 4);

    out = ObservadorPrimordial_Cycle(&obs, decoh, 4.0, veto_returns_recovered_nan, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
    OBS_TEST_CHECK(obs.observation_count == 5);

    /* Valid veto restoring coherence succeeds with 1 observation */
    out = ObservadorPrimordial_Cycle(&obs, decoh, 5.0, veto_restores_coherence, NULL);
    OBS_TEST_CHECK(out.ratio == 0.75);
    OBS_TEST_CHECK(obs.observation_count == 6);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(OBS_PROCESSING_IS_SET(&obs.is_processing) == false);

    printf("✅ test_obs_cycle_fail_closed_and_veto PASSED\n");
}

void test_obs_cycle_reentrancy(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 };
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, decoh, 1.0, veto_reentrant_cycle, &obs);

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
        ObservadorPrimordial_Cycle(&obs, coh, (double)i, NULL, NULL);
        OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == false);
    }
    OBS_TEST_CHECK(obs.observation_count == 99);

    ObservadorPrimordial_Cycle(&obs, coh, 99.0, NULL, NULL);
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

    /* Cursor monotônico preservado em 100.0: 50.0 ainda viola monotonicidade; 110.0 desperta */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &coh, 50.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &coh, 110.0) == true);
    CoherenceState neg = { .phi_c = 0.10, .phi_delta = 1.00, .ratio = -0.50, .entropy = 0.90 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &neg, NAN) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);
    OBS_TEST_CHECK(obs.history[4].time == 0.0);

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

    CoherenceState fc = ObservadorPrimordial_Cycle(NULL, coh, 0.0, NULL, NULL);
    OBS_TEST_CHECK(fc.phi_c == 0.0 && fc.phi_delta == 1.0 && fc.ratio == 0.0 && fc.entropy == 1.0);

    ObservadorPrimordial_GetStats(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    uint32_t obs_count = 77U, awake_count = 88U, asleep_count = 99U;
    double total_awake = 12.5, last_coh = 0.91;
    bool is_awake = true;
    ObservadorPrimordial_GetStats(NULL, &obs_count, &awake_count, &asleep_count,
                                   &total_awake, &last_coh, &is_awake);
    OBS_TEST_CHECK(obs_count == 0U && awake_count == 0U && asleep_count == 0U);
    OBS_TEST_CHECK(total_awake == 0.0 && last_coh == 0.0 && is_awake == false);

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

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &nan_phi_c) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &nan_phi_d) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &nan_ent) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &zero_den) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &over_one) == false);

    CoherenceState out = ObservadorPrimordial_Cycle(&obs, nan_phi_c, 1.0, NULL, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    out = ObservadorPrimordial_Cycle(&obs, over_one, 2.0, NULL, NULL);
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
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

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

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &at_threshold) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &in_band) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &at_target) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &below_threshold) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &scaled_valid) == true);

    /* Estados inconsistentes ou fora dos limites devem ser rejeitados */
    CoherenceState bad_ratio = { .phi_c = 0.70, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState bad_entropy = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.10 };
    CoherenceState neg_phi_c = { .phi_c = -0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState phi_gt_delta = { .phi_c = 1.20, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState neg_entropy = { .phi_c = 1.0, .phi_delta = 1.0, .ratio = 1.0, .entropy = -0.10 };

    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &bad_ratio) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &bad_entropy) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &neg_phi_c) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &phi_gt_delta) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &neg_entropy) == false);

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

    /* Timestamp NaN fora do envelope falha fechado, mantém last_awake_start como NaN e não soma tempo falso */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, NAN) == false);
    OBS_TEST_CHECK(isnan(obs.last_awake_start));
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &decoh, 50.0) == false);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);
    OBS_TEST_CHECK(isnan(obs.last_awake_start));

    /* Guarda contra overflow não-finito em total_awake_time */
    ObservadorPrimordial_Init(&obs);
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

void test_obs_forged_ratio_rejected(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* Estado com ratio forjado (inconsistente com phi_c/phi_delta) deve persistir 0.0 */
    CoherenceState forged = { .phi_c = 0.10, .phi_delta = 1.0, .ratio = 0.95, .entropy = 0.05 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &forged, 1.0) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.history[0].ratio == 0.0);
    OBS_TEST_CHECK(obs.is_awake == false);

    /* Estado abaixo do limiar de coerência também deve persistir 0.0 */
    CoherenceState low = { .phi_c = 0.40, .phi_delta = 1.0, .ratio = 0.40, .entropy = 0.60 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &low, 2.0) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.history[1].ratio == 0.0);

    /* Estado coerente seguido de estado forjado com phi_c=NaN deve zerar last_coherence e histórico */
    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 10.0) == true);
    OBS_TEST_CHECK(obs.last_coherence == 0.80);

    CoherenceState forged_nan = { .phi_c = NAN, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &forged_nan, 20.0) == false);
    OBS_TEST_CHECK(obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.history[3].ratio == 0.0);

    printf("✅ test_obs_forged_ratio_rejected PASSED\n");
}

void test_obs_awake_fraction_overflow_and_clamp(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* total_awake_time negativo, NaN ou Inf -> 0.0 */
    obs.total_awake_time = -5.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);
    obs.total_awake_time = NAN;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);
    obs.total_awake_time = INFINITY;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 0.0);

    /* Overflow não-finito com total_time_ms DBL_MIN / subnormal -> 0.0 */
    obs.total_awake_time = 10.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, DBL_MIN) == 0.0);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, DBL_MIN / 2.0) == 0.0);
    double subnormal = DBL_MIN * 1e-10;
    OBS_TEST_CHECK(subnormal > 0.0);
    OBS_TEST_CHECK(!isfinite(obs.total_awake_time / subnormal));
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, subnormal) == 0.0);

    /* Clamping em [0.0, 1.0] quando total_awake_time > total_time_ms */
    obs.total_awake_time = 25.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 10.0) == 1.0);
    OBS_TEST_CHECK(fabs(ObservadorPrimordial_GetAwakeFraction(&obs, 50.0) - 0.5) < 1e-12);

    printf("✅ test_obs_awake_fraction_overflow_and_clamp PASSED\n");
}

void test_obs_seqlock_contention_and_snapshots(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    OBS_TEST_CHECK((OBS_SEQ_LOAD_ACQUIRE(&obs.seq) & 1U) == 0U);

    CoherenceState valid = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };
    for (int i = 0; i < 105; i++) {
        OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, (double)i) == true);
    }
    /* Cada observação incrementa seq duas vezes (par ao final) */
    uint32_t seq_after = OBS_SEQ_LOAD_ACQUIRE(&obs.seq);
    OBS_TEST_CHECK(seq_after == 210U);

    /* Leituras normais retornam snapshot consistente */
    OBS_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == true);
    obs.total_awake_time = 50.0;
    OBS_TEST_CHECK(fabs(ObservadorPrimordial_GetAwakeFraction(&obs, 100.0) - 0.5) < 1e-12);

    uint32_t oc = 0, ac = 0, sc = 0;
    double tat = 0.0, lc = 0.0;
    bool ia = false;
    ObservadorPrimordial_GetStats(&obs, &oc, &ac, &sc, &tat, &lc, &ia);
    OBS_TEST_CHECK(oc == 105U && ac == 1U && sc == 0U && tat == 50.0 && fabs(lc - 0.85) < 1e-12 && ia == true);

    char buf[256];
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) > 0);

    /* Simula contenção persistente (seq ímpar): todos os leitores devem falhar fechados dentro do limite de 4 tentativas */
    OBS_SEQ_WRITE_BEGIN(&obs.seq);
    OBS_TEST_CHECK((OBS_SEQ_LOAD_ACQUIRE(&obs.seq) & 1U) == 1U);

    OBS_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, 100.0) == 0.0);

    oc = 99U; ac = 99U; sc = 99U; tat = 99.0; lc = 99.0; ia = true;
    ObservadorPrimordial_GetStats(&obs, &oc, &ac, &sc, &tat, &lc, &ia);
    OBS_TEST_CHECK(oc == 0U && ac == 0U && sc == 0U && tat == 0.0 && lc == 0.0 && ia == false);

    buf[0] = 'X';
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) == 0);
    OBS_TEST_CHECK(buf[0] == '\0');

    /* Encerra escrita (seq volta a par): leituras voltam a retornar snapshot consistente */
    OBS_SEQ_WRITE_END(&obs.seq);
    OBS_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsSustainedAwake(&obs) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_ExportToProtocol(&obs, buf, sizeof(buf)) > 0);

    printf("✅ test_obs_seqlock_contention_and_snapshots PASSED\n");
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

    /* OBS_VETO_ALREADY_COHERENT após entrada incoerente deve falhar fechado mesmo se mutar estado */
    MockVetoCtx already_ctx = { .status_to_return = OBS_VETO_ALREADY_COHERENT, .restore_ratio = 0.85, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, decoh, 2.5, mock_veto_cb, &already_ctx);
    OBS_TEST_CHECK(already_ctx.call_count == 1);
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

void test_obs_operational_envelope_bounds_fail_closed(void) {
    ObservadorOperationalEnvelope env = ObservadorPrimordial_DefaultEnvelope();
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&env) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(NULL) == false);

    /* Envelopes malformados devem ser rejeitados fail-closed */
    ObservadorOperationalEnvelope bad_time_neg = env;
    bad_time_neg.min_time_ms = -1.0;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_time_neg) == false);

    ObservadorOperationalEnvelope bad_time_inv = env;
    bad_time_inv.min_time_ms = 50.0;
    bad_time_inv.max_time_ms = 10.0;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_time_inv) == false);

    ObservadorOperationalEnvelope bad_dt_zero = env;
    bad_dt_zero.min_dt_ms = 0.0;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_dt_zero) == false);

    ObservadorOperationalEnvelope bad_dt_inv = env;
    bad_dt_inv.min_dt_ms = 20.0;
    bad_dt_inv.max_dt_ms = 10.0;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_dt_inv) == false);

    ObservadorOperationalEnvelope bad_floor = env;
    bad_floor.min_coherence_ratio = ZENO_VETO_THRESHOLD - 0.05;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_floor) == false);

    ObservadorOperationalEnvelope bad_nan = env;
    bad_nan.max_dt_ms = NAN;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&bad_nan) == false);

    CoherenceState valid = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState low = { .phi_c = 0.50, .phi_delta = 1.0, .ratio = 0.50, .entropy = 0.50 };

    /* Validação direta do contrato de envelope */
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 10.0, false, 0.0) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 11.0, true, 10.0) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, -0.01, false, 0.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, OBSERVADOR_ENVELOPE_MAX_TIME_MS + 1.0, false, 0.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 10.0, true, 10.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 10.0 + (OBSERVADOR_ENVELOPE_MIN_DT_MS * 0.5), true, 10.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 10.0 + OBSERVADOR_ENVELOPE_MAX_DT_MS + 1.0, true, 10.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &valid, 9.0, true, 10.0) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_ValidateEnvelopeInput(&env, &low, 11.0, true, 10.0) == false);

    /* Aplicação fail-closed em Observe(): time_ms negativo/Inf/acima do máximo e cadência fora do envelope */
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, -1.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, INFINITY) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, OBSERVADOR_ENVELOPE_MAX_TIME_MS + 100.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    /* Desperta em timestamp válido, depois falha fechado em dt_ms == 0.0, rollback e dt_ms > max_dt_ms */
    ObservadorPrimordial_Init(&obs);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 100.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);

    /* dt_ms == 0.0 (cadência congelada < min_dt_ms) */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 100.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);

    /* Recupera em cadência válida (dt_ms = 5.0) */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 105.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);

    /* dt_ms > OBSERVADOR_ENVELOPE_MAX_DT_MS (perda de supervisão) não deve somar tempo desperto falso */
    double stale_time = 105.0 + OBSERVADOR_ENVELOPE_MAX_DT_MS + 10.0;
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, stale_time) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);
    OBS_TEST_CHECK(obs.total_awake_time == 0.0);

    /* Cycle() e CycleWithContext() devem retornar OBSERVADOR_FAIL_CLOSED_STATE e não chamar veto_cb em violação de envelope */
    ObservadorPrimordial_Init(&obs);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &valid, 50.0) == true);

    CoherenceState out_cycle = ObservadorPrimordial_Cycle(&obs, valid, 50.0, veto_restores_coherence, NULL);
    OBS_TEST_CHECK(out_cycle.phi_c == 0.0 && out_cycle.phi_delta == 1.0 && out_cycle.ratio == 0.0 && out_cycle.entropy == 1.0);
    OBS_TEST_CHECK(obs.is_awake == false);

    MockVetoCtx ctx = { .status_to_return = OBS_VETO_RESTORED, .restore_ratio = 0.85, .call_count = 0 };
    CoherenceState out_ctx = ObservadorPrimordial_CycleWithContext(&obs, low, 40.0, mock_veto_cb, &ctx);
    OBS_TEST_CHECK(ctx.call_count == 0);
    OBS_TEST_CHECK(out_ctx.phi_c == 0.0 && out_ctx.phi_delta == 1.0 && out_ctx.ratio == 0.0 && out_ctx.entropy == 1.0);
    OBS_TEST_CHECK(obs.is_awake == false);

    /* GetAwakeFraction rejeita total_time_ms acima do teto do envelope */
    obs.total_awake_time = 10.0;
    OBS_TEST_CHECK(ObservadorPrimordial_GetAwakeFraction(&obs, OBSERVADOR_ENVELOPE_MAX_TIME_MS + 1.0) == 0.0);

    printf("✅ test_obs_operational_envelope_bounds_fail_closed PASSED\n");
}

void test_obs_custom_envelope_enforced_and_invalid_fails_closed(void) {
    ObservadorOperationalEnvelope strict_env = ObservadorPrimordial_DefaultEnvelope();
    strict_env.max_dt_ms = 5.0;
    strict_env.min_coherence_ratio = 0.75;
    OBS_TEST_CHECK(ObservadorPrimordial_IsEnvelopeValid(&strict_env) == true);

    /* Guardas de ponteiro nulo e envelope inválido em InitWithEnvelope */
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(NULL, &strict_env) == false);

    PrimordialState invalid_obs;
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&invalid_obs, NULL) == false);
    CoherenceState strong = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&invalid_obs, &strong, 10.0) == false);
    OBS_TEST_CHECK(invalid_obs.is_awake == false && invalid_obs.last_coherence == 0.0);

    ObservadorOperationalEnvelope bad_env = strict_env;
    bad_env.min_dt_ms = 0.0;
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&invalid_obs, &bad_env) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&invalid_obs, &strong, 10.0) == false);

    /* Instância com envelope estrito customizado (max_dt_ms = 5.0, min_coherence_ratio = 0.75) */
    PrimordialState obs;
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&obs, &strict_env) == true);

    /* ratio = 0.70 passa no envelope padrão (>= 0.608), mas viola o envelope estrito (< 0.75) */
    CoherenceState mid = { .phi_c = 0.70, .phi_delta = 1.0, .ratio = 0.70, .entropy = 0.30 };
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &mid) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &strong) == true);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &mid, 10.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    /* Estado forte dentro da cadência estrita desperta o observador */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 14.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true && fabs(obs.last_coherence - 0.85) < 1e-12);

    /* dt_ms = 6.0 > max_dt_ms (5.0) falha fechado em Observe() mesmo com estado forte */
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 20.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    /* Cycle() aplica min_coherence_ratio e max_dt_ms da instância */
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&obs, &strict_env) == true);
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, mid, 10.0, NULL, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* Veto que restaura apenas 0.75 satisfaz min_coherence_ratio = 0.75 em Cycle() */
    out = ObservadorPrimordial_Cycle(&obs, mid, 14.0, veto_restores_coherence, NULL);
    OBS_TEST_CHECK(fabs(out.ratio - 0.75) < 1e-12 && obs.is_awake == true);

    /* Violação de max_dt_ms = 5.0 em Cycle() falha fechado sem aceitar estado */
    out = ObservadorPrimordial_Cycle(&obs, strong, 20.0, veto_restores_coherence, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* CycleWithContext() rejeita restauração abaixo de 0.75 e aceita >= 0.75 */
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&obs, &strict_env) == true);
    MockVetoCtx weak_restore = { .status_to_return = OBS_VETO_RESTORED, .restore_ratio = 0.70, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, mid, 10.0, mock_veto_cb, &weak_restore);
    OBS_TEST_CHECK(weak_restore.call_count == 1);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    MockVetoCtx strong_restore = { .status_to_return = OBS_VETO_RESTORED, .restore_ratio = 0.80, .call_count = 0 };
    out = ObservadorPrimordial_CycleWithContext(&obs, mid, 14.0, mock_veto_cb, &strong_restore);
    OBS_TEST_CHECK(strong_restore.call_count == 1);
    OBS_TEST_CHECK(fabs(out.ratio - 0.80) < 1e-12 && obs.is_awake == true);

    /* Violação de max_dt_ms = 5.0 em CycleWithContext() falha fechado sem chamar veto_cb */
    strong_restore.call_count = 0;
    out = ObservadorPrimordial_CycleWithContext(&obs, mid, 20.0, mock_veto_cb, &strong_restore);
    OBS_TEST_CHECK(strong_restore.call_count == 0);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    /* Corrupção em memória do envelope armazenado aciona fail-closed imediato sem chamar veto_cb */
    obs.envelope.max_dt_ms = NAN;
    OBS_TEST_CHECK(ObservadorPrimordial_IsStateCoherent(&obs, &strong) == false);
    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 21.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false && obs.last_coherence == 0.0);

    out = ObservadorPrimordial_Cycle(&obs, strong, 22.0, veto_restores_coherence, NULL);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    strong_restore.call_count = 0;
    out = ObservadorPrimordial_CycleWithContext(&obs, strong, 23.0, mock_veto_cb, &strong_restore);
    OBS_TEST_CHECK(strong_restore.call_count == 0);
    OBS_TEST_CHECK(out.ratio == 0.0 && out.entropy == 1.0 && obs.is_awake == false);

    printf("✅ test_obs_custom_envelope_enforced_and_invalid_fails_closed PASSED\n");
}

void test_obs_rejected_timestamp_does_not_rewind_monotonic_clock_or_lock_custom_envelope(void) {
    CoherenceState strong = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };

    /* 1. Tentativa de retrocesso do relógio em 2 passos: 1000 -> 5 (FAIL) -> 10 (FAIL) -> 1010 (OK) */
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    OBS_TEST_CHECK(obs.has_valid_time == false);
    OBS_TEST_CHECK(isnan(obs.last_valid_time_ms));

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 1000.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 1000.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 5.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 1000.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 10.0) == false);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 1000.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 1010.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 1010.0);

    /* 2. Envelope customizado com min_time_ms = 100.0 não trava após amostra NaN */
    ObservadorOperationalEnvelope custom_env = ObservadorPrimordial_DefaultEnvelope();
    custom_env.min_time_ms = 100.0;
    OBS_TEST_CHECK(ObservadorPrimordial_InitWithEnvelope(&obs, &custom_env) == true);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 500.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 500.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, NAN) == false);
    OBS_TEST_CHECK(obs.is_awake == false);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 500.0);

    OBS_TEST_CHECK(ObservadorPrimordial_Observe(&obs, &strong, 510.0) == true);
    OBS_TEST_CHECK(obs.is_awake == true);
    OBS_TEST_CHECK(obs.has_valid_time == true && obs.last_valid_time_ms == 510.0);

    printf("✅ test_obs_rejected_timestamp_does_not_rewind_monotonic_clock_or_lock_custom_envelope PASSED\n");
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
    test_obs_forged_ratio_rejected();
    test_obs_awake_fraction_overflow_and_clamp();
    test_obs_seqlock_contention_and_snapshots();
    test_obs_try_read_apis_and_contention();
    test_obs_cycle_with_context();
    test_obs_operational_envelope_bounds_fail_closed();
    test_obs_custom_envelope_enforced_and_invalid_fails_closed();
    test_obs_rejected_timestamp_does_not_rewind_monotonic_clock_or_lock_custom_envelope();
    printf("=== ALL TESTS PASSED ===\n");
    return 0;
}

#elif defined(OBSERVADOR_CONCURRENCY_TEST)

#include <pthread.h>
#include <stdlib.h>

#define OBS_CONC_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CONCURRENCY FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

typedef struct {
    PrimordialState *obs;
    ObsAtomicBool *stop;
    uint32_t iterations;
} ObsConcCtx;

static ObsVetoStatus obs_conc_veto_restore(void *ctx, CoherenceState *st) {
    (void)ctx;
    if (st == NULL) return OBS_VETO_FAILED;
    st->phi_c = ZENO_RESTORE_PHI_C;
    st->phi_delta = 1.0;
    st->ratio = ZENO_RESTORE_RATIO;
    st->entropy = ZENO_RESTORE_ENTROPY;
    return OBS_VETO_RESTORED;
}

static void *obs_conc_writer_thread(void *arg) {
    ObsConcCtx *ctx = (ObsConcCtx *)arg;
    CoherenceState coh = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.0, .ratio = 0.20, .entropy = 0.80 };

    for (uint32_t i = 0U; i < ctx->iterations; i++) {
        double t = (double)i;
        if ((i % 250U) < 150U) {
            ObservadorPrimordial_Observe(ctx->obs, &coh, t);
        } else if ((i % 5U) == 0U) {
            (void)ObservadorPrimordial_CycleWithContext(ctx->obs, decoh, t, obs_conc_veto_restore, NULL);
        } else {
            ObservadorPrimordial_Observe(ctx->obs, &decoh, t);
        }
    }
    return NULL;
}

static void *obs_conc_reader_thread(void *arg) {
    ObsConcCtx *ctx = (ObsConcCtx *)arg;
    char buf[256];

    while (!OBS_ATOMIC_LOAD_BOOL(ctx->stop)) {
        (void)ObservadorPrimordial_IsAwake(ctx->obs);

        uint32_t oc = 0U, ac = 0U, sc = 0U;
        double tat = 0.0, lc = 0.0;
        bool ia = false;
        ObservadorPrimordial_GetStats(ctx->obs, &oc, &ac, &sc, &tat, &lc, &ia);
        OBS_CONC_CHECK(isfinite(tat) && tat >= 0.0);
        OBS_CONC_CHECK(isfinite(lc) && lc >= 0.0 && lc <= 1.0);
        OBS_CONC_CHECK(ac <= oc && sc <= oc);

        double frac = ObservadorPrimordial_GetAwakeFraction(ctx->obs, 10000.0);
        OBS_CONC_CHECK(isfinite(frac) && frac >= 0.0 && frac <= 1.0);

        (void)ObservadorPrimordial_IsSustainedAwake(ctx->obs);

        uint32_t n = ObservadorPrimordial_ExportToProtocol(ctx->obs, buf, sizeof(buf));
        OBS_CONC_CHECK(n < sizeof(buf));

        bool try_awake = false, try_sustained = false;
        double try_frac = 0.0;
        (void)ObservadorPrimordial_TryIsAwake(ctx->obs, &try_awake);
        (void)ObservadorPrimordial_TryGetAwakeFraction(ctx->obs, 10000.0, &try_frac);
        OBS_CONC_CHECK(isfinite(try_frac) && try_frac >= 0.0 && try_frac <= 1.0);
        (void)ObservadorPrimordial_TryIsSustainedAwake(ctx->obs, &try_sustained);
        (void)ObservadorPrimordial_TryGetStats(ctx->obs, &oc, &ac, &sc, &tat, &lc, &ia);
        (void)ObservadorPrimordial_TryExportToProtocol(ctx->obs, buf, sizeof(buf));
    }
    return NULL;
}

int main(void) {
    printf("=== OBSERVADOR PRIMORDIAL CONCURRENCY (TSAN) TEST ===\n");
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    ObsAtomicBool stop;
    OBS_ATOMIC_INIT(&stop, false);

    ObsConcCtx writer_ctx = { .obs = &obs, .stop = &stop, .iterations = 20000U };
    ObsConcCtx reader_ctx = { .obs = &obs, .stop = &stop, .iterations = 0U };

    pthread_t writers[2];
    pthread_t readers[4];

    for (int i = 0; i < 4; i++) {
        OBS_CONC_CHECK(pthread_create(&readers[i], NULL, obs_conc_reader_thread, &reader_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        OBS_CONC_CHECK(pthread_create(&writers[i], NULL, obs_conc_writer_thread, &writer_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        OBS_CONC_CHECK(pthread_join(writers[i], NULL) == 0);
    }
    OBS_ATOMIC_STORE_BOOL(&stop, true);
    for (int i = 0; i < 4; i++) {
        OBS_CONC_CHECK(pthread_join(readers[i], NULL) == 0);
    }

    uint32_t oc = 0U, ac = 0U, sc = 0U;
    double tat = 0.0, lc = 0.0;
    bool ia = false;
    ObservadorPrimordial_GetStats(&obs, &oc, &ac, &sc, &tat, &lc, &ia);
    OBS_CONC_CHECK(oc > 0U);
    OBS_CONC_CHECK(isfinite(tat) && tat >= 0.0);
    OBS_CONC_CHECK(isfinite(lc) && lc >= 0.0 && lc <= 1.0);
    printf("✅ observador_primordial concurrent seqlock test PASSED (observations=%lu)\n",
           (unsigned long)oc);
    return 0;
}

#endif /* OBSERVADOR_UNIT_TEST */
