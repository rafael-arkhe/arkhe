/*
 * safety_kernel_session.c — Sessão unificada fail-closed dos kernels AQ2
 * Protocolo: SASC-SAFETY-SESSION-2026
 * Plataforma: AURIX TC4x (bare-metal, zero dependências de SO) / host FFI
 */

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "safety_kernel_contract.h"

static const CoherenceState SESSION_FAIL_CLOSED_STATE = {
    .phi_c = 0.0,
    .phi_delta = 1.0,
    .ratio = 0.0,
    .entropy = 1.0
};

size_t SafetyKernelSession_Size(void) {
    return sizeof(SafetyKernelSession);
}

void SafetyKernelSession_Init(SafetyKernelSession *session,
                              double target_ratio,
                              double tolerance,
                              CoherenceState *init_coh) {
    if (session == NULL) {
        return;
    }

    memset(session, 0, sizeof(SafetyKernelSession));
    ObservadorPrimordial_Init(&session->observer);

    CoherenceState local_coh;
    CoherenceState *coh_ptr = (init_coh != NULL) ? init_coh : &local_coh;
    Zeno_Init(&session->zeno, target_ratio, tolerance, coh_ptr);

    SAFETY_PROCESSING_RELEASE(&session->is_processing);
    SAFETY_ATOMIC_INIT(&session->initialized, true);
}

SafetyStepResult SafetyKernelSession_Step(SafetyKernelSession *session,
                                          CoherenceState state,
                                          double time_ms,
                                          uint32_t dt_us) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        SafetyStepResult uninit = {
            .state = SESSION_FAIL_CLOSED_STATE,
            .status = SAFETY_STEP_UNINITIALIZED,
            .watchdog_tripped = true,
            .is_awake = false,
            .halted = true,
            .veto_count = 0ULL,
            .measurement_count = 0ULL
        };
        return uninit;
    }

    /* Guarda atômica única de sessão contra reentrância, ISR e concorrência (fail-closed) */
    if (!SAFETY_PROCESSING_TRY_ACQUIRE(&session->is_processing)) {
        SafetyStepResult contended = {
            .state = SESSION_FAIL_CLOSED_STATE,
            .status = SAFETY_STEP_CONTENDED,
            .watchdog_tripped = SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped),
            .is_awake = false,
            .halted = true,
            .veto_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.veto_count),
            .measurement_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.measurement_count)
        };
        return contended;
    }

    SafetyStepResult step_result = {
        .state = SESSION_FAIL_CLOSED_STATE,
        .status = SAFETY_STEP_VETO_FAILED,
        .watchdog_tripped = false,
        .is_awake = false,
        .halted = true,
        .veto_count = 0ULL,
        .measurement_count = 0ULL
    };

    if (SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped)) {
        (void)ObservadorPrimordial_Observe(&session->observer, &SESSION_FAIL_CLOSED_STATE, time_ms);
        step_result.state = SESSION_FAIL_CLOSED_STATE;
        step_result.status = SAFETY_STEP_WATCHDOG_TRIPPED;
        step_result.watchdog_tripped = true;
        step_result.is_awake = false;
        step_result.halted = true;
        step_result.veto_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.veto_count);
        step_result.measurement_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.measurement_count);
        SAFETY_PROCESSING_RELEASE(&session->is_processing);
        return step_result;
    }

    bool well_formed = Coherence_IsWellFormed(&state);
    bool fail_closed_input = (!well_formed) || (state.phi_c <= 0.0) || (state.ratio <= 0.0);
    if (fail_closed_input) {
        /* Entradas forjadas ou de coerência nula contabilizam veto no watchdog persistente e falham fechadas imediatamente */
        (void)Zeno_Measure(&session->zeno, &state, dt_us);
        step_result.state = SESSION_FAIL_CLOSED_STATE;
        (void)ObservadorPrimordial_Observe(&session->observer, &step_result.state, time_ms);
        bool tripped = SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped);
        step_result.watchdog_tripped = tripped;
        step_result.is_awake = false;
        step_result.halted = true;
        if (tripped) {
            step_result.status = SAFETY_STEP_WATCHDOG_TRIPPED;
        } else if (!well_formed) {
            step_result.status = SAFETY_STEP_INVALID_INPUT;
        } else {
            step_result.status = SAFETY_STEP_VETO_FAILED;
        }
    } else {
        bool vetoed = Zeno_Measure(&session->zeno, &state, dt_us);
        bool tripped = SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped);
        double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&session->zeno.target_ratio);
        double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&session->zeno.tolerance);
        double effective_threshold = target_ratio - tolerance;
        bool invalid_threshold = !isfinite(target_ratio) ||
                                 target_ratio <= 0.0 ||
                                 target_ratio > 1.0 ||
                                 !isfinite(tolerance) ||
                                 tolerance < 0.0 ||
                                 tolerance >= target_ratio ||
                                 !isfinite(effective_threshold) ||
                                 effective_threshold <= 0.0;
        if (tripped ||
            invalid_threshold ||
            !Coherence_IsWellFormed(&state) ||
            !(state.ratio >= effective_threshold)) {
            step_result.state = SESSION_FAIL_CLOSED_STATE;
            (void)ObservadorPrimordial_Observe(&session->observer, &step_result.state, time_ms);
            step_result.watchdog_tripped = tripped;
            step_result.is_awake = false;
            step_result.halted = true;
            step_result.status = tripped ? SAFETY_STEP_WATCHDOG_TRIPPED : SAFETY_STEP_VETO_FAILED;
        } else {
            step_result.state = state;
            CoherenceState obs_state = state;
            if (obs_state.ratio < ZENO_VETO_THRESHOLD) {
                /*
                 * Quando o limiar customizado da sessão (target_ratio - tolerance) é inferior
                 * a ZENO_VETO_THRESHOLD e state.ratio >= effective_threshold já foi validado,
                 * projeta apenas a entrada do Observador para evitar falso halt mantendo
                 * step_result.state intacto.
                 */
                obs_state.phi_c = ZENO_VETO_THRESHOLD;
                obs_state.phi_delta = 1.0;
                obs_state.ratio = ZENO_VETO_THRESHOLD;
                obs_state.entropy = 1.0 - ZENO_VETO_THRESHOLD;
            }
            bool awake = ObservadorPrimordial_Observe(&session->observer, &obs_state, time_ms);
            if (!awake) {
                step_result.state = SESSION_FAIL_CLOSED_STATE;
                step_result.watchdog_tripped = SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped);
                step_result.is_awake = false;
                step_result.halted = true;
                step_result.status = step_result.watchdog_tripped
                    ? SAFETY_STEP_WATCHDOG_TRIPPED
                    : SAFETY_STEP_VETO_FAILED;
            } else {
                step_result.watchdog_tripped = false;
                step_result.is_awake = awake;
                step_result.halted = false;
                step_result.status = vetoed ? SAFETY_STEP_VETO_RECOVERED : SAFETY_STEP_OK;
            }
        }
    }

    step_result.veto_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.veto_count);
    step_result.measurement_count = SAFETY_ATOMIC_LOAD_U64(&session->zeno.measurement_count);
    SAFETY_PROCESSING_RELEASE(&session->is_processing);
    return step_result;
}

bool SafetyKernelSession_IsWatchdogTripped(const SafetyKernelSession *session) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        return true;
    }
    return SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped);
}

bool SafetyKernelSession_IsAwake(const SafetyKernelSession *session) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        return false;
    }
    if (SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped)) {
        return false;
    }
    return ObservadorPrimordial_IsAwake(&session->observer);
}

uint64_t SafetyKernelSession_GetVetoCount(const SafetyKernelSession *session) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        return 0ULL;
    }
    return SAFETY_ATOMIC_LOAD_U64(&session->zeno.veto_count);
}

uint64_t SafetyKernelSession_GetMeasurementCount(const SafetyKernelSession *session) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        return 0ULL;
    }
    return SAFETY_ATOMIC_LOAD_U64(&session->zeno.measurement_count);
}

#ifdef SAFETY_SESSION_CONCURRENCY_TEST

#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#define SESSION_CONC_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "SESSION CONCURRENCY FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

typedef struct {
    SafetyKernelSession *session;
    SafetyAtomicBool *stop;
    uint32_t iterations;
} SessionConcCtx;

static void *session_conc_writer_thread(void *arg) {
    SessionConcCtx *ctx = (SessionConcCtx *)arg;
    for (uint32_t i = 0U; i < ctx->iterations; i++) {
        CoherenceState input;
        if ((i % 13U) == 0U) {
            /* Entrada forjada (ratio inconsistente) -> fail-closed */
            input = (CoherenceState){ .phi_c = 0.10, .phi_delta = 1.0, .ratio = 0.90, .entropy = 0.10 };
        } else if ((i % 5U) == 0U) {
            /* Entrada decoerente bem-formada -> veto Zeno */
            input = (CoherenceState){ .phi_c = 0.25, .phi_delta = 1.0, .ratio = 0.25, .entropy = 0.75 };
        } else {
            input = (CoherenceState){ .phi_c = 0.82, .phi_delta = 1.0, .ratio = 0.82, .entropy = 0.18 };
        }
        SafetyStepResult out = SafetyKernelSession_Step(ctx->session, input, (double)i, 0U);
        SESSION_CONC_CHECK(Coherence_IsWellFormed(&out.state));
        if (out.status == SAFETY_STEP_OK || out.status == SAFETY_STEP_VETO_RECOVERED) {
            SESSION_CONC_CHECK(!out.halted && out.is_awake && !out.watchdog_tripped);
        } else {
            SESSION_CONC_CHECK(out.halted && !out.is_awake);
            SESSION_CONC_CHECK(out.state.ratio == 0.0 && out.state.entropy == 1.0);
        }
    }
    return NULL;
}

static void *session_conc_reader_thread(void *arg) {
    SessionConcCtx *ctx = (SessionConcCtx *)arg;
    while (!SAFETY_ATOMIC_LOAD_BOOL(ctx->stop)) {
        (void)SafetyKernelSession_IsAwake(ctx->session);
        (void)SafetyKernelSession_IsWatchdogTripped(ctx->session);
        uint64_t vetos = SafetyKernelSession_GetVetoCount(ctx->session);
        uint64_t meas = SafetyKernelSession_GetMeasurementCount(ctx->session);
        SESSION_CONC_CHECK(vetos <= meas || meas == UINT64_MAX);
    }
    return NULL;
}

int main(void) {
    printf("=== SAFETY KERNEL SESSION CONCURRENCY (TSAN) TEST ===\n");

    /* 1. Concorrência escritores + leitores sob TSan */
    SafetyKernelSession session;
    CoherenceState init_coh;
    SafetyKernelSession_Init(&session, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    SafetyAtomicBool stop;
    SAFETY_ATOMIC_INIT(&stop, false);

    SessionConcCtx writer_ctx = { .session = &session, .stop = &stop, .iterations = 15000U };
    SessionConcCtx reader_ctx = { .session = &session, .stop = &stop, .iterations = 0U };

    pthread_t writers[2];
    pthread_t readers[4];

    for (int i = 0; i < 4; i++) {
        SESSION_CONC_CHECK(pthread_create(&readers[i], NULL, session_conc_reader_thread, &reader_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        SESSION_CONC_CHECK(pthread_create(&writers[i], NULL, session_conc_writer_thread, &writer_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        SESSION_CONC_CHECK(pthread_join(writers[i], NULL) == 0);
    }
    SAFETY_ATOMIC_STORE_BOOL(&stop, true);
    for (int i = 0; i < 4; i++) {
        SESSION_CONC_CHECK(pthread_join(readers[i], NULL) == 0);
    }

    SESSION_CONC_CHECK(SafetyKernelSession_GetMeasurementCount(&session) > 0ULL);

    /* 2. Reentrância após passo saudável, entrada forjada e disparo do watchdog persistente */
    SafetyKernelSession wd_session;
    SafetyKernelSession_Init(&wd_session, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    /* Passo saudável inicial desperta o observador */
    CoherenceState good = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };
    SafetyStepResult healthy = SafetyKernelSession_Step(&wd_session, good, 1.0, 0U);
    SESSION_CONC_CHECK(healthy.status == SAFETY_STEP_OK);
    SESSION_CONC_CHECK(!healthy.halted && healthy.is_awake && !healthy.watchdog_tripped);
    SESSION_CONC_CHECK(healthy.measurement_count == 1ULL && healthy.veto_count == 0ULL);

    /* Simula contenção de trava logo após passo saudável (is_awake continua true no observador) -> fail-closed imediato */
    SESSION_CONC_CHECK(SAFETY_PROCESSING_TRY_ACQUIRE(&wd_session.is_processing) == true);
    SafetyStepResult contended = SafetyKernelSession_Step(&wd_session, good, 1.5, 0U);
    SESSION_CONC_CHECK(contended.status == SAFETY_STEP_CONTENDED);
    SESSION_CONC_CHECK(contended.halted == true && contended.is_awake == false);
    SESSION_CONC_CHECK(contended.state.ratio == 0.0 && contended.state.entropy == 1.0);
    SESSION_CONC_CHECK(contended.measurement_count == 1ULL);
    SAFETY_PROCESSING_RELEASE(&wd_session.is_processing);

    /* Entrada forjada -> fail-closed imediato */
    CoherenceState forged = { .phi_c = 0.15, .phi_delta = 1.0, .ratio = 0.90, .entropy = 0.10 };
    SafetyStepResult forged_out = SafetyKernelSession_Step(&wd_session, forged, 2.0, 0U);
    SESSION_CONC_CHECK(forged_out.status == SAFETY_STEP_INVALID_INPUT);
    SESSION_CONC_CHECK(forged_out.halted == true && forged_out.is_awake == false);
    SESSION_CONC_CHECK(forged_out.state.ratio == 0.0 && forged_out.state.entropy == 1.0);
    SESSION_CONC_CHECK(!SafetyKernelSession_IsAwake(&wd_session));

    /* Incoerência repetida dispara watchdog e trava sessão em fail-closed */
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.0, .ratio = 0.20, .entropy = 0.80 };
    for (int i = 0; i < 20; i++) {
        SafetyStepResult out = SafetyKernelSession_Step(&wd_session, decoh, (double)(i + 3), 0U);
        if (out.watchdog_tripped) {
            SESSION_CONC_CHECK(out.status == SAFETY_STEP_WATCHDOG_TRIPPED);
            SESSION_CONC_CHECK(out.halted == true && out.is_awake == false);
            SESSION_CONC_CHECK(out.state.ratio == 0.0 && out.state.entropy == 1.0);
            break;
        }
        SESSION_CONC_CHECK(out.status == SAFETY_STEP_VETO_RECOVERED);
        SESSION_CONC_CHECK(out.halted == false && out.is_awake == true);
    }
    SESSION_CONC_CHECK(SafetyKernelSession_IsWatchdogTripped(&wd_session));
    SafetyStepResult after_trip = SafetyKernelSession_Step(&wd_session, good, 100.0, 0U);
    SESSION_CONC_CHECK(after_trip.status == SAFETY_STEP_WATCHDOG_TRIPPED);
    SESSION_CONC_CHECK(after_trip.halted == true && after_trip.watchdog_tripped == true && after_trip.is_awake == false);
    SESSION_CONC_CHECK(after_trip.state.ratio == 0.0 && after_trip.state.entropy == 1.0);
    SESSION_CONC_CHECK(!SafetyKernelSession_IsAwake(&wd_session));

    /* 3. Limiar customizado abaixo de ZENO_VETO_THRESHOLD (0.65 - 0.06 = 0.59 < 0.608) */
    SafetyKernelSession custom_session;
    SafetyKernelSession_Init(&custom_session, 0.65, 0.06, &init_coh);
    CoherenceState custom_ok = { .phi_c = 0.60, .phi_delta = 1.0, .ratio = 0.60, .entropy = 0.40 };
    SafetyStepResult custom_res = SafetyKernelSession_Step(&custom_session, custom_ok, 1.0, 0U);
    SESSION_CONC_CHECK(custom_res.status == SAFETY_STEP_OK);
    SESSION_CONC_CHECK(!custom_res.halted && custom_res.is_awake && !custom_res.watchdog_tripped);
    SESSION_CONC_CHECK(fabs(custom_res.state.ratio - 0.60) < 1e-12);
    SESSION_CONC_CHECK(custom_res.veto_count == 0ULL && custom_res.measurement_count == 1ULL);
    SESSION_CONC_CHECK(SafetyKernelSession_IsAwake(&custom_session));

    CoherenceState custom_low = { .phi_c = 0.58, .phi_delta = 1.0, .ratio = 0.58, .entropy = 0.42 };
    SafetyStepResult custom_veto = SafetyKernelSession_Step(&custom_session, custom_low, 2.0, 0U);
    SESSION_CONC_CHECK(custom_veto.status == SAFETY_STEP_VETO_RECOVERED);
    SESSION_CONC_CHECK(!custom_veto.halted && custom_veto.is_awake && custom_veto.veto_count == 1ULL);

    /* Limiar corrompido em session->zeno falha fechado */
    SAFETY_ATOMIC_STORE_DOUBLE(&custom_session.zeno.target_ratio, NAN);
    SafetyStepResult bad_thresh = SafetyKernelSession_Step(&custom_session, good, 3.0, 0U);
    SESSION_CONC_CHECK(bad_thresh.status == SAFETY_STEP_VETO_FAILED);
    SESSION_CONC_CHECK(bad_thresh.halted && !bad_thresh.is_awake);
    SESSION_CONC_CHECK(bad_thresh.state.ratio == 0.0 && bad_thresh.state.entropy == 1.0);

    printf("✅ safety_kernel_session concurrent & fail-closed test PASSED (measurements=%" PRIu64 ")\n",
           SafetyKernelSession_GetMeasurementCount(&session));
    return 0;
}

#endif /* SAFETY_SESSION_CONCURRENCY_TEST */
