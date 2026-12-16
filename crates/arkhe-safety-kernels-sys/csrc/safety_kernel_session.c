/*
 * safety_kernel_session.c — Sessão unificada fail-closed dos kernels AQ2
 * Protocolo: SASC-SAFETY-SESSION-2026
 * Plataforma: AURIX TC4x (bare-metal, zero dependências de SO) / host FFI
 */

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

CoherenceState SafetyKernelSession_Step(SafetyKernelSession *session,
                                        CoherenceState state,
                                        double time_ms,
                                        uint32_t dt_us) {
    if (session == NULL || !SAFETY_ATOMIC_LOAD_BOOL(&session->initialized)) {
        return SESSION_FAIL_CLOSED_STATE;
    }

    /* Guarda atômica única de sessão contra reentrância, ISR e concorrência (fail-closed) */
    if (!SAFETY_PROCESSING_TRY_ACQUIRE(&session->is_processing)) {
        return SESSION_FAIL_CLOSED_STATE;
    }

    CoherenceState result = SESSION_FAIL_CLOSED_STATE;

    if (SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped)) {
        (void)ObservadorPrimordial_Observe(&session->observer, &SESSION_FAIL_CLOSED_STATE, time_ms);
        SAFETY_PROCESSING_RELEASE(&session->is_processing);
        return SESSION_FAIL_CLOSED_STATE;
    }

    bool well_formed = Coherence_IsWellFormed(&state);
    if (!well_formed) {
        /* Entradas forjadas contabilizam veto no watchdog persistente e falham fechadas imediatamente */
        (void)Zeno_Measure(&session->zeno, &state, dt_us);
        result = SESSION_FAIL_CLOSED_STATE;
    } else {
        (void)Zeno_Measure(&session->zeno, &state, dt_us);
        if (SAFETY_ATOMIC_LOAD_BOOL(&session->zeno.watchdog_tripped) ||
            !Coherence_IsWellFormed(&state) ||
            state.ratio < ZENO_VETO_THRESHOLD) {
            result = SESSION_FAIL_CLOSED_STATE;
        } else {
            result = state;
        }
    }

    (void)ObservadorPrimordial_Observe(&session->observer, &result, time_ms);
    SAFETY_PROCESSING_RELEASE(&session->is_processing);
    return result;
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
        CoherenceState out = SafetyKernelSession_Step(ctx->session, input, (double)i, 0U);
        SESSION_CONC_CHECK(Coherence_IsWellFormed(&out));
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

    /* 2. Reentrância, entrada forjada e disparo do watchdog persistente */
    SafetyKernelSession wd_session;
    SafetyKernelSession_Init(&wd_session, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    /* Simula contenção de trava -> fail-closed imediato */
    SESSION_CONC_CHECK(SAFETY_PROCESSING_TRY_ACQUIRE(&wd_session.is_processing) == true);
    CoherenceState good = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };
    CoherenceState contended = SafetyKernelSession_Step(&wd_session, good, 1.0, 0U);
    SESSION_CONC_CHECK(contended.ratio == 0.0 && contended.entropy == 1.0);
    SAFETY_PROCESSING_RELEASE(&wd_session.is_processing);

    /* Entrada forjada -> fail-closed imediato */
    CoherenceState forged = { .phi_c = 0.15, .phi_delta = 1.0, .ratio = 0.90, .entropy = 0.10 };
    CoherenceState forged_out = SafetyKernelSession_Step(&wd_session, forged, 2.0, 0U);
    SESSION_CONC_CHECK(forged_out.ratio == 0.0 && forged_out.entropy == 1.0);
    SESSION_CONC_CHECK(!SafetyKernelSession_IsAwake(&wd_session));

    /* Incoerência repetida dispara watchdog e trava sessão em fail-closed */
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.0, .ratio = 0.20, .entropy = 0.80 };
    for (int i = 0; i < 20; i++) {
        CoherenceState out = SafetyKernelSession_Step(&wd_session, decoh, (double)(i + 3), 0U);
        if (SafetyKernelSession_IsWatchdogTripped(&wd_session)) {
            SESSION_CONC_CHECK(out.ratio == 0.0 && out.entropy == 1.0);
            break;
        }
    }
    SESSION_CONC_CHECK(SafetyKernelSession_IsWatchdogTripped(&wd_session));
    CoherenceState after_trip = SafetyKernelSession_Step(&wd_session, good, 100.0, 0U);
    SESSION_CONC_CHECK(after_trip.ratio == 0.0 && after_trip.entropy == 1.0);
    SESSION_CONC_CHECK(!SafetyKernelSession_IsAwake(&wd_session));

    printf("✅ safety_kernel_session concurrent & fail-closed test PASSED (measurements=%" PRIu64 ")\n",
           SafetyKernelSession_GetMeasurementCount(&session));
    return 0;
}

#endif /* SAFETY_SESSION_CONCURRENCY_TEST */
