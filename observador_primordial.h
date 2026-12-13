/*
 * observador_primordial.h — Interface pública do Observador Primordial (Kernel AQ2)
 * Bloco 1193 — O Observador que Testemunha o Estado de Coerência
 * Protocolo: SASC-OBSERVADOR-PRIMORDIAL-2026
 * Plataforma: AURIX TC4x (Infineon)
 */

#ifndef OBSERVADOR_PRIMORDIAL_H
#define OBSERVADOR_PRIMORDIAL_H

#include <stdint.h>
#include <stdbool.h>
#include "coherence.h"
#include "zeno_params.h"

#if !defined(__STDC_NO_ATOMICS__) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#include <stdatomic.h>
typedef _Atomic bool ObsProcessingFlag;
#define OBS_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!atomic_exchange_explicit((flag_ptr), true, memory_order_acquire))
#define OBS_PROCESSING_RELEASE(flag_ptr) \
    atomic_store_explicit((flag_ptr), false, memory_order_release)
#define OBS_PROCESSING_IS_SET(flag_ptr) \
    atomic_load_explicit((flag_ptr), memory_order_acquire)
#else
/* Fallback lock-free para toolchains embarcados sem <stdatomic.h> (ex.: AURIX) */
typedef volatile bool ObsProcessingFlag;
#define OBS_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!__atomic_test_and_set((flag_ptr), __ATOMIC_ACQUIRE))
#define OBS_PROCESSING_RELEASE(flag_ptr) \
    __atomic_clear((flag_ptr), __ATOMIC_RELEASE)
#define OBS_PROCESSING_IS_SET(flag_ptr) \
    __atomic_load_n((flag_ptr), __ATOMIC_ACQUIRE)
#endif

#define OBSERVADOR_MAX_HISTORY 1024 /* Histórico circular */

/*
 * Status explícito de retorno do callback de veto no ciclo do Observador.
 * Apenas OBS_VETO_RECOVERED aliado à coerência verificada do estado é aceito.
 */
typedef enum {
    OBS_VETO_NO_ACTION = 0,
    OBS_VETO_RECOVERED = 1,
    OBS_VETO_FAILED = 2
} ObsVetoStatus;

typedef ObsVetoStatus (*ObservadorVetoCallback)(void *ctx, CoherenceState *state);

/*
 * Layout fixo AURIX TC4x — NÃO alterar ordem nem tipos dos campos
 * (ver invariante Gap-1 em cluster_client.c).
 */
typedef struct {
    uint32_t observation_count;
    uint32_t awake_count;
    uint32_t asleep_count;
    double total_awake_time;
    double last_coherence;
    double last_awake_start;
    bool is_awake;
    bool was_awake;
    ObsProcessingFlag is_processing;     /* O2: Flag atômica anti-reentrância */

    struct {
        double time;
        double phi_c;
        double phi_delta;
        double ratio;
        bool is_awake;
    } history[OBSERVADOR_MAX_HISTORY];
    uint32_t history_ptr;
} PrimordialState;

void ObservadorPrimordial_Init(PrimordialState *obs);
bool ObservadorPrimordial_Observe(PrimordialState *obs, const CoherenceState *state, double time_ms);
bool ObservadorPrimordial_IsAwake(PrimordialState *obs);
bool ObservadorPrimordial_GetStats(PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                   uint32_t *asleep_count, double *total_awake_time,
                                   double *last_coherence, bool *is_awake);
double ObservadorPrimordial_GetAwakeFraction(PrimordialState *obs, double total_time_ms);
bool ObservadorPrimordial_IsSustainedAwake(PrimordialState *obs);
CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          ObservadorVetoCallback veto_cb, void *veto_ctx);
uint32_t ObservadorPrimordial_ExportToProtocol(PrimordialState *obs, char *buffer, uint32_t size);

#endif /* OBSERVADOR_PRIMORDIAL_H */
