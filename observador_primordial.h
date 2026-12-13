/*
 * observador_primordial.h — Interface pública do Observador Primordial (Kernel AQ2)
 * Protocolo: SASC-OBSERVADOR-PRIMORDIAL-2026
 */

#ifndef OBSERVADOR_PRIMORDIAL_H
#define OBSERVADOR_PRIMORDIAL_H

#include <stdint.h>
#include <stdbool.h>
#include "coherence.h"
#include "safety_kernel_contract.h"

#if !defined(__STDC_NO_ATOMICS__) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#include <stdatomic.h>
typedef _Atomic bool ObsProcessingFlag;
typedef _Atomic uint32_t ObsSeqCounter;
#define OBS_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!atomic_exchange_explicit((flag_ptr), true, memory_order_acquire))
#define OBS_PROCESSING_RELEASE(flag_ptr) \
    atomic_store_explicit((flag_ptr), false, memory_order_release)
#define OBS_PROCESSING_IS_SET(flag_ptr) \
    atomic_load_explicit((flag_ptr), memory_order_acquire)
#define OBS_SEQ_INIT(seq_ptr) \
    atomic_store_explicit((seq_ptr), 0U, memory_order_relaxed)
#define OBS_SEQ_LOAD_ACQUIRE(seq_ptr) \
    atomic_load_explicit((seq_ptr), memory_order_acquire)
#define OBS_SEQ_WRITE_BEGIN(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_acq_rel)
#define OBS_SEQ_WRITE_END(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_release)
#define OBS_SEQ_READ_FENCE() \
    atomic_thread_fence(memory_order_acquire)
#else
/* Fallback lock-free para toolchains embarcados sem <stdatomic.h> (ex.: AURIX) */
typedef volatile bool ObsProcessingFlag;
typedef volatile uint32_t ObsSeqCounter;
#define OBS_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!__atomic_test_and_set((flag_ptr), __ATOMIC_ACQUIRE))
#define OBS_PROCESSING_RELEASE(flag_ptr) \
    __atomic_clear((flag_ptr), __ATOMIC_RELEASE)
#define OBS_PROCESSING_IS_SET(flag_ptr) \
    __atomic_load_n((flag_ptr), __ATOMIC_ACQUIRE)
#define OBS_SEQ_INIT(seq_ptr) \
    __atomic_store_n((seq_ptr), 0U, __ATOMIC_RELAXED)
#define OBS_SEQ_LOAD_ACQUIRE(seq_ptr) \
    __atomic_load_n((seq_ptr), __ATOMIC_ACQUIRE)
#define OBS_SEQ_WRITE_BEGIN(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_ACQ_REL)
#define OBS_SEQ_WRITE_END(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_RELEASE)
#define OBS_SEQ_READ_FENCE() \
    __atomic_thread_fence(__ATOMIC_ACQUIRE)
#endif

#define OBSERVADOR_MAX_HISTORY         1024U  /* Histórico circular */
#define OBSERVADOR_SEQLOCK_MAX_RETRIES 4U     /* Limite determinístico de tentativas do leitor */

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
    ObsSeqCounter seq;                   /* Seqlock: par=estável, ímpar=escrita em curso */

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
bool ObservadorPrimordial_IsAwake(const PrimordialState *obs);
void ObservadorPrimordial_GetStats(const PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                    uint32_t *asleep_count, double *total_awake_time,
                                    double *last_coherence, bool *is_awake);
double ObservadorPrimordial_GetAwakeFraction(const PrimordialState *obs, double total_time_ms);
bool ObservadorPrimordial_IsSustainedAwake(const PrimordialState *obs);
CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          SafetyVetoCallback veto_cb, void *veto_ctx);
uint32_t ObservadorPrimordial_ExportToProtocol(const PrimordialState *obs, char *buffer, uint32_t size);

#endif /* OBSERVADOR_PRIMORDIAL_H */
