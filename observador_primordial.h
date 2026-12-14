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
#include "safety_kernel_contract.h"

#if !defined(__STDC_NO_ATOMICS__) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#include <stdatomic.h>
typedef _Atomic bool ObsProcessingFlag;
typedef _Atomic uint32_t ObsSeqCounter;
typedef _Atomic uint32_t ObsAtomicU32;
typedef _Atomic double ObsAtomicDouble;
typedef _Atomic bool ObsAtomicBool;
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
#define OBS_ATOMIC_INIT(ptr, val) \
    atomic_init((ptr), (val))
#define OBS_ATOMIC_LOAD_U32(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define OBS_ATOMIC_STORE_U32(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define OBS_ATOMIC_LOAD_DOUBLE(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define OBS_ATOMIC_STORE_DOUBLE(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define OBS_ATOMIC_LOAD_BOOL(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define OBS_ATOMIC_STORE_BOOL(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#else
/* Fallback lock-free para toolchains embarcados sem <stdatomic.h> (ex.: AURIX) */
typedef volatile bool ObsProcessingFlag;
typedef volatile uint32_t ObsSeqCounter;
typedef uint32_t ObsAtomicU32;
typedef double ObsAtomicDouble;
typedef bool ObsAtomicBool;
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
static inline uint32_t obs_atomic_load_u32_relaxed(const ObsAtomicU32 *ptr) {
    uint32_t val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void obs_atomic_store_u32_relaxed(ObsAtomicU32 *ptr, uint32_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline double obs_atomic_load_double_relaxed(const ObsAtomicDouble *ptr) {
    double val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void obs_atomic_store_double_relaxed(ObsAtomicDouble *ptr, double val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline bool obs_atomic_load_bool_relaxed(const ObsAtomicBool *ptr) {
    bool val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void obs_atomic_store_bool_relaxed(ObsAtomicBool *ptr, bool val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
#define OBS_ATOMIC_INIT(ptr, val) \
    do { *(ptr) = (val); } while (0)
#define OBS_ATOMIC_LOAD_U32(ptr) \
    obs_atomic_load_u32_relaxed((ptr))
#define OBS_ATOMIC_STORE_U32(ptr, val) \
    obs_atomic_store_u32_relaxed((ptr), (val))
#define OBS_ATOMIC_LOAD_DOUBLE(ptr) \
    obs_atomic_load_double_relaxed((ptr))
#define OBS_ATOMIC_STORE_DOUBLE(ptr, val) \
    obs_atomic_store_double_relaxed((ptr), (val))
#define OBS_ATOMIC_LOAD_BOOL(ptr) \
    obs_atomic_load_bool_relaxed((ptr))
#define OBS_ATOMIC_STORE_BOOL(ptr, val) \
    obs_atomic_store_bool_relaxed((ptr), (val))
#endif

/* ==========================================================================
 * CONFIGURAÇÃO DO OBSERVADOR
 * ========================================================================== */

#define OBSERVADOR_MAX_HISTORY         1024U  /* Histórico circular */
#define OBSERVADOR_SEQLOCK_MAX_RETRIES 4U     /* Limite determinístico de tentativas do leitor */

/* ==========================================================================
 * CONTRATO V2 DE STATUS DE VETO
 * ========================================================================== */

/**
 * @brief Resultado explícito de um callback de veto V2 para ObservadorPrimordial_CycleWithContext.
 */
typedef enum {
    OBS_VETO_FAILED = 0,          /* Falha ao aplicar veto ou estado não recuperado (fail-closed) */
    OBS_VETO_RESTORED = 1,        /* Veto ativado e estado reconstruído para coerência */
    OBS_VETO_ALREADY_COHERENT = 2 /* Estado já coerente; nenhum veto necessário */
} ObsVetoStatus;

/* ==========================================================================
 * ESTRUTURA DE DADOS (Estado local — reentrante)
 * ========================================================================== */

typedef struct {
    ObsAtomicU32 observation_count;
    ObsAtomicU32 awake_count;
    ObsAtomicU32 asleep_count;
    ObsAtomicDouble total_awake_time;
    ObsAtomicDouble last_coherence;
    double last_awake_start;
    ObsAtomicBool is_awake;
    bool was_awake;
    ObsProcessingFlag is_processing;     /* O2: Flag atômica anti-reentrância */
    ObsSeqCounter seq;                   /* Seqlock: par=estável, ímpar=escrita em curso */

    struct {
        double time;
        double phi_c;
        double phi_delta;
        double ratio;
        ObsAtomicBool is_awake;
    } history[OBSERVADOR_MAX_HISTORY];
    ObsAtomicU32 history_ptr;
} PrimordialState;

/* ==========================================================================
 * FUNÇÕES DO KERNEL (API Estável com Seqlock e Contrato Compartilhado)
 * ========================================================================== */

/**
 * @brief Inicializa o observador (O1: requer ponteiro de estado — reentrante).
 */
void ObservadorPrimordial_Init(PrimordialState *obs);

/**
 * @brief Testemunha o estado de coerência (não o modifica), protegido por trava atômica.
 * @return true se o observador está desperto; false em erro, incoerência ou contenção.
 */
bool ObservadorPrimordial_Observe(PrimordialState *obs, const CoherenceState *state, double time_ms);

/**
 * @brief Verifica se o observador está desperto via snapshot seqlock (fail-closed em contenção).
 */
bool ObservadorPrimordial_IsAwake(const PrimordialState *obs);

/**
 * @brief Obtém estatísticas do observador via snapshot seqlock consistente.
 */
void ObservadorPrimordial_GetStats(const PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                    uint32_t *asleep_count, double *total_awake_time,
                                    double *last_coherence, bool *is_awake);

/**
 * @brief Calcula a fração de tempo desperto em [0.0, 1.0] via snapshot seqlock.
 */
double ObservadorPrimordial_GetAwakeFraction(const PrimordialState *obs, double total_time_ms);

/**
 * @brief Verifica coerência sustentada (>=100 observações despertas) via snapshot seqlock.
 */
bool ObservadorPrimordial_IsSustainedAwake(const PrimordialState *obs);

/**
 * @brief Executa um ciclo completo usando o contrato compartilhado SafetyVetoCallback.
 */
CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          SafetyVetoCallback veto_cb, void *veto_ctx);

/**
 * @brief Exporta o estado para JSON via snapshot seqlock consistente (fail-closed).
 */
uint32_t ObservadorPrimordial_ExportToProtocol(const PrimordialState *obs, char *buffer, uint32_t size);

/* ==========================================================================
 * API V2 SINCRONIZADA (Try-Lock explícito e CycleWithContext)
 * ========================================================================== */

/**
 * @brief Lê estatísticas do observador adquirindo is_processing (fail-closed em contenção).
 * @return true se a leitura sincronizada foi concluída; false em ponteiro nulo ou contenção.
 */
bool ObservadorPrimordial_TryGetStats(PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                      uint32_t *asleep_count, double *total_awake_time,
                                      double *last_coherence, bool *is_awake);

/**
 * @brief Lê o estado desperto adquirindo is_processing (fail-closed em contenção).
 * @return true se a leitura sincronizada foi concluída; false em ponteiro nulo ou contenção.
 */
bool ObservadorPrimordial_TryIsAwake(PrimordialState *obs, bool *out_is_awake);

/**
 * @brief Calcula a fração de tempo desperto em [0.0, 1.0] adquirindo is_processing (fail-closed).
 * @return true se a leitura sincronizada foi concluída; false em ponteiro nulo ou contenção.
 */
bool ObservadorPrimordial_TryGetAwakeFraction(PrimordialState *obs, double total_time_ms,
                                              double *out_fraction);

/**
 * @brief Verifica coerência sustentada adquirindo is_processing (fail-closed em contenção).
 * @return true se a leitura sincronizada foi concluída; false em ponteiro nulo ou contenção.
 */
bool ObservadorPrimordial_TryIsSustainedAwake(PrimordialState *obs, bool *out_is_sustained);

/**
 * @brief Exporta um instantâneo consistente para JSON adquirindo is_processing (fail-closed).
 * @return Número de bytes escritos, ou 0 em ponteiro nulo, contenção, não-finito ou truncamento.
 */
uint32_t ObservadorPrimordial_TryExportToProtocol(PrimordialState *obs, char *buffer, uint32_t size);

/**
 * @brief Executa um ciclo completo com callback de veto V2 com contexto (ex.: Zeno_VetoBridge).
 * @param obs Estado local do observador.
 * @param state Estado de coerência de entrada.
 * @param time_ms Instante da observação (ms).
 * @param veto_cb Callback V2 que retorna ObsVetoStatus explícito.
 * @param veto_ctx Contexto opaco repassado a veto_cb (ex.: ZenoVetoContext*).
 * @return Estado final coerente ou estado fail-closed (ratio=0.0, entropy=1.0).
 */
CoherenceState ObservadorPrimordial_CycleWithContext(
    PrimordialState *obs,
    CoherenceState state,
    double time_ms,
    ObsVetoStatus (*veto_cb)(void *ctx, CoherenceState *state),
    void *veto_ctx
);

#endif /* OBSERVADOR_PRIMORDIAL_H */
