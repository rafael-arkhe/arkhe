/*
 * zeno_veto.h — Interface pública do Efeito Zeno no Kernel AQ2
 * Bloco 1193 — O Efeito Zeno como Mecanismo de Veto
 * Protocolo: SASC-ZENO-VETO-2026
 * Plataforma: AURIX TC4x (Infineon)
 */

#ifndef ZENO_VETO_H
#define ZENO_VETO_H

#include <stdint.h>
#include <stdbool.h>
#include "coherence.h"
#include "zeno_params.h"
#include "safety_kernel_contract.h"
#include "observador_primordial.h"

#if !defined(__STDC_NO_ATOMICS__) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#include <stdatomic.h>
typedef _Atomic bool ZenoProcessingFlag;
typedef _Atomic uint32_t ZenoSeqCounter;
typedef _Atomic uint32_t ZenoAtomicU32;
typedef _Atomic uint64_t ZenoAtomicU64;
typedef _Atomic double ZenoAtomicDouble;
typedef _Atomic bool ZenoAtomicBool;
#define ZENO_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!atomic_exchange_explicit((flag_ptr), true, memory_order_acquire))
#define ZENO_PROCESSING_RELEASE(flag_ptr) \
    atomic_store_explicit((flag_ptr), false, memory_order_release)
#define ZENO_PROCESSING_IS_SET(flag_ptr) \
    atomic_load_explicit((flag_ptr), memory_order_acquire)
#define ZENO_SEQ_INIT(seq_ptr) \
    atomic_store_explicit((seq_ptr), 0U, memory_order_relaxed)
#define ZENO_SEQ_LOAD_ACQUIRE(seq_ptr) \
    atomic_load_explicit((seq_ptr), memory_order_acquire)
#define ZENO_SEQ_WRITE_BEGIN(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_acq_rel)
#define ZENO_SEQ_WRITE_END(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_release)
#define ZENO_SEQ_READ_FENCE() \
    atomic_thread_fence(memory_order_acquire)
#define ZENO_ATOMIC_INIT(ptr, val) \
    atomic_init((ptr), (val))
#define ZENO_ATOMIC_LOAD_U32(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define ZENO_ATOMIC_STORE_U32(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define ZENO_ATOMIC_LOAD_U64(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define ZENO_ATOMIC_STORE_U64(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define ZENO_ATOMIC_LOAD_DOUBLE(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define ZENO_ATOMIC_STORE_DOUBLE(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define ZENO_ATOMIC_LOAD_BOOL(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define ZENO_ATOMIC_STORE_BOOL(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#else
/* Fallback lock-free para toolchains embarcados sem <stdatomic.h> (ex.: AURIX) */
typedef volatile bool ZenoProcessingFlag;
typedef volatile uint32_t ZenoSeqCounter;
typedef uint32_t ZenoAtomicU32;
typedef uint64_t ZenoAtomicU64;
typedef double ZenoAtomicDouble;
typedef bool ZenoAtomicBool;
#define ZENO_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!__atomic_test_and_set((flag_ptr), __ATOMIC_ACQUIRE))
#define ZENO_PROCESSING_RELEASE(flag_ptr) \
    __atomic_clear((flag_ptr), __ATOMIC_RELEASE)
#define ZENO_PROCESSING_IS_SET(flag_ptr) \
    __atomic_load_n((flag_ptr), __ATOMIC_ACQUIRE)
#define ZENO_SEQ_INIT(seq_ptr) \
    __atomic_store_n((seq_ptr), 0U, __ATOMIC_RELAXED)
#define ZENO_SEQ_LOAD_ACQUIRE(seq_ptr) \
    __atomic_load_n((seq_ptr), __ATOMIC_ACQUIRE)
#define ZENO_SEQ_WRITE_BEGIN(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_ACQ_REL)
#define ZENO_SEQ_WRITE_END(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_RELEASE)
#define ZENO_SEQ_READ_FENCE() \
    __atomic_thread_fence(__ATOMIC_ACQUIRE)
static inline uint32_t zeno_atomic_load_u32_relaxed(const ZenoAtomicU32 *ptr) {
    uint32_t val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void zeno_atomic_store_u32_relaxed(ZenoAtomicU32 *ptr, uint32_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline uint64_t zeno_atomic_load_u64_relaxed(const ZenoAtomicU64 *ptr) {
    uint64_t val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void zeno_atomic_store_u64_relaxed(ZenoAtomicU64 *ptr, uint64_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline double zeno_atomic_load_double_relaxed(const ZenoAtomicDouble *ptr) {
    double val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void zeno_atomic_store_double_relaxed(ZenoAtomicDouble *ptr, double val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline bool zeno_atomic_load_bool_relaxed(const ZenoAtomicBool *ptr) {
    bool val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void zeno_atomic_store_bool_relaxed(ZenoAtomicBool *ptr, bool val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
#define ZENO_ATOMIC_INIT(ptr, val) \
    do { *(ptr) = (val); } while (0)
#define ZENO_ATOMIC_LOAD_U32(ptr) \
    zeno_atomic_load_u32_relaxed((ptr))
#define ZENO_ATOMIC_STORE_U32(ptr, val) \
    zeno_atomic_store_u32_relaxed((ptr), (val))
#define ZENO_ATOMIC_LOAD_U64(ptr) \
    zeno_atomic_load_u64_relaxed((ptr))
#define ZENO_ATOMIC_STORE_U64(ptr, val) \
    zeno_atomic_store_u64_relaxed((ptr), (val))
#define ZENO_ATOMIC_LOAD_DOUBLE(ptr) \
    zeno_atomic_load_double_relaxed((ptr))
#define ZENO_ATOMIC_STORE_DOUBLE(ptr, val) \
    zeno_atomic_store_double_relaxed((ptr), (val))
#define ZENO_ATOMIC_LOAD_BOOL(ptr) \
    zeno_atomic_load_bool_relaxed((ptr))
#define ZENO_ATOMIC_STORE_BOOL(ptr, val) \
    zeno_atomic_store_bool_relaxed((ptr), (val))
#endif

/* ==========================================================================
 * CONFIGURAÇÃO DO ZENO
 * ========================================================================== */

#define ZENO_MAX_VETO_HISTORY          1000                    /* Histórico de vetos */
#define ZENO_SEQLOCK_MAX_RETRIES       4U                      /* Limite determinístico de tentativas do leitor */
#define ZENO_WATCHDOG_WINDOW_CYCLES    100U                    /* Janela curta de avaliação do watchdog */
#define ZENO_WATCHDOG_MAX_WINDOW_VETOS 50U                     /* Limite de vetos por janela (>50%) */
#define ZENO_WATCHDOG_MAX_CONSECUTIVE  16U                     /* Limite de vetos consecutivos */
#define ZENO_WATCHDOG_MAX_STRIKES      3U                      /* Limite de janelas consecutivas em falha */

/* ==========================================================================
 * ESTRUTURA DE DADOS (Estado local — reentrante com seqlock e watchdog persistente)
 * ========================================================================== */

typedef struct {
    ZenoAtomicDouble phi_c;
    ZenoAtomicDouble phi_delta;
    ZenoAtomicDouble ratio;
    ZenoAtomicU64 measurement_count;
    ZenoAtomicU64 veto_count;
    ZenoAtomicDouble target_ratio;
    ZenoAtomicDouble tolerance;
    ZenoAtomicDouble stabilization_rate;
    ZenoAtomicBool watchdog_tripped;
    ZenoProcessingFlag is_processing;        /* Guarda atômica anti-reentrância */
    ZenoSeqCounter seq;                      /* Seqlock: par=estável, ímpar=escrita em curso */
    ZenoAtomicU32 consecutive_vetos;         /* Watchdog persistente: vetos consecutivos */
    ZenoAtomicU32 window_cycles;             /* Watchdog persistente: ciclos na janela atual */
    ZenoAtomicU32 window_vetos;              /* Watchdog persistente: vetos na janela atual */
    ZenoAtomicU32 watchdog_strikes;          /* Watchdog persistente: janelas consecutivas em falha */
    /* Histórico circular */
    ZenoAtomicDouble ratio_history[ZENO_MAX_VETO_HISTORY];
    ZenoAtomicU32 history_ptr;
} ZenoState;

/* ==========================================================================
 * CONTEXTO V2 PARA INTEGRAÇÃO COM ObservadorPrimordial_CycleWithContext
 * ========================================================================== */

typedef struct {
    ZenoState *zeno;
    uint32_t dt_us;
} ZenoVetoContext;

/* ==========================================================================
 * FUNÇÕES DO KERNEL
 * ========================================================================== */

/**
 * @brief Inicializa o mecanismo Zeno (O1: requer ponteiro de estado).
 */
void Zeno_Init(ZenoState *zeno, double target_ratio, double tolerance, CoherenceState *coh);

/**
 * @brief Executa uma medição Zeno.
 * @return true se o veto foi ativado e reconstruiu coh; false caso contrário.
 */
bool Zeno_Measure(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us);

/**
 * @brief Ponto de entrada canônico do contrato compartilhado de veto (SafetyVetoCallback).
 */
SafetyVetoStatus Zeno_EvaluateVeto(void *ctx, CoherenceState *coh);

/**
 * @brief Calcula a taxa de estabilização em [0.0, 1.0].
 */
double Zeno_GetStabilizationRate(const ZenoState *zeno);

/**
 * @brief Calcula a taxa média de vetos no último período.
 */
double Zeno_GetVetoRate(const ZenoState *zeno, uint32_t window_size);

/**
 * @brief Loop de medição Zeno com Watchdog (Z5).
 * @return true se concluiu todos os ciclos sem exaustão do watchdog; false em falha.
 */
bool Zeno_RunCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us);

/**
 * @brief Converte o estado Zeno para o formato JSON do Protocolo V3.0 (fail-closed em não-finito).
 * @return Número de bytes escritos, ou 0 em erro/não-finito/truncamento.
 */
uint32_t Zeno_ExportToProtocol(const ZenoState *zeno, const CoherenceState *coh, char *buffer, uint32_t size);

/**
 * @brief Verifica se o sistema está no regime Zeno (coerência sustentada sem watchdog disparado).
 */
bool Zeno_IsInZenoRegime(const ZenoState *zeno, const CoherenceState *coh);

/**
 * @brief Ponte V2 compatível com ObservadorPrimordial_CycleWithContext.
 * @param ctx Ponteiro para ZenoVetoContext.
 * @param state Estado de coerência a medir e, se necessário, reconstruir.
 * @return OBS_VETO_RESTORED se Zeno_Measure vetou e reconstruiu,
 *         OBS_VETO_ALREADY_COHERENT se nenhum veto foi necessário,
 *         OBS_VETO_FAILED em ponteiro nulo ou watchdog disparado.
 */
ObsVetoStatus Zeno_VetoBridge(void *ctx, CoherenceState *state);

#endif /* ZENO_VETO_H */
