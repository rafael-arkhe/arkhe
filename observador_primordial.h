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

/* ==========================================================================
 * CONFIGURAÇÃO DO OBSERVADOR
 * ========================================================================== */

#define OBSERVADOR_MAX_HISTORY     1024                   /* Histórico circular */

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

/* ==========================================================================
 * FUNÇÕES DO KERNEL (API Estável)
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

/* ==========================================================================
 * API V2 SINCRONIZADA (Recomendada para uso concorrente e integração Zeno)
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

/* ==========================================================================
 * API LEGADA (DEPRECIADA — SOMENTE SINGLE-THREAD / INCOMPATÍVEL COM Zeno_Measure)
 * ========================================================================== */

/**
 * @deprecated Uso exclusivo em thread única; inseguro sob concorrência (data race C11).
 *             Prefira ObservadorPrimordial_TryIsAwake().
 */
bool ObservadorPrimordial_IsAwake(const PrimordialState *obs);

/**
 * @deprecated Uso exclusivo em thread única; inseguro sob concorrência (data race C11).
 *             Prefira ObservadorPrimordial_TryGetStats().
 */
void ObservadorPrimordial_GetStats(const PrimordialState *obs, uint32_t *obs_count, uint32_t *awake_count,
                                    uint32_t *asleep_count, double *total_awake_time,
                                    double *last_coherence, bool *is_awake);

/**
 * @deprecated Uso exclusivo em thread única; inseguro sob concorrência (data race C11).
 *             Prefira ObservadorPrimordial_TryGetAwakeFraction().
 */
double ObservadorPrimordial_GetAwakeFraction(const PrimordialState *obs, double total_time_ms);

/**
 * @deprecated Uso exclusivo em thread única; inseguro sob concorrência (data race C11).
 *             Prefira ObservadorPrimordial_TryIsSustainedAwake().
 */
bool ObservadorPrimordial_IsSustainedAwake(const PrimordialState *obs);

/**
 * @deprecated Incompatível com Zeno_Measure (assinatura e polaridade booleana divergentes).
 *             Prefira ObservadorPrimordial_CycleWithContext() com Zeno_VetoBridge().
 */
CoherenceState ObservadorPrimordial_Cycle(PrimordialState *obs, CoherenceState state, double time_ms,
                                          bool (*zeno_veto_func)(CoherenceState*));

/**
 * @deprecated Uso exclusivo em thread única; inseguro sob concorrência (data race C11).
 *             Prefira ObservadorPrimordial_TryExportToProtocol().
 */
uint32_t ObservadorPrimordial_ExportToProtocol(const PrimordialState *obs, char *buffer, uint32_t size);

#endif /* OBSERVADOR_PRIMORDIAL_H */
