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
#include "safety_kernel_atomics.h"
#define SAFETY_KERNEL_CONTRACT_TYPES_ONLY
#include "safety_kernel_contract.h"
#undef SAFETY_KERNEL_CONTRACT_TYPES_ONLY
#include "observador_primordial.h"

/* ==========================================================================
 * CONFIGURAÇÃO DO ZENO
 * ========================================================================== */

#define ZENO_MAX_VETO_HISTORY          1000U  /* Histórico de vetos */
#define ZENO_SEQLOCK_MAX_RETRIES       4U     /* Limite determinístico de tentativas do leitor */

/* ==========================================================================
 * ESTRUTURA DE DADOS (Estado local — reentrante e protegido por seqlock)
 * ========================================================================== */

typedef struct {
    SafetyAtomicDouble phi_c;
    SafetyAtomicDouble phi_delta;
    SafetyAtomicDouble ratio;
    SafetyAtomicU64 measurement_count;
    SafetyAtomicU64 veto_count;
    SafetyAtomicDouble target_ratio;
    SafetyAtomicDouble tolerance;
    SafetyAtomicDouble stabilization_rate;
    SafetyAtomicBool watchdog_tripped;
    /* Contadores persistentes do watchdog (Z5) */
    SafetyAtomicU32 consecutive_vetos;
    SafetyAtomicU32 window_cycles;
    SafetyAtomicU32 window_vetos;
    SafetyAtomicU32 watchdog_strikes;
    /* Guardas de concorrência (anti-reentrância e seqlock) */
    SafetyProcessingFlag is_processing;
    SafetySeqCounter seq;
    /* Histórico circular */
    SafetyAtomicDouble ratio_history[ZENO_MAX_VETO_HISTORY];
    SafetyAtomicU32 history_ptr;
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
 * @note Requer que `zeno` tenha sido previamente inicializado via `Zeno_Init`.
 *       Preserva `watchdog_tripped`, `target_ratio` e `tolerance` configurados;
 *       falha fechado escrevendo `ZENO_FAIL_CLOSED_STATE` em `*coh` se o watchdog
 *       estiver disparado ou se os limiares forem inválidos na entrada.
 * @return true se concluiu todos os ciclos sem exaustão do watchdog; false em falha.
 */
bool Zeno_RunCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us);

/**
 * @brief Continua o loop de medição Zeno sobre uma instância já inicializada, preservando limiares e watchdog (Z5).
 * @return true se concluiu todos os ciclos sem exaustão do watchdog; false em falha (escreve estado fail-closed em coh).
 */
bool Zeno_ContinueCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us);

/**
 * @brief Indica se o watchdog (Z5) do Zeno foi disparado (fail-closed em NULL).
 */
bool Zeno_IsWatchdogTripped(const ZenoState *zeno);

/**
 * @brief Retorna o total acumulado de medições do Zeno de forma atômica (0 em NULL).
 */
uint64_t Zeno_GetMeasurementCount(const ZenoState *zeno);

/**
 * @brief Retorna o total acumulado de vetos do Zeno de forma atômica (0 em NULL).
 */
uint64_t Zeno_GetVetoCount(const ZenoState *zeno);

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
