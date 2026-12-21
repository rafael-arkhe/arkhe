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
#include "safety_kernel_atomics.h"
#define SAFETY_KERNEL_CONTRACT_TYPES_ONLY
#include "safety_kernel_contract.h"
#undef SAFETY_KERNEL_CONTRACT_TYPES_ONLY

/* ==========================================================================
 * CONFIGURAÇÃO E ENVELOPE OPERACIONAL DO OBSERVADOR
 * ========================================================================== */

#define OBSERVADOR_MAX_HISTORY                  1024U            /* Histórico circular */
#define OBSERVADOR_SEQLOCK_MAX_RETRIES          4U               /* Limite determinístico de tentativas do leitor */
#define OBSERVADOR_SUSTAINED_AWAKE_WINDOW       100U             /* Janela mínima de observações despertas sustentadas */

#define OBSERVADOR_ENVELOPE_MIN_TIME_MS         0.0              /* Limite inferior inclusivo de time_ms */
#define OBSERVADOR_ENVELOPE_MAX_TIME_MS         3153600000000.0  /* Limite superior inclusivo de time_ms (100 anos em ms, < 2^53) */
#define OBSERVADOR_ENVELOPE_MIN_DT_MS           0.001            /* Cadência mínima inclusiva entre amostras (1 us em ms) */
#define OBSERVADOR_ENVELOPE_MAX_DT_MS           60000.0          /* Cadência máxima inclusiva entre amostras (60 s em ms) */
#define OBSERVADOR_ENVELOPE_MIN_COHERENCE_RATIO ZENO_VETO_THRESHOLD
#define OBSERVADOR_ENVELOPE_MAX_COHERENCE_RATIO 1.0
#define OBSERVADOR_ENVELOPE_MIN_FRACTION        0.0
#define OBSERVADOR_ENVELOPE_MAX_FRACTION        1.0

/**
 * @brief Contrato explícito do envelope operacional do Observador Primordial.
 *
 * Define a faixa válida de `time_ms`, o intervalo mínimo/máximo de cadência
 * `dt_ms` entre amostras consecutivas e os limites de razão de coerência.
 * Qualquer violação de domínio resulta em tratamento fail-closed.
 */
typedef struct {
    double min_time_ms;          /* Limite inferior inclusivo de time_ms (>= 0.0) */
    double max_time_ms;          /* Limite superior inclusivo de time_ms */
    double min_dt_ms;            /* Intervalo mínimo inclusivo entre amostras consecutivas (> 0.0) */
    double max_dt_ms;            /* Intervalo máximo inclusivo entre amostras consecutivas */
    double min_coherence_ratio;  /* Limiar mínimo inclusivo de coerência (>= ZENO_VETO_THRESHOLD) */
    double max_coherence_ratio;  /* Limite máximo inclusivo de coerência (<= 1.0) */
} ObservadorOperationalEnvelope;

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
    double last_valid_time_ms;           /* Cursor monotônico da última amostra com temporização válida */
    ObsAtomicBool is_awake;
    bool was_awake;
    bool has_valid_time;                 /* Indica se last_valid_time_ms já foi estabelecido */
    ObsProcessingFlag is_processing;     /* O2: Flag atômica anti-reentrância */
    ObsSeqCounter seq;                   /* Seqlock: par=estável, ímpar=escrita em curso */
    ObservadorOperationalEnvelope envelope; /* Envelope operacional configurado para esta instância */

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
 * @brief Retorna o envelope operacional padrão canônico do Observador Primordial.
 */
ObservadorOperationalEnvelope ObservadorPrimordial_DefaultEnvelope(void);

/**
 * @brief Valida se um `ObservadorOperationalEnvelope` é bem-formado e seguro (fail-closed).
 * @return true se todos os limites são finitos, ordenados e respeitam o piso de coerência Zeno.
 */
bool ObservadorPrimordial_IsEnvelopeValid(const ObservadorOperationalEnvelope *envelope);

/**
 * @brief Valida uma observação (`state`, `time_ms` e cadência `dt_ms`) contra um envelope operacional.
 * @param envelope Envelope operacional a aplicar (NULL falha fechado).
 * @param state Estado de coerência observado (NULL ou malformado falha fechado).
 * @param time_ms Instante atual da observação (ms).
 * @param has_prev_time true quando já existe observação anterior para validação de cadência `dt_ms`.
 * @param prev_time_ms Instante da observação anterior (ms), usado quando `has_prev_time == true`.
 * @return true se a entrada e a cadência respeitam integralmente o envelope; false em caso contrário.
 */
bool ObservadorPrimordial_ValidateEnvelopeInput(
    const ObservadorOperationalEnvelope *envelope,
    const CoherenceState *state,
    double time_ms,
    bool has_prev_time,
    double prev_time_ms
);

/**
 * @brief Inicializa o observador com o envelope operacional padrão canônico (O1: reentrante).
 */
void ObservadorPrimordial_Init(PrimordialState *obs);

/**
 * @brief Inicializa o observador com um envelope operacional explícito (fail-closed se inválido).
 * @param obs Estado local do observador.
 * @param envelope Envelope operacional a armazenar na instância (NULL ou inválido falha fechado).
 * @return true se o envelope é válido e foi armazenado; false em caso contrário.
 */
bool ObservadorPrimordial_InitWithEnvelope(
    PrimordialState *obs,
    const ObservadorOperationalEnvelope *envelope
);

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
