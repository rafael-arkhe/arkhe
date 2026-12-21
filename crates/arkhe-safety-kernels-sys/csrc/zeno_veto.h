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

/* ==========================================================================
 * INTERFACE HIL 1 kHz — RING-BUFFER SHM RtFrameShm (FAIL-CLOSED)
 * ========================================================================== */

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define ZENO_ALIGNAS(n) _Alignas(n)
#elif defined(__GNUC__) || defined(__clang__)
#define ZENO_ALIGNAS(n) __attribute__((aligned(n)))
#else
#define ZENO_ALIGNAS(n)
#endif

#define ZENO_HIL_PROTOCOL_MAGIC         0x41524B48U /* "ARKH" */
#define ZENO_HIL_PROTOCOL_VERSION       1U
#define ZENO_HIL_RING_CAPACITY          16U         /* Potência de 2, sem alocação dinâmica */
#define ZENO_HIL_CYCLE_BUDGET_US        1000ULL     /* Orçamento estrito 1 kHz (<= 1000 us) */
#define ZENO_HIL_MAX_TORQUE_DIFF_MNM    250         /* Divergência máxima padrão dual-channel (mN·m) */
#define ZENO_HIL_MAX_TORQUE_ABS_MNM     150000      /* Limite físico absoluto de torque (150 N·m) */

/**
 * @brief Estado do freio mecânico reportado pelo barramento HIL/EtherCAT.
 */
typedef enum {
    ZENO_BRAKE_ENGAGED_SAFE = 0U, /* Freio acionado (estado seguro desenergizado) */
    ZENO_BRAKE_RELEASED     = 1U, /* Freio liberado (operação nominal energizada) */
    ZENO_BRAKE_FAULT        = 2U  /* Falha de leitura ou atuador de freio */
} ZenoHilBrakeState;

/**
 * @brief Veredito fail-closed de energização emitido pelo ciclo HIL (0 = desenergizar).
 */
typedef enum {
    ZENO_HIL_VERDICT_DEENERGIZE = 0U, /* Fail-closed: corte de potência e acionamento de freio */
    ZENO_HIL_VERDICT_ALLOW      = 1U  /* Ciclo aprovado dentro do envelope 1 kHz */
} ZenoHilVerdict;

/* Máscara de bits de falhas HIL que disparam veto/desenergização fail-closed */
#define ZENO_HIL_FAULT_NONE              0U
#define ZENO_HIL_FAULT_INVALID_PTR       (1U << 0)
#define ZENO_HIL_FAULT_BAD_HEADER        (1U << 1)
#define ZENO_HIL_FAULT_EMPTY_RING        (1U << 2)
#define ZENO_HIL_FAULT_BUDGET_EXCEEDED   (1U << 3)  /* Atraso ou cadência > 1000 us (1 kHz) */
#define ZENO_HIL_FAULT_NON_MONOTONIC     (1U << 4)  /* Sequência ou timestamp não monotônico */
#define ZENO_HIL_FAULT_CHANNEL_DIVERGE   (1U << 5)  /* Divergência dual-channel ou limite de torque */
#define ZENO_HIL_FAULT_HEARTBEAT_LOST    (1U << 6)  /* Perda ou estagnação de heartbeat */
#define ZENO_HIL_FAULT_BRAKE_FAULT       (1U << 7)  /* Estado de freio inválido ou incoerente */
#define ZENO_HIL_FAULT_CHECKSUM_MISMATCH (1U << 8)  /* Frame corrompido (checksum/flags/reservado) */
#define ZENO_HIL_FAULT_ZENO_VETO         (1U << 9)  /* Veto de coerência Zeno ou watchdog disparado */
#define ZENO_HIL_FAULT_RING_CORRUPT      (1U << 10) /* Índices head/tail corrompidos ou overflow */
#define ZENO_HIL_FAULT_CONTENDED         (1U << 11) /* Contenção/reentrância no kernel Zeno */

/**
 * @brief Slot fixo de 64 bytes do ring-buffer SHM (alinhado em linha de cache, sem padding implícito).
 */
typedef struct {
    ZENO_ALIGNAS(64) uint64_t seq; /*  0..7 : sequência estritamente monotônica (1, 2, 3, ...) */
    uint64_t timestamp_us;        /*  8..15: timestamp monotônico do produtor em microssegundos */
    int32_t  torque_ch_a_mnm;     /* 16..19: torque canal A em mN·m */
    int32_t  torque_ch_b_mnm;     /* 20..23: torque canal B redundante em mN·m */
    uint32_t brake_state;         /* 24..27: ZenoHilBrakeState */
    uint32_t heartbeat;           /* 28..31: contador monotônico de heartbeat */
    double   coherence_phi_c;     /* 32..39: coerência Φ_C amostrada no ciclo */
    double   coherence_phi_delta; /* 40..47: denominador Φ_Δ amostrado no ciclo (> 0.0) */
    uint32_t flags;               /* 48..51: flags auxiliares do frame (deve ser 0 na v1) */
    uint32_t checksum;            /* 52..55: checksum FNV-1a 32-bit dos bytes [0..52) */
    uint64_t reserved;            /* 56..63: reservado (deve ser 0 na v1) */
} RtFrameSlot;

/**
 * @brief Layout C fixo e determinístico do ring-buffer SHM para ciclo HIL 1 kHz (1152 bytes).
 */
typedef struct {
    /* Cabeçalho de contrato e estado fail-closed (128 bytes = 2 linhas de cache) */
    ZENO_ALIGNAS(64) uint32_t magic;    /*   0..3  : ZENO_HIL_PROTOCOL_MAGIC */
    uint32_t version;                   /*   4..7  : ZENO_HIL_PROTOCOL_VERSION */
    uint32_t capacity;                  /*   8..11 : ZENO_HIL_RING_CAPACITY (16) */
    uint32_t cycle_budget_us;           /*  12..15 : orçamento máximo de ciclo (<= 1000 us) */
    int32_t  max_torque_diff_mnm;       /*  16..19 : divergência máxima permitida entre canais A/B */
    uint32_t max_missed_heartbeats;     /*  20..23 : ciclos consecutivos tolerados sem novo heartbeat */
    SafetyAtomicU32 head;               /*  24..27 : índice monotônico de escrita do produtor HIL */
    SafetyAtomicU32 tail;               /*  28..31 : índice monotônico de leitura do consumidor Zeno */
    SafetyAtomicU32 verdict;            /*  32..35 : ZenoHilVerdict (0 = DEENERGIZE fail-closed) */
    SafetyAtomicU32 fault_flags;        /*  36..39 : máscara ZENO_HIL_FAULT_* da última falha */
    SafetyAtomicU64 last_seq;           /*  40..47 : última sequência validada */
    SafetyAtomicU64 last_timestamp_us;  /*  48..55 : último timestamp monotônico validado (us) */
    SafetyAtomicU32 last_heartbeat;     /*  56..59 : último heartbeat validado */
    SafetyAtomicU32 missed_heartbeats;  /*  60..63 : ciclos consecutivos sem avanço de heartbeat */
    SafetyAtomicU64 processed_frames;   /*  64..71 : total de frames consumidos */
    SafetyAtomicU64 vetoed_frames;      /*  72..79 : total de ciclos que acionaram desenergização */
    SafetyAtomicBool deenergized;       /*  80     : trava persistente (latch) fail-closed */
    uint8_t  reserved_pad[47];          /*  81..127: preenchimento explícito até offset 128 */
    /* Ring-buffer estático sem alocação dinâmica (16 * 64 = 1024 bytes) */
    RtFrameSlot slots[ZENO_HIL_RING_CAPACITY];
} RtFrameShm;

/**
 * @brief Resultado determinístico de um ciclo HIL 1 kHz processado por zeno_veto.c.
 */
typedef struct {
    ZenoHilVerdict verdict;
    uint32_t fault_flags;
    uint64_t seq;
    uint64_t dt_us;
    bool deenergized;
} ZenoHilCycleResult;

/**
 * @brief Calcula o checksum FNV-1a 32-bit determinístico dos bytes [0..52) de um RtFrameSlot.
 * @return Checksum calculado, ou 0 em ponteiro NULL.
 */
uint32_t RtFrameSlot_ComputeChecksum(const RtFrameSlot *slot);

/**
 * @brief Inicializa o ring-buffer SHM RtFrameShm em estado fail-closed (verdict = DEENERGIZE).
 * @param shm Ponteiro para a região SHM.
 * @param cycle_budget_us Orçamento de ciclo em microssegundos (1..1000).
 * @param max_torque_diff_mnm Divergência máxima dual-channel em mN·m (0..ZENO_HIL_MAX_TORQUE_ABS_MNM).
 * @param max_missed_heartbeats Limite de ciclos sem avanço de heartbeat (0 exige avanço em todo ciclo).
 * @return true se inicializado com sucesso; false em erro de parâmetros (fail-closed).
 */
bool RtFrameShm_Init(RtFrameShm *shm,
                     uint32_t cycle_budget_us,
                     int32_t max_torque_diff_mnm,
                     uint32_t max_missed_heartbeats);

/**
 * @brief Publica um frame no ring-buffer SHM (lado produtor HIL), sem alocação dinâmica.
 * @return true se publicado; false se anel cheio, cabeçalho inválido ou ponteiro nulo.
 */
bool RtFrameShm_Publish(RtFrameShm *shm, const RtFrameSlot *frame);

/**
 * @brief Consome e valida um frame do ring-buffer RtFrameShm em modo HIL 1 kHz (fail-closed).
 *
 * Aciona veto e trava desenergização (ZENO_HIL_VERDICT_DEENERGIZE) se houver:
 * atraso > cycle_budget_us (1000 us), sequência/timestamp não monotônico, divergência de
 * torque dual-channel, perda de heartbeat, freio em falha, checksum inválido ou veto Zeno.
 */
ZenoHilCycleResult Zeno_ProcessHilCycle(ZenoState *zeno,
                                        CoherenceState *coh,
                                        RtFrameShm *shm,
                                        uint64_t now_us);

#endif /* ZENO_VETO_H */
