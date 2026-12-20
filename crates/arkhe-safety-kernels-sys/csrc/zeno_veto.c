/*
 * zeno_veto.c — Implementação do Efeito Zeno no Kernel AQ2
 * Bloco 1193 — O Efeito Zeno como Mecanismo de Veto
 * Protocolo: SASC-ZENO-VETO-2026
 * Plataforma: AURIX TC4x (Infineon)
 * Compilador: Tasking / HighTec
 */

#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <assert.h>
#include "zeno_veto.h"
#include "zeno_params.h"

/* ==========================================================================
 * CONFIGURAÇÃO DO ZENO
 * ========================================================================== */

/* ZENO_TARGET_RATIO, ZENO_TOLERANCE e constantes de reconstrução vêm de zeno_params.h;
   ZENO_MAX_VETO_HISTORY e ZenoState vêm de zeno_veto.h */
#define ZENO_TAU_COHERENCE_US      50                      /* Tempo de coerência (μs) */
#define ZENO_DECAY_RATE            (1.0 / ZENO_TAU_COHERENCE_US)  /* ~20,000/s */
#define ZENO_EXP_SATURATION        20.0                    /* Z2: saturação do exp() */
#define ZENO_WATCHDOG_WINDOW_CYCLES    100U                /* Janela curta de avaliação do watchdog */
#define ZENO_WATCHDOG_MAX_WINDOW_VETOS 50U                 /* Limite de vetos por janela (>50%) */
#define ZENO_WATCHDOG_MAX_CONSECUTIVE  16U                 /* Limite de vetos consecutivos */
#define ZENO_WATCHDOG_MAX_STRIKES      3U                  /* Limite de janelas consecutivas em falha */

/* ==========================================================================
 * FUNÇÕES DO KERNEL
 * ========================================================================== */

/**
 * @brief Avaliação fail-closed do limiar de veto (NaN/Inf sempre ativam veto)
 */
static bool Zeno_ShouldVeto(double ratio, double target_ratio, double tolerance) {
    if (!isfinite(ratio) || !isfinite(target_ratio) || !isfinite(tolerance)) {
        return true;
    }
    if (target_ratio <= 0.0 || target_ratio > 1.0 || tolerance < 0.0) {
        return true;
    }
    double threshold = target_ratio - tolerance;
    if (!isfinite(threshold) || threshold <= 0.0) {
        return true;
    }
    return !(ratio >= threshold);
}

/**
 * @brief Calcula a razão de restauração relativa ao target_ratio, limitada a 1.0
 */
static double Zeno_ComputeRestoreRatio(double target_ratio) {
    if (!isfinite(target_ratio) || target_ratio <= 0.0 || target_ratio > 1.0) {
        return ZENO_RESTORE_RATIO;
    }
    if (target_ratio == ZENO_TARGET_RATIO) {
        return ZENO_RESTORE_RATIO;
    }
    double margin = ZENO_RESTORE_RATIO - ZENO_TARGET_RATIO;
    double restore = target_ratio + margin;
    if (!isfinite(restore) || restore > 1.0) {
        restore = 1.0;
    }
    return restore;
}

/**
 * @brief Reconstrução da memória (MemHarness)
 * Restaura o estado coerente acima de target_ratio após veto
 */
static void MemHarness_Reconstruct(CoherenceState *coh, double target_ratio) {
    if (coh == NULL) {
        return;
    }
    double restore_ratio = Zeno_ComputeRestoreRatio(target_ratio);
    if (restore_ratio == ZENO_RESTORE_RATIO) {
        coh->phi_c = ZENO_RESTORE_PHI_C;
        coh->phi_delta = 1.00;
        coh->ratio = ZENO_RESTORE_RATIO;
        coh->entropy = ZENO_RESTORE_ENTROPY;
    } else {
        coh->phi_c = restore_ratio;
        coh->phi_delta = 1.00;
        coh->ratio = restore_ratio;
        coh->entropy = 1.0 - restore_ratio;
    }
}

/* Asserções de layout fixo em tempo de compilação (compatíveis com C99 e C11) */
typedef char zeno_static_assert_slot_size[(sizeof(RtFrameSlot) == 64U) ? 1 : -1];
typedef char zeno_static_assert_slot_crc_off[(offsetof(RtFrameSlot, checksum) == 52U) ? 1 : -1];
typedef char zeno_static_assert_shm_slots_off[(offsetof(RtFrameShm, slots) == 128U) ? 1 : -1];
typedef char zeno_static_assert_shm_size[(sizeof(RtFrameShm) == 1152U) ? 1 : -1];

/**
 * @brief Inicializa o mecanismo Zeno (O1: requer ponteiro de estado)
 * @param zeno Estado local do Zeno
 * @param target_ratio Limiar de coerência (padrão: 0.618)
 * @param tolerance Histerese (padrão: 0.01)
 * @param coh Estado de coerência inicial
 */
void Zeno_Init(ZenoState *zeno, double target_ratio, double tolerance, CoherenceState *coh) {
    if (zeno == NULL || coh == NULL) {
        return;
    }

    if (!isfinite(target_ratio) || target_ratio <= 0.0 || target_ratio > 1.0) {
        target_ratio = ZENO_TARGET_RATIO;
    }
    if (!isfinite(tolerance) || tolerance < 0.0 || tolerance >= target_ratio) {
        tolerance = (ZENO_TOLERANCE < target_ratio) ? ZENO_TOLERANCE : 0.0;
    }

    memset(zeno, 0, sizeof(ZenoState));

    /* Estado inicial coerente relativo ao target_ratio */
    MemHarness_Reconstruct(coh, target_ratio);

    SAFETY_ATOMIC_INIT(&zeno->phi_c, coh->phi_c);
    SAFETY_ATOMIC_INIT(&zeno->phi_delta, coh->phi_delta);
    SAFETY_ATOMIC_INIT(&zeno->ratio, coh->ratio);
    SAFETY_ATOMIC_INIT(&zeno->target_ratio, target_ratio);
    SAFETY_ATOMIC_INIT(&zeno->tolerance, tolerance);
    SAFETY_ATOMIC_INIT(&zeno->measurement_count, 0ULL);
    SAFETY_ATOMIC_INIT(&zeno->veto_count, 0ULL);
    SAFETY_ATOMIC_INIT(&zeno->stabilization_rate, 1.0);
    SAFETY_ATOMIC_INIT(&zeno->watchdog_tripped, false);
    SAFETY_ATOMIC_INIT(&zeno->consecutive_vetos, 0U);
    SAFETY_ATOMIC_INIT(&zeno->window_cycles, 0U);
    SAFETY_ATOMIC_INIT(&zeno->window_vetos, 0U);
    SAFETY_ATOMIC_INIT(&zeno->watchdog_strikes, 0U);
    SAFETY_ATOMIC_INIT(&zeno->history_ptr, 0U);

    for (uint32_t i = 0U; i < ZENO_MAX_VETO_HISTORY; i++) {
        SAFETY_ATOMIC_INIT(&zeno->ratio_history[i], 0.0);
    }
    SAFETY_SEQ_INIT(&zeno->seq);
    SAFETY_PROCESSING_RELEASE(&zeno->is_processing);
}

/**
 * @brief Evolução natural do estado (decoerência)
 * @param coh Estado de coerência
 * @param dt_us Intervalo de tempo em microssegundos
 */
static void Coherence_Evolve(CoherenceState *coh, uint32_t dt_us) {
    if (coh == NULL) {
        return;
    }

    /* Satura phi_c finito em [0.0, phi_delta] antes do decaimento */
    if (isfinite(coh->phi_c) && isfinite(coh->phi_delta) && coh->phi_delta > 0.0) {
        if (coh->phi_c < 0.0) {
            coh->phi_c = 0.0;
        } else if (coh->phi_c > coh->phi_delta) {
            coh->phi_c = coh->phi_delta;
        }
    }

    if (dt_us > 0) {
        /* Z2: saturação do argumento do exp() para evitar underflow */
        double arg = -ZENO_DECAY_RATE * (double)dt_us;
        if (arg < -ZENO_EXP_SATURATION) arg = -ZENO_EXP_SATURATION;
        double decay = exp(arg);

        coh->phi_c *= decay;
    }

    /* Z1: validação de divisão por zero, NaN, Infinito e clamping de phi_c e ratio */
    if (!isfinite(coh->phi_c) || !isfinite(coh->phi_delta) || coh->phi_delta <= 0.0) {
        coh->ratio = 0.0;
    } else if (coh->phi_c <= 0.0) {
        coh->phi_c = 0.0;
        coh->ratio = 0.0;
    } else if (coh->phi_c >= coh->phi_delta) {
        coh->phi_c = coh->phi_delta;
        coh->ratio = 1.0;
    } else {
        double ratio = coh->phi_c / coh->phi_delta;
        if (!isfinite(ratio) || ratio < 0.0) {
            ratio = 0.0;
        } else if (ratio > 1.0) {
            ratio = 1.0;
        }
        coh->ratio = ratio;
    }
    coh->entropy = 1.0 - coh->ratio;
}

typedef enum {
    ZENO_MEASURE_OK = 0,
    ZENO_MEASURE_VETOED = 1,
    ZENO_MEASURE_WATCHDOG_TRIPPED = 2,
    ZENO_MEASURE_CONTENDED = 3,
    ZENO_MEASURE_INVALID = 4
} ZenoMeasureOutcome;

static ZenoMeasureOutcome Zeno_MeasureUnlocked(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us) {
    if (SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(coh);
        SAFETY_SEQ_WRITE_BEGIN(&zeno->seq);
        SAFETY_ATOMIC_STORE_DOUBLE(&zeno->phi_c, coh->phi_c);
        SAFETY_ATOMIC_STORE_DOUBLE(&zeno->phi_delta, coh->phi_delta);
        SAFETY_ATOMIC_STORE_DOUBLE(&zeno->ratio, coh->ratio);
        SAFETY_SEQ_WRITE_END(&zeno->seq);
        return ZENO_MEASURE_WATCHDOG_TRIPPED;
    }

    bool invalid_input = !Coherence_IsWellFormed(coh);
    if (!invalid_input) {
        Coherence_Evolve(coh, dt_us);
    }

    double pre_veto_ratio = invalid_input ? 0.0 : coh->ratio;
    double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
    double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->tolerance);
    bool vetoed = invalid_input || Zeno_ShouldVeto(pre_veto_ratio, target_ratio, tolerance);

    SAFETY_SEQ_WRITE_BEGIN(&zeno->seq);

    uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
    if (meas < UINT64_MAX) {
        meas++;
        SAFETY_ATOMIC_STORE_U64(&zeno->measurement_count, meas);
    }

    /* Armazena no histórico (aritmética modular segura mesmo se history_ptr estiver corrompido) */
    uint32_t ptr = SAFETY_ATOMIC_LOAD_U32(&zeno->history_ptr) % ZENO_MAX_VETO_HISTORY;
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno->ratio_history[ptr], pre_veto_ratio);
    SAFETY_ATOMIC_STORE_U32(&zeno->history_ptr, (ptr + 1U) % ZENO_MAX_VETO_HISTORY);

    uint64_t vetos = SAFETY_ATOMIC_LOAD_U64(&zeno->veto_count);
    if (vetoed && vetos < meas) {
        vetos++;
        SAFETY_ATOMIC_STORE_U64(&zeno->veto_count, vetos);
    }

    /* Z6: atualização dinâmica da taxa de estabilização com guarda de saturação */
    double stab_rate;
    if (meas == 0ULL || vetos >= meas) {
        stab_rate = 0.0;
    } else {
        stab_rate = 1.0 - ((double)vetos / (double)meas);
    }
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno->stabilization_rate, stab_rate);

    /* Z5: contadores persistentes do watchdog atualizados em toda medição */
    uint32_t win_cycles = SAFETY_ATOMIC_LOAD_U32(&zeno->window_cycles) + 1U;
    uint32_t win_vetos = SAFETY_ATOMIC_LOAD_U32(&zeno->window_vetos);
    uint32_t consec_vetos = SAFETY_ATOMIC_LOAD_U32(&zeno->consecutive_vetos);
    uint32_t strikes = SAFETY_ATOMIC_LOAD_U32(&zeno->watchdog_strikes);
    bool tripped = false;

    if (vetoed) {
        win_vetos++;
        consec_vetos++;
        if (consec_vetos >= ZENO_WATCHDOG_MAX_CONSECUTIVE) {
            tripped = true;
        }
    } else {
        consec_vetos = 0U;
    }

    bool window_reconstructed = false;
    if (!tripped && win_cycles >= ZENO_WATCHDOG_WINDOW_CYCLES) {
        if (!isfinite(stab_rate) ||
            stab_rate < 0.50 ||
            win_vetos > ZENO_WATCHDOG_MAX_WINDOW_VETOS) {
            MemHarness_Reconstruct(coh, target_ratio);
            window_reconstructed = true;
            strikes++;
            if (strikes >= ZENO_WATCHDOG_MAX_STRIKES) {
                tripped = true;
            }
        } else {
            strikes = 0U;
        }
        win_cycles = 0U;
        win_vetos = 0U;
    }

    SAFETY_ATOMIC_STORE_U32(&zeno->window_cycles, win_cycles);
    SAFETY_ATOMIC_STORE_U32(&zeno->window_vetos, win_vetos);
    SAFETY_ATOMIC_STORE_U32(&zeno->consecutive_vetos, consec_vetos);
    SAFETY_ATOMIC_STORE_U32(&zeno->watchdog_strikes, strikes);
    if (tripped) {
        SAFETY_ATOMIC_STORE_BOOL(&zeno->watchdog_tripped, true);
        Coherence_FailClosedZero(coh);
    } else if (vetoed && !window_reconstructed) {
        MemHarness_Reconstruct(coh, target_ratio);
    }

    /* Sincroniza ZenoState com o estado final mantendo ratio_history pré-veto */
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno->phi_c, coh->phi_c);
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno->phi_delta, coh->phi_delta);
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno->ratio, coh->ratio);

    SAFETY_SEQ_WRITE_END(&zeno->seq);
    if (tripped) {
        return ZENO_MEASURE_WATCHDOG_TRIPPED;
    }
    return vetoed ? ZENO_MEASURE_VETOED : ZENO_MEASURE_OK;
}

static ZenoMeasureOutcome Zeno_MeasureDetailed(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us) {
    if (zeno == NULL || coh == NULL) {
        return ZENO_MEASURE_INVALID;
    }
    if (!SAFETY_PROCESSING_TRY_ACQUIRE(&zeno->is_processing)) {
        return ZENO_MEASURE_CONTENDED;
    }
    ZenoMeasureOutcome outcome = Zeno_MeasureUnlocked(zeno, coh, dt_us);
    SAFETY_PROCESSING_RELEASE(&zeno->is_processing);
    return outcome;
}

/**
 * @brief Execute uma medição Zeno
 * @param zeno Estado local do Zeno
 * @param coh Estado de coerência
 * @param dt_us Intervalo desde a última medição (μs)
 * @return true se veto ativado, false caso contrário
 */
bool Zeno_Measure(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us) {
    return Zeno_MeasureDetailed(zeno, coh, dt_us) != ZENO_MEASURE_OK;
}

/**
 * @brief Ponto de entrada canônico do contrato compartilhado de veto (SafetyVetoCallback)
 * @param ctx Ponteiro para ZenoState
 * @param coh Estado de coerência a avaliar e, se necessário, reconstruir
 * @return SAFETY_VETO_OK_NO_ACTION, SAFETY_VETO_RECOVERED ou SAFETY_VETO_FAILED
 */
SafetyVetoStatus Zeno_EvaluateVeto(void *ctx, CoherenceState *coh) {
    ZenoState *zeno = (ZenoState *)ctx;
    if (zeno == NULL || coh == NULL) {
        Coherence_FailClosedZero(coh);
        return SAFETY_VETO_FAILED;
    }
    if (SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(coh);
        return SAFETY_VETO_FAILED;
    }
    double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
    double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->tolerance);
    if (!isfinite(target_ratio) || target_ratio <= 0.0 || target_ratio > 1.0 ||
        !isfinite(tolerance) || tolerance < 0.0 || tolerance >= target_ratio) {
        Coherence_FailClosedZero(coh);
        return SAFETY_VETO_FAILED;
    }

    ZenoMeasureOutcome outcome = Zeno_MeasureDetailed(zeno, coh, 0U);
    if (outcome == ZENO_MEASURE_CONTENDED ||
        outcome == ZENO_MEASURE_INVALID ||
        outcome == ZENO_MEASURE_WATCHDOG_TRIPPED ||
        SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(coh);
        return SAFETY_VETO_FAILED;
    }
    if (outcome == ZENO_MEASURE_OK) {
        return SAFETY_VETO_OK_NO_ACTION;
    }
    if (!Coherence_IsWellFormed(coh) ||
        Zeno_ShouldVeto(coh->ratio, target_ratio, tolerance)) {
        Coherence_FailClosedZero(coh);
        return SAFETY_VETO_FAILED;
    }
    return SAFETY_VETO_RECOVERED;
}

/**
 * @brief Calcula a taxa de estabilização via snapshot seqlock (fail-closed em contenção)
 * @param zeno Estado local do Zeno
 * @return Fração de medições que evitaram colapso [0.0, 1.0]
 */
double Zeno_GetStabilizationRate(const ZenoState *zeno) {
    if (zeno == NULL) {
        return 0.0;
    }
    for (uint32_t attempt = 0U; attempt < ZENO_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
        uint64_t vetos = SAFETY_ATOMIC_LOAD_U64(&zeno->veto_count);
        SAFETY_SEQ_READ_FENCE();
        uint32_t s2 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if (s1 == s2) {
            if (meas == 0ULL) return 1.0;
            if (vetos >= meas) return 0.0;
            return 1.0 - ((double)vetos / (double)meas);
        }
    }
    return 0.0;
}

/**
 * @brief Calcula a taxa média de vetos no último período via snapshot seqlock
 * @param zeno Estado local do Zeno
 * @param window_size Tamanho da janela de histórico
 * @return Vetos por medição no período (1.0 fail-closed em erro/contenção)
 */
double Zeno_GetVetoRate(const ZenoState *zeno, uint32_t window_size) {
    if (zeno == NULL) {
        return 1.0;
    }
    for (uint32_t attempt = 0U; attempt < ZENO_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        uint32_t win = window_size;
        if (win > ZENO_MAX_VETO_HISTORY) win = ZENO_MAX_VETO_HISTORY;
        uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
        if (meas < win) win = (uint32_t)meas;

        double rate = 0.0;
        if (win > 0U) {
            double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
            double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->tolerance);
            uint32_t base_ptr = SAFETY_ATOMIC_LOAD_U32(&zeno->history_ptr) % ZENO_MAX_VETO_HISTORY;
            uint32_t vetos_in_window = 0U;
            for (uint32_t i = 0U; i < win; i++) {
                uint32_t idx = (base_ptr + ZENO_MAX_VETO_HISTORY - 1U - i) % ZENO_MAX_VETO_HISTORY;
                double hist_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->ratio_history[idx]);
                if (Zeno_ShouldVeto(hist_ratio, target_ratio, tolerance)) {
                    vetos_in_window++;
                }
            }
            rate = (double)vetos_in_window / (double)win;
        }
        SAFETY_SEQ_READ_FENCE();
        uint32_t s2 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if (s1 == s2) {
            return rate;
        }
    }
    return 1.0;
}

/**
 * @brief Continua o loop de medição Zeno preservando limiares configurados e watchdog persistente (Z5)
 * @param zeno Estado local do Zeno já inicializado
 * @param coh Estado de coerência
 * @param total_cycles Número de ciclos a executar
 * @param dt_us Intervalo de medição (μs)
 * @return true se concluiu todos os ciclos sem exaustão do watchdog, false em falha
 */
bool Zeno_ContinueCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us) {
    if (zeno == NULL || coh == NULL) {
        return false;
    }
    if (SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(coh);
        return false;
    }
    double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
    double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->tolerance);
    if (!isfinite(target_ratio) || target_ratio <= 0.0 || target_ratio > 1.0 ||
        !isfinite(tolerance) || tolerance < 0.0 || tolerance >= target_ratio) {
        Coherence_FailClosedZero(coh);
        return false;
    }

    for (uint32_t i = 0U; i < total_cycles; i++) {
        ZenoMeasureOutcome outcome = Zeno_MeasureDetailed(zeno, coh, dt_us);
        if (outcome == ZENO_MEASURE_WATCHDOG_TRIPPED ||
            outcome == ZENO_MEASURE_CONTENDED ||
            outcome == ZENO_MEASURE_INVALID ||
            SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
            Coherence_FailClosedZero(coh);
            return false;
        }
    }

    return true;
}

/**
 * @brief Loop de medição Zeno com Watchdog persistente (Z5), preservando limiares e watchdog configurados
 * @param zeno Estado local do Zeno já inicializado
 * @param coh Estado de coerência
 * @param total_cycles Número de ciclos a executar
 * @param dt_us Intervalo de medição (μs)
 * @return true se concluiu todos os ciclos sem exaustão do watchdog, false em falha
 */
bool Zeno_RunCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us) {
    return Zeno_ContinueCycles(zeno, coh, total_cycles, dt_us);
}

bool Zeno_IsWatchdogTripped(const ZenoState *zeno) {
    if (zeno == NULL) {
        return true;
    }
    return SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped);
}

uint64_t Zeno_GetMeasurementCount(const ZenoState *zeno) {
    if (zeno == NULL) {
        return 0ULL;
    }
    return SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
}

uint64_t Zeno_GetVetoCount(const ZenoState *zeno) {
    if (zeno == NULL) {
        return 0ULL;
    }
    return SAFETY_ATOMIC_LOAD_U64(&zeno->veto_count);
}

/* ==========================================================================
 * INTEGRAÇÃO COM O PROTOCOLO ARKHE
 * ========================================================================== */

/**
 * @brief Converte o estado Zeno para o formato do Protocolo V3.0 via snapshot seqlock
 * @param zeno Estado local do Zeno
 * @param coh Estado de coerência
 * @param buffer Buffer de saída
 * @param size Tamanho do buffer
 * @return Número de bytes escritos
 */
uint32_t Zeno_ExportToProtocol(const ZenoState *zeno, const CoherenceState *coh, char *buffer, uint32_t size) {
    if (zeno == NULL || coh == NULL || buffer == NULL || size == 0) {
        return 0;
    }
    double l_ratio = 0.0, l_stab = 0.0;
    uint64_t l_meas = 0ULL, l_vetos = 0ULL;
    bool snapshot_ok = false;

    for (uint32_t attempt = 0U; attempt < ZENO_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        double ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->ratio);
        double stab = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->stabilization_rate);
        uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
        uint64_t vetos = SAFETY_ATOMIC_LOAD_U64(&zeno->veto_count);
        SAFETY_SEQ_READ_FENCE();
        uint32_t s2 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if (s1 == s2) {
            l_ratio = ratio;
            l_stab = stab;
            l_meas = meas;
            l_vetos = vetos;
            snapshot_ok = true;
            break;
        }
    }

    if (!snapshot_ok ||
        !isfinite(l_ratio) ||
        !isfinite(coh->phi_c) ||
        !isfinite(coh->phi_delta) ||
        !isfinite(coh->ratio) ||
        !isfinite(coh->entropy) ||
        !isfinite(l_stab)) {
        buffer[0] = '\0';
        return 0;
    }
    int written = snprintf(buffer, size,
        "{\"gamma_B\": %.4f, "
        "\"phi_c\": %.6f, "
        "\"phi_delta\": %.6f, "
        "\"ratio\": %.6f, "
        "\"entropy\": %.6f, "
        "\"measurements\": %" PRIu64 ", "
        "\"vetos\": %" PRIu64 ", "
        "\"stabilization_rate\": %.4f}",
        l_ratio,
        coh->phi_c,
        coh->phi_delta,
        coh->ratio,
        coh->entropy,
        l_meas,
        l_vetos,
        l_stab
    );
    if (written < 0 || (uint32_t)written >= size) {
        buffer[0] = '\0';
        return 0;
    }
    return (uint32_t)written;
}

/**
 * @brief Verifica se o sistema está no regime Zeno (coerência sustentada) via snapshot seqlock
 * @param zeno Estado local do Zeno
 * @param coh Estado de coerência
 * @return true se Φ_C/Φ_Δ > target_ratio (em (target_ratio, 1.0]) sustentado por >100 medições sem watchdog disparado
 */
bool Zeno_IsInZenoRegime(const ZenoState *zeno, const CoherenceState *coh) {
    if (zeno == NULL || coh == NULL) {
        return false;
    }
    for (uint32_t attempt = 0U; attempt < ZENO_SEQLOCK_MAX_RETRIES; attempt++) {
        uint32_t s1 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if ((s1 & 1U) != 0U) {
            continue;
        }
        bool tripped = SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped);
        uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno->measurement_count);
        double stab = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->stabilization_rate);
        double target = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
        SAFETY_SEQ_READ_FENCE();
        uint32_t s2 = SAFETY_SEQ_LOAD_ACQUIRE(&zeno->seq);
        if (s1 == s2) {
            return !tripped &&
                   (meas > 100ULL) &&
                   isfinite(stab) &&
                   (stab > 0.90) &&
                   isfinite(target) &&
                   (target > 0.0) &&
                   (target <= 1.0) &&
                   isfinite(coh->ratio) &&
                   (coh->ratio > target) &&
                   (coh->ratio <= 1.0);
        }
    }
    return false;
}

/**
 * @brief Ponte V2 compatível com ObservadorPrimordial_CycleWithContext
 */
ObsVetoStatus Zeno_VetoBridge(void *ctx, CoherenceState *state) {
    if (ctx == NULL || state == NULL) {
        Coherence_FailClosedZero(state);
        return OBS_VETO_FAILED;
    }
    ZenoVetoContext *vctx = (ZenoVetoContext *)ctx;
    ZenoState *zeno = vctx->zeno;
    if (zeno == NULL || SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(state);
        return OBS_VETO_FAILED;
    }
    double target_ratio = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->target_ratio);
    double tolerance = SAFETY_ATOMIC_LOAD_DOUBLE(&zeno->tolerance);
    if (!isfinite(target_ratio) || target_ratio <= 0.0 || target_ratio > 1.0 ||
        !isfinite(tolerance) || tolerance < 0.0 || tolerance >= target_ratio) {
        Coherence_FailClosedZero(state);
        return OBS_VETO_FAILED;
    }
    ZenoMeasureOutcome outcome = Zeno_MeasureDetailed(zeno, state, vctx->dt_us);
    if (outcome == ZENO_MEASURE_CONTENDED ||
        outcome == ZENO_MEASURE_INVALID ||
        outcome == ZENO_MEASURE_WATCHDOG_TRIPPED ||
        SAFETY_ATOMIC_LOAD_BOOL(&zeno->watchdog_tripped)) {
        Coherence_FailClosedZero(state);
        return OBS_VETO_FAILED;
    }
    if (outcome == ZENO_MEASURE_OK) {
        return OBS_VETO_ALREADY_COHERENT;
    }
    if (!Coherence_IsWellFormed(state) ||
        Zeno_ShouldVeto(state->ratio, target_ratio, tolerance)) {
        Coherence_FailClosedZero(state);
        return OBS_VETO_FAILED;
    }
    return OBS_VETO_RESTORED;
}

/* ==========================================================================
 * INTEGRAÇÃO HIL 1 kHz — RING-BUFFER SHM RtFrameShm (FAIL-CLOSED)
 * ========================================================================== */

#define ZENO_FNV1A_OFFSET_BASIS 2166136261U
#define ZENO_FNV1A_PRIME        16777619U

static bool RtFrameShm_IsHeaderValid(const RtFrameShm *shm) {
    if (shm == NULL) {
        return false;
    }
    if (shm->magic != ZENO_HIL_PROTOCOL_MAGIC ||
        shm->version != ZENO_HIL_PROTOCOL_VERSION ||
        shm->capacity != ZENO_HIL_RING_CAPACITY) {
        return false;
    }
    if (shm->cycle_budget_us == 0U ||
        (uint64_t)shm->cycle_budget_us > ZENO_HIL_CYCLE_BUDGET_US) {
        return false;
    }
    if (shm->max_torque_diff_mnm < 0 ||
        shm->max_torque_diff_mnm > ZENO_HIL_MAX_TORQUE_ABS_MNM) {
        return false;
    }
    return true;
}

static ZenoHilCycleResult RtFrameShm_LatchFailClosed(RtFrameShm *shm,
                                                     CoherenceState *coh,
                                                     uint32_t faults,
                                                     uint64_t seq,
                                                     uint64_t dt_us) {
    Coherence_FailClosedZero(coh);
    if (shm != NULL) {
        SAFETY_ATOMIC_STORE_BOOL(&shm->deenergized, true);
        SAFETY_ATOMIC_STORE_U32(&shm->verdict, (uint32_t)ZENO_HIL_VERDICT_DEENERGIZE);
        SAFETY_ATOMIC_STORE_U32(&shm->fault_flags, faults);
        uint64_t vetoed = SAFETY_ATOMIC_LOAD_U64(&shm->vetoed_frames);
        if (vetoed < UINT64_MAX) {
            SAFETY_ATOMIC_STORE_U64(&shm->vetoed_frames, vetoed + 1ULL);
        }
    }
    ZenoHilCycleResult res = {
        .verdict = ZENO_HIL_VERDICT_DEENERGIZE,
        .fault_flags = faults,
        .seq = seq,
        .dt_us = dt_us,
        .deenergized = true
    };
    return res;
}

uint32_t RtFrameSlot_ComputeChecksum(const RtFrameSlot *slot) {
    if (slot == NULL) {
        return 0U;
    }
    const uint8_t *bytes = (const uint8_t *)slot;
    size_t payload_len = offsetof(RtFrameSlot, checksum);
    uint32_t hash = ZENO_FNV1A_OFFSET_BASIS;
    for (size_t i = 0U; i < payload_len; i++) {
        hash ^= (uint32_t)bytes[i];
        hash *= ZENO_FNV1A_PRIME;
    }
    return hash;
}

bool RtFrameShm_Init(RtFrameShm *shm,
                     uint32_t cycle_budget_us,
                     int32_t max_torque_diff_mnm,
                     uint32_t max_missed_heartbeats) {
    if (shm == NULL) {
        return false;
    }
    if (cycle_budget_us == 0U || (uint64_t)cycle_budget_us > ZENO_HIL_CYCLE_BUDGET_US) {
        return false;
    }
    if (max_torque_diff_mnm < 0 || max_torque_diff_mnm > ZENO_HIL_MAX_TORQUE_ABS_MNM) {
        return false;
    }

    memset(shm, 0, sizeof(RtFrameShm));
    shm->magic = ZENO_HIL_PROTOCOL_MAGIC;
    shm->version = ZENO_HIL_PROTOCOL_VERSION;
    shm->capacity = ZENO_HIL_RING_CAPACITY;
    shm->cycle_budget_us = cycle_budget_us;
    shm->max_torque_diff_mnm = max_torque_diff_mnm;
    shm->max_missed_heartbeats = max_missed_heartbeats;

    SAFETY_ATOMIC_INIT(&shm->head, 0U);
    SAFETY_ATOMIC_INIT(&shm->tail, 0U);
    SAFETY_ATOMIC_INIT(&shm->verdict, (uint32_t)ZENO_HIL_VERDICT_DEENERGIZE);
    SAFETY_ATOMIC_INIT(&shm->fault_flags, ZENO_HIL_FAULT_NONE);
    SAFETY_ATOMIC_INIT(&shm->last_seq, 0ULL);
    SAFETY_ATOMIC_INIT(&shm->last_timestamp_us, 0ULL);
    SAFETY_ATOMIC_INIT(&shm->last_heartbeat, 0U);
    SAFETY_ATOMIC_INIT(&shm->missed_heartbeats, 0U);
    SAFETY_ATOMIC_INIT(&shm->processed_frames, 0ULL);
    SAFETY_ATOMIC_INIT(&shm->vetoed_frames, 0ULL);
    SAFETY_ATOMIC_INIT(&shm->deenergized, false);
    return true;
}

bool RtFrameShm_Publish(RtFrameShm *shm, const RtFrameSlot *frame) {
    if (!RtFrameShm_IsHeaderValid(shm) || frame == NULL) {
        return false;
    }
    uint32_t head = SAFETY_ATOMIC_LOAD_U32(&shm->head);
    uint32_t tail = SAFETY_ATOMIC_LOAD_U32_ACQUIRE(&shm->tail);
    uint32_t used = head - tail;
    if (used >= ZENO_HIL_RING_CAPACITY) {
        return false;
    }
    uint32_t idx = head & (ZENO_HIL_RING_CAPACITY - 1U);
    shm->slots[idx] = *frame;
    SAFETY_ATOMIC_STORE_U32_RELEASE(&shm->head, head + 1U);
    return true;
}

ZenoHilCycleResult Zeno_ProcessHilCycle(ZenoState *zeno,
                                        CoherenceState *coh,
                                        RtFrameShm *shm,
                                        uint64_t now_us) {
    if (zeno == NULL || coh == NULL || shm == NULL) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_INVALID_PTR, 0ULL, 0ULL);
    }
    if (!RtFrameShm_IsHeaderValid(shm)) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_BAD_HEADER, 0ULL, 0ULL);
    }

    uint64_t last_seq = SAFETY_ATOMIC_LOAD_U64(&shm->last_seq);
    uint64_t last_ts = SAFETY_ATOMIC_LOAD_U64(&shm->last_timestamp_us);

    /* Trava persistente fail-closed: após desenergização ou watchdog Z5, nunca reenergiza */
    if (SAFETY_ATOMIC_LOAD_BOOL(&shm->deenergized)) {
        uint32_t prev_faults = SAFETY_ATOMIC_LOAD_U32(&shm->fault_flags);
        if (prev_faults == ZENO_HIL_FAULT_NONE) {
            prev_faults = ZENO_HIL_FAULT_ZENO_VETO;
        }
        return RtFrameShm_LatchFailClosed(shm, coh, prev_faults, last_seq, 0ULL);
    }
    if (Zeno_IsWatchdogTripped(zeno)) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_ZENO_VETO, last_seq, 0ULL);
    }

    /* Validação dos ponteiros do ring-buffer SPSC */
    uint32_t head = SAFETY_ATOMIC_LOAD_U32_ACQUIRE(&shm->head);
    uint32_t tail = SAFETY_ATOMIC_LOAD_U32(&shm->tail);
    uint32_t pending = head - tail;
    if (pending > ZENO_HIL_RING_CAPACITY) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_RING_CORRUPT, last_seq, 0ULL);
    }
    if (pending == 0U) {
        uint32_t empty_faults = ZENO_HIL_FAULT_EMPTY_RING;
        uint64_t elapsed = 0ULL;
        if (last_seq > 0ULL) {
            if (now_us < last_ts) {
                empty_faults |= ZENO_HIL_FAULT_NON_MONOTONIC;
            } else {
                elapsed = now_us - last_ts;
                if (elapsed > (uint64_t)shm->cycle_budget_us) {
                    empty_faults |= ZENO_HIL_FAULT_BUDGET_EXCEEDED;
                }
            }
        }
        return RtFrameShm_LatchFailClosed(shm, coh, empty_faults, last_seq, elapsed);
    }

    /* Consome o próximo slot sem alocação dinâmica */
    uint32_t slot_idx = tail & (ZENO_HIL_RING_CAPACITY - 1U);
    RtFrameSlot frame = shm->slots[slot_idx];
    SAFETY_ATOMIC_STORE_U32_RELEASE(&shm->tail, tail + 1U);

    uint64_t processed = SAFETY_ATOMIC_LOAD_U64(&shm->processed_frames);
    if (processed < UINT64_MAX) {
        SAFETY_ATOMIC_STORE_U64(&shm->processed_frames, processed + 1ULL);
    }

    uint32_t faults = ZENO_HIL_FAULT_NONE;

    /* 1. Integridade do frame (checksum FNV-1a 32-bit e campos reservados zerados) */
    uint32_t expected_crc = RtFrameSlot_ComputeChecksum(&frame);
    if (frame.checksum != expected_crc || frame.flags != 0U || frame.reserved != 0ULL) {
        faults |= ZENO_HIL_FAULT_CHECKSUM_MISMATCH;
    }

    /* 2. Sequência estritamente monotônica sem lacunas (1, 2, 3, ...) */
    if (last_seq == UINT64_MAX || frame.seq == 0ULL || frame.seq != last_seq + 1ULL) {
        faults |= ZENO_HIL_FAULT_NON_MONOTONIC;
    }

    /* 3. Relógio monotônico e orçamento estrito de 1 kHz (<= cycle_budget_us <= 1000 us) */
    uint64_t transport_delay_us = 0ULL;
    uint64_t cadence_dt_us = 0ULL;
    if (now_us < frame.timestamp_us) {
        faults |= ZENO_HIL_FAULT_NON_MONOTONIC;
    } else {
        transport_delay_us = now_us - frame.timestamp_us;
        if (transport_delay_us > (uint64_t)shm->cycle_budget_us) {
            faults |= ZENO_HIL_FAULT_BUDGET_EXCEEDED;
        }
    }
    if (last_seq > 0ULL) {
        if (frame.timestamp_us <= last_ts) {
            faults |= ZENO_HIL_FAULT_NON_MONOTONIC;
        } else {
            cadence_dt_us = frame.timestamp_us - last_ts;
            if (cadence_dt_us > (uint64_t)shm->cycle_budget_us) {
                faults |= ZENO_HIL_FAULT_BUDGET_EXCEEDED;
            }
        }
    }
    uint64_t effective_dt_us = (cadence_dt_us > transport_delay_us)
        ? cadence_dt_us
        : transport_delay_us;

    /* 4. Consistência de torque dual-channel e limites físicos (sem overflow assinado) */
    int64_t ch_a = (int64_t)frame.torque_ch_a_mnm;
    int64_t ch_b = (int64_t)frame.torque_ch_b_mnm;
    int64_t diff = (ch_a >= ch_b) ? (ch_a - ch_b) : (ch_b - ch_a);
    int64_t abs_a = (ch_a >= 0) ? ch_a : -ch_a;
    int64_t abs_b = (ch_b >= 0) ? ch_b : -ch_b;
    if (diff > (int64_t)shm->max_torque_diff_mnm ||
        abs_a > (int64_t)ZENO_HIL_MAX_TORQUE_ABS_MNM ||
        abs_b > (int64_t)ZENO_HIL_MAX_TORQUE_ABS_MNM) {
        faults |= ZENO_HIL_FAULT_CHANNEL_DIVERGE;
    }

    /* 5. Estado do freio mecânico */
    if (frame.brake_state != (uint32_t)ZENO_BRAKE_RELEASED &&
        frame.brake_state != (uint32_t)ZENO_BRAKE_ENGAGED_SAFE) {
        faults |= ZENO_HIL_FAULT_BRAKE_FAULT;
    } else if (frame.brake_state == (uint32_t)ZENO_BRAKE_ENGAGED_SAFE &&
               (ch_a != 0 || ch_b != 0)) {
        faults |= ZENO_HIL_FAULT_BRAKE_FAULT;
    }

    /* 6. Liveness de heartbeat monotônico */
    uint32_t last_hb = SAFETY_ATOMIC_LOAD_U32(&shm->last_heartbeat);
    uint32_t missed_hb = SAFETY_ATOMIC_LOAD_U32(&shm->missed_heartbeats);
    if (last_seq == 0ULL) {
        if (frame.heartbeat == 0U) {
            faults |= ZENO_HIL_FAULT_HEARTBEAT_LOST;
        }
        missed_hb = 0U;
    } else if (frame.heartbeat < last_hb) {
        faults |= ZENO_HIL_FAULT_HEARTBEAT_LOST;
    } else if (frame.heartbeat == last_hb) {
        if (missed_hb < UINT32_MAX) {
            missed_hb++;
        }
        if (missed_hb > shm->max_missed_heartbeats) {
            faults |= ZENO_HIL_FAULT_HEARTBEAT_LOST;
        }
    } else {
        missed_hb = 0U;
    }

    if (faults != ZENO_HIL_FAULT_NONE) {
        return RtFrameShm_LatchFailClosed(shm, coh, faults, frame.seq, effective_dt_us);
    }

    /* 7. Avaliação de coerência no kernel Zeno (amostra no instante atual, dt=0) */
    if (!isfinite(frame.coherence_phi_c) ||
        !isfinite(frame.coherence_phi_delta) ||
        frame.coherence_phi_delta <= 0.0 ||
        frame.coherence_phi_c < 0.0 ||
        frame.coherence_phi_c > frame.coherence_phi_delta) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_ZENO_VETO, frame.seq, effective_dt_us);
    }
    double frame_ratio = frame.coherence_phi_c / frame.coherence_phi_delta;
    if (!isfinite(frame_ratio) || frame_ratio < 0.0 || frame_ratio > 1.0) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_ZENO_VETO, frame.seq, effective_dt_us);
    }
    CoherenceState frame_coh = {
        .phi_c = frame.coherence_phi_c,
        .phi_delta = frame.coherence_phi_delta,
        .ratio = frame_ratio,
        .entropy = 1.0 - frame_ratio
    };

    ZenoMeasureOutcome outcome = Zeno_MeasureDetailed(zeno, &frame_coh, 0U);
    if (outcome == ZENO_MEASURE_CONTENDED) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_CONTENDED, frame.seq, effective_dt_us);
    }
    if (outcome != ZENO_MEASURE_OK || Zeno_IsWatchdogTripped(zeno)) {
        return RtFrameShm_LatchFailClosed(shm, coh, ZENO_HIL_FAULT_ZENO_VETO, frame.seq, effective_dt_us);
    }

    /* Ciclo aprovado: persiste progresso monotônico e emite veredito */
    SAFETY_ATOMIC_STORE_U64(&shm->last_seq, frame.seq);
    SAFETY_ATOMIC_STORE_U64(&shm->last_timestamp_us, frame.timestamp_us);
    SAFETY_ATOMIC_STORE_U32(&shm->last_heartbeat, frame.heartbeat);
    SAFETY_ATOMIC_STORE_U32(&shm->missed_heartbeats, missed_hb);
    SAFETY_ATOMIC_STORE_U32(&shm->fault_flags, ZENO_HIL_FAULT_NONE);
    *coh = frame_coh;

    ZenoHilVerdict final_verdict = (frame.brake_state == (uint32_t)ZENO_BRAKE_ENGAGED_SAFE)
        ? ZENO_HIL_VERDICT_DEENERGIZE
        : ZENO_HIL_VERDICT_ALLOW;
    SAFETY_ATOMIC_STORE_U32(&shm->verdict, (uint32_t)final_verdict);

    ZenoHilCycleResult ok_res = {
        .verdict = final_verdict,
        .fault_flags = ZENO_HIL_FAULT_NONE,
        .seq = frame.seq,
        .dt_us = effective_dt_us,
        .deenergized = false
    };
    return ok_res;
}

/* ==========================================================================
 * TESTES UNITÁRIOS (para validação no AURIX)
 * ========================================================================== */

#ifdef ZENO_UNIT_TEST

/* Reativa assert() apenas na suíte de testes para validar sob -DNDEBUG */
#undef NDEBUG
#include <assert.h>

void test_zeno_init(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    assert(zeno.target_ratio == ZENO_TARGET_RATIO);
    assert(zeno.tolerance == ZENO_TOLERANCE);
    assert(coh.phi_c == ZENO_RESTORE_PHI_C);
    assert(coh.ratio == ZENO_RESTORE_RATIO);
    assert(coh.entropy == ZENO_RESTORE_ENTROPY);
    assert(zeno.measurement_count == 0);
    assert(zeno.veto_count == 0);
    printf("✅ test_zeno_init PASSED\n");
}

void test_zeno_measure_no_veto(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    coh.phi_c = ZENO_RESTORE_PHI_C;
    coh.phi_delta = 1.00;

    bool veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == false);
    assert(zeno.measurement_count == 1);
    assert(zeno.veto_count == 0);
    printf("✅ test_zeno_measure_no_veto PASSED\n");
}

void test_zeno_measure_with_veto(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    /* Razão inicial ~0.30 (abaixo do limiar de veto ZENO_VETO_THRESHOLD) —
       após a evolução o decaimento mantém a razão < ZENO_VETO_THRESHOLD */
    coh.phi_c = 0.30;
    coh.phi_delta = 1.00;

    bool veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == true);
    assert(zeno.veto_count == 1);
    /* Histórico preserva a razão bruta pré-veto (< limiar), enquanto coh é restaurado */
    assert(zeno.ratio_history[0] < ZENO_VETO_THRESHOLD);
    assert(coh.phi_c == ZENO_RESTORE_PHI_C);
    assert(coh.ratio == ZENO_RESTORE_RATIO);
    assert(coh.entropy == ZENO_RESTORE_ENTROPY);
    printf("✅ test_zeno_measure_with_veto PASSED\n");
}

void test_stabilization_rate(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    /* Razão inicial abaixo do limiar → veto na primeira medição,
       seguido por reconstrução (sem veto na sequência) */
    coh.phi_c = 0.30;
    coh.phi_delta = 1.00;

    for (int i = 0; i < 10; i++) {
        Zeno_Measure(&zeno, &coh, 1);
    }

    double rate = Zeno_GetStabilizationRate(&zeno);
    assert(rate < 1.0);
    assert(rate > 0.0);
    printf("✅ test_stabilization_rate PASSED (rate=%.4f)\n", rate);
}

void test_monotonic_decay_and_bounded_entropy(void) {
    CoherenceState coh = { 0.70, 1.00, 0.70, 0.30 };

    /* dt_us = 0 não deve alterar phi_c nem phi_delta */
    Coherence_Evolve(&coh, 0);
    assert(coh.phi_c == 0.70);
    assert(coh.phi_delta == 1.00);
    assert(fabs(coh.ratio - 0.70) < 1e-12);
    assert(fabs(coh.entropy - 0.30) < 1e-12);

    /* Decaimento monotônico de phi_c e ratio com phi_delta constante */
    double prev_ratio = coh.ratio;
    double prev_entropy = coh.entropy;
    for (int i = 0; i < 20; i++) {
        Coherence_Evolve(&coh, 5);
        assert(coh.phi_delta == 1.00);
        assert(coh.ratio < prev_ratio);
        assert(coh.ratio >= 0.0 && coh.ratio <= 1.0);
        assert(coh.entropy > prev_entropy);
        assert(coh.entropy >= 0.0 && coh.entropy <= 1.0);
        prev_ratio = coh.ratio;
        prev_entropy = coh.entropy;
    }

    /* phi_c > phi_delta deve saturar ratio=1.0 e entropy=0.0 */
    coh.phi_c = 2.50;
    coh.phi_delta = 1.00;
    Coherence_Evolve(&coh, 0);
    assert(coh.ratio == 1.0);
    assert(coh.entropy == 0.0);

    printf("✅ test_monotonic_decay_and_bounded_entropy PASSED\n");
}

void test_nan_fail_closed(void) {
    ZenoState zeno;
    CoherenceState coh;

    /* Zeno_Init sanitiza NaN/Inf em target_ratio e tolerance */
    Zeno_Init(&zeno, NAN, INFINITY, &coh);
    assert(zeno.target_ratio == ZENO_TARGET_RATIO);
    assert(zeno.tolerance == ZENO_TOLERANCE);

    /* NaN em phi_c deve registrar ratio pré-veto 0.0, ativar veto e sincronizar zeno com coh restaurado */
    coh.phi_c = NAN;
    coh.phi_delta = 1.00;
    bool veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == true);
    assert(zeno.ratio_history[0] == 0.0);
    assert(zeno.ratio == ZENO_RESTORE_RATIO);
    assert(zeno.phi_c == ZENO_RESTORE_PHI_C);
    assert(zeno.phi_delta == 1.00);
    assert(coh.phi_c == ZENO_RESTORE_PHI_C);

    /* NaN em phi_delta deve registrar ratio pré-veto 0.0, ativar veto e sincronizar zeno com coh restaurado */
    coh.phi_c = 0.70;
    coh.phi_delta = NAN;
    veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == true);
    assert(zeno.ratio_history[1] == 0.0);
    assert(zeno.ratio == ZENO_RESTORE_RATIO);
    assert(zeno.phi_c == ZENO_RESTORE_PHI_C);
    assert(zeno.phi_delta == 1.00);

    /* NaN corrompido em target_ratio ou tolerance deve ativar veto (fail-closed) */
    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    zeno.target_ratio = NAN;
    veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == true);

    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    zeno.tolerance = NAN;
    veto = Zeno_Measure(&zeno, &coh, 1);
    assert(veto == true);

    /* NaN em ratio_history deve ser contado como veto em Zeno_GetVetoRate */
    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    Zeno_Measure(&zeno, &coh, 1);
    zeno.ratio_history[0] = NAN;
    assert(Zeno_GetVetoRate(&zeno, 1) == 1.0);

    printf("✅ test_nan_fail_closed PASSED\n");
}

void test_watchdog_fault_reporting(void) {
    ZenoState zeno;
    CoherenceState coh;

    /* Intervalo curto (dt_us=1): ciclos concluem sem disparo do watchdog */
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    bool ok = Zeno_RunCycles(&zeno, &coh, 2000, 1);
    assert(ok == true);
    assert(zeno.watchdog_tripped == false);

    /* Intervalo longo (dt_us=100): vetos contínuos exaurem watchdog e retornam false */
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    bool failed = Zeno_RunCycles(&zeno, &coh, 20000, 100);
    assert(failed == false);
    assert(zeno.watchdog_tripped == true);
    assert(zeno.measurement_count < 20000);

    printf("✅ test_watchdog_fault_reporting PASSED\n");
}

void test_null_pointer_guards(void) {
    ZenoState zeno;
    CoherenceState coh;
    char buf[256];

    Zeno_Init(&zeno, 0.618, 0.01, &coh);

    /* Funções void não devem dereferenciar NULL */
    Zeno_Init(NULL, 0.618, 0.01, &coh);
    Zeno_Init(&zeno, 0.618, 0.01, NULL);
    Coherence_Evolve(NULL, 1);
    MemHarness_Reconstruct(NULL, ZENO_TARGET_RATIO);

    /* Funções com retorno devem falhar fechadas em NULL */
    assert(Zeno_Measure(NULL, &coh, 1) == true);
    assert(Zeno_Measure(&zeno, NULL, 1) == true);
    assert(Zeno_GetStabilizationRate(NULL) == 0.0);
    assert(Zeno_GetVetoRate(NULL, 10) == 1.0);
    assert(Zeno_RunCycles(NULL, &coh, 10, 1) == false);
    assert(Zeno_RunCycles(&zeno, NULL, 10, 1) == false);
    assert(Zeno_IsInZenoRegime(NULL, &coh) == false);
    assert(Zeno_IsInZenoRegime(&zeno, NULL) == false);

    /* Zeno_ExportToProtocol deve proteger ponteiros NULL e size == 0 */
    assert(Zeno_ExportToProtocol(NULL, &coh, buf, sizeof(buf)) == 0);
    assert(Zeno_ExportToProtocol(&zeno, NULL, buf, sizeof(buf)) == 0);
    assert(Zeno_ExportToProtocol(&zeno, &coh, NULL, sizeof(buf)) == 0);
    assert(Zeno_ExportToProtocol(&zeno, &coh, buf, 0) == 0);
    assert(Zeno_ExportToProtocol(&zeno, &coh, buf, sizeof(buf)) > 0);

    printf("✅ test_null_pointer_guards PASSED\n");
}

void test_zero_init_and_threshold_fail_closed(void) {
    /* ZenoState zerado (não inicializado por Zeno_Init) deve falhar fechado (veto=true) */
    ZenoState zero_zeno = {0};
    CoherenceState coh = { 0.80, 1.00, 0.80, 0.20 };
    assert(Zeno_ShouldVeto(0.80, 0.0, 0.0) == true);
    assert(Zeno_ShouldVeto(0.80, 0.50, 0.50) == true);
    assert(Zeno_ShouldVeto(0.80, 0.50, 0.60) == true);
    assert(Zeno_ShouldVeto(0.80, 0.618, -0.01) == true);
    assert(Zeno_ShouldVeto(0.95, 1.05, 0.01) == true);
    assert(Zeno_ShouldVeto(1.00, 1.01, 0.01) == true);
    assert(Zeno_Measure(&zero_zeno, &coh, 1) == true);
    assert(zero_zeno.veto_count == 1);

    /* Zeno_Init deve rejeitar target_ratio <= 0.0 e tolerance >= target_ratio */
    ZenoState zeno;
    Zeno_Init(&zeno, 0.0, 0.0, &coh);
    assert(zeno.target_ratio == ZENO_TARGET_RATIO);
    assert(zeno.tolerance == 0.0);

    Zeno_Init(&zeno, -0.25, 0.01, &coh);
    assert(zeno.target_ratio == ZENO_TARGET_RATIO);
    assert(zeno.tolerance == 0.01);

    Zeno_Init(&zeno, 0.50, 0.50, &coh);
    assert(zeno.target_ratio == 0.50);
    assert(zeno.tolerance == ZENO_TOLERANCE);

    Zeno_Init(&zeno, 0.005, 0.01, &coh);
    assert(zeno.target_ratio == 0.005);
    assert(zeno.tolerance == 0.0);
    assert(zeno.target_ratio - zeno.tolerance > 0.0);

    printf("✅ test_zero_init_and_threshold_fail_closed PASSED\n");
}

void test_oob_history_ptr_and_counter_saturation(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, 0.618, 0.01, &coh);

    /* history_ptr fora dos limites não deve provocar acesso OOB */
    zeno.history_ptr = ZENO_MAX_VETO_HISTORY + 12345U;
    assert(Zeno_Measure(&zeno, &coh, 1) == false);
    assert(zeno.history_ptr < ZENO_MAX_VETO_HISTORY);

    zeno.history_ptr = UINT32_MAX;
    double rate = Zeno_GetVetoRate(&zeno, 5);
    assert(isfinite(rate) && rate >= 0.0 && rate <= 1.0);

    /* Saturação de uint64_t sem wraparound nem divisão por zero */
    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    zeno.measurement_count = UINT64_MAX;
    zeno.veto_count = UINT64_MAX - 1ULL;
    coh.phi_c = 0.20;
    coh.phi_delta = 1.00;
    assert(Zeno_Measure(&zeno, &coh, 1) == true);
    assert(zeno.measurement_count == UINT64_MAX);
    assert(zeno.veto_count == UINT64_MAX);
    assert(isfinite(zeno.stabilization_rate) && zeno.stabilization_rate == 0.0);
    assert(Zeno_GetStabilizationRate(&zeno) == 0.0);

    printf("✅ test_oob_history_ptr_and_counter_saturation PASSED\n");
}

void test_export_truncation_fail_closed(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, 0.618, 0.01, &coh);
    Zeno_Measure(&zeno, &coh, 1);

    char small_buf[16];
    small_buf[0] = 'X';
    uint32_t n = Zeno_ExportToProtocol(&zeno, &coh, small_buf, sizeof(small_buf));
    assert(n == 0);
    assert(small_buf[0] == '\0');

    char ok_buf[256];
    uint32_t ok_n = Zeno_ExportToProtocol(&zeno, &coh, ok_buf, sizeof(ok_buf));
    assert(ok_n > 0 && ok_n < sizeof(ok_buf));

    printf("✅ test_export_truncation_fail_closed PASSED\n");
}

void test_bounded_phi_c_decay_and_veto(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    /* phi_c finito muito acima de phi_delta deve ser limitado antes do decaimento */
    coh.phi_c = 100.0;
    coh.phi_delta = 1.00;
    bool veto = Zeno_Measure(&zeno, &coh, 50);
    assert(veto == true);
    assert(zeno.veto_count == 1);
    assert(zeno.ratio_history[0] < ZENO_VETO_THRESHOLD);
    assert(Zeno_GetVetoRate(&zeno, 1) == 1.0);
    assert(zeno.phi_c == coh.phi_c && coh.phi_c == ZENO_RESTORE_PHI_C);
    assert(zeno.ratio == coh.ratio && coh.ratio == ZENO_RESTORE_RATIO);

    /* phi_c negativo finito deve ser limitado a 0.0 antes e depois do decaimento */
    coh.phi_c = -10.0;
    coh.phi_delta = 1.00;
    Coherence_Evolve(&coh, 1);
    assert(coh.phi_c == 0.0);
    assert(coh.ratio == 0.0);
    assert(coh.entropy == 1.0);

    printf("✅ test_bounded_phi_c_decay_and_veto PASSED\n");
}

void test_custom_target_ratio_recovery(void) {
    ZenoState zeno;
    CoherenceState coh;

    /* target_ratio alto (0.85): restauração deve ficar acima de target_ratio e <= 1.0 */
    Zeno_Init(&zeno, 0.85, 0.01, &coh);
    assert(coh.ratio > 0.85 && coh.ratio <= 1.0);
    assert(zeno.ratio == coh.ratio);
    assert(Zeno_Measure(&zeno, &coh, 1) == false);

    /* Decaimento abaixo de 0.84 ativa veto e restaura acima de 0.85 */
    coh.phi_c = 0.50;
    coh.phi_delta = 1.00;
    assert(Zeno_Measure(&zeno, &coh, 1) == true);
    assert(coh.ratio > 0.85 && coh.ratio <= 1.0);
    assert(zeno.ratio == coh.ratio);
    assert(Zeno_Measure(&zeno, &coh, 1) == false);

    /* target_ratio próximo de 1.0 deve limitar a razão de restauração em 1.0 */
    Zeno_Init(&zeno, 0.98, 0.01, &coh);
    assert(coh.phi_c == 1.0 && coh.phi_delta == 1.0 && coh.ratio == 1.0 && coh.entropy == 0.0);
    assert(zeno.ratio == 1.0);

    printf("✅ test_custom_target_ratio_recovery PASSED\n");
}

void test_short_watchdog_trip(void) {
    ZenoState zeno;
    CoherenceState coh;

    /* Vetos consecutivos sustentados devem disparar o watchdog em poucos ciclos */
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    bool ok = Zeno_RunCycles(&zeno, &coh, 64, 100);
    assert(ok == false);
    assert(zeno.watchdog_tripped == true);
    assert(zeno.measurement_count == ZENO_WATCHDOG_MAX_CONSECUTIVE);

    printf("✅ test_short_watchdog_trip PASSED\n");
}

void test_zeno_regime_fail_closed(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, 0.80, 0.01, &coh);
    zeno.measurement_count = 150;
    zeno.stabilization_rate = 0.98;
    coh.ratio = 0.85;

    /* Regime válido com target_ratio customizado */
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == true);

    /* Watchdog disparado deve falhar fechado mesmo com métricas saudáveis */
    zeno.watchdog_tripped = true;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    zeno.watchdog_tripped = false;

    /* Deve respeitar zeno->target_ratio customizado (não ZENO_TARGET_RATIO) */
    coh.ratio = 0.70;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    coh.ratio = 0.80;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);

    /* coh->ratio > 1.0 deve falhar fechado */
    coh.ratio = 1.05;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    coh.ratio = 1.0;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == true);

    /* target_ratio não-finito, <= 0.0 ou > 1.0 deve falhar fechado */
    zeno.target_ratio = 0.0;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    zeno.target_ratio = -0.5;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    zeno.target_ratio = 1.05;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    zeno.target_ratio = NAN;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    zeno.target_ratio = INFINITY;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);

    /* Razão exatamente igual a target_ratio ou não-finita deve falhar fechado */
    zeno.target_ratio = 0.80;
    coh.ratio = 0.80;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    coh.ratio = NAN;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);
    coh.ratio = INFINITY;
    assert(Zeno_IsInZenoRegime(&zeno, &coh) == false);

    printf("✅ test_zeno_regime_fail_closed PASSED\n");
}

void test_zeno_export_non_finite_fail_closed(void) {
    ZenoState zeno;
    CoherenceState coh;
    char buf[256];

    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    assert(Zeno_ExportToProtocol(&zeno, &coh, buf, sizeof(buf)) > 0);

    /* Cada um dos seis campos flutuantes não-finitos deve limpar buffer[0] e retornar 0 */
    ZenoState bad_z = zeno;
    bad_z.ratio = NAN;
    buf[0] = 'A';
    assert(Zeno_ExportToProtocol(&bad_z, &coh, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    bad_z = zeno;
    bad_z.stabilization_rate = INFINITY;
    buf[0] = 'B';
    assert(Zeno_ExportToProtocol(&bad_z, &coh, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    CoherenceState bad_c = coh;
    bad_c.phi_c = NAN;
    buf[0] = 'C';
    assert(Zeno_ExportToProtocol(&zeno, &bad_c, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    bad_c = coh;
    bad_c.phi_delta = INFINITY;
    buf[0] = 'D';
    assert(Zeno_ExportToProtocol(&zeno, &bad_c, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    bad_c = coh;
    bad_c.ratio = -INFINITY;
    buf[0] = 'E';
    assert(Zeno_ExportToProtocol(&zeno, &bad_c, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    bad_c = coh;
    bad_c.entropy = NAN;
    buf[0] = 'F';
    assert(Zeno_ExportToProtocol(&zeno, &bad_c, buf, sizeof(buf)) == 0 && buf[0] == '\0');

    printf("✅ test_zeno_export_non_finite_fail_closed PASSED\n");
}

void test_zeno_evaluate_veto_contract(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    /* Ponteiros NULL falham fechados */
    assert(Zeno_EvaluateVeto(NULL, &coh) == SAFETY_VETO_FAILED);
    assert(Zeno_EvaluateVeto(&zeno, NULL) == SAFETY_VETO_FAILED);

    /* Estado coerente -> OK_NO_ACTION */
    CoherenceState ok_coh = { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 };
    assert(Zeno_EvaluateVeto(&zeno, &ok_coh) == SAFETY_VETO_OK_NO_ACTION);
    assert(fabs(ok_coh.ratio - 0.80) < 1e-12);

    /* Estado decoerente -> RECOVERED com reconstrução válida */
    CoherenceState decoh = { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 };
    assert(Zeno_EvaluateVeto(&zeno, &decoh) == SAFETY_VETO_RECOVERED);
    assert(decoh.ratio == ZENO_RESTORE_RATIO);
    assert(decoh.entropy == ZENO_RESTORE_ENTROPY);

    /* Watchdog disparado -> FAILED */
    zeno.watchdog_tripped = true;
    assert(Zeno_EvaluateVeto(&zeno, &ok_coh) == SAFETY_VETO_FAILED);
    zeno.watchdog_tripped = false;

    /* ZenoState não inicializado (zero) -> FAILED */
    ZenoState zero_zeno = {0};
    assert(Zeno_EvaluateVeto(&zero_zeno, &decoh) == SAFETY_VETO_FAILED);

    printf("✅ test_zeno_evaluate_veto_contract PASSED\n");
}

void test_zeno_veto_bridge(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    ZenoVetoContext ctx = { .zeno = &zeno, .dt_us = 1 };

    /* Ponteiros nulos devem falhar fechados */
    assert(Zeno_VetoBridge(NULL, &coh) == OBS_VETO_FAILED);
    assert(Zeno_VetoBridge(&ctx, NULL) == OBS_VETO_FAILED);
    ZenoVetoContext null_zeno_ctx = { .zeno = NULL, .dt_us = 1 };
    assert(Zeno_VetoBridge(&null_zeno_ctx, &coh) == OBS_VETO_FAILED);

    /* Estado coerente: nenhum veto ativado */
    coh.phi_c = ZENO_RESTORE_PHI_C;
    coh.phi_delta = 1.0;
    coh.ratio = ZENO_RESTORE_RATIO;
    coh.entropy = ZENO_RESTORE_ENTROPY;
    assert(Zeno_VetoBridge(&ctx, &coh) == OBS_VETO_ALREADY_COHERENT);

    /* Estado decoerente: veto ativado e estado reconstruído */
    coh.phi_c = 0.25;
    coh.phi_delta = 1.0;
    coh.ratio = 0.25;
    coh.entropy = 0.75;
    assert(Zeno_VetoBridge(&ctx, &coh) == OBS_VETO_RESTORED);
    assert(coh.ratio == ZENO_RESTORE_RATIO);

    /* Watchdog disparado deve falhar fechado */
    zeno.watchdog_tripped = true;
    assert(Zeno_VetoBridge(&ctx, &coh) == OBS_VETO_FAILED);
    zeno.watchdog_tripped = false;

    /* ZenoState corrompido (target_ratio ou tolerance inválidos) deve falhar fechado */
    ZenoState bad_zeno = zeno;
    ZenoVetoContext bad_ctx = { .zeno = &bad_zeno, .dt_us = 1 };

    bad_zeno = zeno;
    bad_zeno.target_ratio = 0.0;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    bad_zeno = zeno;
    bad_zeno.target_ratio = 1.05;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    bad_zeno = zeno;
    bad_zeno.target_ratio = NAN;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    bad_zeno = zeno;
    bad_zeno.tolerance = -0.01;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    bad_zeno = zeno;
    bad_zeno.tolerance = bad_zeno.target_ratio;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    bad_zeno = zeno;
    bad_zeno.tolerance = NAN;
    assert(Zeno_VetoBridge(&bad_ctx, &coh) == OBS_VETO_FAILED);

    printf("✅ test_zeno_veto_bridge PASSED\n");
}

void test_zeno_measure_watchdog_and_input_guards(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    /* Watchdog disparado em Zeno_Measure deve falhar fechado zerando *coh e sincronizando zeno */
    coh.phi_c = 0.40;
    coh.phi_delta = 1.00;
    coh.ratio = 0.40;
    coh.entropy = 0.60;
    zeno.watchdog_tripped = true;
    uint64_t prev_meas = zeno.measurement_count;
    uint64_t prev_veto = zeno.veto_count;
    uint32_t prev_ptr = zeno.history_ptr;
    assert(Zeno_Measure(&zeno, &coh, 10) == true);
    assert(zeno.measurement_count == prev_meas);
    assert(zeno.veto_count == prev_veto);
    assert(zeno.history_ptr == prev_ptr);
    assert(coh.phi_c == 0.0 && coh.phi_delta == 1.0 && coh.ratio == 0.0 && coh.entropy == 1.0);
    assert(SAFETY_ATOMIC_LOAD_DOUBLE(&zeno.phi_c) == 0.0 &&
           SAFETY_ATOMIC_LOAD_DOUBLE(&zeno.phi_delta) == 1.0 &&
           SAFETY_ATOMIC_LOAD_DOUBLE(&zeno.ratio) == 0.0);
    zeno.watchdog_tripped = false;

    /* ratio ou entropy fora de [0.0, 1.0] ou não-finitos devem ativar veto mesmo com phi_c/phi_delta válidos */
    CoherenceState bad_inputs[6] = {
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = NAN,      .entropy = 0.20 },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = -0.10,    .entropy = 0.20 },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 1.10,     .entropy = 0.20 },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80,     .entropy = INFINITY },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80,     .entropy = -0.05 },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80,     .entropy = 1.05 }
    };
    for (int i = 0; i < 6; i++) {
        CoherenceState c = bad_inputs[i];
        assert(Zeno_Measure(&zeno, &c, 0) == true);
        assert(c.ratio == ZENO_RESTORE_RATIO);
        assert(c.entropy == ZENO_RESTORE_ENTROPY);
    }

    /* Entradas forjadas (phi_c/phi_delta/ratio/entropy inconsistentes) não podem ser reparadas silenciosamente */
    CoherenceState forged_inputs[3] = {
        { .phi_c = 0.90, .phi_delta = 1.00, .ratio = 0.70, .entropy = 0.30 },
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.50 },
        { .phi_c = 1.20, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 }
    };
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    for (int i = 0; i < 3; i++) {
        CoherenceState c = forged_inputs[i];
        assert(Zeno_Measure(&zeno, &c, 0) == true);
        assert(zeno.veto_count == (uint64_t)(i + 1));
    }

    printf("✅ test_zeno_measure_watchdog_and_input_guards PASSED\n");
}

void test_zeno_veto_bridge_watchdog_trip(void) {
    ZenoState zeno;
    CoherenceState init_coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    ZenoVetoContext ctx = { .zeno = &zeno, .dt_us = 0U };
    for (uint32_t i = 0U; i < ZENO_WATCHDOG_MAX_CONSECUTIVE; i++) {
        CoherenceState decoh = { .phi_c = 0.25, .phi_delta = 1.0, .ratio = 0.25, .entropy = 0.75 };
        ObsVetoStatus st = Zeno_VetoBridge(&ctx, &decoh);
        if (i + 1U < ZENO_WATCHDOG_MAX_CONSECUTIVE) {
            assert(st == OBS_VETO_RESTORED);
            assert(SAFETY_ATOMIC_LOAD_BOOL(&zeno.watchdog_tripped) == false);
            assert(decoh.ratio == ZENO_RESTORE_RATIO);
        } else {
            assert(st == OBS_VETO_FAILED);
            assert(SAFETY_ATOMIC_LOAD_BOOL(&zeno.watchdog_tripped) == true);
            /* Quando o watchdog dispara, o estado é travado em ZENO_FAIL_CLOSED_STATE */
            assert(decoh.phi_c == 0.0 && decoh.phi_delta == 1.0 &&
                   decoh.ratio == 0.0 && decoh.entropy == 1.0);
        }
    }

    /* Chamadas subsequentes continuam falhando fechadas */
    CoherenceState ok_coh = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    assert(Zeno_VetoBridge(&ctx, &ok_coh) == OBS_VETO_FAILED);

    printf("✅ test_zeno_veto_bridge_watchdog_trip PASSED\n");
}

void test_zeno_forged_coherence_rejected(void) {
    ZenoState zeno;
    CoherenceState init_coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    CoherenceState forged_cases[5] = {
        /* phi_c > phi_delta com dt_us = 0 (anteriormente reparado silenciosamente) */
        { .phi_c = 2.50, .phi_delta = 1.00, .ratio = 1.00, .entropy = 0.00 },
        /* phi_delta <= 0.0 */
        { .phi_c = 0.80, .phi_delta = 0.00, .ratio = 0.80, .entropy = 0.20 },
        /* phi_c < 0.0 */
        { .phi_c = -0.10, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.20 },
        /* ratio inconsistente com phi_c / phi_delta */
        { .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 },
        /* entropy inconsistente com 1.0 - ratio */
        { .phi_c = 0.80, .phi_delta = 1.00, .ratio = 0.80, .entropy = 0.50 }
    };

    for (uint64_t i = 0ULL; i < 5ULL; i++) {
        CoherenceState c = forged_cases[i];
        assert(Coherence_IsWellFormed(&c) == false);
        assert(Zeno_Measure(&zeno, &c, 0U) == true);
        assert(SAFETY_ATOMIC_LOAD_U64(&zeno.veto_count) == i + 1ULL);
    }

    printf("✅ test_zeno_forged_coherence_rejected PASSED\n");
}

void test_zeno_reentrancy_and_seqlock_contention(void) {
    ZenoState zeno;
    CoherenceState coh;
    char buf[256];
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    assert(Zeno_Measure(&zeno, &coh, 1U) == false);

    /* Reentrância / contenção em is_processing falha fechado sem mutar estado */
    uint64_t prev_meas = SAFETY_ATOMIC_LOAD_U64(&zeno.measurement_count);
    assert(SAFETY_PROCESSING_TRY_ACQUIRE(&zeno.is_processing) == true);
    CoherenceState probe = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
    assert(Zeno_Measure(&zeno, &probe, 0U) == true);
    assert(SAFETY_ATOMIC_LOAD_U64(&zeno.measurement_count) == prev_meas);
    assert(probe.ratio == 0.80);
    SAFETY_PROCESSING_RELEASE(&zeno.is_processing);

    /* Seqlock ímpar (escrita em curso) faz leitores retornarem padrões fail-closed */
    SAFETY_ATOMIC_STORE_U64(&zeno.measurement_count, 150ULL);
    SAFETY_ATOMIC_STORE_DOUBLE(&zeno.stabilization_rate, 0.99);
    SAFETY_SEQ_WRITE_BEGIN(&zeno.seq);
    assert(Zeno_GetStabilizationRate(&zeno) == 0.0);
    assert(Zeno_GetVetoRate(&zeno, 10U) == 1.0);
    assert(Zeno_IsInZenoRegime(&zeno, &probe) == false);
    buf[0] = 'Z';
    assert(Zeno_ExportToProtocol(&zeno, &probe, buf, sizeof(buf)) == 0U && buf[0] == '\0');
    SAFETY_SEQ_WRITE_END(&zeno.seq);

    printf("✅ test_zeno_reentrancy_and_seqlock_contention PASSED\n");
}

void test_run_cycles_preserves_watchdog_and_thresholds(void) {
    ZenoState zeno;
    CoherenceState coh;

    /* Limiar customizado (0.65 - 0.06 = 0.59) e contadores preservados por Zeno_RunCycles */
    Zeno_Init(&zeno, 0.65, 0.06, &coh);
    coh = (CoherenceState){ .phi_c = 0.60, .phi_delta = 1.00, .ratio = 0.60, .entropy = 0.40 };
    assert(Zeno_Measure(&zeno, &coh, 0U) == false);
    assert(Zeno_GetMeasurementCount(&zeno) == 1ULL);
    assert(Zeno_GetVetoCount(&zeno) == 0ULL);

    assert(Zeno_RunCycles(&zeno, &coh, 5U, 0U) == true);
    assert(Zeno_IsWatchdogTripped(&zeno) == false);
    assert(Zeno_GetMeasurementCount(&zeno) == 6ULL);
    assert(Zeno_GetVetoCount(&zeno) == 0ULL);
    assert(fabs(coh.ratio - 0.60) < 1e-12);

    /* Watchdog disparado não pode ser resetado por Zeno_RunCycles e zera *coh */
    assert(Zeno_RunCycles(&zeno, &coh, 64U, 100U) == false);
    assert(Zeno_IsWatchdogTripped(&zeno) == true);
    coh = (CoherenceState){ .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_RunCycles(&zeno, &coh, 10U, 1U) == false);
    assert(Zeno_IsWatchdogTripped(&zeno) == true);
    assert(coh.phi_c == 0.0 && coh.phi_delta == 1.0 && coh.ratio == 0.0 && coh.entropy == 1.0);

    /* ZenoState não inicializado (zerado) falha fechado em Zeno_RunCycles */
    ZenoState zero_zeno = {0};
    coh = (CoherenceState){ .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_RunCycles(&zero_zeno, &coh, 5U, 1U) == false);
    assert(coh.phi_c == 0.0 && coh.phi_delta == 1.0 && coh.ratio == 0.0 && coh.entropy == 1.0);

    /* Getters atômicos fail-closed em NULL */
    assert(Zeno_IsWatchdogTripped(NULL) == true);
    assert(Zeno_GetMeasurementCount(NULL) == 0ULL);
    assert(Zeno_GetVetoCount(NULL) == 0ULL);

    printf("✅ test_run_cycles_preserves_watchdog_and_thresholds PASSED\n");
}

void test_measure_returns_true_on_exact_watchdog_trip_cycle(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    /*
     * Executa 3 janelas de ZENO_WATCHDOG_WINDOW_CYCLES (100) ciclos com 66 vetos
     * intercalados (máximo de 2 vetos consecutivos, abaixo de ZENO_WATCHDOG_MAX_CONSECUTIVE)
     * e encerra cada janela no 100º ciclo com uma medição coerente (vetoed == false).
     * No 3º strike, o watchdog deve disparar sobre a medição coerente, zerar *coh
     * e Zeno_Measure deve retornar true (vetoed || tripped).
     */
    for (uint32_t strike = 0U; strike < ZENO_WATCHDOG_MAX_STRIKES; strike++) {
        for (uint32_t c = 0U; c + 1U < ZENO_WATCHDOG_WINDOW_CYCLES; c++) {
            CoherenceState sample = ((c % 3U) != 2U)
                ? (CoherenceState){ .phi_c = 0.20, .phi_delta = 1.00, .ratio = 0.20, .entropy = 0.80 }
                : (CoherenceState){ .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
            bool expected_veto = ((c % 3U) != 2U);
            assert(Zeno_Measure(&zeno, &sample, 0U) == expected_veto);
            assert(Zeno_IsWatchdogTripped(&zeno) == false);
        }

        CoherenceState final_coherent = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
        bool res = Zeno_Measure(&zeno, &final_coherent, 0U);
        if (strike + 1U < ZENO_WATCHDOG_MAX_STRIKES) {
            assert(res == false);
            assert(Zeno_IsWatchdogTripped(&zeno) == false);
        } else {
            assert(res == true);
            assert(Zeno_IsWatchdogTripped(&zeno) == true);
            assert(final_coherent.phi_c == 0.0 &&
                   final_coherent.phi_delta == 1.0 &&
                   final_coherent.ratio == 0.0 &&
                   final_coherent.entropy == 1.0);
        }
    }

    printf("✅ test_measure_returns_true_on_exact_watchdog_trip_cycle PASSED\n");
}

void test_continue_cycles_fails_closed_when_reentrant_processing_busy(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    assert(Zeno_Measure(&zeno, &coh, 0U) == false);

    uint64_t prev_meas = Zeno_GetMeasurementCount(&zeno);
    assert(SAFETY_PROCESSING_TRY_ACQUIRE(&zeno.is_processing) == true);

    CoherenceState probe = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_ContinueCycles(&zeno, &probe, 5U, 0U) == false);
    assert(Zeno_IsWatchdogTripped(&zeno) == false);
    assert(Zeno_GetMeasurementCount(&zeno) == prev_meas);
    assert(probe.phi_c == 0.0 &&
           probe.phi_delta == 1.0 &&
           probe.ratio == 0.0 &&
           probe.entropy == 1.0);

    SAFETY_PROCESSING_RELEASE(&zeno.is_processing);

    /* Após liberação de is_processing, ciclos coerentes voltam a concluir normalmente */
    CoherenceState healthy = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_ContinueCycles(&zeno, &healthy, 3U, 0U) == true);
    assert(Zeno_GetMeasurementCount(&zeno) == prev_meas + 3ULL);
    assert(Zeno_IsWatchdogTripped(&zeno) == false);

    printf("✅ test_continue_cycles_fails_closed_when_reentrant_processing_busy PASSED\n");
}

void test_zeno_evaluate_veto_and_bridge_fail_closed_under_contention(void) {
    ZenoState zeno;
    CoherenceState coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);
    assert(Zeno_Measure(&zeno, &coh, 0U) == false);

    uint64_t prev_meas = Zeno_GetMeasurementCount(&zeno);
    assert(SAFETY_PROCESSING_TRY_ACQUIRE(&zeno.is_processing) == true);

    /* Zeno_EvaluateVeto sob contenção deve falhar fechado e zerar *coh */
    CoherenceState eval_probe = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_EvaluateVeto(&zeno, &eval_probe) == SAFETY_VETO_FAILED);
    assert(Zeno_GetMeasurementCount(&zeno) == prev_meas);
    assert(eval_probe.phi_c == 0.0 &&
           eval_probe.phi_delta == 1.0 &&
           eval_probe.ratio == 0.0 &&
           eval_probe.entropy == 1.0);

    /* Zeno_VetoBridge sob contenção deve falhar fechado e zerar *state */
    ZenoVetoContext vctx = { .zeno = &zeno, .dt_us = 10U };
    CoherenceState bridge_probe = { .phi_c = 0.85, .phi_delta = 1.00, .ratio = 0.85, .entropy = 0.15 };
    assert(Zeno_VetoBridge(&vctx, &bridge_probe) == OBS_VETO_FAILED);
    assert(Zeno_GetMeasurementCount(&zeno) == prev_meas);
    assert(bridge_probe.phi_c == 0.0 &&
           bridge_probe.phi_delta == 1.0 &&
           bridge_probe.ratio == 0.0 &&
           bridge_probe.entropy == 1.0);

    SAFETY_PROCESSING_RELEASE(&zeno.is_processing);
    printf("✅ test_zeno_evaluate_veto_and_bridge_fail_closed_under_contention PASSED\n");
}

static RtFrameSlot make_valid_hil_frame(uint64_t seq,
                                        uint64_t timestamp_us,
                                        int32_t torque_a,
                                        int32_t torque_b,
                                        uint32_t brake_state,
                                        uint32_t heartbeat,
                                        double phi_c) {
    RtFrameSlot slot;
    memset(&slot, 0, sizeof(slot));
    slot.seq = seq;
    slot.timestamp_us = timestamp_us;
    slot.torque_ch_a_mnm = torque_a;
    slot.torque_ch_b_mnm = torque_b;
    slot.brake_state = brake_state;
    slot.heartbeat = heartbeat;
    slot.coherence_phi_c = phi_c;
    slot.coherence_phi_delta = 1.0;
    slot.flags = 0U;
    slot.reserved = 0ULL;
    slot.checksum = RtFrameSlot_ComputeChecksum(&slot);
    return slot;
}

void test_zeno_hil_shm_1khz_nominal_and_faults(void) {
    ZenoState zeno;
    CoherenceState coh;
    RtFrameShm shm;

    /* Inicialização rejeita orçamento > 1000 us e parâmetros inválidos */
    assert(RtFrameShm_Init(NULL, 1000U, 250, 0U) == false);
    assert(RtFrameShm_Init(&shm, 0U, 250, 0U) == false);
    assert(RtFrameShm_Init(&shm, 1001U, 250, 0U) == false);
    assert(RtFrameShm_Init(&shm, 1000U, -1, 0U) == false);
    assert(RtFrameShm_Init(&shm, 1000U, 250, 0U) == true);
    assert(SAFETY_ATOMIC_LOAD_U32(&shm.verdict) == (uint32_t)ZENO_HIL_VERDICT_DEENERGIZE);

    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &coh);

    /* Ciclo nominal 1 kHz (32 frames cobrindo 2 voltas completas no ring-buffer de 16 slots) */
    uint64_t ts = 10000ULL;
    for (uint64_t seq = 1ULL; seq <= 32ULL; seq++) {
        RtFrameSlot f = make_valid_hil_frame(
            seq, ts, 12000, 12050, (uint32_t)ZENO_BRAKE_RELEASED, (uint32_t)seq, 0.80);
        assert(RtFrameShm_Publish(&shm, &f) == true);
        ZenoHilCycleResult res = Zeno_ProcessHilCycle(&zeno, &coh, &shm, ts + 250ULL);
        assert(res.verdict == ZENO_HIL_VERDICT_ALLOW);
        assert(res.fault_flags == ZENO_HIL_FAULT_NONE);
        assert(res.deenergized == false);
        assert(res.seq == seq);
        assert(res.dt_us <= ZENO_HIL_CYCLE_BUDGET_US);
        ts += 1000ULL;
    }
    assert(SAFETY_ATOMIC_LOAD_U64(&shm.processed_frames) == 32ULL);
    assert(SAFETY_ATOMIC_LOAD_U64(&shm.vetoed_frames) == 0ULL);

    /* Violação de orçamento 1 kHz (atraso 1001 us) dispara desenergização fail-closed e trava latch */
    RtFrameSlot late = make_valid_hil_frame(
        33ULL, ts + 1ULL, 12000, 12000, (uint32_t)ZENO_BRAKE_RELEASED, 33U, 0.80);
    assert(RtFrameShm_Publish(&shm, &late) == true);
    ZenoHilCycleResult late_res = Zeno_ProcessHilCycle(&zeno, &coh, &shm, ts + 100ULL);
    assert(late_res.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert((late_res.fault_flags & ZENO_HIL_FAULT_BUDGET_EXCEEDED) != 0U);
    assert(late_res.deenergized == true);
    assert(coh.ratio == 0.0 && coh.entropy == 1.0);

    /* Frame válido subsequente permanece desenergizado (latch persistente fail-closed) */
    RtFrameSlot after = make_valid_hil_frame(
        34ULL, ts + 500ULL, 12000, 12000, (uint32_t)ZENO_BRAKE_RELEASED, 34U, 0.85);
    assert(RtFrameShm_Publish(&shm, &after) == true);
    ZenoHilCycleResult latched = Zeno_ProcessHilCycle(&zeno, &coh, &shm, ts + 600ULL);
    assert(latched.verdict == ZENO_HIL_VERDICT_DEENERGIZE);
    assert(latched.deenergized == true);

    printf("✅ test_zeno_hil_shm_1khz_nominal_and_faults PASSED\n");
}

int main(void) {
    printf("=== ZENO VETO UNIT TESTS ===\n");
    test_zeno_init();
    test_zeno_measure_no_veto();
    test_zeno_measure_with_veto();
    test_stabilization_rate();
    test_monotonic_decay_and_bounded_entropy();
    test_nan_fail_closed();
    test_watchdog_fault_reporting();
    test_null_pointer_guards();
    test_zero_init_and_threshold_fail_closed();
    test_oob_history_ptr_and_counter_saturation();
    test_export_truncation_fail_closed();
    test_bounded_phi_c_decay_and_veto();
    test_custom_target_ratio_recovery();
    test_short_watchdog_trip();
    test_zeno_regime_fail_closed();
    test_zeno_export_non_finite_fail_closed();
    test_zeno_evaluate_veto_contract();
    test_zeno_veto_bridge();
    test_zeno_measure_watchdog_and_input_guards();
    test_zeno_veto_bridge_watchdog_trip();
    test_zeno_forged_coherence_rejected();
    test_zeno_reentrancy_and_seqlock_contention();
    test_run_cycles_preserves_watchdog_and_thresholds();
    test_measure_returns_true_on_exact_watchdog_trip_cycle();
    test_continue_cycles_fails_closed_when_reentrant_processing_busy();
    test_zeno_evaluate_veto_and_bridge_fail_closed_under_contention();
    test_zeno_hil_shm_1khz_nominal_and_faults();
    printf("=== ALL TESTS PASSED ===\n");
    return 0;
}

#elif defined(ZENO_CONCURRENCY_TEST)

#include <pthread.h>
#include <stdlib.h>

#define ZENO_CONC_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "ZENO CONCURRENCY FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

typedef struct {
    ZenoState *zeno;
    SafetyAtomicBool *stop;
    uint32_t iterations;
} ZenoConcCtx;

static void *zeno_conc_writer_thread(void *arg) {
    ZenoConcCtx *ctx = (ZenoConcCtx *)arg;
    for (uint32_t i = 0U; i < ctx->iterations; i++) {
        CoherenceState coh = ((i % 7U) == 0U)
            ? (CoherenceState){ .phi_c = 0.25, .phi_delta = 1.0, .ratio = 0.25, .entropy = 0.75 }
            : (CoherenceState){ .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };
        (void)Zeno_Measure(ctx->zeno, &coh, 1U);
    }
    return NULL;
}

static void *zeno_conc_reader_thread(void *arg) {
    ZenoConcCtx *ctx = (ZenoConcCtx *)arg;
    char buf[256];
    CoherenceState probe = { .phi_c = 0.80, .phi_delta = 1.0, .ratio = 0.80, .entropy = 0.20 };

    while (!SAFETY_ATOMIC_LOAD_BOOL(ctx->stop)) {
        double stab = Zeno_GetStabilizationRate(ctx->zeno);
        ZENO_CONC_CHECK(isfinite(stab) && stab >= 0.0 && stab <= 1.0);

        double veto_rate = Zeno_GetVetoRate(ctx->zeno, 32U);
        ZENO_CONC_CHECK(isfinite(veto_rate) && veto_rate >= 0.0 && veto_rate <= 1.0);

        (void)Zeno_IsInZenoRegime(ctx->zeno, &probe);
        (void)Zeno_IsWatchdogTripped(ctx->zeno);
        uint64_t vetos = Zeno_GetVetoCount(ctx->zeno);
        uint64_t meas = Zeno_GetMeasurementCount(ctx->zeno);
        ZENO_CONC_CHECK(vetos <= meas || meas == UINT64_MAX);

        uint32_t n = Zeno_ExportToProtocol(ctx->zeno, &probe, buf, sizeof(buf));
        ZENO_CONC_CHECK(n < sizeof(buf));
    }
    return NULL;
}

int main(void) {
    printf("=== ZENO VETO CONCURRENCY (TSAN) TEST ===\n");
    ZenoState zeno;
    CoherenceState init_coh;
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    SafetyAtomicBool stop;
    SAFETY_ATOMIC_INIT(&stop, false);

    ZenoConcCtx writer_ctx = { .zeno = &zeno, .stop = &stop, .iterations = 20000U };
    ZenoConcCtx reader_ctx = { .zeno = &zeno, .stop = &stop, .iterations = 0U };

    pthread_t writers[2];
    pthread_t readers[4];

    for (int i = 0; i < 4; i++) {
        ZENO_CONC_CHECK(pthread_create(&readers[i], NULL, zeno_conc_reader_thread, &reader_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        ZENO_CONC_CHECK(pthread_create(&writers[i], NULL, zeno_conc_writer_thread, &writer_ctx) == 0);
    }
    for (int i = 0; i < 2; i++) {
        ZENO_CONC_CHECK(pthread_join(writers[i], NULL) == 0);
    }
    SAFETY_ATOMIC_STORE_BOOL(&stop, true);
    for (int i = 0; i < 4; i++) {
        ZENO_CONC_CHECK(pthread_join(readers[i], NULL) == 0);
    }

    uint64_t meas = SAFETY_ATOMIC_LOAD_U64(&zeno.measurement_count);
    ZENO_CONC_CHECK(meas > 0ULL);
    double stab = Zeno_GetStabilizationRate(&zeno);
    ZENO_CONC_CHECK(isfinite(stab) && stab >= 0.0 && stab <= 1.0);
    printf("✅ zeno_veto concurrent seqlock test PASSED (measurements=%" PRIu64 ")\n", meas);
    return 0;
}

#endif /* ZENO_UNIT_TEST */
