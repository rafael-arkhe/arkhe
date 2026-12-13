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
#include "observador_primordial.h"

/* ZENO_TARGET_RATIO, ZENO_TOLERANCE e constantes de reconstrução vêm de zeno_params.h */
#define ZENO_MAX_VETO_HISTORY          1000                    /* Histórico de vetos */
#define ZENO_TAU_COHERENCE_US          50                      /* Tempo de coerência (μs) */
#define ZENO_DECAY_RATE                (1.0 / ZENO_TAU_COHERENCE_US) /* ~20,000/s */
#define ZENO_EXP_SATURATION            20.0                    /* Z2: saturação do exp() */
#define ZENO_WATCHDOG_WINDOW_CYCLES    100U                    /* Janela curta de avaliação do watchdog */
#define ZENO_WATCHDOG_MAX_WINDOW_VETOS 50U                     /* Limite de vetos por janela (>50%) */
#define ZENO_WATCHDOG_MAX_CONSECUTIVE  16U                     /* Limite de vetos consecutivos */
#define ZENO_WATCHDOG_MAX_STRIKES      3U                      /* Limite de janelas consecutivas em falha */

typedef struct {
    double phi_c;
    double phi_delta;
    double ratio;
    uint64_t measurement_count;
    uint64_t veto_count;
    double target_ratio;
    double tolerance;
    double stabilization_rate;
    bool watchdog_tripped;
    /* Histórico circular */
    double ratio_history[ZENO_MAX_VETO_HISTORY];
    uint32_t history_ptr;
} ZenoState;

typedef struct {
    ZenoState *zeno;
    uint32_t dt_us;
} ZenoVetoContext;

void Zeno_Init(ZenoState *zeno, double target_ratio, double tolerance, CoherenceState *coh);
bool Zeno_Measure(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us);
ObsVetoStatus Zeno_VetoAdapter(void *ctx, CoherenceState *coh);
double Zeno_GetStabilizationRate(const ZenoState *zeno);
double Zeno_GetVetoRate(const ZenoState *zeno, uint32_t window_size);
bool Zeno_RunCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us);
uint32_t Zeno_ExportToProtocol(const ZenoState *zeno, const CoherenceState *coh, char *buffer, uint32_t size);
bool Zeno_IsInZenoRegime(const ZenoState *zeno, const CoherenceState *coh);

#endif /* ZENO_VETO_H */
