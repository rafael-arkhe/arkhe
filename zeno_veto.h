/*
 * zeno_veto.h — Interface pública do Efeito Zeno (Kernel AQ2)
 * Protocolo: SASC-ZENO-VETO-2026
 */

#ifndef ZENO_VETO_H
#define ZENO_VETO_H

#include <stdint.h>
#include <stdbool.h>
#include "coherence.h"
#include "zeno_params.h"
#include "safety_kernel_contract.h"

#define ZENO_MAX_VETO_HISTORY      1000                    /* Histórico de vetos */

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

void Zeno_Init(ZenoState *zeno, double target_ratio, double tolerance, CoherenceState *coh);
bool Zeno_Measure(ZenoState *zeno, CoherenceState *coh, uint32_t dt_us);
SafetyVetoStatus Zeno_EvaluateVeto(void *ctx, CoherenceState *coh);
double Zeno_GetStabilizationRate(const ZenoState *zeno);
double Zeno_GetVetoRate(const ZenoState *zeno, uint32_t window_size);
bool Zeno_RunCycles(ZenoState *zeno, CoherenceState *coh, uint32_t total_cycles, uint32_t dt_us);
uint32_t Zeno_ExportToProtocol(const ZenoState *zeno, const CoherenceState *coh, char *buffer, uint32_t size);
bool Zeno_IsInZenoRegime(const ZenoState *zeno, const CoherenceState *coh);

#endif /* ZENO_VETO_H */
