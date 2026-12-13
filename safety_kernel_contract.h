/*
 * safety_kernel_contract.h — Contrato compartilhado de veto dos kernels AQ2
 * Protocolo: SASC-SAFETY-CONTRACT-2026
 */

#ifndef SAFETY_KERNEL_CONTRACT_H
#define SAFETY_KERNEL_CONTRACT_H

#include "coherence.h"

typedef enum {
    SAFETY_VETO_OK_NO_ACTION = 0,
    SAFETY_VETO_RECOVERED = 1,
    SAFETY_VETO_FAILED = 2
} SafetyVetoStatus;

typedef SafetyVetoStatus (*SafetyVetoCallback)(void *ctx, CoherenceState *state);

#endif /* SAFETY_KERNEL_CONTRACT_H */
