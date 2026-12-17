/*
 * safety_kernel_contract.h — Contrato compartilhado de veto e sessão dos kernels AQ2
 * Protocolo: SASC-SAFETY-CONTRACT-2026
 */

#ifndef SAFETY_KERNEL_VETO_TYPES_H
#define SAFETY_KERNEL_VETO_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "coherence.h"
#include "safety_kernel_atomics.h"

typedef enum {
    SAFETY_VETO_OK_NO_ACTION = 0,
    SAFETY_VETO_RECOVERED = 1,
    SAFETY_VETO_FAILED = 2
} SafetyVetoStatus;

typedef SafetyVetoStatus (*SafetyVetoCallback)(void *ctx, CoherenceState *state);

#endif /* SAFETY_KERNEL_VETO_TYPES_H */

#if !defined(SAFETY_KERNEL_SESSION_DECLARED) && !defined(SAFETY_KERNEL_CONTRACT_TYPES_ONLY)
#define SAFETY_KERNEL_SESSION_DECLARED

#include "observador_primordial.h"
#include "zeno_veto.h"

/*
 * Sessão unificada fail-closed dos kernels de segurança (Observador + Zeno).
 * Protegida por uma única flag atômica de nível de sessão (`is_processing`).
 */
typedef struct {
    PrimordialState observer;
    ZenoState zeno;
    SafetyProcessingFlag is_processing;
    SafetyAtomicBool initialized;
} SafetyKernelSession;

/**
 * @brief Retorna sizeof(SafetyKernelSession) para alocação opaca via FFI (sem malloc no kernel).
 */
size_t SafetyKernelSession_Size(void);

/**
 * @brief Inicializa uma sessão unificada (Observador + Zeno) com trava única.
 */
void SafetyKernelSession_Init(SafetyKernelSession *session,
                              double target_ratio,
                              double tolerance,
                              CoherenceState *init_coh);

typedef enum {
    SAFETY_STEP_OK = 0,
    SAFETY_STEP_VETO_RECOVERED = 1,
    SAFETY_STEP_VETO_FAILED = 2,
    SAFETY_STEP_INVALID_INPUT = 3,
    SAFETY_STEP_WATCHDOG_TRIPPED = 4,
    SAFETY_STEP_CONTENDED = 5,
    SAFETY_STEP_UNINITIALIZED = 6
} SafetyStepStatus;

typedef struct {
    CoherenceState state;
    SafetyStepStatus status;
    bool watchdog_tripped;
    bool is_awake;
    bool halted;
    uint64_t veto_count;
    uint64_t measurement_count;
} SafetyStepResult;

/**
 * @brief Executa um passo unificado protegido por `is_processing`, validação estrita
 *        `Coherence_IsWellFormed` e watchdog persistente fail-closed.
 */
SafetyStepResult SafetyKernelSession_Step(SafetyKernelSession *session,
                                          CoherenceState state,
                                          double time_ms,
                                          uint32_t dt_us);

/**
 * @brief Indica se o watchdog persistente da sessão foi disparado (fail-closed em NULL/não inicializada).
 */
bool SafetyKernelSession_IsWatchdogTripped(const SafetyKernelSession *session);

/**
 * @brief Indica se o observador da sessão está desperto (fail-closed em NULL/não inicializada/watchdog).
 */
bool SafetyKernelSession_IsAwake(const SafetyKernelSession *session);

/**
 * @brief Retorna o total de vetos registrados na sessão.
 */
uint64_t SafetyKernelSession_GetVetoCount(const SafetyKernelSession *session);

/**
 * @brief Retorna o total de medições registradas na sessão.
 */
uint64_t SafetyKernelSession_GetMeasurementCount(const SafetyKernelSession *session);

#endif /* SAFETY_KERNEL_SESSION_DECLARED */
