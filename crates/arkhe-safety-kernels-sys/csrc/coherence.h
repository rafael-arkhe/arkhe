#ifndef COHERENCE_H
#define COHERENCE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <math.h>

#define COHERENCE_CONSISTENCY_EPS 1e-9

/*
 * Contrato canônico de CoherenceState (Kernel AQ2):
 *  - phi_c     : coerência medida (finita, >= 0.0).
 *  - phi_delta : denominador de referência da coerência (finito, > 0.0;
 *                use 1.0 para entradas já normalizadas em [0.0, 1.0]).
 *  - ratio     : razão normalizada phi_c / phi_delta saturada em [0.0, 1.0] (finita).
 *  - entropy   : complemento entrópico 1.0 - ratio em [0.0, 1.0] (finita).
 */
typedef struct {
    double phi_c;
    double phi_delta;
    double ratio;
    double entropy;
} CoherenceState;

/**
 * @brief Valida o contrato canônico de CoherenceState (fail-closed em NaN/Inf/inconsistência).
 */
static inline bool Coherence_IsWellFormed(const CoherenceState *coh) {
    if (coh == NULL) {
        return false;
    }
    if (!isfinite(coh->phi_c) ||
        !isfinite(coh->phi_delta) ||
        !isfinite(coh->ratio) ||
        !isfinite(coh->entropy)) {
        return false;
    }
    if (coh->phi_delta <= 0.0 ||
        coh->phi_c < 0.0 ||
        coh->phi_c > coh->phi_delta) {
        return false;
    }
    if (coh->ratio < 0.0 || coh->ratio > 1.0 ||
        coh->entropy < 0.0 || coh->entropy > 1.0) {
        return false;
    }
    double expected_ratio = coh->phi_c / coh->phi_delta;
    if (!isfinite(expected_ratio) ||
        fabs(coh->ratio - expected_ratio) > COHERENCE_CONSISTENCY_EPS) {
        return false;
    }
    if (fabs(coh->entropy - (1.0 - coh->ratio)) > COHERENCE_CONSISTENCY_EPS) {
        return false;
    }
    return true;
}

#endif /* COHERENCE_H */
