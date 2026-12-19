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

static inline bool Coherence_IsWellFormed(const CoherenceState *state) {
    if (state == NULL) {
        return false;
    }
    if (!isfinite(state->phi_c) ||
        !isfinite(state->phi_delta) ||
        !isfinite(state->ratio) ||
        !isfinite(state->entropy)) {
        return false;
    }
    if (state->phi_delta <= 0.0 ||
        state->phi_c < 0.0 ||
        state->phi_c > state->phi_delta) {
        return false;
    }
    if (state->ratio < 0.0 || state->ratio > 1.0) {
        return false;
    }
    if (state->entropy < 0.0 || state->entropy > 1.0) {
        return false;
    }
    double expected_ratio = state->phi_c / state->phi_delta;
    if (!isfinite(expected_ratio) ||
        fabs(state->ratio - expected_ratio) > COHERENCE_CONSISTENCY_EPS) {
        return false;
    }
    if (fabs(state->entropy - (1.0 - state->ratio)) > COHERENCE_CONSISTENCY_EPS) {
        return false;
    }
    return true;
}

static inline void Coherence_FailClosedZero(CoherenceState *state) {
    if (state == NULL) {
        return;
    }
    state->phi_c = 0.0;
    state->phi_delta = 1.0;
    state->ratio = 0.0;
    state->entropy = 1.0;
}

#endif /* COHERENCE_H */
