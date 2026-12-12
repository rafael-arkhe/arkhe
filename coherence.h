#ifndef COHERENCE_H
#define COHERENCE_H

#include <stdint.h>
#include <stdbool.h>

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

#endif /* COHERENCE_H */
