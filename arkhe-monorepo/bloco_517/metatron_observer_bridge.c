/*
 * metatron_observer_bridge.c — v77 VETADO — BLOCO 517
 *
 * Costura Cubo de Metatron -> Observador Primordial.
 *
 * Vetagem (contrato REAL de coherence.h / observador_primordial.h, BLOCO 507/M2):
 *  - O struct REAL de coherence.h tem apenas {phi_c, phi_delta, ratio, entropy};
 *    a costura usa somente esses campos e chama ObservadorPrimordial_Observe(obs, &state, time_ms).
 *  - handover vem do kernel (metatron_unitary_kernel_ppu.c).
 *
 * Compilação e vínculo com o kernel real:
 *   gcc -std=c99 -Wall -Wextra -Werror -I. -DMETATRON_BRIDGE_UNIT_TEST \
 *       arkhe-monorepo/bloco_517/metatron_observer_bridge.c \
 *       arkhe-monorepo/bloco_517/metatron_unitary_kernel_ppu.c \
 *       observador_primordial.c -lm -o /tmp/met_bridge
 */

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <math.h>
#include <complex.h>
#include "coherence.h"
#include "observador_primordial.h"

#define METATRON_N 13

double metatron_handover(const double complex psi[METATRON_N]); /* kernel */

/*
 * Converte o estado do cubo no CoherenceState REAL e observa (fail-closed).
 * phi_c  = handover (|psi[0]|^2 / ||psi||^2) — alimenta Gap-1 (0.577350..0.999900);
 * phi_delta = 1.0 (denominador canônico de coherence.h);
 * ratio = handover (escala [0,1]);
 * entropy = 1 - ratio.
 * time_ms: carimbo fornecido pelo chamador (não derivado de clock interno).
 */
bool ObservadorPrimordial_UpdateFromMetatron(PrimordialState *obs,
                                             const double complex psi[METATRON_N],
                                             double gamma_b,
                                             double time_ms) {
    (void)gamma_b; /* paramétrico para uso de calibração futura; não altera contrato */
    if (obs == NULL || psi == NULL) {
        return false;
    }

    double phi_c = metatron_handover(psi);
    if (!isfinite(phi_c) || phi_c < 0.0 || phi_c > 1.0) {
        CoherenceState fail_closed = {
            .phi_c = 0.0,
            .phi_delta = 1.0,
            .ratio = 0.0,
            .entropy = 1.0
        };
        (void)ObservadorPrimordial_Observe(obs, &fail_closed, time_ms);
        return false;
    }

    CoherenceState coh = {
        .phi_c = phi_c,
        .phi_delta = 1.0,
        .ratio = phi_c,
        .entropy = 1.0 - phi_c
    };
    return ObservadorPrimordial_Observe(obs, &coh, time_ms);
}

#ifdef METATRON_BRIDGE_UNIT_TEST

#include <stdio.h>
#include <stdlib.h>

#define MBR_TEST_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "[MBR] FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

int main(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    double complex psi[METATRON_N];
    for (int i = 0; i < METATRON_N; i++) {
        psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    }

    /* Handover completo (~1.0) deve despertar o observador e retornar true */
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 1000.0) == true);
    MBR_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == true);

    /* Estado misto/incoerente (handover < ZENO_VETO_THRESHOLD) deve falhar fechado retornando false */
    for (int i = 0; i < METATRON_N; i++) {
        psi[i] = ((double)((i * 11) % 7) - 3.0) / 21.0;
    }
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 2000.0) == false);
    MBR_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == false);

    /* Volta a coerente e testa handover não-finito (INFINITY gera NaN em p0/nrm) */
    for (int i = 0; i < METATRON_N; i++) {
        psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    }
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 3000.0) == true);
    psi[0] = INFINITY + 0.0 * I;
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 4000.0) == false);
    MBR_TEST_CHECK(ObservadorPrimordial_IsAwake(&obs) == false);

    /* Ponteiros NULL devem retornar false */
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(NULL, psi, 255.0, 5000.0) == false);
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, NULL, 255.0, 5000.0) == false);

    /* Estado do observador sob contenção deve falhar fechado retornando false sem mutar estado */
    for (int i = 0; i < METATRON_N; i++) {
        psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    }
    uint32_t count_before = 0;
    MBR_TEST_CHECK(ObservadorPrimordial_GetStats(&obs, &count_before, NULL, NULL, NULL, NULL, NULL) == true);
    MBR_TEST_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);
    MBR_TEST_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 6000.0) == false);
    OBS_PROCESSING_RELEASE(&obs.is_processing);

    uint32_t count_after = 0;
    MBR_TEST_CHECK(ObservadorPrimordial_GetStats(&obs, &count_after, NULL, NULL, NULL, NULL, NULL) == true);
    MBR_TEST_CHECK(count_after == count_before);

    printf("[MBR] ALL CHECKS PASS\n");
    return 0;
}

#endif /* METATRON_BRIDGE_UNIT_TEST */