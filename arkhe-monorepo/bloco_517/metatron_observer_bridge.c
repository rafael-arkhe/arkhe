/*
 * metatron_observer_bridge.c — v77 VETADO — BLOCO 517
 *
 * Costura Cubo de Metatron -> Observador Primordial.
 *
 * Vetagem (contrato REAL de coherence.h, BLOCO 507/M2):
 *  - A proposta v77 escrevia campos inexistentes {phi_sync, timestamp_us}
 *    e obtia phi_sync via carg(psi[0]). O struct REAL de coherence.h tem
 *    apenas {phi_c, phi_delta, ratio, entropy}; a costura usa somente esses
 *    campos e chama ObservadorPrimordial_Observe(obs, &state, time_ms).
 *  - handover vem do kernel (metatron_unitary_kernel_ppu.c).
 *  - Vinculado diretamente contra libarkhe_safety.a usando coherence.h e
 *    observador_primordial.h (sem shim).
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
 * phi_delta = 1.0 (denominador canonico de coherence.h);
 * ratio = handover (escala [0,1]);
 * entropy = 1 - ratio.
 * time_ms: carimbo fornecido pelo chamador (nao derivado de clock interno).
 * Rejeita handover nao-finito em modo fail-closed e propaga o retorno bool de
 * ObservadorPrimordial_Observe.
 */
bool ObservadorPrimordial_UpdateFromMetatron(PrimordialState *obs,
                                             const double complex psi[METATRON_N],
                                             double gamma_b,
                                             double time_ms) {
    if (!obs || !psi) return false;
    (void)gamma_b; /* parametrico para uso de calibracao futura; nao altera contrato */
    double phi_c = metatron_handover(psi);
    if (!isfinite(phi_c)) {
        return false;
    }
    if (phi_c < 0.0) phi_c = 0.0;
    if (phi_c > 1.0) phi_c = 1.0;
    CoherenceState coh;
    coh.phi_c = phi_c;
    coh.phi_delta = 1.0;
    coh.ratio = phi_c;
    coh.entropy = 1.0 - phi_c;
    return ObservadorPrimordial_Observe(obs, &coh, time_ms);
}

#ifdef METATRON_BRIDGE_UNIT_TEST

#include <stdio.h>
#include <stdlib.h>

#define BRIDGE_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

int main(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);
    double complex psi[METATRON_N];
    bool awake = false;

    /* NULL guards */
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(NULL, psi, 255.0, 1000.0) == false);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, NULL, 255.0, 1000.0) == false);

    /* Handover completo (~1.0): observador desperto -> retorna true */
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 1000.0) == true);
    BRIDGE_CHECK(ObservadorPrimordial_IsAwake(&obs) == true);
    BRIDGE_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == true && awake == true);

    /* Estado decoerente (handover 0.0): observacao falha -> retorna false */
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 1) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 2000.0) == false);
    BRIDGE_CHECK(ObservadorPrimordial_IsAwake(&obs) == false);
    BRIDGE_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == true && awake == false);

    /* Handover nao-finito (INF/INF = NaN via overflow de norma): falha fechado sem mutar contador */
    uint32_t before_count = 0U;
    ObservadorPrimordial_GetStats(&obs, &before_count, NULL, NULL, NULL, NULL, NULL);
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 0) ? (1e308 + 0.0 * I) : (0.0 + 0.0 * I);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 3000.0) == false);
    uint32_t after_count = 0U;
    ObservadorPrimordial_GetStats(&obs, &after_count, NULL, NULL, NULL, NULL, NULL);
    BRIDGE_CHECK(after_count == before_count);

    /* Entrada com NaN deve propagar false (fail-closed) */
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 0) ? (NAN + 0.0 * I) : (0.0 + 0.0 * I);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 3500.0) == false);

    /* Contencao de is_processing: retorna false */
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
    BRIDGE_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);
    BRIDGE_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 4000.0) == false);
    OBS_PROCESSING_RELEASE(&obs.is_processing);

    printf("✅ [MBR] ALL BRIDGE LINK CHECKS PASSED\n");
    return 0;
}

#endif /* METATRON_BRIDGE_UNIT_TEST */
