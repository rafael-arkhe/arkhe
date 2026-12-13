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
 *
 * Compilacao standalone (para teste do TU) exige -DMETATRON_BRIDGE_SHIM,
 * que define aqui um shim compativel com o contrato real:
 *   gcc -std=c99 -Wall -Wextra -DMETATRON_BRIDGE_SHIM -o met_bridge metatron_observer_bridge.c -lm
 */

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <math.h>
#include <complex.h>

#define METATRON_N 13

double metatron_handover(const double complex psi[METATRON_N]); /* kernel */

#ifdef METATRON_BRIDGE_SHIM
/* Shim alinhado ao contrato REAL de coherence.h e observador_primordial.h
 * apenas para compilação isolada sem os cabeçalhos da raiz. */
typedef struct {
    double phi_c;
    double phi_delta;
    double ratio;
    double entropy;
} CoherenceState;

typedef struct {
    double last_phi_c;
    double last_time_ms;
    bool is_awake;
} PrimordialState;

bool ObservadorPrimordial_Observe(PrimordialState *obs,
                                  const CoherenceState *state,
                                  double time_ms) {
    if (!obs || !state || !isfinite(state->ratio)) {
        return false;
    }
    obs->last_phi_c = state->phi_c;
    obs->last_time_ms = time_ms;
    obs->is_awake = (state->ratio >= 0.608 && state->ratio <= 1.0);
    return obs->is_awake;
}
#else
/* Contrato real dos cabeçalhos da raiz */
#include "coherence.h"
#include "observador_primordial.h"
#endif

/*
 * Converte o estado do cubo no CoherenceState REAL e observa (fail-closed).
 * phi_c  = handover (|psi[0]|^2 / ||psi||^2) — alimenta Gap-1 (0.577350..0.999900);
 * phi_delta = 1.0 (denominador canonico de coherence.h);
 * ratio = handover (escala [0,1]);
 * entropy = 1 - ratio.
 * time_ms: carimbo fornecido pelo chamador (nao derivado de clock interno).
 * Retorna o resultado booleano de ObservadorPrimordial_Observe (fail-closed).
 */
bool ObservadorPrimordial_UpdateFromMetatron(PrimordialState *obs,
                                             const double complex psi[METATRON_N],
                                             double gamma_b,
                                             unsigned long long time_ms) {
    if (!obs || !psi) return false;
    double phi_c = metatron_handover(psi);
    if (!isfinite(phi_c)) return false;
    if (phi_c < 0.0) phi_c = 0.0;
    if (phi_c > 1.0) phi_c = 1.0;
    CoherenceState coh;
    coh.phi_c = phi_c;
    coh.phi_delta = 1.0;
    coh.ratio = phi_c;
    coh.entropy = 1.0 - phi_c;
    (void)gamma_b; /* parametrico para uso de calibracao futura; nao altera contrato */
    return ObservadorPrimordial_Observe(obs, &coh, (double)time_ms);
}

#ifdef METATRON_BRIDGE_SHIM

#include <stdio.h>

int main(void) {
    PrimordialState obs = { 0.0, 0.0, false };
    double complex psi[METATRON_N];
    for (int i = 0; i < METATRON_N; i++) psi[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);

    if (!ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 1000ull)) return 1;
    printf("[MBR] phi_c     = %.6f  (handover completo esperado ~1.0)\n", obs.last_phi_c);

    for (int i = 0; i < METATRON_N; i++) psi[i] = ((double)((i * 11) % 7) - 3.0) / 21.0;
    bool mixed_awake = ObservadorPrimordial_UpdateFromMetatron(&obs, psi, 255.0, 2000ull);
    printf("[MBR] phi_c     = %.6f  awake = %s (estado misto esperado em [0,1])\n",
           obs.last_phi_c, mixed_awake ? "true" : "false");
    printf("[MBR] phi_delta = %.6f  ratio = %.6f (contrato coherence.h)\n",
           1.0, obs.last_phi_c);

    int fail = (obs.last_phi_c < 0.0 || obs.last_phi_c > 1.0 || mixed_awake) ? 1 : 0;
    printf("[MBR] %s\n", fail ? "FAIL" : "ALL CHECKS PASS");
    return fail;
}

#elif defined(METATRON_BRIDGE_UNIT_TEST)

#include <stdio.h>
#include <stdlib.h>

#define MBR_CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

int main(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    double complex psi_coherent[METATRON_N];
    double complex psi_decoherent[METATRON_N];
    double complex psi_nan[METATRON_N];
    for (int i = 0; i < METATRON_N; i++) {
        psi_coherent[i] = (i == 0) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
        psi_decoherent[i] = (i == 1) ? (1.0 + 0.0 * I) : (0.0 + 0.0 * I);
        psi_nan[i] = (i == 0) ? (NAN + 0.0 * I) : (0.0 + 0.0 * I);
    }

    /* Ponteiros nulos devem falhar fechados */
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(NULL, psi_coherent, 255.0, 100ull) == false);
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, NULL, 255.0, 100ull) == false);

    /* Handover coerente (~1.0) deve despertar o observador e retornar true */
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi_coherent, 255.0, 1000ull) == true);
    bool awake = false;
    MBR_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == true && awake == true);

    /* Handover decoerente (0.0) deve propagar false (fail-closed) */
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi_decoherent, 255.0, 2000ull) == false);
    MBR_CHECK(ObservadorPrimordial_TryIsAwake(&obs, &awake) == true && awake == false);

    /* Entrada com NaN deve propagar false (fail-closed) */
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi_nan, 255.0, 3000ull) == false);

    /* Contenção de trava em observador_primordial deve propagar false (fail-closed) */
    MBR_CHECK(OBS_PROCESSING_TRY_ACQUIRE(&obs.is_processing) == true);
    MBR_CHECK(ObservadorPrimordial_UpdateFromMetatron(&obs, psi_coherent, 255.0, 4000ull) == false);
    OBS_PROCESSING_RELEASE(&obs.is_processing);

    printf("✅ metatron_observer_bridge real-header linkage tests PASSED\n");
    return 0;
}

#endif /* METATRON_BRIDGE_SHIM */