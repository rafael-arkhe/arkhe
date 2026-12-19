/*
 * metatron_unitary_kernel.c — Alicerce Metatrônico (kernel núcleo)
 * BLOCO 507 — Cubo de Metatron: evolução unitária de vetor de estado 13-dim.
 * Protocolo: SASC-METATRON-UNITARY-2026
 * Plataforma: AURIX TC4x (Infineon) / host (gcc -std=c99)
 *
 * Ground-truth (vetagem BLOCO 507 v66):
 *  - Houve REJEIÇÃO de: campo phi_sync (coherence.h REAL possui apenas
 *    phi_c/phi_delta/ratio/entropy); structs Metatron/TGN/Gravitons;
 *    "LU com PPU-SIMD (<10 us)" (micro-otimização não verificável);
 *    Redis/TGN/TrustGraphs/SensorAdapter/theorem_generator (inexistentes).
 *  - Este kernel implementa a PARTE VETADA: o cara-gate de Cayley sobre o
 *    grafo completo K13 (78 = C(13,2) conexões, grau 12) e o contrato físico
 *    unitário: conservação de norma, handover = |psi[0]|^2, domínio [0,1].
 *  - A costura com o Observador usa SOMENTE a API real
 *    (CoherenceState de coherence.h + ObservadorPrimordial_Observe).
 *
 * Determinístico: sem srand, sem aleatoriedade, sem rede.
 */

#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include "coherence.h"

#ifndef ARKHE_BARE_METAL
#include "src/Governance/governance_validators.h"
#endif

#define METATRON_DIM        13
#define METATRON_DEGREE     12.0   /* grau do grafo completo K13 (78 = C(13,2)) */
#define METATRON_UNIT_SCALE 1000000ULL

typedef struct {
    double complex U[METATRON_DIM][METATRON_DIM];   /* porta de Cayley do cubo */
    double complex psi[METATRON_DIM];               /* vetor de estado unitário */
    double dt;                                      /* passo temporal */
    double gamma_b;                                 /* campo de fundo (B) */
    double handover;                                /* cache |psi[0]|^2 */
    double norm;                                    /* cache |psi|^2 */
    uint32_t steps;                                 /* passos acumulados */
    bool initialized;
} MetatronCube;

/* --------------------------------------------------------------------------
 * ÁLGEBRA LINEAR COMPLEXA (13x13, determinística, pivô parcial por módulo)
 * -------------------------------------------------------------------------- */

static void cmat_mul(int n, const double complex (*a)[METATRON_DIM],
                     const double complex (*b)[METATRON_DIM],
                     double complex (*out)[METATRON_DIM]) {
    double complex acc;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            acc = 0.0 + 0.0 * I;
            for (int k = 0; k < n; k++) acc += a[i][k] * b[k][j];
            out[i][j] = acc;
        }
    }
}

/* Inversa por Gauss-Jordan com pivô parcial (maior módulo). Retorna 0 se ok. */
static int cmat_inv(int n, const double complex (*a)[METATRON_DIM],
                    double complex (*inv)[METATRON_DIM]) {
    double complex aug[METATRON_DIM][2 * METATRON_DIM];
    if (n > METATRON_DIM || 2 * n > 2 * METATRON_DIM) return -2;

    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) aug[i][j] = a[i][j];
        for (int j = 0; j < n; j++) aug[i][n + j] = (i == j) ? 1.0 : 0.0;
    }

    for (int col = 0; col < n; col++) {
        int piv = col;
        double best = -1.0;
        for (int r = col; r < n; r++) {
            double mag = cabs(aug[r][col]);
            if (!isfinite(mag)) return -1;
            if (mag > best) { best = mag; piv = r; }
        }
        if (!isfinite(best) || !(best > 1e-300)) return -1; /* singular ou não-finito */

        if (piv != col) {
            double complex tmp[2 * METATRON_DIM];
            memcpy(tmp, aug[col], sizeof(tmp));
            memcpy(aug[col], aug[piv], sizeof(tmp));
            memcpy(aug[piv], tmp, sizeof(tmp));
        }

        double complex d = aug[col][col];
        for (int c = 0; c < 2 * n; c++) aug[col][c] /= d;

        for (int r = 0; r < n; r++) {
            if (r == col) continue;
            double complex f = aug[r][col];
            if (f != 0.0 + 0.0 * I) {
                for (int c = 0; c < 2 * n; c++) aug[r][c] -= f * aug[col][c];
            }
        }
    }

    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            double complex val = aug[i][n + j];
            if (!isfinite(creal(val)) || !isfinite(cimag(val))) {
                return -1;
            }
            inv[i][j] = val;
        }
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * KERNEL DO CUBO
 * -------------------------------------------------------------------------- */

static void metatron_build_hamiltonian(double complex H[METATRON_DIM][METATRON_DIM]) {
    /* H = I + A/g, g = grau = 12; A = adjacência do grafo completo K13. */
    for (int i = 0; i < METATRON_DIM; i++) {
        for (int j = 0; j < METATRON_DIM; j++) {
            H[i][j] = (i == j) ? 1.0 : (1.0 / METATRON_DEGREE);
        }
    }
}

static void metatron_cube_refresh(MetatronCube *cube) {
    double nrm = 0.0;
    for (int i = 0; i < METATRON_DIM; i++) nrm += cabs(cube->psi[i]) * cabs(cube->psi[i]);
    cube->norm = nrm;
    cube->handover = cabs(cube->psi[0]) * cabs(cube->psi[0]);
}

bool metatron_cube_init(MetatronCube *cube, double dt, double gamma_b) {
    if (cube == NULL) {
        return false;
    }
    memset(cube, 0, sizeof(*cube));
    cube->initialized = false;

    if (!isfinite(dt) || dt <= 0.0 || !isfinite(gamma_b) || gamma_b <= 0.0) {
        return false;
    }

    double complex H[METATRON_DIM][METATRON_DIM];
    double complex tempA[METATRON_DIM][METATRON_DIM];   /* I - i*(dt/2)*H_eff */
    double complex tempB[METATRON_DIM][METATRON_DIM];   /* I + i*(dt/2)*H_eff */
    double complex invA[METATRON_DIM][METATRON_DIM];
    double complex U[METATRON_DIM][METATRON_DIM];

    metatron_build_hamiltonian(H);
    for (int i = 0; i < METATRON_DIM; i++) {
        H[i][i] += gamma_b;   /* H_eff */
        if (!isfinite(creal(H[i][i])) || !isfinite(cimag(H[i][i]))) {
            return false;
        }
    }

    double complex half_step = (dt / 2.0) * I;
    if (!isfinite(creal(half_step)) || !isfinite(cimag(half_step))) {
        return false;
    }
    for (int i = 0; i < METATRON_DIM; i++) {
        for (int j = 0; j < METATRON_DIM; j++) {
            double complex term = half_step * H[i][j];
            if (!isfinite(creal(term)) || !isfinite(cimag(term))) {
                return false;
            }
            double complex diag = (i == j) ? 1.0 : 0.0;
            tempA[i][j] = diag - term;
            tempB[i][j] = diag + term;
            if (!isfinite(creal(tempA[i][j])) || !isfinite(cimag(tempA[i][j])) ||
                !isfinite(creal(tempB[i][j])) || !isfinite(cimag(tempB[i][j]))) {
                return false;
            }
        }
    }

    int rc = cmat_inv(METATRON_DIM, tempA, invA);
    if (rc != 0) {
        return false;
    }
    cmat_mul(METATRON_DIM, invA, tempB, U);
    for (int i = 0; i < METATRON_DIM; i++) {
        for (int j = 0; j < METATRON_DIM; j++) {
            if (!isfinite(creal(U[i][j])) || !isfinite(cimag(U[i][j]))) {
                return false;
            }
        }
    }

    memcpy(cube->U, U, sizeof(U));
    cube->psi[0] = 1.0 + 0.0 * I;
    cube->dt = dt;
    cube->gamma_b = gamma_b;
    cube->steps = 0;
    metatron_cube_refresh(cube);
    cube->initialized = true;
    return true;
}

/* Coloca um vetor unitário com |psi[0]|^2 = first_mag (para cenários de colapso). */
bool metatron_place_unit_state(MetatronCube *cube, double first_mag) {
    if (cube == NULL || !cube->initialized) {
        return false;
    }
    if (!isfinite(first_mag) || first_mag < 0.0 || first_mag > 1.0) {
        return false;
    }
    memset(cube->psi, 0, sizeof(cube->psi));
    cube->psi[0] = sqrt(first_mag) + 0.0 * I;
    cube->psi[1] = sqrt(1.0 - first_mag) + 0.0 * I;
    cube->steps = 0;
    metatron_cube_refresh(cube);
    return true;
}

/* Evolução in-place por passos: psi <- U^k psi (uma multiplicacao por passo). */
bool metatron_cube_evolve(MetatronCube *cube, uint32_t steps) {
    if (cube == NULL || !cube->initialized) {
        return false;
    }
    double complex next[METATRON_DIM];

    for (uint32_t s = 0; s < steps; s++) {
        memset(next, 0, sizeof(next));
        for (int i = 0; i < METATRON_DIM; i++) {
            for (int j = 0; j < METATRON_DIM; j++) {
                next[i] += cube->U[i][j] * cube->psi[j];
            }
        }
        memcpy(cube->psi, next, sizeof(next));
    }

    if (steps > UINT32_MAX - cube->steps) {
        cube->steps = UINT32_MAX;
    } else {
        cube->steps += steps;
    }
    metatron_cube_refresh(cube);
    return true;
}

double metatron_cube_handover(const MetatronCube *cube) {
    if (cube == NULL || !cube->initialized) {
        return 0.0;
    }
    return cube->handover;
}

double metatron_cube_norm(const MetatronCube *cube) {
    if (cube == NULL || !cube->initialized) {
        return 0.0;
    }
    return cube->norm;
}

uint32_t metatron_cube_steps(const MetatronCube *cube) {
    if (cube == NULL || !cube->initialized) {
        return 0U;
    }
    return cube->steps;
}

/* Converte métrica finita e não negativa para milionésimos em uint64_t. */
static bool metatron_double_to_millionths(double value, uint64_t *out) {
    if (out == NULL || !isfinite(value) || value < 0.0) {
        return false;
    }
    double scaled = value * (double)METATRON_UNIT_SCALE;
    if (!isfinite(scaled) || scaled >= 18446744073709551616.0) {
        return false;
    }
    double rounded = round(scaled);
    if (!isfinite(rounded) || rounded < 0.0 || rounded >= 18446744073709551616.0) {
        return false;
    }
    *out = (uint64_t)rounded;
    return true;
}

/* Valida estado do cubo (espelha CubeTheorems.validateCubeC). */
static bool metatron_validate_cube_millionths(uint64_t handover_millionths,
                                              uint64_t norm_millionths) {
#ifndef ARKHE_BARE_METAL
    return arkhe_metatron_validate_cube(handover_millionths, norm_millionths) != 0;
#else
    return (handover_millionths <= METATRON_UNIT_SCALE) &&
           (norm_millionths == METATRON_UNIT_SCALE);
#endif
}

/* Valida evolução unitária de k passos (espelha CubeTheorems.validateEvolutionC). */
static bool metatron_validate_evolution_millionths(
    uint64_t handover_before, uint64_t norm_before, uint64_t steps_before,
    uint64_t handover_after, uint64_t norm_after, uint64_t steps_after,
    uint64_t k) {
#ifndef ARKHE_BARE_METAL
    return arkhe_metatron_validate_evolution(
        handover_before, norm_before, steps_before,
        handover_after, norm_after, steps_after, k) != 0;
#else
    return metatron_validate_cube_millionths(handover_before, norm_before) &&
           metatron_validate_cube_millionths(handover_after, norm_after) &&
           (norm_after == norm_before) &&
           (steps_before <= steps_after) &&
           ((steps_after - steps_before) == k);
#endif
}

bool metatron_cube_validate(const MetatronCube *cube) {
    if (cube == NULL || !cube->initialized) {
        return false;
    }
    uint64_t handover_m = 0ULL;
    uint64_t norm_m = 0ULL;
    if (!metatron_double_to_millionths(cube->handover, &handover_m) ||
        !metatron_double_to_millionths(cube->norm, &norm_m)) {
        return false;
    }
    return metatron_validate_cube_millionths(handover_m, norm_m);
}

bool metatron_cube_validate_evolution(const MetatronCube *before,
                                      const MetatronCube *after,
                                      uint32_t k) {
    if (before == NULL || after == NULL || !before->initialized || !after->initialized) {
        return false;
    }
    uint64_t hv_before = 0ULL, norm_before = 0ULL;
    uint64_t hv_after = 0ULL, norm_after = 0ULL;
    if (!metatron_double_to_millionths(before->handover, &hv_before) ||
        !metatron_double_to_millionths(before->norm, &norm_before) ||
        !metatron_double_to_millionths(after->handover, &hv_after) ||
        !metatron_double_to_millionths(after->norm, &norm_after)) {
        return false;
    }
    return metatron_validate_evolution_millionths(
        hv_before, norm_before, (uint64_t)before->steps,
        hv_after, norm_after, (uint64_t)after->steps,
        (uint64_t)k);
}

/* Costura REAL com o Observador e Zeno: produz o CoherenceState canônico de coherence.h. */
CoherenceState metatron_cube_to_coherence(const MetatronCube *cube) {
    if (cube == NULL) {
        CoherenceState fc = { .phi_c = 0.0, .phi_delta = 1.0, .ratio = 0.0, .entropy = 1.0 };
        return fc;
    }
    double hv = metatron_cube_handover(cube);
    if (!isfinite(hv) || hv < 0.0) hv = 0.0;
    if (hv > 1.0) hv = 1.0;

    CoherenceState coh;
    coh.phi_c = hv;
    coh.phi_delta = 1.0;
    coh.ratio = hv;
    coh.entropy = 1.0 - hv;
    return coh;
}

/* --------------------------------------------------------------------------
 * TESTES UNITÁRIOS (validação AURIX/host) — vincula contra libarkhe_safety.a
 * usando os headers canônicos (observador_primordial.h e zeno_veto.h).
 * -------------------------------------------------------------------------- */

#ifdef METATRON_UNIT_TEST

/* Reativa assert() na suíte de testes para validar sob -DNDEBUG */
#undef NDEBUG
#include <assert.h>

#include "observador_primordial.h"
#include "zeno_veto.h"
#include "safety_kernel_contract.h"

static double complex u_dagger_u[13][13];

static void test_unitarity(void) {
    MetatronCube cube;
    metatron_cube_init(&cube, 0.001, 255.0);

    double complex conjt[13][13];
    for (int i = 0; i < 13; i++)
        for (int j = 0; j < 13; j++) conjt[i][j] = conj(cube.U[j][i]);
    cmat_mul(13, conjt, cube.U, u_dagger_u);

    double worst = 0.0;
    for (int i = 0; i < 13; i++) {
        for (int j = 0; j < 13; j++) {
            double complex want = (i == j) ? 1.0 : 0.0;
            double err = cabs(u_dagger_u[i][j] - want);
            if (err > worst) worst = err;
        }
    }
    printf("[MET] unitarity_error(13) = %.3e (tol 1e-9)\n", worst);
    assert(worst < 1e-9);
    printf("✅ test_unitarity PASSED\n");
}

static void test_cayley_invert_roundtrip(void) {
    MetatronCube cube;
    metatron_cube_init(&cube, 0.001, 255.0);

    double complex H[13][13];
    metatron_build_hamiltonian(H);
    for (int i = 0; i < 13; i++) H[i][i] += cube.gamma_b;

    double complex tempA[13][13], invA[13][13], roundtrip[13][13];
    double complex half_step = (cube.dt / 2.0) * I;
    for (int i = 0; i < 13; i++)
        for (int j = 0; j < 13; j++) {
            tempA[i][j] = ((i == j) ? 1.0 : 0.0) - half_step * H[i][j];
        }

    int rc = cmat_inv(13, tempA, invA);
    assert(rc == 0);
    cmat_mul(13, invA, tempA, roundtrip);

    double worst = 0.0;
    for (int i = 0; i < 13; i++)
        for (int j = 0; j < 13; j++) {
            double complex want = (i == j) ? 1.0 : 0.0;
            double err = cabs(roundtrip[i][j] - want);
            if (err > worst) worst = err;
        }
    printf("[MET] inv(A)@A roundtrip error = %.3e (tol 1e-9)\n", worst);
    assert(worst < 1e-9);
    printf("✅ test_cayley_invert_roundtrip PASSED\n");
}

static void test_norm_conservation(void) {
    MetatronCube cube;
    metatron_cube_init(&cube, 0.001, 255.0);
    metatron_cube_evolve(&cube, 1000);
    printf("[MET] norm_after_1000_steps = %.15f\n", metatron_cube_norm(&cube));
    printf("[MET] handover_after_1000_steps = %.15f\n", metatron_cube_handover(&cube));
    assert(cube.steps == 1000);
    assert(fabs(metatron_cube_norm(&cube) - 1.0) < 1e-9);
    assert(metatron_cube_handover(&cube) >= 0.0 && metatron_cube_handover(&cube) <= 1.0);
    printf("✅ test_norm_conservation PASSED\n");
}

static void test_determinism(void) {
    MetatronCube a, b;
    metatron_cube_init(&a, 0.001, 255.0);
    metatron_cube_init(&b, 0.001, 255.0);
    metatron_cube_evolve(&a, 10);
    metatron_cube_evolve(&b, 10);
    assert(memcmp(a.psi, b.psi, sizeof a.psi) == 0);
    assert(memcmp(a.U, b.U, sizeof a.U) == 0);
    assert(a.handover == b.handover);
    assert(a.norm == b.norm);
    printf("✅ test_determinism PASSED\n");
}

static void test_placement_bounds(void) {
    MetatronCube cube;
    metatron_cube_init(&cube, 0.001, 255.0);
    metatron_place_unit_state(&cube, 0.2);
    assert(fabs(metatron_cube_handover(&cube) - 0.2) < 1e-12);
    assert(fabs(metatron_cube_norm(&cube) - 1.0) < 1e-12);
    printf("✅ test_placement_bounds PASSED\n");
}

static void test_observador_integration(void) {
    PrimordialState obs;
    ObservadorPrimordial_Init(&obs);

    /* Corte: cubo fresco, handover ~ 1 → Observador desperto. */
    MetatronCube cube;
    metatron_cube_init(&cube, 0.001, 255.0);
    CoherenceState coh = metatron_cube_to_coherence(&cube);
    assert(coh.phi_c == 1.0 && coh.ratio == 1.0);

    bool awake = ObservadorPrimordial_Observe(&obs, &coh, 0.0);
    assert(awake == true);
    assert(obs.observation_count == 1);
    assert(obs.awake_count == 1);
    assert(ObservadorPrimordial_IsAwake(&obs) == true);

    /* Colapso: handover 0.2 → transição para dormindo. */
    metatron_place_unit_state(&cube, 0.2);
    coh = metatron_cube_to_coherence(&cube);
    awake = ObservadorPrimordial_Observe(&obs, &coh, 10.0);
    assert(awake == false);
    assert(obs.asleep_count == 1);
    assert(obs.observation_count == 2);
    printf("✅ test_observador_integration PASSED\n");
}

static void test_zeno_contract_handoff(void) {
    MetatronCube cube;
    ZenoState zeno;
    CoherenceState init_coh;

    metatron_cube_init(&cube, 0.001, 255.0);
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    /* hv = 1.0 -> phi_delta = 1.0 -> ratio = 1.0 -> sem veto em Zeno_Measure */
    CoherenceState coh_full = metatron_cube_to_coherence(&cube);
    assert(coh_full.phi_c == 1.0);
    assert(coh_full.phi_delta == 1.0);
    assert(coh_full.ratio == 1.0);
    assert(coh_full.entropy == 0.0);
    assert(Zeno_Measure(&zeno, &coh_full, 0) == false);
    assert(zeno.ratio == 1.0);

    /* hv = 0.50 -> phi_delta = 1.0 -> ratio = 0.50 (< 0.608) -> veto obrigatório */
    metatron_place_unit_state(&cube, 0.50);
    CoherenceState coh_half = metatron_cube_to_coherence(&cube);
    assert(fabs(coh_half.phi_c - 0.50) < 1e-12);
    assert(coh_half.phi_delta == 1.0);
    assert(fabs(coh_half.ratio - 0.50) < 1e-12);
    assert(Zeno_Measure(&zeno, &coh_half, 0) == true);
    assert(zeno.veto_count == 1);

    /* handover NaN deve falhar fechado (phi_c=0, phi_delta=1, ratio=0, entropy=1) */
    cube.handover = NAN;
    CoherenceState coh_nan = metatron_cube_to_coherence(&cube);
    assert(coh_nan.phi_c == 0.0 && coh_nan.phi_delta == 1.0);
    assert(coh_nan.ratio == 0.0 && coh_nan.entropy == 1.0);
    assert(Zeno_Measure(&zeno, &coh_nan, 0) == true);

    printf("✅ test_zeno_contract_handoff PASSED\n");
}

static void test_lean_contract_validation(void) {
    uint64_t m = 0ULL;
    assert(metatron_double_to_millionths(0.0, &m) && m == 0ULL);
    assert(metatron_double_to_millionths(0.5, &m) && m == 500000ULL);
    assert(metatron_double_to_millionths(1.0, &m) && m == 1000000ULL);
    assert(!metatron_double_to_millionths(-0.001, &m));
    assert(!metatron_double_to_millionths(NAN, &m));
    assert(!metatron_double_to_millionths(INFINITY, &m));
    assert(!metatron_double_to_millionths(-INFINITY, &m));
    assert(!metatron_double_to_millionths(1e300, &m));
    assert(!metatron_double_to_millionths(1.0, NULL));

    /* Estados válidos e inválidos do cubo */
    MetatronCube before, after, bad;
    metatron_cube_init(&before, 0.001, 255.0);
    assert(metatron_cube_validate(&before));
    assert(!metatron_cube_validate(NULL));

    bad = before;
    bad.initialized = false;
    assert(!metatron_cube_validate(&bad));

    bad = before;
    bad.handover = 1.000001;
    assert(!metatron_cube_validate(&bad));

    bad = before;
    bad.norm = 0.999999;
    assert(!metatron_cube_validate(&bad));

    bad = before;
    bad.handover = NAN;
    assert(!metatron_cube_validate(&bad));

    bad = before;
    bad.norm = INFINITY;
    assert(!metatron_cube_validate(&bad));

    bad = before;
    bad.handover = -0.1;
    assert(!metatron_cube_validate(&bad));

    /* Evolução unitária válida e transições inválidas */
    after = before;
    metatron_cube_evolve(&after, 10);
    assert(metatron_cube_validate(&after));
    assert(metatron_cube_validate_evolution(&before, &after, 10));
    assert(!metatron_cube_validate_evolution(&before, &after, 9));
    assert(!metatron_cube_validate_evolution(&before, &after, 11));
    assert(!metatron_cube_validate_evolution(NULL, &after, 10));
    assert(!metatron_cube_validate_evolution(&before, NULL, 10));

    bad = after;
    bad.norm = 0.95;
    assert(!metatron_cube_validate_evolution(&before, &bad, 10));

    /* Overflow / wrap de contador de passos deve ser rejeitado */
    MetatronCube wrap_before = before;
    MetatronCube wrap_after = after;
    wrap_before.steps = UINT32_MAX;
    wrap_after.steps = 0u;
    assert(!metatron_cube_validate_evolution(&wrap_before, &wrap_after, 1u));
    assert(!metatron_validate_evolution_millionths(
        500000ULL, 1000000ULL, UINT64_MAX,
        500000ULL, 1000000ULL, 0ULL,
        1ULL));
    assert(metatron_validate_evolution_millionths(
        500000ULL, 1000000ULL, 1ULL,
        400000ULL, 1000000ULL, 4ULL,
        3ULL));

    printf("✅ test_lean_contract_validation PASSED\n");
}

static void test_observer_zeno_shared_contract(void) {
    PrimordialState obs;
    ZenoState zeno;
    CoherenceState init_coh;

    ObservadorPrimordial_Init(&obs);
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    /* Estado decoerente recuperado diretamente por Zeno_EvaluateVeto via SafetyVetoCallback */
    CoherenceState decoh = { .phi_c = 0.25, .phi_delta = 1.0, .ratio = 0.25, .entropy = 0.75 };
    CoherenceState out = ObservadorPrimordial_Cycle(&obs, decoh, 1.0, Zeno_EvaluateVeto, &zeno);
    assert(out.ratio == ZENO_RESTORE_RATIO);
    assert(out.entropy == ZENO_RESTORE_ENTROPY);
    assert(ObservadorPrimordial_IsAwake(&obs) == true);
    assert(zeno.veto_count == 1);

    /* Com watchdog disparado, Zeno_EvaluateVeto retorna SAFETY_VETO_FAILED e Cycle falha fechado */
    zeno.watchdog_tripped = true;
    out = ObservadorPrimordial_Cycle(&obs, decoh, 2.0, Zeno_EvaluateVeto, &zeno);
    assert(out.phi_c == 0.0 && out.phi_delta == 1.0 && out.ratio == 0.0 && out.entropy == 1.0);
    assert(ObservadorPrimordial_IsAwake(&obs) == false);

    /* Contexto NULL também retorna SAFETY_VETO_FAILED e falha fechado */
    zeno.watchdog_tripped = false;
    out = ObservadorPrimordial_Cycle(&obs, decoh, 3.0, Zeno_EvaluateVeto, NULL);
    assert(out.phi_c == 0.0 && out.phi_delta == 1.0 && out.ratio == 0.0 && out.entropy == 1.0);
    assert(ObservadorPrimordial_IsAwake(&obs) == false);

    /* Incoerência repetida via ObservadorPrimordial_Cycle dispara o watchdog persistente sem intervenção manual */
    ObservadorPrimordial_Init(&obs);
    Zeno_Init(&zeno, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);
    for (int i = 0; i < 16; i++) {
        out = ObservadorPrimordial_Cycle(&obs, decoh, (double)(i + 1), Zeno_EvaluateVeto, &zeno);
        if (i < 15) {
            assert(out.ratio == ZENO_RESTORE_RATIO);
            assert(zeno.watchdog_tripped == false);
        } else {
            assert(zeno.watchdog_tripped == true);
            assert(out.phi_c == 0.0 && out.phi_delta == 1.0 && out.ratio == 0.0 && out.entropy == 1.0);
            assert(ObservadorPrimordial_IsAwake(&obs) == false);
        }
    }

    /* SafetyKernelSession_Step: trava única, rejeição de entrada forjada e disparo do watchdog persistente */
    SafetyKernelSession session;
    SafetyKernelSession_Init(&session, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);

    /* Passo saudável inicial desperta o observador */
    CoherenceState good = { .phi_c = 0.85, .phi_delta = 1.0, .ratio = 0.85, .entropy = 0.15 };
    SafetyStepResult step_res = SafetyKernelSession_Step(&session, good, 0.5, 0U);
    assert(step_res.status == SAFETY_STEP_OK);
    assert(step_res.halted == false);
    assert(step_res.is_awake == true);
    assert(step_res.watchdog_tripped == false);
    assert(step_res.state.ratio == 0.85);
    assert(step_res.measurement_count == 1ULL);
    assert(step_res.veto_count == 0ULL);

    /* Contenção de trava logo após passo saudável falha fechado sem avançar medições */
    assert(SAFETY_PROCESSING_TRY_ACQUIRE(&session.is_processing) == true);
    uint64_t meas_before = SafetyKernelSession_GetMeasurementCount(&session);
    step_res = SafetyKernelSession_Step(&session, good, 0.75, 0U);
    assert(step_res.status == SAFETY_STEP_CONTENDED);
    assert(step_res.halted == true);
    assert(step_res.is_awake == false);
    assert(step_res.state.ratio == 0.0 && step_res.state.entropy == 1.0);
    assert(step_res.measurement_count == meas_before);
    assert(SafetyKernelSession_GetMeasurementCount(&session) == meas_before);
    SAFETY_PROCESSING_RELEASE(&session.is_processing);

    /* Entrada forjada falha fechado imediatamente */
    CoherenceState forged = { .phi_c = 0.10, .phi_delta = 1.0, .ratio = 0.90, .entropy = 0.10 };
    step_res = SafetyKernelSession_Step(&session, forged, 1.0, 0U);
    assert(step_res.status == SAFETY_STEP_INVALID_INPUT);
    assert(step_res.halted == true);
    assert(step_res.is_awake == false);
    assert(step_res.state.phi_c == 0.0 && step_res.state.phi_delta == 1.0 &&
           step_res.state.ratio == 0.0 && step_res.state.entropy == 1.0);
    assert(step_res.veto_count == 1ULL);
    assert(SafetyKernelSession_IsAwake(&session) == false);
    assert(SafetyKernelSession_GetVetoCount(&session) == 1ULL);

    /* Coerência nula (telemetria ausente) falha fechado imediatamente sem restauração Zeno */
    CoherenceState missing = { .phi_c = 0.0, .phi_delta = 1.0, .ratio = 0.0, .entropy = 1.0 };
    step_res = SafetyKernelSession_Step(&session, missing, 2.0, 0U);
    assert(step_res.status == SAFETY_STEP_VETO_FAILED);
    assert(step_res.halted == true);
    assert(step_res.is_awake == false);
    assert(step_res.state.ratio == 0.0 && step_res.state.entropy == 1.0);

    /* Incoerência repetida em SafetyKernelSession_Step dispara o watchdog persistente e trava fail-closed */
    SafetyKernelSession_Init(&session, ZENO_TARGET_RATIO, ZENO_TOLERANCE, &init_coh);
    for (int i = 0; i < 16; i++) {
        step_res = SafetyKernelSession_Step(&session, decoh, (double)(i + 1), 0U);
        if (i < 15) {
            assert(step_res.status == SAFETY_STEP_VETO_RECOVERED);
            assert(step_res.halted == false);
            assert(step_res.watchdog_tripped == false);
            assert(step_res.state.ratio == ZENO_RESTORE_RATIO);
            assert(step_res.is_awake == true);
            assert(SafetyKernelSession_IsWatchdogTripped(&session) == false);
            assert(SafetyKernelSession_IsAwake(&session) == true);
        } else {
            assert(step_res.status == SAFETY_STEP_WATCHDOG_TRIPPED);
            assert(step_res.halted == true);
            assert(step_res.watchdog_tripped == true);
            assert(step_res.state.phi_c == 0.0 && step_res.state.phi_delta == 1.0 &&
                   step_res.state.ratio == 0.0 && step_res.state.entropy == 1.0);
            assert(step_res.is_awake == false);
            assert(SafetyKernelSession_IsWatchdogTripped(&session) == true);
            assert(SafetyKernelSession_IsAwake(&session) == false);
        }
    }
    /* Passo subsequente com entrada saudável continua travado em fail-closed */
    step_res = SafetyKernelSession_Step(&session, good, 100.0, 0U);
    assert(step_res.status == SAFETY_STEP_WATCHDOG_TRIPPED);
    assert(step_res.halted == true);
    assert(step_res.watchdog_tripped == true);
    assert(step_res.state.phi_c == 0.0 && step_res.state.phi_delta == 1.0 &&
           step_res.state.ratio == 0.0 && step_res.state.entropy == 1.0);
    assert(step_res.is_awake == false);
    assert(SafetyKernelSession_IsAwake(&session) == false);
    (void)step_res;
    (void)meas_before;

    printf("✅ test_observer_zeno_shared_contract PASSED\n");
}

static void test_runtime_guards_overflow_and_step_saturation(void) {
    /* Ponteiro NULL em todas as funções falha fechado sem abortar */
    assert(metatron_cube_init(NULL, 0.001, 255.0) == false);
    assert(metatron_place_unit_state(NULL, 0.5) == false);
    assert(metatron_cube_evolve(NULL, 1U) == false);
    assert(metatron_cube_handover(NULL) == 0.0);
    assert(metatron_cube_norm(NULL) == 0.0);
    assert(metatron_cube_steps(NULL) == 0U);

    /* Overflow numérico em half_step * H deixa initialized = false e retorna false */
    MetatronCube cube;
    assert(metatron_cube_init(&cube, 1e308, 1e308) == false);
    assert(cube.initialized == false);
    assert(metatron_place_unit_state(&cube, 0.5) == false);
    assert(metatron_cube_evolve(&cube, 1U) == false);
    assert(metatron_cube_handover(&cube) == 0.0);
    assert(metatron_cube_norm(&cube) == 0.0);
    assert(metatron_cube_steps(&cube) == 0U);

    /* Parâmetros inválidos retornam false */
    assert(metatron_cube_init(&cube, 0.0, 1.0) == false);
    assert(metatron_cube_init(&cube, -1.0, 1.0) == false);
    assert(metatron_cube_init(&cube, NAN, 1.0) == false);
    assert(metatron_cube_init(&cube, 0.001, INFINITY) == false);

    /* Saturação de cube->steps em UINT32_MAX sem wrap-around */
    assert(metatron_cube_init(&cube, 0.001, 255.0) == true);
    assert(metatron_place_unit_state(&cube, -0.1) == false);
    assert(metatron_place_unit_state(&cube, 1.1) == false);
    assert(metatron_place_unit_state(&cube, NAN) == false);
    cube.steps = UINT32_MAX - 1U;
    assert(metatron_cube_evolve(&cube, 5U) == true);
    assert(metatron_cube_steps(&cube) == UINT32_MAX);

    printf("✅ test_runtime_guards_overflow_and_step_saturation PASSED\n");
}

int main(void) {
    printf("=== METATRON UNIT TESTS (K13, dt=0.001, gamma_b=255.0) ===\n");
    test_cayley_invert_roundtrip();
    test_unitarity();
    test_norm_conservation();
    test_determinism();
    test_placement_bounds();
    test_observador_integration();
    test_zeno_contract_handoff();
    test_lean_contract_validation();
    test_observer_zeno_shared_contract();
    test_runtime_guards_overflow_and_step_saturation();
    printf("=== ALL METATRON TESTS PASSED ===\n");
    return 0;
}

#endif /* METATRON_UNIT_TEST */