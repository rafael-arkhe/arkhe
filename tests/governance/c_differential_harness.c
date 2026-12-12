/*
 * c_differential_harness.c — Harness C99 para testes diferenciais com Lean/Python.
 * Compilado uma vez por núcleo (-DDIF_ARPA, -DDIF_CLUSTER, -DDIF_LIKELIHOOD, -DDIF_THERMO)
 * sem adicionar dependências externas (portável C99 / AURIX TC4x).
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#if defined(DIF_ARPA)

#include "../../arpa_randcast.c"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    char log_json[512];
    snprintf(log_json, sizeof(log_json),
             "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[{\"data\":\"%s"
             "000000000000000000000000000000000000000000000000000000006875a360\"}]}",
             argv[1]);
    ARPAState st;
    ARPA_Init(&st);
    int ok = arpa_parse_randomness_log(&st, log_json);
    uint64_t bits = ok ? arpa_seed_bits(st.randomness) : 0ULL;
    double f = ok ? arpa_random_float(&st) : -1.0;
    printf("%d %llu %.17g\n", ok, (unsigned long long)bits, f);
    return 0;
}

#elif defined(DIF_CLUSTER)

#include "../../cluster_client.c"

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    uint32_t max_tokens = (uint32_t)strtoul(argv[1], NULL, 10);
    const char *json = argv[2];
    ChatResponse resp;
    cluster_parse_response(json, max_tokens, &resp);
    printf("%d %s %u %u %u\n",
           resp.ok ? 1 : 0,
           resp.finish_reason[0] ? resp.finish_reason : "-",
           resp.prompt_tokens,
           resp.completion_tokens,
           resp.total_tokens);
    return 0;
}

#elif defined(DIF_LIKELIHOOD)

#include "../../likelihood_kernel.c"

int main(void) {
    /* Exercita fundo puro e sinal via Likelihood_Analyze e imprime métricas */
    LikelihoodEvent ev[LIK_MAX_EVENTS];
    double s1[8] = {12, 15, 18, 21, 24, 27, 30, 34};
    double phi_c = 0.85;
    uint32_t k = 0;
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 8; j++) {
            ev[k].S1c = s1[j];
            ev[k].log10_S2c = ER_LOG10S2_MEAN0 + ER_S1_GAIN * s1[j] - 0.1 * (1.0 - phi_c);
            k++;
        }
    }
    LikelihoodResult bg = Likelihood_Analyze(ev, k, phi_c, 0xCACA);
    for (int j = 0; j < 8; j++) {
        ev[k].S1c = s1[j];
        ev[k].log10_S2c = NR_LOG10S2_MEAN0 + NR_S1_GAIN * s1[j] + 0.05 * (phi_c - 0.85);
        k++;
    }
    LikelihoodResult sig = Likelihood_Analyze(ev, k, phi_c, 0xCACA);
    printf("bg %.12g %.12g %.12g %.12g %.12g %d\n",
           bg.mu_hat, bg.p_value_local, bg.p_global,
           bg.significance_local, bg.significance_global, bg.is_signal ? 1 : 0);
    printf("sig %.12g %.12g %.12g %.12g %.12g %d\n",
           sig.mu_hat, sig.p_value_local, sig.p_global,
           sig.significance_local, sig.significance_global, sig.is_signal ? 1 : 0);
    return 0;
}

#elif defined(DIF_THERMO)

#include "../../thermodynamics_kernel.c"

int main(int argc, char **argv) {
    if (argc < 3 || ((argc - 1) % 2 != 0)) return 2;
    ThermoLedger l;
    memset(&l, 0, sizeof(l));
    for (int i = 1; i + 1 < argc; i += 2) {
        uint64_t e = strtoull(argv[i], NULL, 10);
        uint64_t b = strtoull(argv[i + 1], NULL, 10);
        thermo_add(&l, "step", e, b);
    }
    bool valid = thermo_ledger_monotonic(&l);
    printf("%llu %llu %d %d\n",
           (unsigned long long)l.total_energy,
           (unsigned long long)l.total_bits,
           l.landauer_breach ? 1 : 0,
           valid ? 1 : 0);
    return 0;
}

#else
#error "Defina um de DIF_ARPA, DIF_CLUSTER, DIF_LIKELIHOOD, DIF_THERMO"
#endif
