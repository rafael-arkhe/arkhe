/* =============================================================================
 * governance_common.h — Primitivas C99 compartilhadas dos kernels de governança
 * =============================================================================
 * Utilitários portáveis (somente biblioteca padrão C99, sem dependências de
 * host) para leitura leve de JSON e inspeção de vetores de 32 bytes.
 * Compatível com AURIX TC4x sob -DARKHE_BARE_METAL e -D__STDC_NO_ATOMICS__.
 * ============================================================================= */

#ifndef ARKHE_GOVERNANCE_COMMON_H
#define ARKHE_GOVERNANCE_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verifica se ao menos um byte do vetor de 32 bytes é não nulo. */
static inline bool arpa_bytes_nonzero(const uint8_t bytes[32]) {
    if (bytes == NULL) {
        return false;
    }
    uint8_t acc = 0u;
    for (size_t i = 0; i < 32u; i++) {
        acc |= bytes[i];
    }
    return acc != 0u;
}

/* Procura `"key":"<valor>"` em um payload JSON simples.
 * Retorna 1 se encontrado, 0 caso contrário. */
static inline int json_scan_string(const char *body, const char *key,
                                   char *out, size_t out_size) {
    if (out != NULL && out_size > 0u) {
        out[0] = '\0';
    }
    if (body == NULL || key == NULL || out == NULL || out_size == 0u) {
        return 0;
    }

    size_t key_len = strlen(key);
    const char *c = body;
    while ((c = strstr(c, key)) != NULL) {
        const char *before = c - 1;
        const char *after = c + key_len;
        if (before >= body && *before == '"' && *after == '"') {
            const char *sep = after + 1;
            while (*sep && (*sep == ' ' || *sep == '\t')) {
                sep++;
            }
            if (*sep == ':') {
                sep++;
                while (*sep && (*sep == ' ' || *sep == '\t')) {
                    sep++;
                }
                if (*sep == '"') {
                    size_t n = 0u;
                    sep++;
                    while (*sep && *sep != '"' && n + 1u < out_size) {
                        out[n++] = *sep++;
                    }
                    out[n] = '\0';
                    return 1;
                }
            }
        }
        c = after;
    }
    out[0] = '\0';
    return 0;
}

/* Procura `"key":<uint32>` (inteiro sem sinal sem aspas) em um payload JSON.
 * Retorna 1 se válido, 0 se ausente, -1 se negativo, malformado ou fora de uint32_t. */
static inline int json_scan_uint32(const char *body, const char *key, uint32_t *out) {
    if (body == NULL || key == NULL || out == NULL) {
        return 0;
    }

    size_t key_len = strlen(key);
    const char *c = body;
    while ((c = strstr(c, key)) != NULL) {
        const char *before = c - 1;
        const char *after = c + key_len;
        if (before >= body && *before == '"' && *after == '"') {
            const char *sep = after + 1;
            while (*sep && (*sep == ' ' || *sep == '\t')) {
                sep++;
            }
            if (*sep == ':') {
                sep++;
                while (*sep && (*sep == ' ' || *sep == '\t')) {
                    sep++;
                }
                if (*sep == '-') {
                    return -1;
                }
                if (*sep >= '0' && *sep <= '9') {
                    uint64_t val = 0ULL;
                    while (*sep >= '0' && *sep <= '9') {
                        val = (val * 10ULL) + (uint64_t)(*sep - '0');
                        if (val > (uint64_t)UINT32_MAX) {
                            return -1;
                        }
                        sep++;
                    }
                    *out = (uint32_t)val;
                    return 1;
                }
                return -1;
            }
        }
        c = after;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_GOVERNANCE_COMMON_H */
