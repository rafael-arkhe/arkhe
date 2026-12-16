/*
 * zeno_params.h — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)
 * Fonte canônica: zeno_params.json
 * Gerador: python3 tools/scripts/sync_zeno_params.py --generate
 * NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.
 */

#ifndef ZENO_PARAMS_H
#define ZENO_PARAMS_H

#define ZENO_TARGET_RATIO    0.618
#define ZENO_TOLERANCE       0.01
#define ZENO_RESTORE_PHI_C   0.70
#define ZENO_RESTORE_RATIO   0.70
#define ZENO_RESTORE_ENTROPY 0.30
#define ZENO_VETO_THRESHOLD  (ZENO_TARGET_RATIO - ZENO_TOLERANCE)

#endif /* ZENO_PARAMS_H */
