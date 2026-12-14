# ARKHE Monorepo

Runtime constitucional em contêineres para sistemas de IA escaláveis. Este repositório documenta e implementa o sistema operacional ARKHE: cada substrato selado, cada invariante verificado, cada ação ancorada na cadeia temporal.

**Status:** CANONIZED_CLEAN — o workspace compila em `rustc 1.94.0`, núcleo Lean 4.33.1, sem `sorry` e sem placeholders nos crates críticos de apresentação.

## Pacotes críticos (2026)

Estas são as fundações compiláveis e verificadas para identidade pós-quântica e segurança de IA executável:

| Pacote | Papel |
|---|---|
| [`packages/arkhe-pqc`](packages/arkhe-pqc/README.md) | FIPS 203 ML-KEM + FIPS 204 ML-DSA em Rust puro, `#![deny(unsafe_code)]` |
| [`packages/identity`](packages/identity/README.md) | BIP39 → ML-DSA-65 via HKDF-SHA3-256, `did:arkhe` |
| [`services/safe-core`](services/safe-core/README.md) | Watchdog gRPC antialucinação (`vibe = broadcast × weak_closure`), `SetRegime`/`DeepSleep` |
| [`packages/arkhe-safe-manifold`](packages/arkhe-safe-manifold/README.md) | Variedade segura (fronteira/região de escape) + governança de consciência dispositivo↔host (C-01..C-08) |
| [`packages/arkhe-observability`](packages/arkhe-observability/README.md) | Ponte de observabilidade somente leitura + raiz de confiança de hardware `TpmAnchor` (NCrypt/CNG) |

## Verificação formal

- Núcleo Lean 4 em `src/lean/` — kernel 4.33.1, **sem Mathlib, sem `sorry`**: `I511–I523` (estabilidade/coerência de campo), `I647–I649` (monotonicidade de severidade da variedade segura, modo, desempate conservador).
- Especificação TLA+ `ArkheCoherenceLedger` (`packages/arkhe-field-stability/spec/`), validada com TLC.
- `CoherenceLedger` somente acréscimo em SHA3-256 com Gravity-1 nativo (rejeita timestamps não monotônicos).

## Compilação e verificação

```bash
cargo build --workspace
cd src/lean/nuclei && lake build
```

> Nota de toolchain: `packages/arkhe-ia-dtn` / `packages/arkhe-core` ficam fora do workspace porque `hardy-bpv7 0.6.0` exige `rustc ≥ 1.95` (a toolchain atual é 1.94). Todos os demais pacotes compilam.

## Compromissos de honestidade

Este repositório nunca reivindica artefatos que não existam aqui. **Não** há `RealTpmProvider`/tss-esapi, **não** há "kernel de segurança infalível"/`barrier_is_unfireable` e **não** há malha IBC/Tendermint. Placeholders (`todo!()`/`PLACEHOLDER`) existem apenas no código adaptador em `catedral_deps/` / `catedral_os_v304`, nunca nos pacotes listados acima.

## Licença

Dupla MIT / Apache-2.0 (núcleo). Consulte o `Cargo.toml` de cada pacote.

---
*"A Catedral é o pensamento do Arquiteto materializado."*
