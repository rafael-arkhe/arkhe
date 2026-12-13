# spectral-core

Núcleo de análise espectral para o runtime ARKHE — SVD incremental, análise de Laplaciano/Fiedler em DAGs, alinhamento ortogonal (Procrustes) de chaves e guarda de formato wire ML-DSA-65, construído sobre `nalgebra 0.33`.

> **Honestidade de design:** este crate **não** afirma que um método espectral é confiável apenas porque um autovalor está separado por uma tolerância. A API de Laplaciano expõe `is_fiedler_unique` (unicidade matemática) **e** `is_fiedler_reliable` (estabilidade numérica frente a `ε_mach·λ_max`) e só retorna um vetor de Fiedler quando **ambos** são verdadeiros — caso contrário retorna `None`, impedindo que chamadores usem silenciosamente uma partição corrompida.

## Módulos

| Módulo | O que fornece |
|---|---|
| `svd` | `IncrementalSVD` — Brand (2006) + reortogonalização periódica de Zhang (2022); entropia (base 2), posto efetivo, `spectral_state()`, `reconstruct()` |
| `laplacian` | `build_symmetrized_laplacian`, `analyze_laplacian`, `fiedler_partition`, `check_dag_health`, `FIEDLER_RELIABILITY_KAPPA` |
| `procrustes` | `align_keys` (Kabsch, tratamento de reflexões), `key_compatibility_error` |
| `ml_dsa_guard` | `ml_dsa_65_offsets` — offsets canônicos FIPS 204 ML-DSA-65 em wire (c̃=48, z=3200, h=61, total 3309) |
| `error` | `SpectralError` |

## Análise de Laplaciano

```rust
use nalgebra::DMatrix;
use spectral_core::laplacian::{build_symmetrized_laplacian, analyze_laplacian, check_dag_health};

let lap = build_symmetrized_laplacian(5, &[(0,1),(1,2),(2,3),(3,4)]);
let a = analyze_laplacian(&lap).unwrap();

println!("λ₂ (algebraic connectivity): {}", a.algebraic_connectivity);
println!("unique: {}, reliable: {}", a.is_fiedler_unique, a.is_fiedler_reliable);

// fiedler_vector is Some ONLY when unique AND reliable
if let Some(v) = &a.fiedler_vector {
    println!("fiedler vector: {v}");
}
```

### Por que `is_fiedler_reliable`?

O fato de `λ₂` ser matematicamente simples é necessário, mas não suficiente. Em um haltere `K₃-ε-K₃` com `ε=1e-9`, o solver retorna um vetor numericamente indistinguível do vetor constante (`λ₂ ≈ ε_mach·λ_max`). O critério `λ₂ > FIEDLER_RELIABILITY_KAPPA · ε_mach · λ_max` (κ = 3e6) separa os regimes:

| ε | λ₂ | λ₂/(ε_mach·λ_max) | Confiável |
|---|---|---|---|
| 1e-8 | ~6.7e-9 | ~1e7 | ✅ sim |
| 1e-9 | ~6.7e-10 | ~1e6 (fronteira) | ❌ não |

Calibrado empiricamente; consulte `test_severe_bottleneck_api_reflects_numerical_reality`.

## Garantias

- Depende apenas de `nalgebra`, `thiserror`, `serde` (+ `approx` em desenvolvimento).
- Sem blocos `unsafe`.
- Quando um resultado é numericamente questionável, a API retorna `None` ou um alerta explícito em vez de fabricar um número.

## Exemplo: saúde de DAG

```rust
use spectral_core::laplacian::*;

let lap = build_symmetrized_laplacian(4, &[(0, 1), (2, 3)]); // disconnected
let a = analyze_laplacian(&lap).unwrap();
assert!(check_dag_health(&a, 0.1).is_some()); // low connectivity alert
```

## Licença

MIT OR Apache-2.0
