# concept-pca

Cobertura conceitual de um espaço de embeddings via PCA para o runtime ARKHE: quantos componentes principais explicam uma fração alvo da variância, além das similaridades médias de cosseno em pares entre conceitos.

## O que fornece

`pca_concept_coverage(embeddings, concepts, variance_threshold)` retorna um `ConceptCoverage`:

| Campo | Significado |
|---|---|
| `explained_variance_ratio` | variância acumulada dos componentes selecionados (`= coverage`) |
| `n_components` | número de componentes necessários para atingir o limiar |
| `coverage` | mesma razão — variância capturada pelos componentes selecionados |
| `concept_similarities` | similaridade média de cosseno por conceito em relação a todos os outros |

### Comportamento

- **Centralização:** subtração da média por linha (média amostral por atributo) antes da SVD — `row_mean()` de `nalgebra 0.33` retorna diretamente a linha 1×D.
- **Caso degenerado:** se a variância total for `< 1e-12`, retorna cobertura `0.0` com zero componentes.
- **Similaridades:** cosseno sobre os embeddings **originais** (não os centralizados), limitado a `≥ 0`, ignorando vetores de norma zero.

## Exemplo

```rust
use nalgebra::DMatrix;
use concept_pca::pca_concept_coverage;

// 4 concepts in 3D, rows = embeddings
let embeddings = DMatrix::from_row_slice(4, 3, &[
    1.0, 0.0, 0.0,
    0.0, 1.0, 0.0,
    0.0, 0.0, 1.0,
    0.5, 0.5, 0.5,
]);
let concepts = vec!["x".into(), "y".into(), "z".into(), "mix".into()];

let cov = pca_concept_coverage(&embeddings, &concepts, 0.9).unwrap();
println!("coverage: {:.4}, components: {}", cov.coverage, cov.n_components);
for (name, sim) in &cov.concept_similarities {
    println!("{name}: {sim:.4}");
}
```

## Garantias

- Depende apenas de `nalgebra` e `serde` (+ `approx` em desenvolvimento).
- Sem blocos `unsafe`.
- Retorna `Err` em entrada vazia ou divergência entre o número de embeddings e o número de nomes de conceitos (sem truncamento silencioso).

## Licença

MIT OR Apache-2.0
