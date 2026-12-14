# arkhe-potts

Núcleo enxuto e honesto de modelo de Potts em Rust usando apenas `std`: **energia**, **estatística de Boltzmann** exata e **inferência MAP** sobre configurações discretas.

Esta é a peça que a seção *EffieDes* do documento "Arkhe + Protein Design" sugeria, mas nunca implementou de fato. Aquele esboço em Lean tinha um bug fatal — seu `potts_energy` nunca referenciava a configuração `σ`, de modo que a energia de uma sequência não dependia da sequência, tornando sem sentido o código de MAP/probabilidade acima dele. Aqui a energia depende genuinamente de cada posição, e a corretude é **verificada contra um oráculo de verdade fundamental**, não apenas afirmada.

## Convenção de energia

Para `σ = (σ_0, …, σ_{n-1})`, cada `σ_i ∈ {0, …, q-1}`:

```
E(σ) = - Σ_i h_i(σ_i)  -  Σ_{i<j} J_{ij}(σ_i, σ_j)
```

`P(σ) = exp(-β E(σ)) / Z`. Menor energia ⇒ maior probabilidade, portanto a inferência MAP é `argmin_σ E(σ)`.

## O que é real aqui

| Método | O que faz | Como é verificado |
| --- | --- | --- |
| `energy` | Campos + acoplamentos em pares para o `σ` real | Calculado manualmente em um modelo 2×2 |
| `partition_function` / `probability` | `Z` e `P(σ)` exatos por enumeração | Probabilidades somam 1; `Z` coincide com soma manual |
| `map_exact` / `map_exact_constrained` | `argmin E` exaustivo, o oráculo de verdade fundamental | Validado contra enumeração independente |
| `map_icm` / `map_icm_restarts` | Iterated Conditional Modes — heurística escalável | Descida monótona; recupera `map_exact` em 50 instâncias aleatórias |
| `Constraint::{Fixed,Equal,NotEqual}` | Restrições rígidas (ex.: simetria `σ_0 == σ_3`) | Viabilidade e detecção de conjunto inviável testadas |

Métodos exaustivos recusam execução acima de `q^n = 50_000_000` (retornando `StateSpaceTooLarge`) em vez de travar; a heurística continua executando em qualquer tamanho. A aleatoriedade da heurística usa um gerador SplitMix64 com seed, tornando `map_icm_restarts(seed, restarts)` totalmente determinístico — sem dependência de `rand`.

## O que *não* é

Sem alfabeto de aminoácidos, sem binding `toulbar2`, sem BLOSUM62, sem números de secreção. Esses eram placeholders no documento original (constantes fixas disfarçadas de resultados). Este crate é o núcleo matemático honesto que todos assumiam: uma energia de Potts correta e um solver MAP confiável porque um oráculo de força bruta o verifica. Conectar um alfabeto real de sequências ou um solver externo de CSP ponderado é uma etapa posterior separada.

## Execução

```bash
cargo test
```
