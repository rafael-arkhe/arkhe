# lean_specs — Especificações de isomorfismo de banda verificadas em máquina

Enunciados formais para o **modelo de banda / costura** do hipergrafo Arkhe, verificados pelo provador de teoremas Lean (Lean 4.32.2, `lean` + `lake 5.0.0` via `elan`).

Sem Mathlib, sem `omega`, sem `native_decide` — toda prova é descarregada por raciocínio elementar de igualdade, de modo que cada arquivo compila com uma única invocação `lean <arquivo>`.

## Arquivos

| Arquivo | Enunciado | Verificado |
|---|---|---|
| `band_iso_core.lean` | `bandIso` abstrato: para setoides `Sx`, `Sd` e um representante de costura `inj : D -> X`, `hcov` (todo sítio é coberto módulo `Sx`) + `hfaith` (a relação de órbita restrita é exatamente `Sd`) produz um `Iso (Quotient Sd) (Quotient Sx)` genuíno — sem `sorry`. | `lean band_iso_core.lean` → exit 0 |
| `band_iso_lattice.lean` | Instanciação concreta no reticulado finito `D = X = Fin 3` com congruência discreta. Ambas as hipóteses descarregadas; produz `bandIsoLattice : Band.Iso (Quotient discrete) (Quotient discrete)`. | `lean band_iso_lattice.lean` → exit 0 |

## Por que isso importa (impacto nos invariantes)

- A banda/costura é a regra de colagem que torna bem-definido um sítio de reticulado "tipo Möbius". O lema abstrato fixa exatamente quais dois fatos a construção exige (`hcov`, `hfaith`), e o arquivo concreto demonstra que esses fatos são *verificáveis*, não assumidos.
- Substitui os arquivos `.lean` anteriores com stubs `sorry` neste projeto por enunciados verificados, em conformidade com os invariantes de Simplicidade e Integridade.

## Reprodução

```sh
lean band_iso_core.lean     # exit 0
lean band_iso_lattice.lean  # exit 0
```

Toolchain: Lean 4.32.2 (x86_64-w64-windows-gnu), Lake 5.0.0-src+f3b06c7.
