import nuclei.FieldStabilityTLCSpec

/-!
Núcleo do pacote `nuclei`: reexporta o modelo finito TLC→Lean (I517–I523).

Origem: spec TLA+ `ArkheCoherenceLedger` (bloco 1000, TLC PASS). Redução
assumida: instância finita `MaxWindows = 4`; finitude declarada como hipótese
de cada teorema (nunca fato infinito).
-/