/-
  GenerateAcalVectors.lean
  SPDX-License-Identifier: MIT

  Ponto de entrada executável para `generate_acal_vectors`, separado da
  biblioteca `AcalEpistemic` para evitar colisão de `_root_.main` quando
  `GenerateVectors` importa `AcalEpistemic`.
-/
import AcalEpistemic

def main : IO Unit :=
  IO.print AcalEpistemic.renderAcalVectorsJson
