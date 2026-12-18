/-
  AgievmSeams.lean
  SPDX-License-Identifier: MIT

  Módulo raiz de reexportação das provas formais std-only em Lean 4 das invariantes
  de costura (seams) do AGIEVM (Stages 0 a 3), alinhadas aos contratos canônicos em
  `rafael-arkhe/arkhe-chain/contracts/agievm/src/` e ao verificador externo S3 em
  `rafael-arkhe/quadratic-agi/tools/agievm_verifier/src/agievm_verifier/client.py`:

    - `AgievmSeams.ReasonCodes`: os 64 códigos canônicos de decisão (`ReasonCodes.sol`,
      incluindo OpenAC+ G0, alegações AEGIS, L7, Seam S6, `G_FAIL`,
      `REJECTED_SEAM_S7_MISSING` e `REJECTED_SEAM_S7_FAILED`).
    - `AgievmSeams.ChatModel`: interface Stage 0 `IChatModel` (`Answer { read, reply, seed }`).
    - `AgievmSeams.ModelRegistry`: registro append-only e ciclo de vida de esquemas de prova.
    - `AgievmSeams.SafetyPlane`: precedência fail-closed, `require_registered_claim`, efeito colateral de janela em
      `evaluateAction` e irreversibilidade de `SAFETY_VETO`.
    - `AgievmSeams.ActionGate`: pipeline fail-closed com OpenAC+ G0 (etapas 0 e 7), precedência L7 Seam S6
      (`ActionGate._preflightAndExecute`), conjunção `S3 && S7 -> E_EXEC` e curto-circuito
      `G0-G4 -> G_FAIL`.
    - `AgievmSeams.Replay`: reexecução S3 direta e desacoplada de `SafetyPlane`/`ActionGate`.

  Compatível com: Lean 4 (v4.32.0) — apenas biblioteca padrão, sem Mathlib,
  zero `sorry`, zero `admit` e zero axiomas customizados.
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry
import AgievmSeams.SafetyPlane
import AgievmSeams.ActionGate
import AgievmSeams.Replay
