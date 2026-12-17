/-
  AgievmSeams.lean
  SPDX-License-Identifier: MIT

  Módulo raiz de reexportação das provas formais std-only em Lean 4 das invariantes
  de costura (seams) do AGIEVM (Stages 0 a 3), alinhadas aos contratos canônicos em
  `rafael-arkhe/arkhe-chain/contracts/agievm/src/` e ao verificador externo S3 em
  `rafael-arkhe/quadratic-agi/tools/agievm_verifier/src/agievm_verifier/client.py`:

    - `AgievmSeams.ReasonCodes`: os 49 códigos canônicos de decisão (`ReasonCodes.sol`, incluindo Seam S6).
    - `AgievmSeams.ChatModel`: interface Stage 0 `IChatModel` (`Answer { read, reply, seed }`).
    - `AgievmSeams.ModelRegistry`: registro append-only e ciclo de vida de esquemas de prova.
    - `AgievmSeams.SafetyPlane`: precedência fail-closed, efeito colateral de janela em
      `evaluateAction` e irreversibilidade de `SAFETY_VETO`.
    - `AgievmSeams.ActionGate`: pipeline fail-closed com precedência L7 Seam S6 (`ActionGate._preflightAndExecute`).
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
