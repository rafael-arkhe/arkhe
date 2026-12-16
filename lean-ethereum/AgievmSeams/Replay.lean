/-
  AgievmSeams/Replay.lean
  SPDX-License-Identifier: MIT

  Modelo formal de `replay()` S3 desacoplado de `SafetyPlane` e `ActionGate`,
  alinhado ao verificador externo em
  `rafael-arkhe/quadratic-agi:tools/agievm_verifier/src/agievm_verifier/client.py:L155-L184`.
-/

import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry

namespace AgievmSeams

/-- Reexecução determinística S3 direta sobre `ModelRegistry.resolve` e `IChatModel.replay`.
    Não consulta `SafetyPlane` nem `ActionGate`, garantindo auditoria independente após
    rotações de `activeModelId`, vetos de segurança ou depreciação de esquemas de prova. -/
def replay
    (registry : ModelRegistry)
    (model_id : ModelId)
    (prompt : Prompt)
    (chat_seed : Seed) : Option Answer :=
  match registry.resolve model_id with
  | none => none
  | some entry => some (entry.model.replay prompt chat_seed)

end AgievmSeams
