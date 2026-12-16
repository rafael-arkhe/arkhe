/-
  AgievmSeams/ChatModel.lean
  SPDX-License-Identifier: MIT

  Interface canônica ChatEVM conforme o whitepaper (Stage 0), alinhada a
  `rafael-arkhe/arkhe-chain:contracts/agievm/src/IChatModel.sol`.
-/

namespace AgievmSeams

/-- Identificador canônico de modelo no registro append-only (`bytes32` em Solidity). -/
abbrev ModelId := String

/-- Entrada textual enviada a `IChatModel.chat` ou `IChatModel.replay` (`bytes`). -/
abbrev Prompt := String

/-- Saída textual produzida pelo modelo (`bytes`). -/
abbrev Reply := String

/-- Semente determinística usada na geração e no replay de respostas (`bytes32`). -/
abbrev Seed := Nat

/-- Resposta canônica de `IChatModel.sol` (`struct Answer { bytes read; bytes reply; bytes32 seed; }`). -/
structure Answer where
  read : Prompt
  reply : Reply
  seed : Seed
  deriving Repr, DecidableEq, BEq

/-- Modelo determinístico compatível com `IChatModel` (`chat`, `replay`, `card`). -/
structure ChatModel where
  modelCard : String
  seedFor : Prompt → Seed
  infer : Prompt → Seed → Reply

/-- Invoca `IChatModel.chat(prompt)`, gerando `seed` e ecoando `read := prompt`. -/
def ChatModel.chat (model : ChatModel) (prompt : Prompt) : Answer :=
  let generatedSeed := model.seedFor prompt
  { read := prompt
    reply := model.infer prompt generatedSeed
    seed := generatedSeed }

/-- Invoca `IChatModel.replay(prompt, seed)`, ecoando `read := prompt` e `seed := seed`. -/
def ChatModel.replay (model : ChatModel) (prompt : Prompt) (seed : Seed) : Answer :=
  { read := prompt
    reply := model.infer prompt seed
    seed := seed }

/-- Retorna os metadados declarativos do modelo (`IChatModel.card()`). -/
def ChatModel.card (model : ChatModel) : String :=
  model.modelCard

end AgievmSeams
