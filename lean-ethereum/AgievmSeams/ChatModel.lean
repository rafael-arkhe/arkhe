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

/-- `IChatModel.chat` sempre ecoa o `prompt` original no campo `Answer.read`. -/
theorem ChatModel.chat_read_eq_prompt (model : ChatModel) (prompt : Prompt) :
    (model.chat prompt).read = prompt := rfl

/-- `IChatModel.replay` sempre ecoa o `prompt` original em `Answer.read`. -/
theorem ChatModel.replay_read_eq_prompt (model : ChatModel) (prompt : Prompt) (seed : Seed) :
    (model.replay prompt seed).read = prompt := rfl

/-- `IChatModel.replay` sempre ecoa a `seed` fornecida em `Answer.seed`. -/
theorem ChatModel.replay_seed_eq_input (model : ChatModel) (prompt : Prompt) (seed : Seed) :
    (model.replay prompt seed).seed = seed := rfl

/-- `IChatModel.replay` é determinístico para `model`, `prompt` e `seed` fixos. -/
theorem ChatModel.replay_deterministic
    (model : ChatModel)
    (prompt₁ prompt₂ : Prompt)
    (seed₁ seed₂ : Seed)
    (h_prompt : prompt₁ = prompt₂)
    (h_seed : seed₁ = seed₂) :
    model.replay prompt₁ seed₁ = model.replay prompt₂ seed₂ := by
  subst h_prompt
  subst h_seed
  rfl

/-- Reexecutar `replay(prompt, ans.seed)` após `ans := chat(prompt)` produz exatamente `ans`. -/
theorem ChatModel.replay_after_chat_eq_chat (model : ChatModel) (prompt : Prompt) :
    model.replay prompt (model.chat prompt).seed = model.chat prompt := rfl

private def sampleChatModel : ChatModel :=
  { modelCard := "agievm-stage0-card-v1"
    seedFor := fun p => p.length + 7
    infer := fun p s => "reply:" ++ p ++ "#" ++ toString s }

example : (sampleChatModel.chat "ola").read = "ola" := by decide
example : (sampleChatModel.chat "ola").seed = 10 := by decide
example : sampleChatModel.replay "ola" (sampleChatModel.chat "ola").seed = sampleChatModel.chat "ola" := by decide
example : sampleChatModel.card = "agievm-stage0-card-v1" := by decide

end AgievmSeams
