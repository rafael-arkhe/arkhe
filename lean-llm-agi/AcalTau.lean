/-
  AcalTau.lean
  SPDX-License-Identifier: MIT

  Formalização estrutural da disciplina epistemológica `τ` e dos pré-requisitos
  de ablação do protocolo ACAL (sem axiomas fenomenais e sem dependência de Mathlib).

  Espelha diretamente o contrato Rust/Python de `acal-ipc/v2`:
  - `TauEpistemicStatus` (5 rótulos canônicos da disciplina `τ`);
  - `AcalProvenance` (`inMemorySimulation` vs. `hardwareAttested`);
  - `AcalProvenance.validateTau` em modo estritamente fail-closed;
  - piso mínimo de seeds determinísticas (`minBaselineSeeds = 20`) e
    configuração canônica (`canonicalBaselineSeeds = 32`).
-/

namespace Arkhe.AcalTau

/-- Classificação epistemológica explícita (disciplina `τ`) associada a métricas,
    limiares e telemetria ACAL. -/
inductive TauEpistemicStatus where
  | confirmado
  | reportado
  | derivado
  | hipotese
  | naoEncontrado
  deriving Repr, DecidableEq, BEq

namespace TauEpistemicStatus

/-- Rótulo textual canônico (em `pt-BR`) da disciplina `τ`. -/
def asLabel : TauEpistemicStatus → String
  | .confirmado    => "CONFIRMADO"
  | .reportado     => "REPORTADO"
  | .derivado      => "DERIVADO"
  | .hipotese      => "HIPÓTESE"
  | .naoEncontrado => "NÃO ENCONTRADO"

end TauEpistemicStatus

/-- Proveniência estrutural obrigatória da telemetria ACAL no envelope `acal-ipc/v2`.
    Separa telemetria simulada em memória de medições com atestação de hardware. -/
inductive AcalProvenance where
  /-- Telemetria produzida por simulação determinística em memória.
      Nunca pode carregar `TauEpistemicStatus.confirmado`. -/
  | inMemorySimulation
  /-- Telemetria respaldada por atestação criptográfica de hardware com digest não vazio. -/
  | hardwareAttested (attestationDigest : String)
  deriving Repr, DecidableEq, BEq

/-- Número mínimo obrigatório de seeds determinísticas para derivação estatística
    multi-seed do baseline ACAL (`n >= 20`). -/
def minBaselineSeeds : Nat := 20

/-- Número canônico de seeds determinísticas usado no baseline reproduzível (`n = 32`). -/
def canonicalBaselineSeeds : Nat := 32

/-- Versão canônica do esquema IPC cross-language ACAL. -/
def acalIpcSchemaVersion : String := "acal-ipc/v2"

/-- Verifica se uma cadeia de caracteres contém ao menos um caractere não-espaço. -/
def hasNonWhitespaceChar (s : String) : Bool :=
  s.any (fun c => !c.isWhitespace)

namespace AcalProvenance

/-- Identificador textual canônico da proveniência no envelope `acal-ipc/v2`. -/
def asLabel : AcalProvenance → String
  | .inMemorySimulation => "in_memory_simulation"
  | .hardwareAttested _ => "hardware_attested"

/-- Valida a compatibilidade epistemológica (`τ`) com a proveniência declarada
    em modo estritamente fail-closed:
    - `inMemorySimulation` aceita apenas `derivado` ou `hipotese`;
    - `hardwareAttested digest` exige `digest` não vazio (após ignorar espaços). -/
def validateTau (provenance : AcalProvenance) (tauStatus : TauEpistemicStatus) : Bool :=
  match provenance with
  | .inMemorySimulation =>
    match tauStatus with
    | .derivado | .hipotese => true
    | .confirmado | .reportado | .naoEncontrado => false
  | .hardwareAttested digest =>
    hasNonWhitespaceChar digest

end AcalProvenance

/-- Verifica o requisito estrutural mínimo de seeds determinísticas (`n >= 20`). -/
def hasSufficientSeeds (seedCount : Nat) : Bool :=
  decide (minBaselineSeeds ≤ seedCount)

/-- Valida conjuntamente proveniência, rótulo `τ` e quantidade de seeds em modo fail-closed. -/
def isValidAcalClaim
    (provenance : AcalProvenance)
    (tauStatus : TauEpistemicStatus)
    (seedCount : Nat) : Bool :=
  provenance.validateTau tauStatus && hasSufficientSeeds seedCount

end Arkhe.AcalTau
