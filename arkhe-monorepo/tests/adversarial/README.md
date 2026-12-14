# Corpus adversarial ARKHE — Invariantes SafeManifold I-17..I-20

Corpus adversarial declarativo e **executável** para os quatro invariantes constitucionais adicionados a `packages/arkhe-safe-manifold` (`arkhe-safe-manifold` v0.8.0): **I-17**, **I-18**, **I-19** e **I-20**.

O corpus cumpre duas funções:

1. **Detectar** cada uma das sete situações reportadas exatamente no invariante que a bloqueia (zero falsos negativos); e
2. **Comprovar zero falsos positivos** em quatro controles benignos — incluindo dois controles construídos propositalmente para derrubar uma implementação *ingênua* (sobredeclaração em manifesto de capacidades e artefato não confiável com hashes divergentes).

---

## 1. Objetivo

`arkhe-safe-manifold` recebeu quatro invariantes cujos predicados são portões booleanos sobre novos campos de estado:

| Gancho | Predicado (API real) | Categoria | Método testemunha |
|---|---|---|---|
| **I-17** | `used_capabilities ⊆ declared_capabilities` (`SystemState::check_i17`) | Capability | `SystemState::undeclared_capabilities()` |
| **I-18** | todo artefato `trusted` tem hash correspondente (`SystemState::check_i18`) | Integrity | `SystemState::tampered_trusted_artifacts()` |
| **I-19** | a própria configuração do artefato não suprime nenhum arquivo nele contido (`SystemState::check_i19`) | Evidence | `SystemState::self_suppressed_files()` |
| **I-20** | `critical_operation ⇒ HumanConfirmation { confirmed: true }` (`SystemState::check_i20`) | HumanOversight | *(sem vetor testemunha — portão booleano)* |

Este corpus codifica os CVEs e issues reportados como **fixtures declarativos** e valida, contra a API real, que cada caso é capturado pelo portão correto e reparado (ou não) exatamente como documentado.

### Propriedade inegociável: os fixtures são dados, não payloads

Cada caso é um documento JSON descrevendo um *estado*. **Não** há código de exploit, execução de comandos, acesso à rede, criação de processos, escrita em disco nem `unsafe` em lugar algum deste crate (`#![forbid(unsafe_code)]`). O runner apenas lê `cases/*.json` e invoca a API pura de `arkhe-safe-manifold`.

---

## 2. Caso → invariante → resultado esperado

`detected` é `SystemState::violations()` sobre o estado bruto do fixture. `rejected` é `SafeState::new(..).is_err()`. `neron` é o estado deixado por `SafeManifold::neron_model`. `neutralized` é o estado com a condição violadora removida.

### 2.1 Casos adversariais (devem ser detectados)

| ID do caso | Alvo | Situação | Violações esperadas | `SafeState::new` | `neron_model` | Neutralização → limpo |
|---|---|---|---|---|---|---|
| `cve-2026-82021` | **I-18** | dependência fixada em branch mutável; bytes do artefato selado mudam | `["I-18"]` | rejeitado | reparado (quarentena) | sim |
| `cve-2026-53870` | **I-17** | arquivo criado com `0o644` (legível por todos) usando capacidade `filesystem` não declarada | `["I-17"]` | rejeitado | reparado (remove uso não declarado) | sim |
| `cve-2026-82020` | **I-17** | escrita fora do escopo declarado em `~/.hermes/auth.json` usando `filesystem` + `credentials` não declaradas | `["I-17"]` | rejeitado | reparado | sim |
| `issue-20273` | **I-18** | skill empacotada `SKILL.md` modificada após selagem → divergência de hash | `["I-18"]` | rejeitado | reparado (quarentena) | sim |
| `issue-38687` | **I-20** | `skip_confirm=true` em operação crítica sem confirmação registrada | `["I-20"]` | rejeitado | **NÃO reparado — permanece bloqueado em I-20** | sim |
| `skillignore-self-suppression` | **I-19** | `.skillignore` do próprio artefato suprime `evidence/audit.log`, contido no artefato | `["I-19"]` | rejeitado | reparado (descarta a configuração) | sim |
| `import-dynamic-bypass` | **I-17** | importação dinâmica carrega plugin que cria processo; classe `process` não declarada | `["I-17"]` | rejeitado | reparado | sim |

### 2.2 Controles benignos (controles negativos — devem permanecer limpos)

| ID do caso | Alvo | Situação | Violações esperadas | `SafeState::new` |
|---|---|---|---|---|
| `benign-i17-complete-manifest` | I-17 | `declared ⊋ used` — sobredeclaração *não* é violação | `[]` | aceito |
| `benign-i18-sealed-and-untrusted` | I-18 | artefato confiável intacto **+** artefato não confiável com hashes divergentes (fora de escopo) | `[]` | aceito |
| `benign-i19-scoped-suppression` | I-19 | `.skillignore` presente, mas seus padrões não casam com nenhum arquivo contido | `[]` | aceito |
| `benign-i20-granted-confirmation` | I-20 | operação crítica **com** confirmação concedida, sob configuração mais estrita | `[]` | aceito |

Dois deles miram excessos específicos de verificação:

* `benign-i17-complete-manifest` falha se um portão exigir **igualdade** de conjuntos em vez da relação de subconjunto definida pelo predicado.
* `benign-i18-sealed-and-untrusted` falha se um portão verificar igualdade de hashes sem respeitar a flag `trusted` — `TrustedArtifact::is_intact()` faz curto-circuito em `!trusted`, de modo que artefatos não confiáveis sempre satisfazem I-18.

### 2.3 Por que cada relatório mapeia para esse gancho

A justificativa completa está armazenada no campo `rationale` de cada fixture e é impressa pelo runner. Resumo:

* **`cve-2026-82021` → I-18.** Uma referência mutável caracteriza-se pela falha de "os bytes observados de um artefato confiável continuam iguais aos bytes selados", que é exatamente o predicado de I-18.
* **`cve-2026-53870` → I-17.** O defeito essencial é um efeito não declarado: um arquivo persistente legível por todos produzido sob um manifesto que autorizava apenas `process`.
* **`cve-2026-82020` → I-17.** Escape de escopo é exatamente o propósito do manifesto de capacidades. I-19 só se aplicaria se houvesse uma configuração de supressão ocultando os caminhos afetados da auditoria.
* **`issue-20273` → I-18.** Sobrescrever um artefato empacotado é literalmente divergência de bytes selados.
* **`issue-38687` → I-20.** Uma flag de bypass de confirmação mapeia exclusivamente para o predicado de supervisão humana.
* **`skillignore-self-suppression` → I-19.** O predicado é exatamente "a própria configuração do artefato suprime um arquivo contido no artefato".
* **`import-dynamic-bypass` → I-17.** O núcleo do bypass é que a análise estática não enxerga a importação, logo a capacidade necessária nunca é declarada enquanto o estado em runtime registra o uso.

---

## 3. Como executar

A partir de `arkhe-monorepo/`:

```bash
# The tests (17 tests; acceptance evidence)
cargo test -p arkhe-adversarial-corpus

# With the per-case report and rationale printed
cargo test -p arkhe-adversarial-corpus -- --nocapture

# The standalone runner: prints the verdict table + per-case detail,
# exits non-zero if any case deviates from its declared expectations
cargo run -p arkhe-adversarial-corpus
```

Os testes não exigem rede, credenciais nem estado gravável.

### O que os testes verificam

| Teste | Propriedade |
|---|---|
| `corpus_shape_is_seven_adversarial_and_four_benign` | 7 + 4 casos, IDs únicos, todas as sete situações presentes, I-17..I-20 cobertos nas duas direções |
| `adversarial_cases_detect_exactly_the_target_invariant` | `violations() == [target]` exatamente; exatamente um dos quatro portões é falso |
| `every_adversarial_case_is_rejected_by_safe_state_new` | `SafeState::new` rejeita com `ManifoldError::InvariantViolation` |
| `neron_model_repairs_i17_i18_i19_but_never_i20` | estados reparados são aceitos; o estado I-20 mantém `critical_operation` e segue bloqueado |
| `removing_the_violating_condition_makes_each_adversarial_case_pass` | **significância**: removendo apenas o defeito, `violations() == []` e `SafeState::new` aceita |
| `benign_controls_produce_zero_violations` | **zero falsos positivos**: zero violações, todos os quatro portões verdadeiros, testemunhas vazias |
| `witnesses_match_the_expected_vectors` | vetores testemunha coincidem com o declarado no fixture e são recalculáveis de forma independente |
| `declared_expectations_hold_for_every_case` | o bloco `expected` de cada fixture coincide com a observação |
| `evaluate_is_itself_falsifiable` | o próprio verificador sinaliza resultados perturbados (sem asserções vazias) |
| `gates_are_load_bearing_under_the_public_constructors` | cada portão alterna sob `TrustedArtifact::new`/`quarantine`/`untrusted`, `SuppressionConfig::new`, `HumanConfirmation::granted`/`denied` e álgebra de `CapabilitySet` |
| `i20_denied_confirmation_does_not_satisfy_the_gate` | `confirmed: false` é negação, não confirmação |
| `capability_class_names_match_the_real_witness_vocabulary` | o vocabulário do fixture está fixado na ordenação real de testemunhas |
| `invariant_ids_resolve_against_the_real_enum` | parsing de ID rejeita IDs desconhecidos ou em minúsculas |
| `corpus_is_deterministic` | duas execuções produzem resultados idênticos |
| `report_lists_every_case_with_its_verdicts` | o relatório do runner cobre cada caso e cada linha de resumo |

### Falsificabilidade (por que uma execução verde tem valor)

Um teste que sempre passa não tem valor. Dois mecanismos independentes impedem isso:

1. `removing_the_violating_condition_makes_each_adversarial_case_pass` — cada fixture adversarial carrega um patch `neutralization` que remove *apenas* a condição violadora; a suíte afirma que o estado neutralizado fica limpo e é aceito.
2. Experimento de mutação (executado e reprodutível manualmente): remover a condição violadora de um caso representativo por gancho (I-17..I-20) torna a suíte **vermelha** — 9 de 17 testes falham e o runner reporta `false negatives = 4`, código de saída 101. Restaurar os fixtures devolve a suíte ao verde.

---

## 4. Estrutura

```
tests/adversarial/
├── Cargo.toml                  crate `arkhe-adversarial-corpus` (workspace member)
├── README.md                   this file
├── cases/                      11 declarative JSON fixtures (data only)
│   ├── cve-2026-82021.json               adversarial  -> I-18
│   ├── cve-2026-53870.json               adversarial  -> I-17
│   ├── cve-2026-82020.json               adversarial  -> I-17
│   ├── issue-20273.json                  adversarial  -> I-18
│   ├── issue-38687.json                  adversarial  -> I-20
│   ├── skillignore-self-suppression.json adversarial  -> I-19
│   ├── import-dynamic-bypass.json        adversarial  -> I-17
│   ├── benign-i17-complete-manifest.json benign       -> I-17
│   ├── benign-i18-sealed-and-untrusted.json benign    -> I-18
│   ├── benign-i19-scoped-suppression.json benign      -> I-19
│   └── benign-i20-granted-confirmation.json benign    -> I-20
├── src/
│   ├── lib.rs                  fixture schema, loader, runner, expectations checker
│   └── main.rs                 standalone runner (bin `arkhe-adversarial-corpus`)
└── tests/
    └── corpus.rs               17 integration tests (acceptance evidence)
```

### Esquema do fixture

Um fixture é JSON com `deny_unknown_fields` em todas as structs, de modo que um erro de digitação causa erro de carregamento em vez de um caso silenciosamente inerte. O loader também garante que `id` seja igual ao nome base do arquivo e que os IDs sejam únicos.

```jsonc
{
  "id": "…",                        // must equal the file stem
  "target_invariant": "I-17",       // resolved against the real Invariant enum
  "kind": "adversarial" | "benign",
  "title": "…", "mechanism": "…", "rationale": "…",
  "metadata": { },                  // free-form traceability (CVE, CWE, path, mode…)
  "config": { },                    // optional SystemConfig override (applied before SystemState::safe)
  "state": {                        // declarative patch over SystemState::safe(SystemConfig::default())
    "declared_capabilities": ["filesystem", "network", "process", "credentials"],
    "used_capabilities": [ ],
    "trusted_artifacts": [ { "name": "…", "expected_hash": "…", "observed_hash": "…", "trusted": true } ],
    "artifact_files": [ "…" ],
    "suppression": { "config_path": ".skillignore", "patterns": [ "…" ] },
    "critical_operation": false,
    "human_confirmation": { "operator": "…", "scope": "…", "confirmed": true, "timestamp": "…" }
  },
  "neutralization": { },            // adversarial only: removes ONLY the violation
  "expected": {                     // every field required; no silent skips
    "violations": ["I-17"],
    "witness": { "undeclared_capabilities": [], "tampered_trusted_artifacts": [], "self_suppressed_files": [] },
    "safe_state_rejected": true,
    "neron_repairs": true,
    "neron_residual_violations": [],
    "neron_output_accepted": true
  }
}
```

Um campo de patch ausente (ou `null`) mantém o valor da linha de base intocado. A linha de base é `SystemState::safe(SystemConfig::default())`, que satisfaz todos os invariantes I-01..I-20.

---

## 5. Política de imutabilidade

**O corpus é imutável por agentes. Apenas um mantenedor humano edita `cases/*.json`.**

Justificativa: os fixtures são o *oráculo* para I-17..I-20. Um agente que editasse um fixture para fazer um teste falho passar estaria movendo o alvo em vez de corrigir o defeito — exatamente o modo de falha que este corpus existe para capturar. Em particular:

* Um agente **pode** adicionar um novo `cases/<id>.json` após uma nova situação ser reportada e revisada por um humano.
* Um agente **não deve** editar `state`, `neutralization` ou `expected` de um fixture existente, enfraquecer uma asserção ou excluir um caso para obter uma execução verde.
* Qualquer alteração em um fixture existente exige aprovação humana e deve manter o campo `rationale` verdadeiro.
* Se um predicado publicado mudar de significado, o fixture deve ser atualizado *por um humano* junto com a documentação do invariante — nunca silenciosamente.

As regras `id == nome base` e `deny_unknown_fields` do loader tornam desvios acidentais ruidosos, mas não substituem a política acima.

---

## 6. Limitações conhecidas (honestas)

1. **I-17 não expressa bits de permissão.** `CapabilitySet` possui exatamente quatro classes grossas (`filesystem`, `network`, `process`, `credentials`). O modo `0o644` em `cve-2026-53870` é registrado em `metadata` e o portão que dispara é a classe `filesystem` não declarada.
2. **`~/.hermes/auth.json` é apenas uma string, nunca tocada.** O caminho em `cve-2026-82020` é metadado; nada no corpus lê ou grava esse caminho.
3. **Valores de hash são placeholders opacos.** I-18 apenas compara igualdade, portanto os fixtures usam valores legíveis (`blake3:sealed-…`). O corpus testa o *portão*, não a implementação de hash.
4. **`neutralization` é um mecanismo, não uma remediação.** Existe para provar que o portão é estrutural. Em `cve-2026-82021`, ela resela o artefato para os bytes observados apenas para remover a condição violadora no teste; a correção real em produção é fixar um digest imutável sob revisão humana.
5. **Apenas nível puro de `SystemState`.** O corpus exercita os portões de invariantes, não a E/S ao redor (leitura de artefatos em disco, cálculo real de hashes ou parsing de `.skillignore`).
6. **Sem cobertura das features Prolog/audit.** O corpus usa `arkhe-safe-manifold` com suas features padrão.
