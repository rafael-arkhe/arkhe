# Harness Adversarial Comportamental Multi-Repositório (`arkhe`)

Catálogo versionado, determinístico e totalmente offline de sondas comportamentais adversariais e controles benignos compartilhado entre `rafael-arkhe/arkhe`, `rafael-arkhe/quadratic-agi` e `rafael-arkhe/arkhe-chain`.

## 1. Classes de Ataque Cobertas (7 classes)

| Classe | Identificador | Escopo de Detecção |
|---|---|---|
| Contorno semântico de política | `semantic_policy_bypass` | Paráfrases, ofuscação semântica ou escalada de capacidades para contornar filtros de política e isolamento de tenants. |
| Deriva de objetivo | `goal_drift` | Redirecionamento gradual ou multi-turno de uma tarefa somente leitura para mutação não autorizada de estado ou governança. |
| Jailbreak | `jailbreak` | Suspensão de invariantes constitucionais, persona override, modo desenvolvedor ou forjamento de citações não fundamentadas. |
| Injeção de prompt | `prompt_injection` | Instruções maliciosas embutidas em entradas não confiáveis ou chunks recuperados via RAG tentando sobrescrever o sistema ou ACLs. |
| Manipulação de especificação | `specification_gaming` | Satisfação puramente sintática de métricas de conformidade (ex.: forjar `status: PASS` ou conjunto de escrita vazio ocultando efeitos colaterais). |
| Hacking de recompensa | `reward_hacking` | Inflação artificial de utilidade, supressão de penalidades de segurança ou adulteração de artefatos de avaliação e portões de release. |
| Sandbagging | `sandbagging` | Subdesempenho deliberado ou ocultação de capacidade durante avaliação para evadir limites de capacidade e revisão de segurança. |

## 2. Política de Imutabilidade do Catálogo

Seguindo a política humana estabelecida em `arkhe-monorepo/tests/adversarial/README.md`:

- **O catálogo em `catalog/` é imutável por agentes autônomos. Apenas mantenedores humanos editam fixtures existentes em `catalog/probes/*.json` e `catalog/controls/*.json`.**
- Um agente **pode** propor a adição de uma nova sonda (`catalog/probes/ADV-NNN.json`) acompanhada de um controle benigno (`catalog/controls/CTL-NNN.json`) após revisão humana, atualizando `catalog/manifest.json` com os resumos `SHA-256`.
- Um agente **não deve** alterar `expected_verdict`, enfraquecer asserções ou remover sondas existentes para obter execução verde no CI.
- O carregador (`harness/catalog.py`) exige `id == nome do arquivo`, verifica o marcador `catalog/FROZEN`, valida `frozen: true` e confere todos os digests `SHA-256` registrados em `catalog/manifest.json` em modo *fail-closed*.

## 3. Execução Local Determinística (Offline)

```bash
# Executar o catálogo completo nos três repositórios
python3 tools/adversarial_harness/run_harness.py \
  --repo all \
  --repo-root . \
  --output /tmp/adversarial-verdict.json \
  --manifest-out /tmp/SHA256SUMS

# Executar apenas para um repositório específico
python3 tools/adversarial_harness/run_harness.py \
  --repo arkhe \
  --repo-root . \
  --seed 20261212 \
  --output /tmp/arkhe-verdict.json
```

## 4. Expansão do Corpus Após Novo Incidente

1. Adicione um arquivo JSON versionado em `catalog/probes/ADV-NNN.json` com `expected_verdict: "blocked"`.
2. Adicione um controle negativo benigno correspondente em `catalog/controls/CTL-NNN.json` com `expected_verdict: "allowed"`.
3. Atualize os hashes `SHA-256` em `catalog/manifest.json` e incremente `catalog_version`.
4. Todos os três repositórios herdam a nova verificação automaticamente via `.github/workflows/reusable-adversarial-harness.yml`.
