## Resumo

<!-- Descreva de forma objetiva o que mudou e por que a mudança é necessária. -->

## Escopo e Evidências de Verificação

<!-- Liste os comandos de build, lint e testes executados localmente e seus resultados. -->

- [ ] Testes unitários / de integração relevantes executados e aprovados localmente
- [ ] Lint, formatação e guardrails locais verificados

## Guardrails de Entrega

- [ ] **Teste consumidor que falha:** se esta mudança for removida ou revertida, qual teste consumidor/negativo falha imediatamente? (Informe o caminho e o nome do teste: `...`)
- [ ] **Orçamento de arquivos:** o diff está restrito ao escopo mínimo necessário (sem arquivos órfãos, código duplicado ou alterações fora do domínio da tarefa).
- [ ] **Impacto em contratos, schemas e ADRs:** verifiquei se há impacto em contratos/schemas, `architecture-registry.toml` ou ADRs canônicos, e atualizei os artefatos/verificadores correspondentes (ou confirmei ausência de impacto).

## Checagem Decisória (Reversibilidade & Anti-Viés)

- [ ] **Classificação de porta (`2-way` vs `1-way`):** se a mudança for reversível (`2-way`), basta marcar; se for irreversível (`1-way`: quebra de ABI/schema, migração destrutiva ou mudança de fronteira de confiança), preencher os 2 itens abaixo.
- [ ] ***Steelman* da alternativa descartada (anti-viés de confirmação):** qual era a melhor alternativa e por que a opção escolhida ainda é superior?
- [ ] **Pre-mortem e efeito de 2ª ordem:** se este PR causar incidente em 90 dias, qual é o modo de falha mais provável e qual gatilho dispara rollback?
