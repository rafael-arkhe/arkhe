## Resumo

<!-- Descreva de forma objetiva o problema resolvido e o escopo exato desta alteração. -->

## Evidências de Verificação

<!-- Liste os comandos executados localmente (testes, lint, guardrails) e os resultados observados. -->

- [ ] Guardrails locais executados (`python3 tools/scripts/audit_guardrails.py --repo-root .` ou equivalente do repositório)
- [ ] Testes automatizados executados e aprovados

<!-- BEGIN: arkhe-decision-block -->
## Bloco Decisório (Reversibilidade e Anti-Viés)

> Bloco canônico auditado pelo Guardrail Hub (`rafael-arkhe/arkhe`). Não remova nem esvazie estas seções em repositórios consumidores.

1. **Reversibilidade (Tipo de Decisão):**
   - [ ] Porta de 2 vias (reversível sem migração destrutiva ou quebra de contrato)
   - [ ] Porta de 1 via (irreversível ou de alto custo de reversão — exige revisão reforçada)
2. **Plano de Rollback / Reversão:**
   - Como reverter esta mudança com segurança caso surja regressão (ex.: `git revert`, feature flag, restauração de pin SHA).
3. **Anti-Viés e Alternativas Consideradas:**
   - Qual alternativa concreta foi avaliada e descartada, e qual critério objetivo sustentou a escolha atual (mitigando viés de confirmação e ancoragem).
4. **Pré-Morte (Pre-mortem) e Suposição Crítica:**
   - Qual suposição central, se falsa em produção, faria esta mudança falhar silenciosamente ou degradar o sistema?
5. **Critério de Falha (Fail-Closed / Kill-Switch):**
   - Qual sinal objetivo aciona bloqueio fail-closed ou rollback imediato?
6. **Raio de Impacto (Blast Radius):**
   - Quais módulos, contratos públicos, workflows ou repositórios consumidores são afetados?
7. **Evidência Falsificável / Teste Consumidor:**
   - Qual teste automatizado (ou verificação empírica reproduzível) falha sem esta mudança e passa após a correção?
<!-- END: arkhe-decision-block -->
