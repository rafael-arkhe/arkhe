# arkhe-allo

Implementação real, compilável e testada em Foundry da suíte de alocação de capital Allo.Capital. Construída para substituir uma série de contratos colados como "prontos para produção" que não compilavam e reintroduziam bugs críticos próprios. Cada correção aqui é respaldada por um teste que passa **e** foi validada contra uma demonstração descartável comprovando que a mesma asserção falha no design defeituoso — garantindo que as correções sejam estruturais, não cosméticas.

## Início rápido

Autocontido: o OpenZeppelin 5.x está empacotado em `lib/`, e os testes usam uma interface mínima de cheatcodes inline em vez de `forge-std`, portanto **não há nada para instalar**.

```bash
forge build
forge test            # 37 tests
forge test -vvv       # with traces
forge fmt             # format
forge snapshot        # gas snapshot -> .gas-snapshot
forge script script/DeployAll.s.sol   # simulate deploying + wiring the whole suite
```

Requer Foundry (`forge`). Se `forge` não estiver no `PATH`, pode estar em `~/.foundry/bin/forge`.

## Estrutura

```
arkhe-allo/
├── src/
│   ├── AlloPool.sol                    capital pool w/ available-balance accounting
│   ├── QuadraticFundingStrategy.sol    real QF: (Σ√c)² − Σc
│   ├── FutarchyStrategy.sol            CPMM prediction market + share redemption
│   ├── FutarchyGovernor.sol            market verdict -> pool funding (the futarchy loop)
│   ├── DirectToContractIncentives.sol  oracle-signature-gated rewards
│   ├── CookieJar.sol                   grants: claim vs approval decoupled
│   ├── DedicatedDomainAllocation.sol   per-domain steward budgets
│   └── RetroFundingStrategy.sol        score-proportional retro payouts
├── test/                               one *.t.sol per contract + PoolInvariant fuzz
├── script/DeployAll.s.sol              deploy + role wiring (one pool per strategy)
├── lib/@openzeppelin/                  vendored OZ 5.x (self-contained)
└── foundry.toml                        solc 0.8.24, relative OZ remapping
```

## O que cada contrato corrige (auditoria original → correção → prova)

| Contrato | Falha crítica original | Correção | Comprovado por |
|---|---|---|---|
| AlloPool | contabilidade com gasto duplo | `availableBalance()` reserva sobre saldo desbloqueado; `distribute` limitado a `totalAllocated` | fuzz `PoolInvariant`: `distributed ≤ allocated ≤ deposits` |
| QuadraticFundingStrategy | "QF" linear falso | `(Σ√c)² − Σc` real; fundos efetivamente agrupados e distribuídos | mesmo total de 4 ETH, mais contribuidores ⇒ ~75 vs ~25 |
| FutarchyStrategy | troca 1:1, sem preço | AMM de produto constante + resgate de cotas 1:1 | 2ª compra idêntica rende menos cotas; compra residual não inverte resultado |
| FutarchyGovernor | mercado não decidia nada | YES financia beneficiário a partir de um pool *separado*; colateral dos traders intacto | teste de independência de resgate e financiamento |
| DirectToContractIncentives | drenagem aberta em `claimReward` | assinatura EIP-191 do oráculo + nonce por usuário + teto | reivindicação sem assinatura ou forjada reverte |
| CookieJar | solicitação não aprovada travava o pool | solicitação apenas registra; pool só é movimentado na aprovação | bolsa pendente mantém `availableBalance` integral |
| DedicatedDomainAllocation | fundos retidos (nunca encaminhados) | custódia JIT em `DedicatedDomainAllocation` (`allocateToRecipient` encaminha ao pool sob demanda) e `reclaimDomainBudget` em domínios inativos | isolamento contra `sweepAvailable` do pool e resgate de domínio inativo |
| RetroFundingStrategy | avaliadores limitados a 3 | conjunto dinâmico e ilimitado de avaliadores | 5 avaliadores pontuam normalmente |

## Observações / fora de escopo

- Cada estratégia usa seu **próprio** `AlloPool` (o papel `STRATEGY_ROLE` de um pool tem titular único).
- Não auditado; sem atualizabilidade/pausa; gestão de chaves do oráculo está fora de escopo.
- O oráculo de `DeployAll` usa o deployer por padrão — configure um oráculo real para Incentives.
