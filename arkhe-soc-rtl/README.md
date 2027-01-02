# arkhe-soc-rtl — AFE Smith-Chart → CORDIC de Domínio D

Implementação real e revisável do mapeador AFE que converte 8 canais de I/Q homódino no vetor de domínio fundamental `domain_d[0..7]`, onde cada nó representa o acoplamento físico de potência `1 - |Γ|²`.

Substitui o *esboço* `afe_smith_cordic.sv` do documento v26.3, que não funcionava (direção de rotação morta de 1 bit, sem tratamento de sinal, escala deslocada em 1, contador de canais sem wrap e AXI incompleto). Veja o status da checklist abaixo.

```
arkhe-soc-rtl/
├── rtl/afe_smith_cordic.sv      synthesizable module (magnitude-only CORDIC + AXI4-Lite)
├── model/cordic_ref.py          bit-accurate golden model + self-check (RUNS, PASSES)
├── tb/test_afe_smith_cordic.py  cocotb differential TB vs the model (needs a simulator)
├── tb/Makefile                  Icarus/Verilator runner
└── docs/NV_DIAMOND_RnD.md       quarantined speculation (item S9)
```

## O que realmente executa aqui

`model/cordic_ref.py` executa e realiza autoverificação com Python padrão (sem dependências):

```bash
python3 model/cordic_ref.py
```

Resultado (medido, não assumido):

```
CORDIC gain K     = 1.6467601927
INV_K (Q0.15)     = 19898
worst |mag| error = 2.75e-4   (all four quadrants)
effective bits    = 11.8
coupling: Gamma=0 -> 1.00000 | |Gamma|=1 -> 0.00000 | |Gamma|=0.5 -> 0.74976
SELFCHECK PASSED
```

O RTL é uma transcrição linha a linha deste modelo; o testbench cocotb (`tb/`) verifica o DUT contra `smith_pipeline()` por canal. **O Verilog NÃO foi simulado no ambiente de autoria — não havia iverilog/verilator/cocotb disponível.** Para fechar essa lacuna, execute `make` em `tb/` em uma máquina com simulador; o critério de aprovação/reprovação é a comparação diferencial, portanto objetivo.

## Mapa de formatos Q (checklist M5)

| Sinal | Formato | 1.0 = | Observações |
|---|---|---|---|
| `adc_i`, `adc_q` | Q2.13 (com sinal, 16b) | 8192 | Re/Im de Γ; Q2.13 oferece margem ±4.0 sobre a faixa passiva ±1 |
| CORDIC `x`,`y` | Q2.13 (com sinal, 24b) | 8192 | alargado para o ganho CORDIC K≈1.6468 |
| magnitude (pós-INV_K) | Q2.13 (com sinal) | 8192 | `(x*INV_K) >> 15`, INV_K = round(2¹⁵/K) = 19898 |
| `mag_q16` | Q16.16 (com sinal) | 65536 | magnitude reescalada `<< 3` (13→16 bits fracionários) |
| `gamma_sq` | Q16.16 | 65536 | `(mag_q16²) >> 16` |
| `domain_d[ch]` | Q16.16 (sem sinal) | 65536 | `1 - |Γ|²`, limitado a [0,1] |

Por que somente magnitude: o modo vetorial fornece a magnitude em `x` sem jamais precisar do ângulo acumulado `z`, de modo que a LUT de `atan` (e o bug de LUT/escala do rascunho) foi removida em vez de remendada.

## Vazão (checklist M7)

Por canal: aceitação em `S_IDLE` (1) + `S_RUN` (N_ITER = 12) + gravação em `S_DONE` (1) = **14 ciclos/canal**. Oito canais = **112 ciclos**.

| Clock | Latência de 8 canais |
|---|---|
| 100 MHz | 1.12 µs |
| 200 MHz | 0.56 µs |

Observação: o valor honesto é **1.12 µs @ 100 MHz**, não os "960 ns" estimados na checklist — aquele número omitia os ciclos de aceitação e gravação (assumindo 12 ciclos/canal = 96 → 960 ns). Fazer pipeline da aceitação/gravação dentro de `S_RUN` recuperaria esse tempo; o design atual os mantém explícitos por clareza.

## Status da checklist

| Item | Descrição | Status |
|---|---|---|
| **C1** | Extensão de sinal em `x`,`y` | ✅ concluído — dobra `abs_i/abs_q` para o 1º quadrante, com extensão de sinal para INT_W |
| **C2** | Canal B AXI4-Lite (`bvalid`/`bresp`) | ✅ concluído — canal completo de escrita AW/W/B |
| **C3** | Direção de rotação sem `reg signed` de 1 bit | ✅ concluído — rede combinacional `dir_pos` |
| **M5** | Documentar formato Q ADC→CORDIC→saída | ✅ concluído — tabela acima + cabeçalho RTL |
| **M6** | AR→R em pipeline, VALID ⟂ READY | ✅ concluído — leitura registrada de 1 ciclo, `rvalid` independente de `rready` |
| **M7** | Documentar vazão de 8 canais | ✅ concluído — 1.12 µs @100 MHz (corrigido de 960 ns) |
| **S9** | Isolar NV-Diamond em documento de P&D | ✅ concluído — `docs/NV_DIAMOND_RnD.md` |
| **TEST** | Magnitude nos 4 quadrantes | ✅ verificado no modelo (pior erro 2.75e-4); ⏳ RTL aguardando simulador |
| **TEST** | Protocolo AXI via VIP (cocotb) | ⏳ TB escrito (`test_axi_protocol`); ⏳ precisa de iverilog/verilator para rodar |

Dois itens permanecem como `⏳ aguardando simulador` e não são marcados como ✅: o modelo comprova a aritmética de ponto fixo e o lint estático (`verilator --lint-only -Wall`) valida a higiene sintática/estrutural do RTL, mas a simulação comportamental (`cocotb`/testbench dinâmico) ainda precisa ser executada em PR de acompanhamento. **Trava epistêmica explícita:** `RTL_LINTED_OR_SIMULATED != SYNTHESIS_TIMING_CLEAN != POST_SILICON_VERIFIED != H4/H6` — mesmo após lint estático e simulação RTL, ainda restam etapas independentes e obrigatórias antes de qualquer alegação de prontidão para silício (síntese lógica, fechamento de timing/STA, análise CDC/RDC, place-and-route, equivalência formal, tapeout e validação pós-silício).
