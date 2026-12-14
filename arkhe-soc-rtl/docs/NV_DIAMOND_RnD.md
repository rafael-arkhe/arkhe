# NV-Diamond / UEP — P&D Especulativa (NÃO faz parte da entrega RTL)

**Status:** especulação L3. Mantida em quarentena aqui propositalmente (item **S9** da lista de verificação) para não vazar para a engenharia sintetizável de AFE/CORDIC, que está em nível L0.

## Por que este documento está separado

O mapeamento "NV Diamond ↔ Arkhe" (`SUBSTRATE`↔rede de diamante, `UEP`↔ponto excepcional, `band_iso`↔dinâmica de spin, `hfaith`↔coerência T₂) é **analogia**, não engenharia. Nada disso é verificável em testbench, folha de dados ou medição física, e nada disso produz um único bit computado pelo SoC. Misturar essa analogia em `afe_smith_cordic.sv` ou no contrato `domain_d` faria um sinal fisicamente significativo (`1 - |Γ|²`) parecer herdar uma validação que não possui.

## O que tornaria isso real (critérios para promoção a L1)

1. Uma grandeza concreta e medida em um dispositivo NV (por exemplo, contraste, T₂*, largura de linha ODMR) com unidades e instrumento definidos, não uma metáfora.
2. Um mapeamento definido dessa grandeza para um registrador específico do SoC com formato Q, da mesma forma que `afe_smith_cordic` mapeia I/Q → `domain_d[i]` em Q16.16.
3. Uma previsão falseável: "se X mudar, o registrador Y muda em Z", testável sem recorrer à analogia.

Enquanto os três critérios não existirem, este documento é um caderno de notas, não uma especificação. Não o cite como suporte para o datapath de AFE.

## Núcleo aproveitável (se houver)

O único fio não ficcional é genérico: *caso* uma revisão futura adicione um front-end real de magnetometria, sua saída digitalizada poderia ser roteada pelo mesmo encanamento CORDIC/`domain_d`. Trata-se de uma afirmação de encanamento sobre o RTL existente, não de uma afirmação sobre física do diamante.
