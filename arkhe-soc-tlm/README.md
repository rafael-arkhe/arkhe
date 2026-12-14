# arkhe-soc-tlm

**Modelo dourado** em nível de transação (TLM) para o Arkhe SoC — a referência em Rust contra a qual o RTL é verificado. Este é o entregável "emulador Rust primeiro": um crate real, compilável e testado, não um documento de especificação.

```bash
cargo test          # 17 tests, clippy -D warnings clean
cargo run --release -- 20000   # benchmark -> JSON report
```

## Módulos

| Módulo | O que é | Testes principais |
|---|---|---|
| `smith` | (I,Q) → acoplamento `1-|Γ|²` via CORDIC somente magnitude | magnitude nos 4 quadrantes < 3 LSB; acoplamento 0.75/1.0/0.0 |
| `payload` | Payload AOTB canônico de **136 bytes** (inteiros LE, f64 BE) | comprimento == 136; offsets de campos estáveis |
| `aotb` | Codificador/verificador Ed25519, **sincronização suave** | roundtrip, replay rejeitado, frame descartado aceito, adulteração falha |
| `sram` | Buffer duplo SRAM D/X + expansão IFS | inclusão, identidade w=1, vizinho w=0, troca |
| `qpl` | convolução em anel `(l+c+r)/3` + contadores de desempenho | ponto fixo constante, wrap em anel |
| `soc` | integrador: AFE → D → QPL → expand → emit → verify | ciclo completo de 8 frames de ponta a ponta |

## Consistência entre linguagens (o objetivo deste crate)

`smith.rs` é um **porte bit a bit** de `../arkhe-soc-rtl/model/cordic_ref.py` (mesmo `N_ITER=12`, `INV_K=19898`, caminho Q1.13→Q16.16). Assim, a cadeia é:

```
cordic_ref.py  ≡  arkhe-soc-tlm::smith  →  (target) afe_smith_cordic.sv
   (runs)            (runs, tested)            (transcription, cocotb TB unrun)
```

O modelo Python e o modelo Rust concordam por construção; o RTL foi escrito para corresponder a ambos e é verificado pelo testbench cocotb em `../arkhe-soc-rtl/tb/` — que ainda precisa de um simulador para ser executado de fato (nenhum disponível no ambiente de autoria).

## Notas de honestidade

- O benchmark mede tempo em **software na CPU do host** (~68 µs/iteração aqui). NÃO é latência de silício e **não** valida `arXiv:2607.16100` — o relatório carrega `reference_verified: false` e declara isso explicitamente.
- A sincronização suave (`sequence >= expected`, rejeitar `<`) é a política que precisa ser idêntica entre TLM, RTL e qualquer verificador on-chain.
