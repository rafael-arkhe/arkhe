# signature-audit

Auditoria de consistência de assinaturas via pseudoinversa para o runtime ARKHE: dada uma matriz de assinaturas `sigs` e um vetor de mensagens `msgs`, decide se o sistema é **consistente** (as equações `sigs·x = msgs` admitem solução) dentro de um limiar residual.

## O que fornece

`audit_signature_consistency(sigs, msgs, threshold)` retorna um `AuditResult`:

| Campo | Significado |
|---|---|
| `residual` | `‖sigs·x − msgs‖` para a solução de mínimos quadrados `x` (ou `∞` se a resolução SVD falhar) |
| `condition_number` | `s_max / s_min` de `sigs` (`∞` se `s_min ≤ 1e-12`) |
| `consistent` | `residual < threshold` |

A resolução por pseudoinversa é feita via `SVD::solve` de `nalgebra` com tolerância `1e-10`.

## Exemplo

```rust
use nalgebra::{DMatrix, DVector};
use signature_audit::audit_signature_consistency;

// Two consistent equations: x1 + x2 = 3, 2·x1 - x2 = 0  →  x = (1, 2)
let sigs = DMatrix::from_row_slice(2, 2, &[1.0, 1.0, 2.0, -1.0]);
let msgs = DVector::from_row_slice(&[3.0, 0.0]);

let r = audit_signature_consistency(&sigs, &msgs, 1e-6);
assert!(r.consistent);
assert!(r.residual < 1e-12);
println!("condition number: {}", r.condition_number);
```

O teste de consistência orienta a verificação da trilha de auditoria do ARKHE: se uma relação declarada entre assinatura e estado não for reprodutível dentro do limiar, a entrada é sinalizada em vez de aceita silenciosamente.

## Garantias

- Depende apenas de `nalgebra` (+ `approx` em desenvolvimento).
- Sem blocos `unsafe`.
- Sistemas degenerados (`singular`) são reportados como **inconsistentes** com `condition_number = ∞` — nunca silenciosamente "consistentes".

## Licença

MIT OR Apache-2.0
