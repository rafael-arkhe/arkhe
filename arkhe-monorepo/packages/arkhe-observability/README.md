# arkhe-observability

ARKHE Observatory — ponte somente leitura entre a política antialucinação do Safe-Core e o painel da Catedral (Chladni Cloud), além da **âncora de hardware TPM**.

## O que faz

- Assina o fluxo `WatchTickets` do daemon de recorrência.
- Executa uma `RecurrencyPolicy` local para derivar métricas constitucionais (vibe, estado de clamp, R², multiplicidade).
- Publica esses sinais no barramento Telegraph ξM-field para que o painel renderize em tempo real.
- **Nunca** emite `SetRegime` — a aplicação de políticas permanece em `arkhe-safe-core`.

### Tópicos

| Tópico | Sinais |
|---|---|
| `/cathedral/stats` | `cycle_stats`, `phi_confidence` |
| `/cathedral/events` | `security_event`, `identity_attestation`, `execution_attestation`, `multiplicity_attestation` |
| `/cathedral/control` | `<metric>_response` (respostas a comandos do painel) |
| `/signal/phi` | `phiInterop` |

## Âncora de hardware TPM

`TpmAnchor` (`src/tpm.rs`) sela uma chave de assinatura de atestação no **TPM real do sistema operacional** usando Windows NCrypt/CNG (vinculada à SRK e selada) e assina atestações de identidade e execução com ela.

- A FFI `unsafe` para chamadas TPM fica **confinada a `tpm.rs`** e documentada bloco a bloco.
- Todo o crate declara `[lints.rust] unsafe_code = "deny"` — qualquer novo `unsafe` fora de `tpm.rs` falha a compilação.

```rust
use arkhe_observability::{TpmAnchor, Signal};

let anchor = arkhe_observability::load_tpm_anchor()?; // NCrypt-backed
let sig = anchor.sign(b"attestation")?;
```

## Licença

MIT OR Apache-2.0
