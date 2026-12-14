# arkhe-pqc

Camada de criptografia pós-quântica para o runtime ARKHE — **FIPS 203 ML-KEM** + **FIPS 204 ML-DSA** em Rust puro, construída sobre as implementações RustCrypto (`ml-kem 0.3.2`, `ml-dsa 0.1.1`).

> **Honestidade de nomenclatura:** este crate existe porque documentos de auditoria mencionam `dcrypt` / `pqc-std` / `libQ`, que não existem no crates.io. As implementações canônicas FIPS 203/204 são `ml-kem` e `ml-dsa` do RustCrypto, e este crate é a camada ARKHE construída ao redor delas.

## Módulos

| Módulo | O que fornece |
|---|---|
| `kem` | `generate_kem_keypair`, `quantum_encapsulate`, `quantum_decapsulate` |
| `sign` | `quantum_sign`, `quantum_verify`, `QuantumSignature`, `QuantumSigner` |
| `auth_kem` | KEM autenticado: `auth_encapsulate` / `auth_decapsulate`, `PqcIdentity`, `PqcKeyMaterial` |
| `handshake` | handshake PQC em três etapas: `initiator_hello`, `responder_ack`, `confirm_ss`, `verify_confirm` |
| `wallet` | `PqcWallet`, `WalletEntry`, `KeyStatus`, `identity_fingerprint` |

## Garantias

- `#![deny(unsafe_code)]` — zero código `unsafe` neste crate.
- Apenas dependências: `ml-kem`, `ml-dsa`, `sha2`.
- Padrões pós-quânticos para fluxos de identidade, handshake e carteira do ARKHE.

## Exemplo

```rust
use arkhe_pqc::{generate_kem_keypair, quantum_encapsulate, quantum_decapsulate};

let (sk, pk) = generate_kem_keypair();
let (ct, ss) = quantum_encapsulate(&pk);
assert_eq!(quantum_decapsulate(&ct, &sk).unwrap(), ss);
```

## Licença

MIT OR Apache-2.0
