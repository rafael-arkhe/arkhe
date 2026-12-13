# arkhe-identity

Derivação de identidade pós-quântica para o ARKHE — **BIP39 → ML-DSA-65 via HKDF-SHA3-256**, com formato DID autossuficiente `did:arkhe`.

## Como funciona

1. A BIP39 mnemonic expands to a 64-byte seed (standard BIP39).
2. `HKDF-SHA3-256(seed, info = "arkhe-v1-<agent_id>-mldsa65")` derives a 32-byte
   ML-DSA-65 seed.
3. `arkhe-pqc-core` (FIPS 204) turns that seed into an ML-DSA-65 keypair.
4. The DID fingerprint binds the **public key** (not just the seed): `SHA3-256(
   "arkhe-did-v1" + agent_id + pk)[0..16]`.

Consequência: dois agentes compartilhando uma mesma seed derivam chaves diferentes e, portanto, DIDs diferentes — um DID identifica de forma única um par de chaves e um papel de agente.

## API Pública

- `derive_master_identity(seed: &[u8; 64], agent_id: &str) -> MasterIdentity`
- `ArkheMnemonic::new()` / a partir de frase — geração e leitura de mnemônicos
- `build_did`, `generate_did_document`, `resolve_did` (feature `std`)
- Feature `flock`: ponte de resolução DID baseada em Qdrant; `qdrant-resolver`: resolvedor gRPC.
- Compilação `no_std` disponível (`#![no_std]`, apenas `alloc`).

## Garantias

- `#![deny(unsafe_code)]`.
- Chave secreta apagada com `zeroize` imediatamente após a derivação.
- Testes KAT (known-answer) e testes de zeroização com `miri` em `tests/`.

## Exemplo

```rust
use arkhe_identity::derive_master_identity;

let seed = [7u8; 64];
let id = derive_master_identity(&seed, "agent-1").expect("derive");
assert!(id.fingerprint.len() == 32); // 16 bytes, hex-encoded
```

## Licença

MIT OR Apache-2.0
