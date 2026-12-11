# ADR-0001: Two independent PQC crates (`arkhe-crypto-pqc`, `arkhe-pqc-core`)

**Status:** Superseded — `arkhe-pqc-core` retired; `arkhe-crypto-pqc` is now the sole workspace PQC crate.
**Date:** 2026-07-11
**Superseded Date:** 2026-12-10

> **Superseding decision:** `arkhe-pqc-core` has been removed from `safe-core-monorepo` because zero workspace crates depended on it, its `pqcrypto-*` secret key types lacked `Zeroize`/`ZeroizeOnDrop`, and maintaining a parallel PQC crate doubled the cryptographic audit surface. `arkhe-crypto-pqc` (pure-Rust `fips204`/`fips203` with native secret-key zeroization and no C toolchain requirement) is the sole post-quantum cryptography crate in the workspace.

## Historical Context (2026-07-11)

`arkhe-crypto-pqc` (hybrid Ed25519 + ML-DSA-65 signing, ML-KEM-1024 KEM) was
built first, using the pure-Rust `fips204`/`fips203` crates, as part of
fixing the findings in `ARKHE-CATHEDRAL-AUDITORIA-v1.0-2026-07-11` — 10/10
tests pass, `arkhe-web3-security`'s `wallets::hybrid_wallet` depends on it.

A separate document then proposed the same functionality using
`pqcrypto-dilithium`/`pqcrypto-mlkem` (PQClean C bindings) instead. Rather
than pick one and discard the other, the explicit choice made was to build
`arkhe-pqc-core` as a second, independent crate.

## Decision

Both crates stay in the workspace, independently maintained:

| | `arkhe-crypto-pqc` | `arkhe-pqc-core` |
|---|---|---|
| Backend | `fips204`/`fips203` (pure Rust) | `pqcrypto-dilithium`/`pqcrypto-mlkem` (PQClean C bindings) |
| Toolchain needed | None beyond `rustc` | A working C compiler (confirmed present in this environment) |
| Secret-key zeroization | Native — `PrivateKey`/`DecapsKey` derive `ZeroizeOnDrop` | **None available** — `SecretKey` types don't implement `Zeroize`, and their trait only exposes an immutable `as_bytes()`; confirmed by compiling the derive in isolation |
| Wired into `arkhe-web3-security` | Yes (`wallets::hybrid_wallet`) | No |
| Tests | 10/10 | 7/7 |

## Consequences

- Anything that needs secret-key zeroization guarantees should use
  `arkhe-crypto-pqc`, not `arkhe-pqc-core` — this is a real, load-bearing
  difference, not a style preference. `arkhe-pqc-core`'s README states this
  plainly.
- First real consumer of this decision: `arkhe-agent-vm` (AAVM) uses
  `arkhe-crypto-pqc` specifically for its agent identity keypairs, since
  `AAVMManager::create_vm` briefly holds a live secret signing key in
  memory before dropping it — exactly the scenario this ADR's zeroization
  distinction is about.
- The two crates will independently need to track FIPS 204/203 and any
  future NIST guidance; a change to one's public API is not expected to
  require a matching change to the other, since they're not meant to share
  a common trait/interface at this time.
- If a common interface is wanted later (e.g. to let callers swap backends),
  that's a new decision, not implied by this one.
- Cross-check performed as a side effect of maintaining two implementations:
  both independently agree that ML-DSA-65 signatures are 3309 bytes
  (`fips204::ml_dsa_65::SIG_LEN` and
  `pqcrypto_dilithium::dilithium3::signature_bytes()`) — a real, if small,
  piece of evidence that neither implementation has the parameter set wrong.
