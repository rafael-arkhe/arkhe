# arkhe-crypto-pqc

Criptografia pós-quântica híbrida: assinaturas Ed25519 + ML-DSA-65 (FIPS 204) e encapsulamento de chaves ML-KEM-1024 (FIPS 203) com derivação HKDF-SHA256.

Utiliza [`fips204`](https://docs.rs/fips204) / [`fips203`](https://docs.rs/fips203) — implementações em Rust puro, sem necessidade de toolchain C. Este é o único crate de criptografia pós-quântica no workspace — consulte [ADR-0001](../../docs/decisions/ADR-0001-two-pqc-crates.md).

## Status

10/10 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Zeroização

Tanto `fips204::ml_dsa_65::PrivateKey` quanto `fips203::ml_kem_1024::DecapsKey` derivam `Zeroize, ZeroizeOnDrop` nativamente (confirmado pela leitura do código-fonte no cache do registro do Cargo), assim como `ed25519_dalek::SigningKey`. Nenhuma implementação adicional de `Drop` em nível de invólucro é adicionada — uma chegou a ser testada e removida porque zeroizava uma cópia `.clone()`/`.to_vec()` do segredo em vez do original, o que seria um no-op apenas com aparência de controle de segurança. Veja o comentário de documentação em [`src/signature.rs`](src/signature.rs) para a explicação completa.

## API

- [`signature::generate_hybrid_keypair`] / [`HybridSigningKey::sign`] / [`HybridVerifyingKey::verify`] — assinatura e verificação híbridas; **ambas** as subassinaturas precisam ser válidas.
- [`kem::generate_kem_keypair`] / [`kem_encapsulate`] / [`kem_decapsulate`] — ML-KEM-1024, com o segredo compartilhado passado por HKDF-SHA256 antes do uso como chave simétrica (nunca usado em estado bruto).
