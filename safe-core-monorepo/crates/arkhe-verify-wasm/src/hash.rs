//! §2.1 — `verify_sha256` e `verify_blake3`: SHA-256, BLAKE3 e conferência contra digests declarados.

pub use arkhe_verify_primitives::hash::{sha256_bytes, sha256_hex, Sha256Hasher, SHA256_LEN};
use subtle::ConstantTimeEq;

pub use crate::blake3_hash::{blake3_bytes, blake3_hex, verify_blake3_inner, BLAKE3_LEN};
use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;

/// Tamanho do digest BLAKE3, em bytes.
pub const BLAKE3_LEN: usize = 32;

/// Calcula o digest BLAKE3 de 32 bytes de `data`.
#[must_use]
pub fn blake3_bytes(data: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(data).as_bytes()
}

/// Calcula o digest BLAKE3 de `data` em hex minúsculo.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    encode_hex(&blake3_bytes(data))
}

/// Calcula um digest BLAKE3 com separação de domínio sobre `domain || data`.
#[must_use]
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Compara dois digests de 32 bytes em tempo constante.
#[must_use]
pub fn ct_eq_digest(a: &[u8; BLAKE3_LEN], b: &[u8; BLAKE3_LEN]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Confere um digest BLAKE3 já calculado contra `expected_hex` em tempo constante.
pub fn verify_blake3_digest(
    digest: &[u8; BLAKE3_LEN],
    expected_hex: &str,
) -> Result<(), VerifyError> {
    let expected = decode_fixed_hex::<BLAKE3_LEN>(expected_hex)?;
    if ct_eq_digest(digest, &expected) {
        Ok(())
    } else {
        Err(VerifyError::DigestMismatch)
    }
}

/// Confere `BLAKE3(data)` contra `expected_hex` em tempo constante.
pub fn verify_blake3_inner(data: &[u8], expected_hex: &str) -> Result<(), VerifyError> {
    verify_blake3_digest(&blake3_bytes(data), expected_hex)
}
/// Confere `SHA-256(data)` contra `expected_hex`.
///
/// A comparação dos digests é feita com `==`, que **não** é tempo constante.
/// Aqui isso é deliberado e não é um problema: o digest e a mensagem são
/// dados públicos, e o que uma comparação não-constante revelaria é apenas
/// quantos bytes iniciais coincidem — informação que o verificador já expõe
/// de qualquer forma ao devolver `true`/`false`. A verificação que sim
/// depende de segredo (a assinatura) usa a checagem em tempo constante da
/// `ed25519-dalek`.
pub fn verify_sha256_digest(
    digest: &[u8; SHA256_LEN],
    expected_hex: &str,
) -> Result<(), VerifyError> {
    let expected = decode_fixed_hex::<SHA256_LEN>(expected_hex)?;
    if digest == &expected {
        Ok(())
    } else {
        Err(VerifyError::DigestMismatch)
    }
}

/// Confere `SHA-256(data)` contra `expected_hex`.
///
/// Delega a comparação a [`verify_sha256_digest`], calculando o digest de
/// `data` uma única vez.
pub fn verify_sha256_inner(data: &[u8], expected_hex: &str) -> Result<(), VerifyError> {
    verify_sha256_digest(&sha256_bytes(data), expected_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vetores conhecidos do NIST (FIPS 180-4 / exemplo A.1 do SHA-256).
    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn known_vector_abc() {
        assert_eq!(sha256_hex(b"abc"), SHA256_ABC);
        assert_eq!(verify_sha256_inner(b"abc", SHA256_ABC), Ok(()));
    }

    #[test]
    fn known_vector_empty_string() {
        assert_eq!(sha256_hex(b""), SHA256_EMPTY);
        assert_eq!(verify_sha256_inner(b"", SHA256_EMPTY), Ok(()));
    }

    #[test]
    fn rejects_a_wrong_digest_for_the_same_payload() {
        // O digest do payload vazio, comparado contra o payload `abc`.
        assert_eq!(
            verify_sha256_inner(b"abc", SHA256_EMPTY),
            Err(VerifyError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_one_bit_of_difference_in_the_payload() {
        let mut payload = b"arkhe".to_vec();
        let good = sha256_hex(&payload);
        assert_eq!(verify_sha256_inner(&payload, &good), Ok(()));

        payload[0] ^= 0x01;
        assert_eq!(
            verify_sha256_inner(&payload, &good),
            Err(VerifyError::DigestMismatch)
        );
    }

    #[test]
    fn accepts_uppercase_hex_and_0x_prefix() {
        let upper = SHA256_ABC.to_uppercase();
        assert_eq!(verify_sha256_inner(b"abc", &upper), Ok(()));
        assert_eq!(
            verify_sha256_inner(b"abc", &format!("0x{SHA256_ABC}")),
            Ok(())
        );
    }

    #[test]
    fn rejects_a_malformed_declared_digest() {
        assert!(matches!(
            verify_sha256_inner(b"abc", "não é hex"),
            Err(VerifyError::InvalidHex(_))
        ));
        assert!(matches!(
            verify_sha256_inner(b"abc", "abcd"),
            Err(VerifyError::WrongLength {
                expected: 32,
                actual: 2
            })
        ));
    }

    #[test]
    fn digest_is_32_bytes_and_payload_length_independent() {
        assert_eq!(sha256_bytes(b"").len(), SHA256_LEN);
        assert_eq!(sha256_bytes(&[0u8; 1024]).len(), SHA256_LEN);
    }

    #[test]
    fn streaming_hasher_matches_known_vectors() {
        assert_eq!(Sha256Hasher::new().finalize_hex(), SHA256_EMPTY);

        let mut hasher = Sha256Hasher::new();
        hasher.update(b"a");
        hasher.update(b"b");
        hasher.update(b"c");
        assert_eq!(hasher.finalize_hex(), SHA256_ABC);
    }

    #[test]
    fn streaming_hasher_matches_one_shot_across_chunk_sizes() {
        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let expected = sha256_hex(&payload);

        for chunk_size in [1, 7, 63, 64, 65, 1024, 4096] {
            let mut hasher = Sha256Hasher::new();
            for chunk in payload.chunks(chunk_size) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize_hex(), expected, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn blake3_empty_known_answer() {
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn blake3_verify_accepts_matching_and_rejects_mismatch() {
        let digest = blake3_hex(b"arkhe-ovb-v2");
        assert!(verify_blake3_inner(b"arkhe-ovb-v2", &digest).is_ok());
        assert!(verify_blake3_inner(b"arkhe-ovb-v3", &digest).is_err());
    }
}
