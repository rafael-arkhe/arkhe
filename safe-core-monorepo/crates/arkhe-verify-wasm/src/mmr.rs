//! Verificação de Merkle Mountain Range (MMR) sobre BLAKE3 (`AKG-MMR-v2`).
//!
//! Este módulo consolida duas superfícies compatíveis com `wasm32-unknown-unknown`:
//!
//! 1. **`AKG-MMR-v2`** (`verify_mmr_inclusion_v2_inner`, `verify_mmr_consistency_v2_inner`),
//!    delegada ao crate compartilhado `arkhe-mmr`.
//! 2. **MMR `.ovb` v2** (`compute_mmr_peaks`, `bag_mmr_peaks`, `compute_mmr_root`,
//!    `verify_mmr_consistency`) usada pelo verificador de pacotes offline `.ovb`.

use arkhe_verify_primitives::{MmrProfile, MmrProfilePolicy};

use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;
use crate::hash::{blake3_domain, ct_eq_digest, BLAKE3_LEN};

fn require_mmr_profile(policy: &MmrProfilePolicy, profile: MmrProfile) -> Result<(), VerifyError> {
    policy
        .require_allowed(profile)
        .map_err(|err| VerifyError::DisallowedMmrProfile(err.to_string()))
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` serializada em JSON sob
/// [`MmrProfilePolicy`] explícita.
pub fn verify_mmr_inclusion_v2_with_policy(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::AkgMmrV2)?;
    verify_mmr_inclusion_v2_inner(leaf_hex, proof_json, expected_root_hex)
}

/// Verifica uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON
/// sob [`MmrProfilePolicy`] explícita.
pub fn verify_mmr_consistency_v2_with_policy(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::AkgMmrV2)?;
    verify_mmr_consistency_v2_inner(old_root_hex, new_root_hex, proof_json)
}

/// Verifica consistência `.ovb` v2 em modo somente leitura, exigindo autorização
/// explícita em [`MmrProfilePolicy`].
pub fn verify_ovb_mmr_consistency_with_policy(
    leaf_digests: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyOvbV2)?;
    verify_mmr_consistency(leaf_digests, expected_peaks, expected_root)
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` serializada em JSON.
pub fn verify_mmr_inclusion_v2_inner(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
) -> Result<(), VerifyError> {
    let leaf = decode_fixed_hex::<32>(leaf_hex)?;
    let expected_root = decode_fixed_hex::<32>(expected_root_hex)?;
    let proof: arkhe_mmr::InclusionProof = serde_json::from_str(proof_json)
        .map_err(|_| VerifyError::InvalidJson("prova de inclusão AKG-MMR-v2".to_string()))?;
    arkhe_mmr::verify_inclusion_proof_checked(&leaf, &proof, &expected_root)
        .map_err(|e| VerifyError::InvalidInclusionProof(e.to_string()))
}

/// Verifica uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON.
pub fn verify_mmr_consistency_v2_inner(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
) -> Result<(), VerifyError> {
    let old_root = decode_fixed_hex::<32>(old_root_hex)?;
    let new_root = decode_fixed_hex::<32>(new_root_hex)?;
    let proof: arkhe_mmr::ConsistencyProof = serde_json::from_str(proof_json)
        .map_err(|_| VerifyError::InvalidJson("prova de consistência AKG-MMR-v2".to_string()))?;
    arkhe_mmr::verify_consistency_proof_checked(&old_root, &new_root, &proof)
        .map_err(|e| VerifyError::InvalidInclusionProof(e.to_string()))
}

/// Prefixo de domínio para bagging de picos MMR `.ovb` v2.
const MMR_BAG_PREFIX: &[u8] = &[0x02];

/// Combina os picos MMR da direita para a esquerda em uma única raiz de 32 bytes.
#[must_use]
pub fn bag_mmr_peaks(peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let Some((&last, init)) = peaks.split_last() else {
        return blake3_domain(b"arkhe-mmr-empty/v2", &[]);
    };
    let mut acc = last;
    for peak in init.iter().rev() {
        let mut buf = [0u8; BLAKE3_LEN * 2];
        buf[..BLAKE3_LEN].copy_from_slice(peak);
        buf[BLAKE3_LEN..].copy_from_slice(&acc);
        acc = blake3_domain(MMR_BAG_PREFIX, &buf);
    }
    acc
}

/// Constrói os picos ordenados (da esquerda para a direita) em `AKG-MMR-v2`
/// delegando integralmente a [`arkhe_mmr::Mmr`].
#[must_use]
pub fn compute_mmr_peaks(leaf_digests: &[[u8; BLAKE3_LEN]]) -> Vec<[u8; BLAKE3_LEN]> {
    let mut mmr = arkhe_mmr::Mmr::new();
    for &leaf in leaf_digests {
        mmr.append(leaf);
    }
    mmr.peaks()
}

/// Calcula a raiz canônica `AKG-MMR-v2` para `leaf_digests` delegando a [`arkhe_mmr::Mmr`].
#[must_use]
pub fn compute_mmr_root(leaf_digests: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let mut mmr = arkhe_mmr::Mmr::new();
    for &leaf in leaf_digests {
        mmr.append(leaf);
    }
    mmr.root()
}

/// Verifica que `leaf_digests` produzem tanto `expected_peaks` quanto `expected_root`
/// sob o perfil canônico `AKG-MMR-v2`.
pub fn verify_mmr_consistency(
    leaf_digests: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    let mut mmr = arkhe_mmr::Mmr::new();
    for &leaf in leaf_digests {
        mmr.append(leaf);
    }
    let computed_peaks = mmr.peaks();
    if computed_peaks.len() != expected_peaks.len() {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos MMR não confere (esperado {}, calculado {})",
            expected_peaks.len(),
            computed_peaks.len()
        )));
    }
    for (idx, (computed, expected)) in computed_peaks.iter().zip(expected_peaks.iter()).enumerate()
    {
        if !ct_eq_digest(computed, expected) {
            return Err(VerifyError::InvalidMmr(format!(
                "pico MMR #{idx} não confere com o histórico declarado"
            )));
        }
    }
    let computed_root = mmr.root();
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz MMR recalculada não confere com o manifesto".to_string(),
        ));
    }
    Ok(computed_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::blake3_bytes;

    #[test]
    fn verifies_akg_mmr_v2_inclusion_and_consistency_proofs() {
        let mut mmr = arkhe_mmr::Mmr::new();
        let mut leaves = Vec::new();
        let mut root_3 = [0u8; 32];
        for i in 1u8..=7 {
            let mut l = [0u8; 32];
            l[31] = i;
            mmr.append(l);
            leaves.push(l);
            if i == 3 {
                root_3 = mmr.root();
            }
        }
        let root_7 = mmr.root();

        let inc = mmr.generate_proof(2).expect("inclusion proof");
        let inc_json = serde_json::to_string(&inc).expect("serialize");
        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(leaves[2]),
            &inc_json,
            &hex::encode(root_7)
        )
        .is_ok());

        // Folha adulterada deve falhar de forma limpa
        let mut bad_leaf = leaves[2];
        bad_leaf[0] ^= 0xFF;
        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(bad_leaf),
            &inc_json,
            &hex::encode(root_7)
        )
        .is_err());

        let cons = mmr
            .generate_consistency_proof(3)
            .expect("consistency proof");
        let cons_json = serde_json::to_string(&cons).expect("serialize");
        assert!(verify_mmr_consistency_v2_inner(
            &hex::encode(root_3),
            &hex::encode(root_7),
            &cons_json
        )
        .is_ok());

        // JSON malformado nunca deve causar panic
        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(leaves[2]),
            "not json",
            &hex::encode(root_7)
        )
        .is_err());
        assert!(verify_mmr_consistency_v2_inner(
            &hex::encode(root_3),
            &hex::encode(root_7),
            "not json"
        )
        .is_err());
    }

    #[test]
    fn mmr_peaks_and_root_detect_single_leaf_tamper() {
        let leaves: Vec<[u8; 32]> = (0..12u32)
            .map(|i| blake3_bytes(format!("receipt-{i}").as_bytes()))
            .collect();
        let peaks = compute_mmr_peaks(&leaves);
        assert_eq!(peaks.len(), 2);
        let root = compute_mmr_root(&leaves);
        assert_eq!(root, arkhe_mmr::bag_peaks(leaves.len() as u64, &peaks));
        assert!(verify_mmr_consistency(&leaves, &peaks, &root).is_ok());

        let mut tampered = leaves.clone();
        tampered[5][0] ^= 0x01;
        assert!(verify_mmr_consistency(&tampered, &peaks, &root).is_err());
    }
}
