//! Verificação de Merkle Mountain Range (MMR) sobre BLAKE3 (`AKG-MMR-v2`).
//!
//! Este módulo consolida três superfícies compatíveis com `wasm32-unknown-unknown`:
//!
//! 1. **`AKG-MMR-v2`** (`verify_mmr_inclusion_v2_inner`, `verify_mmr_consistency_v2_inner`),
//!    delegada ao crate compartilhado `arkhe-mmr`.
//! 2. **MMR `.ovb` v2** (`compute_mmr_peaks`, `bag_mmr_peaks`, `compute_mmr_root`,
//!    `verify_mmr_consistency`) usada pelo verificador de pacotes offline `.ovb`.
//! 3. **`arkhe-mmr@1`** (`arkhe_mmr_at_1_size`, `bag_arkhe_mmr_at_1_peaks`,
//!    `compute_arkhe_mmr_at_1_peaks`, `compute_arkhe_mmr_at_1_root`,
//!    `verify_arkhe_mmr_at_1_peaks_inner`, `verify_arkhe_mmr_at_1_checkpoint_inner`),
//!    adaptador somente leitura compatível com `arkhe-chain/evidence/arkhe-wormgraph`.

use arkhe_verify_primitives::{MmrProfile, MmrProfilePolicy};
use serde::{Deserialize, Serialize};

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

/// Verifica um checkpoint legado `arkhe-mmr@1` (`arkhe-wormgraph`) em modo
/// somente leitura, exigindo autorização explícita em [`MmrProfilePolicy`].
pub fn verify_wormgraph_mmr_at_1_with_policy(
    record_hashes: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyWormgraphV1)?;
    if record_hashes.is_empty() {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 não pode ter zero folhas".to_string(),
        ));
    }

    let leaf_count = record_hashes.len() as u64;
    let mmr_size = 2 * leaf_count - u64::from(leaf_count.count_ones());
    let computed_peaks = compute_mmr_peaks(record_hashes);
    if computed_peaks.len() != expected_peaks.len() {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos arkhe-mmr@1 não confere (esperado {}, calculado {})",
            expected_peaks.len(),
            computed_peaks.len()
        )));
    }
    for (idx, (computed, expected)) in computed_peaks.iter().zip(expected_peaks.iter()).enumerate()
    {
        if !ct_eq_digest(computed, expected) {
            return Err(VerifyError::InvalidMmr(format!(
                "pico arkhe-mmr@1 #{idx} não confere"
            )));
        }
    }

    let computed_root = bag_wormgraph_mmr_at_1_peaks(&computed_peaks, mmr_size);
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz arkhe-mmr@1 recalculada não confere com a declarada".to_string(),
        ));
    }
    Ok(computed_root)
}

fn bag_wormgraph_mmr_at_1_peaks(peaks: &[[u8; BLAKE3_LEN]], mmr_size: u64) -> [u8; BLAKE3_LEN] {
    let (&last, init) = peaks.split_last().expect("non-empty arkhe-mmr@1 peaks");
    let mut acc = last;
    for peak in init.iter().rev() {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x02]);
        hasher.update(&mmr_size.to_be_bytes());
        hasher.update(peak);
        hasher.update(&acc);
        acc = *hasher.finalize().as_bytes();
    }
    acc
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

// ---------------------------------------------------------------------------
// 3. `arkhe-mmr@1` (adaptador somente leitura compatível com `arkhe-wormgraph`)
// ---------------------------------------------------------------------------

/// Identificador canônico do perfil `arkhe-mmr@1` emitido por `arkhe-wormgraph`.
pub const ARKHE_MMR_AT_1_PROFILE_ID: &str = "arkhe-mmr";

/// Versão do perfil `arkhe-mmr@1`.
pub const ARKHE_MMR_AT_1_PROFILE_VERSION: u16 = 1;

/// Digest BLAKE3 canônico do perfil `arkhe-mmr@1` (`arkhe-verify-core::mmr::profile`).
pub const ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX: &str =
    "bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450";

/// Prefixo de domínio para bagging de picos em `arkhe-mmr@1` (`0x02`).
const ARKHE_MMR_AT_1_BAG_DOMAIN: &[u8] = &[0x02];

/// Checkpoint `arkhe-mmr@1` serializável emitido por `arkhe-wormgraph` para
/// verificação somente leitura sem alterar formatos em produção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkheMmrAt1Checkpoint {
    /// Quantidade de folhas cobertas pelo checkpoint (deve ser maior que zero).
    pub leaf_count: u64,
    /// Quantidade total de nós na MMR (`2 * leaf_count - popcount(leaf_count)`).
    pub mmr_size: u64,
    /// Raiz MMR esperada em hex (32 bytes).
    pub root_hex: String,
    /// Picos ordenados da maior montanha à esquerda para a menor à direita, em hex (32 bytes cada).
    pub peaks_hex: Vec<String>,
    /// Digest obrigatório do perfil `arkhe-mmr@1` em hex; deve igualar
    /// [`ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX`].
    pub profile_digest_hex: String,
}

/// Calcula o tamanho total de nós da MMR (`2 * leaf_count - popcount(leaf_count)`)
/// segundo o perfil `arkhe-mmr@1`, retornando `None` em caso de estouro aritmético.
#[must_use]
pub fn arkhe_mmr_at_1_size(leaf_count: u64) -> Option<u64> {
    leaf_count
        .checked_mul(2)?
        .checked_sub(u64::from(leaf_count.count_ones()))
}

/// Combina dois nós de pico em `arkhe-mmr@1`:
/// `BLAKE3(0x02 ∥ mmr_size_be_u64 ∥ left ∥ right)`.
fn arkhe_mmr_at_1_bag_hash(
    left: &[u8; BLAKE3_LEN],
    right: &[u8; BLAKE3_LEN],
    mmr_size: u64,
) -> [u8; BLAKE3_LEN] {
    let mut payload = [0u8; 8 + BLAKE3_LEN * 2];
    payload[..8].copy_from_slice(&mmr_size.to_be_bytes());
    payload[8..8 + BLAKE3_LEN].copy_from_slice(left);
    payload[8 + BLAKE3_LEN..].copy_from_slice(right);
    blake3_domain(ARKHE_MMR_AT_1_BAG_DOMAIN, &payload)
}

/// Combina os picos da direita para a esquerda na raiz `arkhe-mmr@1` usando
/// `mmr_size` em big-endian, idêntico a `arkhe-wormgraph/src/regenerate.rs`.
pub fn bag_arkhe_mmr_at_1_peaks(
    leaf_count: u64,
    peaks: &[[u8; BLAKE3_LEN]],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 vazio (leaf_count == 0)".to_string(),
        ));
    }
    let expected_peaks = leaf_count.count_ones() as usize;
    if peaks.len() != expected_peaks {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos arkhe-mmr@1 não confere (esperado {expected_peaks}, recebido {})",
            peaks.len()
        )));
    }
    let mmr_size = arkhe_mmr_at_1_size(leaf_count).ok_or_else(|| {
        VerifyError::InvalidMmr("estouro ao calcular mmr_size arkhe-mmr@1".to_string())
    })?;
    let Some((&last, init)) = peaks.split_last() else {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 exige ao menos um pico".to_string(),
        ));
    };
    let mut root = last;
    for peak in init.iter().rev() {
        root = arkhe_mmr_at_1_bag_hash(peak, &root, mmr_size);
    }
    Ok(root)
}

/// Calcula os picos ordenados da esquerda para a direita de uma lista de digests
/// de registro (`record_hashes`) no perfil `arkhe-mmr@1`.
#[must_use]
pub fn compute_arkhe_mmr_at_1_peaks(record_hashes: &[[u8; BLAKE3_LEN]]) -> Vec<[u8; BLAKE3_LEN]> {
    compute_mmr_peaks(record_hashes)
}

/// Calcula a raiz canônica `arkhe-mmr@1` para `record_hashes` (não vazio).
pub fn compute_arkhe_mmr_at_1_root(
    record_hashes: &[[u8; BLAKE3_LEN]],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    if record_hashes.is_empty() {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 exige ao menos um registro".to_string(),
        ));
    }
    let peaks = compute_arkhe_mmr_at_1_peaks(record_hashes);
    bag_arkhe_mmr_at_1_peaks(record_hashes.len() as u64, &peaks)
}

/// Verifica, em modo somente leitura, que `(leaf_count, mmr_size, peaks)` produz
/// `expected_root` sob o perfil `arkhe-mmr@1` (`mmr_size` big-endian).
pub fn verify_arkhe_mmr_at_1_peaks_inner(
    leaf_count: u64,
    mmr_size: u64,
    peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 vazio (leaf_count == 0)".to_string(),
        ));
    }
    let expected_mmr_size = arkhe_mmr_at_1_size(leaf_count).ok_or_else(|| {
        VerifyError::InvalidMmr("estouro ao calcular mmr_size arkhe-mmr@1".to_string())
    })?;
    if mmr_size != expected_mmr_size {
        return Err(VerifyError::InvalidMmr(format!(
            "mmr_size arkhe-mmr@1 não confere (esperado {expected_mmr_size}, recebido {mmr_size})"
        )));
    }
    let computed_root = bag_arkhe_mmr_at_1_peaks(leaf_count, peaks)?;
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz arkhe-mmr@1 recalculada não confere com a declarada".to_string(),
        ));
    }
    Ok(computed_root)
}

/// Verifica um [`ArkheMmrAt1Checkpoint`] em modo somente leitura sob
/// [`MmrProfilePolicy`] explícita e, quando `record_hashes` é fornecido,
/// regenera picos e raiz a partir das folhas.
pub fn verify_arkhe_mmr_at_1_checkpoint_inner(
    checkpoint: &ArkheMmrAt1Checkpoint,
    record_hashes: Option<&[[u8; BLAKE3_LEN]]>,
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyWormgraphV1)?;
    let provided = decode_fixed_hex::<BLAKE3_LEN>(&checkpoint.profile_digest_hex)?;
    let expected = decode_fixed_hex::<BLAKE3_LEN>(ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX)?;
    if !ct_eq_digest(&provided, &expected) {
        return Err(VerifyError::InvalidMmr(
            "profile_digest não corresponde ao perfil arkhe-mmr@1".to_string(),
        ));
    }

    let expected_root = decode_fixed_hex::<BLAKE3_LEN>(&checkpoint.root_hex)?;
    let mut declared_peaks = Vec::with_capacity(checkpoint.peaks_hex.len());
    for peak_hex in &checkpoint.peaks_hex {
        declared_peaks.push(decode_fixed_hex::<BLAKE3_LEN>(peak_hex)?);
    }

    let root = verify_arkhe_mmr_at_1_peaks_inner(
        checkpoint.leaf_count,
        checkpoint.mmr_size,
        &declared_peaks,
        &expected_root,
    )?;

    if let Some(records) = record_hashes {
        if (records.len() as u64) != checkpoint.leaf_count {
            return Err(VerifyError::InvalidMmr(format!(
                "quantidade de registros ({}) diverge de leaf_count ({})",
                records.len(),
                checkpoint.leaf_count
            )));
        }
        let computed_peaks = compute_arkhe_mmr_at_1_peaks(records);
        if computed_peaks.len() != declared_peaks.len() {
            return Err(VerifyError::InvalidMmr(format!(
                "contagem de picos regenerados ({}) diverge dos declarados ({})",
                computed_peaks.len(),
                declared_peaks.len()
            )));
        }
        for (idx, (computed, declared)) in
            computed_peaks.iter().zip(declared_peaks.iter()).enumerate()
        {
            if !ct_eq_digest(computed, declared) {
                return Err(VerifyError::InvalidMmr(format!(
                    "pico arkhe-mmr@1 #{idx} não confere com os registros fornecidos"
                )));
            }
        }
        let recomputed_root = bag_arkhe_mmr_at_1_peaks(checkpoint.leaf_count, &computed_peaks)?;
        if !ct_eq_digest(&recomputed_root, &expected_root) {
            return Err(VerifyError::InvalidMmr(
                "raiz arkhe-mmr@1 regenerada não confere com a declarada".to_string(),
            ));
        }
    }

    Ok(root)
}

/// Verifica um [`ArkheMmrAt1Checkpoint`] em modo somente leitura sob
/// [`MmrProfilePolicy`] explícita, exigindo autorização para
/// [`MmrProfile::LegacyWormgraphV1`].
pub fn verify_arkhe_mmr_at_1_checkpoint_with_policy(
    checkpoint: &ArkheMmrAt1Checkpoint,
    record_hashes: Option<&[[u8; BLAKE3_LEN]]>,
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    verify_arkhe_mmr_at_1_checkpoint_inner(checkpoint, record_hashes, policy)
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

    #[test]
    fn arkhe_mmr_at_1_matches_canonical_wormgraph_vectors() {
        let leaf = |value: u8| {
            let mut bytes = [0u8; 32];
            bytes[31] = value;
            bytes
        };

        // Vetores canônicos de `arkhe-chain/evidence/arkhe-wormgraph/src/regenerate.rs`.
        let golden_roots: &[(u8, u64, &str)] = &[
            (
                1,
                1,
                "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
            ),
            (
                3,
                4,
                "edf432b5854467f8ceaa0102e37dae99200e96c9b184b02681ad4145ac4cbbf0",
            ),
            (
                4,
                7,
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
            ),
            (
                5,
                8,
                "3686670ec4a843bc3caaf0d302906e7cb161f791ddbd739ffa0dbeda61f069bf",
            ),
            (
                7,
                11,
                "5b72738d4f0581752327a48be16dae227da624f7e0316b39f512f1f787fbdb64",
            ),
        ];

        for &(count, expected_mmr_size, expected_root_hex) in golden_roots {
            let records: Vec<[u8; 32]> = (1..=count).map(leaf).collect();
            assert_eq!(
                arkhe_mmr_at_1_size(u64::from(count)),
                Some(expected_mmr_size)
            );
            let root = compute_arkhe_mmr_at_1_root(&records).expect("compute root");
            assert_eq!(hex::encode(root), expected_root_hex);
        }

        // Checkpoint completo de 7 folhas com os 3 picos canônicos do wormgraph.
        let records_7: Vec<[u8; 32]> = (1..=7u8).map(leaf).collect();
        let checkpoint = ArkheMmrAt1Checkpoint {
            leaf_count: 7,
            mmr_size: 11,
            root_hex: "5b72738d4f0581752327a48be16dae227da624f7e0316b39f512f1f787fbdb64"
                .to_string(),
            peaks_hex: vec![
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94".to_string(),
                "3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543".to_string(),
                "fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed".to_string(),
            ],
            profile_digest_hex: ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX.to_string(),
        };

        let default_policy = MmrProfilePolicy::default();
        let legacy_policy = MmrProfilePolicy::default().with_legacy_wormgraph_v1();

        // Política padrão (AKG-MMR-v2 apenas) deve falhar fechado.
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(&checkpoint, None, &default_policy),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(&checkpoint, Some(&records_7), &default_policy),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));

        // Com concessão explícita, checkpoint válido passa.
        assert!(verify_arkhe_mmr_at_1_checkpoint_inner(&checkpoint, None, &legacy_policy).is_ok());
        assert!(verify_arkhe_mmr_at_1_checkpoint_inner(
            &checkpoint,
            Some(&records_7),
            &legacy_policy
        )
        .is_ok());

        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_with_policy(&checkpoint, None, &default_policy),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));
        assert!(
            verify_arkhe_mmr_at_1_checkpoint_with_policy(&checkpoint, None, &legacy_policy).is_ok()
        );
        assert!(verify_arkhe_mmr_at_1_checkpoint_with_policy(
            &checkpoint,
            Some(&records_7),
            &legacy_policy
        )
        .is_ok());

        // Folha adulterada deve falhar fechado.
        let mut tampered_records = records_7.clone();
        tampered_records[4] = leaf(99);
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(
                &checkpoint,
                Some(&tampered_records),
                &legacy_policy
            ),
            Err(VerifyError::InvalidMmr(_))
        ));

        // mmr_size incompatível, profile_digest inválido e checkpoint vazio falham fechado.
        let mut bad_size = checkpoint.clone();
        bad_size.mmr_size = 10;
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(&bad_size, None, &legacy_policy),
            Err(VerifyError::InvalidMmr(_))
        ));

        let mut bad_profile = checkpoint.clone();
        bad_profile.profile_digest_hex = "00".repeat(32);
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(&bad_profile, None, &legacy_policy),
            Err(VerifyError::InvalidMmr(_))
        ));

        // JSON sem profile_digest_hex obrigatório deve falhar na desserialização.
        let missing_digest_json = serde_json::json!({
            "leaf_count": 7,
            "mmr_size": 11,
            "root_hex": checkpoint.root_hex,
            "peaks_hex": checkpoint.peaks_hex,
        })
        .to_string();
        assert!(serde_json::from_str::<ArkheMmrAt1Checkpoint>(&missing_digest_json).is_err());

        let empty = ArkheMmrAt1Checkpoint {
            leaf_count: 0,
            mmr_size: 0,
            root_hex: "00".repeat(32),
            peaks_hex: Vec::new(),
            profile_digest_hex: ARKHE_MMR_AT_1_PROFILE_DIGEST_HEX.to_string(),
        };
        assert!(matches!(
            verify_arkhe_mmr_at_1_checkpoint_inner(&empty, None, &legacy_policy),
            Err(VerifyError::InvalidMmr(_))
        ));
    }
}
