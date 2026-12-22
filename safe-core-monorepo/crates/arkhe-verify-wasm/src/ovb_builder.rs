//! Contrato de fronteira para construtores, empacotadores ZIP e simulação de
//! adulteração de pacotes `.ovb` v2.

#[cfg(any(target_arch = "wasm32", test))]
use std::collections::BTreeMap;

use crate::error::VerifyError;
use crate::hash::BLAKE3_LEN;
use crate::ovb::{OvbBundleSpec, OvbPolicySpec, OvbReceiptSpec};
use crate::pqc::ML_DSA_65_SIG_LEN;

/// Real build artifact input to be hashed with BLAKE3 and sealed into a custom
/// `.ovb` v2 bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvbArtifactInput {
    /// Logical file name of the artifact (stored at `artifacts/<name>` when embedded).
    pub name: String,
    /// Raw bytes of the artifact.
    pub bytes: Vec<u8>,
}

/// Specification for constructing a custom, ML-DSA-65 signed `.ovb` v2 bundle
/// from real artifacts, custom receipts, optional policy CBOR, optional WASM bytes,
/// and a caller-supplied ML-DSA-65 private key (raw 4032 bytes or UTF-8 hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvbCustomBundleSpec {
    /// ML-DSA-65 private key (raw 4032 bytes or UTF-8 hex string).
    pub signing_key_bytes: Vec<u8>,
    /// Real artifacts to hash with BLAKE3 and seal into signed receipts.
    pub artifacts: Vec<OvbArtifactInput>,
    /// Additional custom receipt definitions to sign and include in the bundle.
    pub receipts: Vec<OvbReceiptSpec>,
    /// When `true`, embeds each artifact's raw bytes under `artifacts/<name>`.
    pub embed_artifacts: bool,
    /// Optional custom canonical CBOR execution policy (`policy.cbor`).
    pub policy_cbor: Option<Vec<u8>>,
    /// Optional custom WebAssembly verifier binary (`wasm/verify.wasm`).
    pub wasm_bytes: Option<Vec<u8>>,
}

/// Validates a custom canonical CBOR `policy.cbor` payload and converts it into
/// an [`OvbPolicySpec`].
pub fn parse_custom_policy_cbor(
    bytes: &[u8],
    receipt_count: usize,
) -> Result<OvbPolicySpec, VerifyError> {
    crate::ovb::parse_custom_policy_cbor_impl(bytes, receipt_count)
}

/// Builds a custom, ML-DSA-65 signed, BLAKE3-hashed, deterministic CBOR,
/// MMR-backed `.ovb` v2 ZIP bundle from real artifact bytes, optional custom
/// receipts, custom policy CBOR, optional WASM bytes, and a caller-supplied
/// ML-DSA-65 private key.
///
/// Enforces all OVB archive size and entry limits (`MAX_OVB_ARCHIVE_BYTES`,
/// `MAX_OVB_ENTRIES`, `MAX_OVB_ENTRY_BYTES`, `MAX_OVB_TOTAL_UNCOMPRESSED_BYTES`).
pub fn build_custom_ovb_bundle(spec: &OvbCustomBundleSpec) -> Result<Vec<u8>, VerifyError> {
    crate::ovb::build_custom_ovb_bundle_impl(spec)
}

/// Monta um pacote `.ovb` v2 com CBOR determinístico, recibos AFiR, prova MMR
/// e artefatos opcionais a partir de [`OvbBundleSpec`], delegando a assinatura
/// criptográfica ML-DSA-65 ao chamador via `sign_fn` (sem contexto explícito).
///
/// Respeita todos os limites de tamanho de ZIP e CBOR definidos neste módulo e
/// não depende de sistema de arquivos, threads ou rede (compatível com
/// `wasm32-unknown-unknown`).
pub fn build_ovb_bundle_with_signer<F>(
    spec: &OvbBundleSpec,
    signer_public_key: &[u8],
    sign_fn: F,
) -> Result<Vec<u8>, VerifyError>
where
    F: FnMut(&[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError>,
{
    crate::ovb::build_ovb_bundle_with_signer_impl(spec, signer_public_key, sign_fn)
}

/// Monta um pacote `.ovb` v2 com CBOR determinístico, recibos AFiR, prova MMR
/// e artefatos opcionais a partir de [`OvbBundleSpec`], delegando a assinatura
/// criptográfica ML-DSA-65 ao chamador com o contexto FIPS 204 explícito
/// (`FIPS204_CTX_AFIR_V2` para recibos AFiR e `FIPS204_CTX_HYBRID_PQC_V1` para
/// o manifesto).
pub fn build_ovb_bundle_with_context_signer<F>(
    spec: &OvbBundleSpec,
    signer_public_key: &[u8],
    sign_fn: F,
) -> Result<Vec<u8>, VerifyError>
where
    F: FnMut(&[u8], &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError>,
{
    crate::ovb::build_ovb_bundle_with_context_signer_impl(spec, signer_public_key, sign_fn)
}

/// Builds a real, ML-DSA-65 signed, BLAKE3-hashed, deterministic CBOR,
/// MMR-backed `.ovb` v2 ZIP bundle with `receipt_count` receipts.
pub fn build_demo_ovb_bundle(receipt_count: usize, seed: u64) -> Result<Vec<u8>, VerifyError> {
    crate::ovb::build_demo_ovb_bundle_impl(receipt_count, seed)
}

/// Monta e assina um pacote `.ovb` v2 válido em formato ZIP a partir de uma
/// chave privada ML-DSA-65 bruta, payloads de recibos canônicos, política CBOR
/// e bytes WASM.
///
/// Cada item de `receipt_payloads` é uma tupla
/// `(id, event_type, amount_minor, currency, payload_blake3)`.
///
/// Todos os limites de tamanho (`MAX_OVB_ENTRIES`, `MAX_OVB_ENTRY_BYTES`,
/// `MAX_OVB_TOTAL_UNCOMPRESSED_BYTES`, `MAX_CBOR_PAYLOAD_BYTES` e
/// `MAX_OVB_ARCHIVE_BYTES`) são validados antes e após o empacotamento.
pub fn pack_ovb_bundle_inner(
    signing_key_bytes: &[u8],
    receipt_payloads: &[(&str, &str, u64, &str, [u8; BLAKE3_LEN])],
    policy_cbor: &[u8],
    wasm_bytes: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    crate::ovb::pack_ovb_bundle_inner_impl(
        signing_key_bytes,
        receipt_payloads,
        policy_cbor,
        wasm_bytes,
    )
}

/// Flips 1 deterministic byte inside the target receipt's `payload_blake3`
/// field (or last byte if not a standard CBOR receipt) and re-packs the `.ovb`
/// ZIP in memory so ZIP parsing remains valid while File Integrity (Phase 5),
/// AFiR Receipt signature (Phase 8), and MMR Consistency (Phase 9) immediately
/// fail.
pub fn tamper_ovb_receipt_byte_inner(
    bundle_bytes: &[u8],
    receipt_index: usize,
) -> Result<Vec<u8>, VerifyError> {
    crate::ovb::tamper_ovb_receipt_byte_inner_impl(bundle_bytes, receipt_index)
}

/// Computes the BLAKE3 hex digest of a byte slice (convenience re-export for OVB callers).
#[must_use]
pub fn ovb_blake3_hex(data: &[u8]) -> String {
    crate::ovb::ovb_blake3_hex_impl(data)
}

/// Computes standard IEEE 802.3 CRC-32 for Stored ZIP entries without pulling in
/// `ZipWriter` or deflate compression code on `wasm32`.
#[cfg(any(target_arch = "wasm32", test))]
#[allow(dead_code)]
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    crate::ovb::crc32_ieee(data)
}

/// Writes a minimal standards-compliant Stored (method 0) ZIP archive in memory.
#[cfg(any(target_arch = "wasm32", test))]
#[allow(dead_code)]
pub(crate) fn write_stored_zip(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, VerifyError> {
    crate::ovb::write_stored_zip(entries)
}
