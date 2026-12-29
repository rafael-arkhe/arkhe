//! Utilitários de empacotamento ZIP Stored / CRC-32 IEEE, hash BLAKE3 auxiliar
//! e adulteração determinística de recibos para pacotes `.ovb` v2.

use std::collections::BTreeMap;
#[cfg(target_arch = "wasm32")]
use std::io::Read as _;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Cursor, Read};

#[cfg(any(target_arch = "wasm32", test))]
use flate2::read::DeflateDecoder;
#[cfg(not(target_arch = "wasm32"))]
use zip::write::SimpleFileOptions;
#[cfg(not(target_arch = "wasm32"))]
use zip::ZipArchive;
#[cfg(not(target_arch = "wasm32"))]
use zip::{CompressionMethod, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue};
use crate::error::VerifyError;
use crate::hash::blake3_hex;
use crate::ovb::{
    is_safe_archive_path, MAX_OVB_ARCHIVE_BYTES, MAX_OVB_ENTRIES, MAX_OVB_ENTRY_BYTES,
};

/// Metadata for a single Central Directory entry parsed by [`MinimalZipArchive`].
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone)]
pub(crate) struct MinimalZipEntry {
    pub(crate) name: String,
    compression_method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
}

#[cfg(any(target_arch = "wasm32", test))]
impl MinimalZipEntry {
    #[must_use]
    pub(crate) fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

/// Minimal, fail-closed ZIP reader supporting Stored (0) and Deflated (8)
/// entries with strict EOCD/Central Directory/Local File Header bounds checks,
/// encrypted/ZIP64 rejection, bounded decompression, and IEEE CRC-32 checks.
///
/// Used on `wasm32` so LLVM LTO can strip the `zip` crate (~55 kB) from the
/// browser WASM bundle while keeping the binary well under the 500 kB budget.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct MinimalZipArchive<'a> {
    data: &'a [u8],
    cd_offset: usize,
    entries: Vec<MinimalZipEntry>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<'a> MinimalZipArchive<'a> {
    const EOCD_SIG: u32 = 0x0605_4B50;
    const CD_SIG: u32 = 0x0201_4B50;
    const LFH_SIG: u32 = 0x0403_4B50;
    const EOCD_MIN_LEN: usize = 22;
    const CD_MIN_LEN: usize = 46;
    const LFH_MIN_LEN: usize = 30;
    const MAX_COMMENT_LEN: usize = 65_535;

    fn read_u16(buf: &[u8], off: usize) -> Result<u16, String> {
        let slice = buf
            .get(off..off + 2)
            .ok_or_else(|| "truncated ZIP header".to_string())?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_u32(buf: &[u8], off: usize) -> Result<u32, String> {
        let slice = buf
            .get(off..off + 4)
            .ok_or_else(|| "truncated ZIP header".to_string())?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < Self::EOCD_MIN_LEN {
            return Err("archive shorter than ZIP EOCD record".to_string());
        }

        let min_pos = data
            .len()
            .saturating_sub(Self::EOCD_MIN_LEN + Self::MAX_COMMENT_LEN);
        let max_pos = data.len() - Self::EOCD_MIN_LEN;
        let mut eocd_pos = None;
        for pos in (min_pos..=max_pos).rev() {
            if Self::read_u32(data, pos)? == Self::EOCD_SIG {
                let comment_len = usize::from(Self::read_u16(data, pos + 20)?);
                if pos + Self::EOCD_MIN_LEN + comment_len == data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd_pos = eocd_pos.ok_or_else(|| "missing ZIP EOCD record".to_string())?;

        let disk_num = Self::read_u16(data, eocd_pos + 4)?;
        let cd_disk = Self::read_u16(data, eocd_pos + 6)?;
        let entries_on_disk = Self::read_u16(data, eocd_pos + 8)?;
        let total_entries = Self::read_u16(data, eocd_pos + 10)?;
        let cd_size_u32 = Self::read_u32(data, eocd_pos + 12)?;
        let cd_offset_u32 = Self::read_u32(data, eocd_pos + 16)?;

        if disk_num != 0 || cd_disk != 0 || entries_on_disk != total_entries {
            return Err("multi-disk ZIP archives are not supported".to_string());
        }
        if total_entries == u16::MAX || cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX {
            return Err("ZIP64 archives are not supported".to_string());
        }

        let cd_size = usize::try_from(cd_size_u32)
            .map_err(|_| "ZIP central directory size overflow".to_string())?;
        let cd_offset = usize::try_from(cd_offset_u32)
            .map_err(|_| "ZIP central directory offset overflow".to_string())?;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| "ZIP central directory bounds overflow".to_string())?;
        if cd_end > eocd_pos {
            return Err("ZIP central directory extends past EOCD".to_string());
        }

        let entry_count = usize::from(total_entries);
        let mut entries = Vec::with_capacity(entry_count.min(MAX_OVB_ENTRIES));
        let mut pos = cd_offset;
        for _ in 0..entry_count {
            if pos + Self::CD_MIN_LEN > cd_end {
                return Err("truncated ZIP central directory entry".to_string());
            }
            if Self::read_u32(data, pos)? != Self::CD_SIG {
                return Err("invalid ZIP central directory signature".to_string());
            }
            let flags = Self::read_u16(data, pos + 8)?;
            if flags & 0x0001 != 0 {
                return Err("encrypted ZIP entries are not supported".to_string());
            }
            let compression_method = Self::read_u16(data, pos + 10)?;
            let crc32 = Self::read_u32(data, pos + 16)?;
            let comp_size_u32 = Self::read_u32(data, pos + 20)?;
            let uncomp_size_u32 = Self::read_u32(data, pos + 24)?;
            let name_len = usize::from(Self::read_u16(data, pos + 28)?);
            let extra_len = usize::from(Self::read_u16(data, pos + 30)?);
            let comment_len = usize::from(Self::read_u16(data, pos + 32)?);
            let local_off_u32 = Self::read_u32(data, pos + 42)?;

            if comp_size_u32 == u32::MAX || uncomp_size_u32 == u32::MAX || local_off_u32 == u32::MAX
            {
                return Err("ZIP64 entry sizes/offsets are not supported".to_string());
            }

            let name_start = pos + Self::CD_MIN_LEN;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| "ZIP entry name overflow".to_string())?;
            let next_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| "ZIP central directory entry overflow".to_string())?;
            if next_pos > cd_end {
                return Err("ZIP central directory entry exceeds bounds".to_string());
            }

            let name = std::str::from_utf8(&data[name_start..name_end])
                .map_err(|_| "ZIP entry name is not valid UTF-8".to_string())?
                .to_string();

            entries.push(MinimalZipEntry {
                name,
                compression_method,
                crc32,
                compressed_size: comp_size_u32 as usize,
                uncompressed_size: uncomp_size_u32 as usize,
                local_header_offset: local_off_u32 as usize,
            });
            pos = next_pos;
        }

        Ok(Self {
            data,
            cd_offset,
            entries,
        })
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn entry(&self, index: usize) -> Result<&MinimalZipEntry, String> {
        self.entries
            .get(index)
            .ok_or_else(|| format!("ZIP entry index {index} out of bounds"))
    }

    /// Reads and decompresses entry `index` up to `max_bytes + 1` bytes so
    /// callers can detect size-limit violations before failing CRC verification.
    pub(crate) fn read_entry_bounded(
        &self,
        index: usize,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let entry = self.entry(index)?;
        let lfh = entry.local_header_offset;
        let lfh_end = lfh
            .checked_add(Self::LFH_MIN_LEN)
            .ok_or_else(|| "ZIP local header offset overflow".to_string())?;
        if lfh_end > self.cd_offset {
            return Err("ZIP local file header out of bounds".to_string());
        }
        if Self::read_u32(self.data, lfh)? != Self::LFH_SIG {
            return Err("invalid ZIP local file header signature".to_string());
        }
        let local_flags = Self::read_u16(self.data, lfh + 6)?;
        if local_flags & 0x0001 != 0 {
            return Err("encrypted ZIP entry is not supported".to_string());
        }
        let local_method = Self::read_u16(self.data, lfh + 8)?;
        if local_method != entry.compression_method {
            return Err("ZIP local/central compression method mismatch".to_string());
        }
        let local_name_len = usize::from(Self::read_u16(self.data, lfh + 26)?);
        let local_extra_len = usize::from(Self::read_u16(self.data, lfh + 28)?);

        let data_start = lfh_end
            .checked_add(local_name_len)
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| "ZIP local data offset overflow".to_string())?;
        let data_end = data_start
            .checked_add(entry.compressed_size)
            .ok_or_else(|| "ZIP compressed data bounds overflow".to_string())?;
        if data_end > self.cd_offset {
            return Err("ZIP entry compressed data extends into central directory".to_string());
        }
        let compressed = &self.data[data_start..data_end];

        let out = match entry.compression_method {
            0 => {
                if compressed.len() != entry.uncompressed_size {
                    return Err("Stored ZIP entry size mismatch".to_string());
                }
                if compressed.len() > max_bytes {
                    return Ok(compressed[..max_bytes + 1].to_vec());
                }
                compressed.to_vec()
            }
            8 => {
                let mut buf = Vec::new();
                let mut decoder = DeflateDecoder::new(compressed).take((max_bytes + 1) as u64);
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("deflate decompression failed: {e}"))?;
                if buf.len() > max_bytes {
                    return Ok(buf);
                }
                if buf.len() != entry.uncompressed_size {
                    return Err("Deflated ZIP entry uncompressed size mismatch".to_string());
                }
                buf
            }
            other => {
                return Err(format!("unsupported ZIP compression method: {other}"));
            }
        };

        if crc32_ieee(&out) != entry.crc32 {
            return Err("ZIP entry CRC-32 mismatch".to_string());
        }

        Ok(out)
    }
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
    if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_OVB_ARCHIVE_BYTES {
        return Err(VerifyError::InvalidOvb(
            "archive size out of bounds".to_string(),
        ));
    }

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    #[cfg(target_arch = "wasm32")]
    {
        let archive = MinimalZipArchive::new(bundle_bytes)
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }
        for i in 0..count {
            let entry = archive.entry(i).map_err(VerifyError::InvalidOvb)?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.name.clone();
            if !is_safe_archive_path(&name) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path: {name}"
                )));
            }
            let buf = archive
                .read_entry_bounded(i, MAX_OVB_ENTRY_BYTES)
                .map_err(VerifyError::InvalidOvb)?;
            if buf.len() > MAX_OVB_ENTRY_BYTES {
                return Err(VerifyError::InvalidOvb(
                    "ZIP entry exceeds size limit".to_string(),
                ));
            }
            entries.insert(name, buf);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut archive = ZipArchive::new(Cursor::new(bundle_bytes))
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }

        for i in 0..count {
            let mut file = archive
                .by_index(i)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            if file.is_dir() {
                continue;
            }
            let name = file
                .name()
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?
                .into_owned();
            if !is_safe_archive_path(&name) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path: {name}"
                )));
            }
            let mut buf = Vec::new();
            file.by_ref()
                .take((MAX_OVB_ENTRY_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            if buf.len() > MAX_OVB_ENTRY_BYTES {
                return Err(VerifyError::InvalidOvb(
                    "ZIP entry exceeds size limit".to_string(),
                ));
            }
            entries.insert(name, buf);
        }
    }

    let receipt_paths: Vec<String> = entries
        .keys()
        .filter(|k| k.starts_with("receipts/") && k.ends_with(".cbor"))
        .cloned()
        .collect();
    if receipt_paths.is_empty() {
        return Err(VerifyError::InvalidOvb(
            "no receipts found in bundle".to_string(),
        ));
    }
    let target_idx = receipt_index.min(receipt_paths.len() - 1);
    let target_path = &receipt_paths[target_idx];

    if let Some(target_bytes) = entries.get_mut(target_path) {
        // Prefer flipping 1 byte inside `payload_blake3` so the CBOR structure
        // stays decodable while the BLAKE3 file digest, ML-DSA-65 signature,
        // and MMR root all deterministically fail.
        if let Ok(CborValue::Map(mut map_entries)) = decode_canonical(target_bytes) {
            let mut flipped = false;
            for (k, v) in &mut map_entries {
                if k.as_text() == Some("payload_blake3") {
                    if let CborValue::Bytes(ref mut digest_bytes) = v {
                        if let Some(last) = digest_bytes.last_mut() {
                            *last ^= 0x01;
                            flipped = true;
                        }
                    }
                }
            }
            if flipped {
                *target_bytes = encode_canonical(&CborValue::Map(map_entries));
            } else if let Some(last) = target_bytes.last_mut() {
                *last ^= 0x01;
            }
        } else if let Some(last) = target_bytes.last_mut() {
            *last ^= 0x01;
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        write_stored_zip(&entries)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (path, content) in &entries {
                writer
                    .start_file(path, options)
                    .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
                writer
                    .write_all(content)
                    .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            }
            writer
                .finish()
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        }

        Ok(cursor.into_inner())
    }
}

/// Computes standard IEEE 802.3 CRC-32 for Stored ZIP entries without pulling in
/// `ZipWriter` or deflate compression code on `wasm32`.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Writes a minimal standards-compliant Stored (method 0) ZIP archive in memory.
///
/// Used on `wasm32` by [`tamper_ovb_receipt_byte_inner`] so LLVM LTO can strip
/// `zip::ZipWriter` and the deflate encoder from the browser WASM bundle.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn write_stored_zip(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, VerifyError> {
    if entries.len() > usize::from(u16::MAX) {
        return Err(VerifyError::InvalidOvb(
            "too many ZIP entries for Stored writer".to_string(),
        ));
    }

    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, content) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP entry name too long".to_string()))?;
        let data_len = u32::try_from(content.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP entry too large".to_string()))?;
        let local_offset = u32::try_from(out.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP archive too large".to_string()))?;
        let crc = crc32_ieee(content);

        // Local file header (30 bytes + name)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression method: Stored (0)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes()); // crc32
        out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes()); // file name length
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);

        // Central directory header (46 bytes + name)
        central_dir.extend_from_slice(&0x0201_4B50u32.to_le_bytes()); // signature
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // compression method: Stored (0)
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes()); // crc32
        central_dir.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        central_dir.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        central_dir.extend_from_slice(&name_len.to_le_bytes()); // file name length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes()); // local header offset
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| VerifyError::InvalidOvb("ZIP archive too large".to_string()))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| VerifyError::InvalidOvb("ZIP central directory too large".to_string()))?;
    let entry_count = u16::try_from(entries.len())
        .map_err(|_| VerifyError::InvalidOvb("too many ZIP entries".to_string()))?;

    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes()); // signature
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
    out.extend_from_slice(&entry_count.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&entry_count.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes()); // cd size
    out.extend_from_slice(&cd_offset.to_le_bytes()); // cd offset
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length

    Ok(out)
}

/// Computes the BLAKE3 hex digest of a byte slice (convenience re-export for OVB callers).
#[must_use]
pub fn ovb_blake3_hex(data: &[u8]) -> String {
    blake3_hex(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_zip_reads_stored_and_deflated_entries_with_crc_and_comment() {
        let mut raw_entries = BTreeMap::new();
        raw_entries.insert("manifest.cbor".to_string(), b"hello-manifest".to_vec());
        raw_entries.insert(
            "receipts/0001.cbor".to_string(),
            vec![0xAB; 4096], // compresses well under Deflate
        );

        // 1. Stored ZIP via write_stored_zip
        let stored_zip = write_stored_zip(&raw_entries).expect("stored zip");
        let parsed_stored = MinimalZipArchive::new(&stored_zip).expect("parse stored");
        assert_eq!(parsed_stored.len(), 2);
        for i in 0..parsed_stored.len() {
            let entry = parsed_stored.entry(i).expect("entry");
            assert!(!entry.is_dir());
            let data = parsed_stored
                .read_entry_bounded(i, MAX_OVB_ENTRY_BYTES)
                .expect("read stored");
            assert_eq!(data, raw_entries[&entry.name]);
        }

        // 2. Deflated ZIP via zip::ZipWriter with archive comment
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, content) in &raw_entries {
                writer.start_file(name, options).expect("start_file");
                writer.write_all(content).expect("write_all");
            }
            writer
                .set_comment("arkhe-ovb-test-comment")
                .expect("set_comment");
            writer.finish().expect("finish");
        }
        let deflated_zip = cursor.into_inner();
        let parsed_deflated = MinimalZipArchive::new(&deflated_zip).expect("parse deflated");
        assert_eq!(parsed_deflated.len(), 2);
        for i in 0..parsed_deflated.len() {
            let entry = parsed_deflated.entry(i).expect("entry");
            let data = parsed_deflated
                .read_entry_bounded(i, MAX_OVB_ENTRY_BYTES)
                .expect("read deflated");
            assert_eq!(data, raw_entries[&entry.name]);
        }

        // 3. Size-limit detection returns max_bytes + 1 without panicking
        let limited = parsed_deflated
            .read_entry_bounded(1, 64)
            .expect("bounded read");
        assert_eq!(limited.len(), 65);
    }

    #[test]
    fn minimal_zip_rejects_corrupt_crc_missing_eocd_and_encrypted_entries() {
        assert!(MinimalZipArchive::new(b"not-a-zip").is_err());

        let mut raw_entries = BTreeMap::new();
        raw_entries.insert("a.bin".to_string(), b"arkhe-payload-integrity".to_vec());
        let mut stored = write_stored_zip(&raw_entries).expect("stored");

        // Flip 1 bit in the Stored payload (local header = 30 bytes + 5-byte name = offset 35)
        stored[35] ^= 0x01;
        let parsed = MinimalZipArchive::new(&stored).expect("eocd still valid");
        let err = parsed
            .read_entry_bounded(0, MAX_OVB_ENTRY_BYTES)
            .expect_err("must reject CRC-32 mismatch");
        assert!(err.contains("CRC-32"), "unexpected error: {err}");

        // Mark Central Directory entry as encrypted (bit 0 of flags at cd_offset + 8)
        let mut encrypted = write_stored_zip(&raw_entries).expect("stored");
        let cd_pos = encrypted
            .windows(4)
            .position(|w| w == 0x0201_4B50u32.to_le_bytes())
            .expect("cd signature");
        encrypted[cd_pos + 8] |= 0x01;
        let err = MinimalZipArchive::new(&encrypted)
            .err()
            .expect("must reject encrypted entry");
        assert!(err.contains("encrypted"), "unexpected error: {err}");
    }
}
