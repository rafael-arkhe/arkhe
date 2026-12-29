//! Utilitários de empacotamento ZIP Stored / CRC-32 IEEE, hash BLAKE3 auxiliar
//! e adulteração determinística de recibos para pacotes `.ovb` v2.

use std::collections::BTreeMap;
use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Cursor, Write};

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
        let archive = MinimalZipArchive::parse(bundle_bytes)
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }
        for i in 0..count {
            let entry = archive
                .entry(i)
                .ok_or_else(|| VerifyError::InvalidOvb("ZIP entry index out of bounds".into()))?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.name().to_string();
            if !is_safe_archive_path(&name) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path: {name}"
                )));
            }
            let buf = entry
                .read_bounded(MAX_OVB_ENTRY_BYTES)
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

/// Minimal fail-closed ZIP entry parsed from the Central Directory.
///
/// Used on `wasm32` so LLVM LTO can eliminate `zip::ZipArchive` (and its
/// transitive `typed-path`, `indexmap`, `hashbrown`, and `crc32fast` code)
/// from the browser WASM bundle while preserving full Stored/Deflated support
/// and CRC-32 integrity checks.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct MinimalZipEntry<'a> {
    name: &'a str,
    method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
    cd_offset: usize,
    archive_bytes: &'a [u8],
}

#[cfg(any(target_arch = "wasm32", test))]
impl<'a> MinimalZipEntry<'a> {
    pub(crate) fn name(&self) -> &'a str {
        self.name
    }

    pub(crate) fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    /// Reads and verifies the entry payload, capping output at `max_bytes + 1`
    /// bytes so callers can deterministically detect zip-bomb size violations.
    pub(crate) fn read_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let lfh_end = self
            .local_header_offset
            .checked_add(30)
            .ok_or_else(|| "local file header offset overflow".to_string())?;
        if lfh_end > self.cd_offset {
            return Err("truncated local file header".to_string());
        }
        if read_u32_le(self.archive_bytes, self.local_header_offset) != Some(0x0403_4B50) {
            return Err("invalid local file header signature".to_string());
        }
        let local_flags = read_u16_le(self.archive_bytes, self.local_header_offset + 6)
            .ok_or_else(|| "truncated local flags".to_string())?;
        if local_flags & 0x0001 != 0 {
            return Err("encrypted ZIP entries are not supported".to_string());
        }
        let local_method = read_u16_le(self.archive_bytes, self.local_header_offset + 8)
            .ok_or_else(|| "truncated local compression method".to_string())?;
        if local_method != self.method {
            return Err("local and central directory compression methods differ".to_string());
        }
        let local_name_len = usize::from(
            read_u16_le(self.archive_bytes, self.local_header_offset + 26)
                .ok_or_else(|| "truncated local name length".to_string())?,
        );
        let local_extra_len = usize::from(
            read_u16_le(self.archive_bytes, self.local_header_offset + 28)
                .ok_or_else(|| "truncated local extra length".to_string())?,
        );
        let data_start = lfh_end
            .checked_add(local_name_len)
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| "local header data offset overflow".to_string())?;
        let data_end = data_start
            .checked_add(self.compressed_size)
            .ok_or_else(|| "compressed payload range overflow".to_string())?;
        if data_end > self.cd_offset {
            return Err("compressed payload extends past central directory".to_string());
        }
        let raw = &self.archive_bytes[data_start..data_end];
        let cap_plus_one = max_bytes.saturating_add(1);

        let mut out = Vec::new();
        match self.method {
            0 => {
                if self.compressed_size != self.uncompressed_size {
                    return Err("stored entry size mismatch".to_string());
                }
                let take_len = raw.len().min(cap_plus_one);
                out.extend_from_slice(&raw[..take_len]);
            }
            8 => {
                let mut decoder = DeflateDecoder::new(raw).take(cap_plus_one as u64);
                decoder
                    .read_to_end(&mut out)
                    .map_err(|e| format!("deflate error: {e}"))?;
            }
            other => {
                return Err(format!("unsupported ZIP compression method: {other}"));
            }
        }

        if out.len() > max_bytes {
            return Ok(out);
        }
        if out.len() != self.uncompressed_size {
            return Err("decompressed size does not match central directory".to_string());
        }
        if crc32_ieee(&out) != self.crc32 {
            return Err("CRC-32 mismatch".to_string());
        }
        Ok(out)
    }
}

/// Minimal fail-closed ZIP archive reader backed by an in-memory slice.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct MinimalZipArchive<'a> {
    entries: Vec<MinimalZipEntry<'a>>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<'a> MinimalZipArchive<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 22 {
            return Err("archive smaller than EOCD record".to_string());
        }
        let min_eocd = data.len().saturating_sub(22 + usize::from(u16::MAX));
        let mut eocd_pos = None;
        for pos in (min_eocd..=data.len() - 22).rev() {
            if read_u32_le(data, pos) == Some(0x0605_4B50) {
                let comment_len = usize::from(
                    read_u16_le(data, pos + 20)
                        .ok_or_else(|| "truncated EOCD comment length".to_string())?,
                );
                if pos + 22 + comment_len == data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd = eocd_pos.ok_or_else(|| "EOCD record not found".to_string())?;
        let disk_num = read_u16_le(data, eocd + 4).unwrap_or(u16::MAX);
        let cd_disk = read_u16_le(data, eocd + 6).unwrap_or(u16::MAX);
        if disk_num != 0 || cd_disk != 0 {
            return Err("multi-disk ZIP archives are not supported".to_string());
        }
        let entries_on_disk = read_u16_le(data, eocd + 8).unwrap_or(u16::MAX);
        let total_entries = read_u16_le(data, eocd + 10).unwrap_or(u16::MAX);
        if entries_on_disk != total_entries || total_entries == u16::MAX {
            return Err("invalid or ZIP64 entry count".to_string());
        }
        let cd_size =
            read_u32_le(data, eocd + 12).ok_or_else(|| "truncated CD size".to_string())? as usize;
        let cd_offset =
            read_u32_le(data, eocd + 16).ok_or_else(|| "truncated CD offset".to_string())? as usize;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| "central directory range overflow".to_string())?;
        if cd_end > eocd {
            return Err("central directory extends past EOCD".to_string());
        }

        let mut entries = Vec::with_capacity(usize::from(total_entries).min(MAX_OVB_ENTRIES + 1));
        let mut cursor = cd_offset;
        for _ in 0..total_entries {
            let header_end = cursor
                .checked_add(46)
                .ok_or_else(|| "central directory header overflow".to_string())?;
            if header_end > cd_end {
                return Err("truncated central directory entry".to_string());
            }
            if read_u32_le(data, cursor) != Some(0x0201_4B50) {
                return Err("invalid central directory signature".to_string());
            }
            let flags = read_u16_le(data, cursor + 8).unwrap_or(u16::MAX);
            if flags & 0x0001 != 0 {
                return Err("encrypted ZIP entries are not supported".to_string());
            }
            let method = read_u16_le(data, cursor + 10).unwrap_or(u16::MAX);
            if method != 0 && method != 8 {
                return Err(format!("unsupported ZIP compression method: {method}"));
            }
            let crc32 = read_u32_le(data, cursor + 16).unwrap_or(0);
            let compressed_size = read_u32_le(data, cursor + 20).unwrap_or(u32::MAX) as usize;
            let uncompressed_size = read_u32_le(data, cursor + 24).unwrap_or(u32::MAX) as usize;
            let name_len = usize::from(read_u16_le(data, cursor + 28).unwrap_or(0));
            let extra_len = usize::from(read_u16_le(data, cursor + 30).unwrap_or(0));
            let comment_len = usize::from(read_u16_le(data, cursor + 32).unwrap_or(0));
            let local_header_offset = read_u32_le(data, cursor + 42).unwrap_or(u32::MAX) as usize;

            let name_end = header_end
                .checked_add(name_len)
                .ok_or_else(|| "central directory name overflow".to_string())?;
            let next_cursor = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| "central directory entry length overflow".to_string())?;
            if next_cursor > cd_end {
                return Err("central directory entry exceeds bounds".to_string());
            }
            let name = std::str::from_utf8(&data[header_end..name_end])
                .map_err(|_| "non-UTF-8 ZIP entry name".to_string())?;

            entries.push(MinimalZipEntry {
                name,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                cd_offset,
                archive_bytes: data,
            });
            cursor = next_cursor;
        }

        Ok(Self { entries })
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn entry(&self, index: usize) -> Option<&MinimalZipEntry<'a>> {
        self.entries.get(index)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(any(target_arch = "wasm32", test))]
fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_deflated_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, content) in entries {
                writer.start_file(*name, options).expect("start_file");
                writer.write_all(content).expect("write_all");
            }
            writer.finish().expect("finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn minimal_zip_reader_roundtrips_stored_and_deflated_archives() {
        let mut stored_map = BTreeMap::new();
        stored_map.insert("manifest.cbor".to_string(), b"stored-manifest".to_vec());
        stored_map.insert("receipts/0000.cbor".to_string(), b"receipt-0".to_vec());
        let stored_bytes = write_stored_zip(&stored_map).expect("write_stored_zip");

        let parsed_stored = MinimalZipArchive::parse(&stored_bytes).expect("parse stored");
        assert_eq!(parsed_stored.len(), 2);
        for i in 0..parsed_stored.len() {
            let entry = parsed_stored.entry(i).expect("entry");
            assert!(!entry.is_dir());
            let data = entry.read_bounded(1024).expect("read stored");
            assert_eq!(data, stored_map[entry.name()]);
        }

        let repeated = vec![b'A'; 4096];
        let deflated_bytes = build_deflated_zip(&[
            ("manifest.cbor", b"deflated-manifest"),
            ("artifacts/blob.bin", &repeated),
        ]);
        let parsed_deflated = MinimalZipArchive::parse(&deflated_bytes).expect("parse deflated");
        assert_eq!(parsed_deflated.len(), 2);
        let e0 = parsed_deflated.entry(0).expect("e0");
        assert_eq!(e0.name(), "manifest.cbor");
        assert_eq!(
            e0.read_bounded(1024).expect("read e0"),
            b"deflated-manifest"
        );
        let e1 = parsed_deflated.entry(1).expect("e1");
        assert_eq!(e1.name(), "artifacts/blob.bin");
        assert_eq!(e1.read_bounded(8192).expect("read e1"), repeated);

        // Bounded read caps oversized entries at max_bytes + 1 without OOM.
        let truncated = e1.read_bounded(100).expect("bounded read");
        assert_eq!(truncated.len(), 101);
    }

    #[test]
    fn minimal_zip_reader_rejects_corrupted_crc_and_malformed_archives() {
        let mut stored_map = BTreeMap::new();
        stored_map.insert("manifest.cbor".to_string(), b"hello-arkhe".to_vec());
        let mut bytes = write_stored_zip(&stored_map).expect("write_stored_zip");
        // Flip a byte in the stored file payload (immediately after 30-byte LFH + 13-byte name).
        bytes[30 + "manifest.cbor".len()] ^= 0x01;
        let parsed = MinimalZipArchive::parse(&bytes).expect("header still parses");
        let err = parsed
            .entry(0)
            .expect("entry")
            .read_bounded(1024)
            .expect_err("corrupted CRC must fail closed");
        assert!(err.contains("CRC-32"), "unexpected error: {err}");

        assert!(MinimalZipArchive::parse(b"not a zip").is_err());
        assert!(MinimalZipArchive::parse(&[]).is_err());
    }
}
