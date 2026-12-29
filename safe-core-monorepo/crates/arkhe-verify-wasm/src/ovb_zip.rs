//! Utilitários de empacotamento ZIP Stored / CRC-32 IEEE, hash BLAKE3 auxiliar
//! e adulteração determinística de recibos para pacotes `.ovb` v2.

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Cursor, Read, Write};

#[cfg(not(target_arch = "wasm32"))]
use zip::write::SimpleFileOptions;
#[cfg(not(target_arch = "wasm32"))]
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue};
use crate::error::VerifyError;
use crate::hash::blake3_hex;
use crate::ovb::{
    is_safe_archive_path, MAX_OVB_ARCHIVE_BYTES, MAX_OVB_ENTRIES, MAX_OVB_ENTRY_BYTES,
};

#[cfg(any(target_arch = "wasm32", test))]
const EOCD_SIG: u32 = 0x0605_4B50;
#[cfg(any(target_arch = "wasm32", test))]
const CD_HEADER_SIG: u32 = 0x0201_4B50;
#[cfg(any(target_arch = "wasm32", test))]
const LOCAL_HEADER_SIG: u32 = 0x0403_4B50;
#[cfg(any(target_arch = "wasm32", test))]
const EOCD_MIN_LEN: usize = 22;
#[cfg(any(target_arch = "wasm32", test))]
const MAX_ZIP_COMMENT_LEN: usize = 65_535;
#[cfg(any(target_arch = "wasm32", test))]
const METHOD_STORED: u16 = 0;
#[cfg(any(target_arch = "wasm32", test))]
const METHOD_DEFLATED: u16 = 8;

/// Erro estruturado retornado pelo leitor ZIP mínimo fail-closed usado em `wasm32`.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MinimalZipError {
    InvalidArchive(String),
    EntryTooLarge,
    DecompressFailed(String),
}

#[cfg(any(target_arch = "wasm32", test))]
impl std::fmt::Display for MinimalZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArchive(msg) | Self::DecompressFailed(msg) => f.write_str(msg),
            Self::EntryTooLarge => f.write_str("ZIP entry exceeds size limit"),
        }
    }
}

/// Metadados de uma entrada do Central Directory no leitor ZIP mínimo.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone)]
pub(crate) struct MinimalZipEntry {
    pub(crate) name: String,
    pub(crate) is_dir: bool,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

/// Leitor ZIP mínimo (Stored + Deflate via `miniz_oxide`) sem `unsafe`, usado em
/// `wasm32` para manter `arkhe_verify_wasm_bg.wasm` abaixo do orçamento de 500 kB.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct MinimalZipArchive<'a> {
    data: &'a [u8],
    cd_offset: usize,
    entries: Vec<MinimalZipEntry>,
}

#[cfg(any(target_arch = "wasm32", test))]
fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(any(target_arch = "wasm32", test))]
fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(any(target_arch = "wasm32", test))]
impl<'a> MinimalZipArchive<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, MinimalZipError> {
        if data.len() < EOCD_MIN_LEN {
            return Err(MinimalZipError::InvalidArchive(
                "truncated ZIP archive".to_string(),
            ));
        }

        let min_eocd_pos = data
            .len()
            .saturating_sub(EOCD_MIN_LEN + MAX_ZIP_COMMENT_LEN);
        let mut eocd_pos = None;
        for pos in (min_eocd_pos..=data.len() - EOCD_MIN_LEN).rev() {
            if read_u32_le(data, pos) == Some(EOCD_SIG) {
                let comment_len = usize::from(read_u16_le(data, pos + 20).unwrap_or(0));
                if pos.checked_add(EOCD_MIN_LEN + comment_len) == Some(data.len()) {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd_pos = eocd_pos.ok_or_else(|| {
            MinimalZipError::InvalidArchive("missing ZIP end-of-central-directory".to_string())
        })?;

        let disk_num = read_u16_le(data, eocd_pos + 4).unwrap_or(u16::MAX);
        let cd_disk = read_u16_le(data, eocd_pos + 6).unwrap_or(u16::MAX);
        let disk_entries = read_u16_le(data, eocd_pos + 8).unwrap_or(u16::MAX);
        let total_entries = read_u16_le(data, eocd_pos + 10).unwrap_or(u16::MAX);
        let cd_size = read_u32_le(data, eocd_pos + 12).unwrap_or(u32::MAX);
        let cd_offset = read_u32_le(data, eocd_pos + 16).unwrap_or(u32::MAX);

        if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
            return Err(MinimalZipError::InvalidArchive(
                "multi-disk ZIP archives are not supported".to_string(),
            ));
        }
        if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
            return Err(MinimalZipError::InvalidArchive(
                "ZIP64 archives are not supported".to_string(),
            ));
        }

        let cd_offset = cd_offset as usize;
        let cd_size = cd_size as usize;
        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            MinimalZipError::InvalidArchive("central directory offset overflow".to_string())
        })?;
        if cd_end > eocd_pos {
            return Err(MinimalZipError::InvalidArchive(
                "central directory exceeds archive bounds".to_string(),
            ));
        }

        let count = usize::from(total_entries);
        let mut entries = Vec::with_capacity(count.min(MAX_OVB_ENTRIES));
        let mut pos = cd_offset;

        for _ in 0..count {
            if pos.checked_add(46).is_none_or(|end| end > cd_end) {
                return Err(MinimalZipError::InvalidArchive(
                    "truncated central directory entry".to_string(),
                ));
            }
            if read_u32_le(data, pos) != Some(CD_HEADER_SIG) {
                return Err(MinimalZipError::InvalidArchive(
                    "invalid central directory signature".to_string(),
                ));
            }
            let flags = read_u16_le(data, pos + 8).unwrap_or(0);
            if (flags & 0x0001) != 0 {
                return Err(MinimalZipError::InvalidArchive(
                    "encrypted ZIP entries are not supported".to_string(),
                ));
            }
            let method = read_u16_le(data, pos + 10).unwrap_or(u16::MAX);
            if method != METHOD_STORED && method != METHOD_DEFLATED {
                return Err(MinimalZipError::InvalidArchive(format!(
                    "unsupported ZIP compression method {method}"
                )));
            }
            let crc32 = read_u32_le(data, pos + 16).unwrap_or(0);
            let compressed_size = read_u32_le(data, pos + 20).unwrap_or(u32::MAX);
            let uncompressed_size = read_u32_le(data, pos + 24).unwrap_or(u32::MAX);
            let name_len = usize::from(read_u16_le(data, pos + 28).unwrap_or(0));
            let extra_len = usize::from(read_u16_le(data, pos + 30).unwrap_or(0));
            let comment_len = usize::from(read_u16_le(data, pos + 32).unwrap_or(0));
            let local_header_offset = read_u32_le(data, pos + 42).unwrap_or(u32::MAX);

            if compressed_size == u32::MAX
                || uncompressed_size == u32::MAX
                || local_header_offset == u32::MAX
            {
                return Err(MinimalZipError::InvalidArchive(
                    "ZIP64 entry fields are not supported".to_string(),
                ));
            }

            let name_start = pos + 46;
            let name_end = name_start.checked_add(name_len).ok_or_else(|| {
                MinimalZipError::InvalidArchive("entry name offset overflow".to_string())
            })?;
            let next_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| {
                    MinimalZipError::InvalidArchive("central directory entry overflow".to_string())
                })?;
            if next_pos > cd_end {
                return Err(MinimalZipError::InvalidArchive(
                    "central directory entry exceeds bounds".to_string(),
                ));
            }

            let name = std::str::from_utf8(&data[name_start..name_end])
                .map_err(|_| {
                    MinimalZipError::InvalidArchive("non-UTF-8 ZIP entry name".to_string())
                })?
                .to_string();
            let is_dir = name.ends_with('/');
            entries.push(MinimalZipEntry {
                name,
                is_dir,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
            pos = next_pos;
        }

        Ok(Self {
            data,
            cd_offset,
            entries,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn entry(&self, index: usize) -> Option<&MinimalZipEntry> {
        self.entries.get(index)
    }

    pub(crate) fn read_entry_bytes(
        &self,
        entry: &MinimalZipEntry,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MinimalZipError> {
        let local_off = entry.local_header_offset as usize;
        if local_off
            .checked_add(30)
            .is_none_or(|end| end > self.cd_offset)
        {
            return Err(MinimalZipError::InvalidArchive(
                "local file header out of bounds".to_string(),
            ));
        }
        if read_u32_le(self.data, local_off) != Some(LOCAL_HEADER_SIG) {
            return Err(MinimalZipError::InvalidArchive(
                "invalid local file header signature".to_string(),
            ));
        }

        let local_flags = read_u16_le(self.data, local_off + 6).unwrap_or(0);
        if (local_flags & 0x0001) != 0 {
            return Err(MinimalZipError::InvalidArchive(
                "encrypted ZIP entry".to_string(),
            ));
        }
        let local_method = read_u16_le(self.data, local_off + 8).unwrap_or(u16::MAX);
        if local_method != entry.method {
            return Err(MinimalZipError::InvalidArchive(
                "local/central compression method mismatch".to_string(),
            ));
        }

        if (local_flags & 0x0008) == 0 {
            let local_crc = read_u32_le(self.data, local_off + 14).unwrap_or(0);
            let local_comp = read_u32_le(self.data, local_off + 18).unwrap_or(u32::MAX);
            let local_uncomp = read_u32_le(self.data, local_off + 22).unwrap_or(u32::MAX);
            if local_crc != entry.crc32
                || local_comp != entry.compressed_size
                || local_uncomp != entry.uncompressed_size
            {
                return Err(MinimalZipError::InvalidArchive(
                    "local/central header metadata mismatch".to_string(),
                ));
            }
        }

        let local_name_len = usize::from(read_u16_le(self.data, local_off + 26).unwrap_or(0));
        let local_extra_len = usize::from(read_u16_le(self.data, local_off + 28).unwrap_or(0));
        let local_name_start = local_off + 30;
        let local_name_end = local_name_start
            .checked_add(local_name_len)
            .ok_or_else(|| {
                MinimalZipError::InvalidArchive("local header name overflow".to_string())
            })?;
        let data_start = local_name_end.checked_add(local_extra_len).ok_or_else(|| {
            MinimalZipError::InvalidArchive("local header extra overflow".to_string())
        })?;
        let data_end = data_start
            .checked_add(entry.compressed_size as usize)
            .ok_or_else(|| MinimalZipError::InvalidArchive("entry data overflow".to_string()))?;
        if data_end > self.cd_offset {
            return Err(MinimalZipError::InvalidArchive(
                "entry data exceeds archive bounds".to_string(),
            ));
        }
        if &self.data[local_name_start..local_name_end] != entry.name.as_bytes() {
            return Err(MinimalZipError::InvalidArchive(
                "local/central entry name mismatch".to_string(),
            ));
        }

        let raw = &self.data[data_start..data_end];
        let out = match entry.method {
            METHOD_STORED => {
                if entry.compressed_size != entry.uncompressed_size {
                    return Err(MinimalZipError::InvalidArchive(
                        "stored entry size mismatch".to_string(),
                    ));
                }
                if raw.len() > max_bytes {
                    return Err(MinimalZipError::EntryTooLarge);
                }
                raw.to_vec()
            }
            METHOD_DEFLATED => {
                match miniz_oxide::inflate::decompress_to_vec_with_limit(raw, max_bytes) {
                    Ok(buf) => buf,
                    Err(err) if err.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                        return Err(MinimalZipError::EntryTooLarge);
                    }
                    Err(err) => {
                        return Err(MinimalZipError::DecompressFailed(format!(
                            "deflate error: {:?}",
                            err.status
                        )));
                    }
                }
            }
            _ => {
                return Err(MinimalZipError::InvalidArchive(
                    "unsupported ZIP compression method".to_string(),
                ));
            }
        };

        if out.len() != entry.uncompressed_size as usize {
            return Err(MinimalZipError::DecompressFailed(
                "decompressed size does not match header".to_string(),
            ));
        }
        if crc32_ieee(&out) != entry.crc32 {
            return Err(MinimalZipError::DecompressFailed(
                "CRC-32 mismatch".to_string(),
            ));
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
        let archive = MinimalZipArchive::parse(bundle_bytes)
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }
        for i in 0..count {
            let entry = archive.entry(i).ok_or_else(|| {
                VerifyError::InvalidOvb("ZIP entry index out of range".to_string())
            })?;
            if entry.is_dir {
                continue;
            }
            if !is_safe_archive_path(&entry.name) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path: {}",
                    entry.name
                )));
            }
            let buf = archive
                .read_entry_bytes(entry, MAX_OVB_ENTRY_BYTES)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            entries.insert(entry.name.clone(), buf);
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
    use crate::ovb::build_demo_ovb_bundle;

    #[test]
    fn minimal_zip_reads_deflated_demo_ovb_with_byte_parity() {
        let bundle = build_demo_ovb_bundle(3, 42).expect("build demo ovb");
        let min_arch = MinimalZipArchive::parse(&bundle).expect("parse with MinimalZipArchive");
        let mut ref_arch = ZipArchive::new(Cursor::new(&bundle)).expect("parse with ZipArchive");
        assert_eq!(min_arch.len(), ref_arch.len());

        for i in 0..min_arch.len() {
            let entry = min_arch.entry(i).expect("entry in bounds");
            let mut ref_file = ref_arch.by_index(i).expect("ref entry");
            assert_eq!(entry.is_dir, ref_file.is_dir());
            assert_eq!(entry.name, ref_file.name().expect("ref name").as_ref());
            if !entry.is_dir {
                let mut ref_bytes = Vec::new();
                ref_file.read_to_end(&mut ref_bytes).expect("read ref");
                let min_bytes = min_arch
                    .read_entry_bytes(entry, MAX_OVB_ENTRY_BYTES)
                    .expect("read minimal");
                assert_eq!(min_bytes, ref_bytes);
            }
        }
    }

    #[test]
    fn minimal_zip_reads_stored_zip_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert("a.txt".to_string(), b"hello arkhe".to_vec());
        entries.insert("nested/b.bin".to_string(), vec![0xAB; 1024]);
        let zip_bytes = write_stored_zip(&entries).expect("write stored zip");

        let arch = MinimalZipArchive::parse(&zip_bytes).expect("parse stored zip");
        assert_eq!(arch.len(), 2);
        for i in 0..arch.len() {
            let entry = arch.entry(i).expect("entry");
            let got = arch
                .read_entry_bytes(entry, MAX_OVB_ENTRY_BYTES)
                .expect("read stored entry");
            assert_eq!(got, entries[&entry.name]);
        }
    }

    #[test]
    fn minimal_zip_rejects_crc_mismatch_fail_closed() {
        let mut entries = BTreeMap::new();
        entries.insert("payload.bin".to_string(), b"integrity-check".to_vec());
        let mut zip_bytes = write_stored_zip(&entries).expect("write stored zip");
        // Local header (30) + name ("payload.bin", 11) = payload starts at byte 41.
        zip_bytes[41] ^= 0xFF;

        let arch = MinimalZipArchive::parse(&zip_bytes).expect("header still parses");
        let entry = arch.entry(0).expect("entry");
        let err = arch
            .read_entry_bytes(entry, MAX_OVB_ENTRY_BYTES)
            .expect_err("must reject corrupted CRC-32");
        assert!(matches!(err, MinimalZipError::DecompressFailed(_)));
    }

    #[test]
    fn minimal_zip_enforces_entry_size_limit_on_deflate() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file("bomb.bin", opts).expect("start");
            writer.write_all(&vec![0u8; 4096]).expect("write");
            writer.finish().expect("finish");
        }
        let zip_bytes = cursor.into_inner();
        let arch = MinimalZipArchive::parse(&zip_bytes).expect("parse");
        let entry = arch.entry(0).expect("entry");
        let err = arch
            .read_entry_bytes(entry, 512)
            .expect_err("must reject entry exceeding max_bytes");
        assert_eq!(err, MinimalZipError::EntryTooLarge);
    }

    #[test]
    fn minimal_zip_rejects_invalid_and_truncated_archives() {
        assert!(matches!(
            MinimalZipArchive::parse(b""),
            Err(MinimalZipError::InvalidArchive(_))
        ));
        assert!(matches!(
            MinimalZipArchive::parse(b"not a zip archive at all!"),
            Err(MinimalZipError::InvalidArchive(_))
        ));
    }
}
