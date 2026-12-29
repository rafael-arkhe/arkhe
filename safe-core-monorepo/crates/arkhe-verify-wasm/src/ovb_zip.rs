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

    #[cfg(target_arch = "wasm32")]
    let mut entries: BTreeMap<String, Vec<u8>> = {
        let archive = MiniZipArchive::new(bundle_bytes)
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }

        let mut map = BTreeMap::new();
        for i in 0..count {
            let entry = archive
                .read_entry(i, MAX_OVB_ENTRY_BYTES)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            if entry.is_dir {
                continue;
            }
            if !is_safe_archive_path(&entry.name) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path: {}",
                    entry.name
                )));
            }
            map.insert(entry.name, entry.bytes);
        }
        map
    };

    #[cfg(not(target_arch = "wasm32"))]
    let mut entries: BTreeMap<String, Vec<u8>> = {
        let mut archive = ZipArchive::new(Cursor::new(bundle_bytes))
            .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry count out of bounds".to_string(),
            ));
        }

        let mut map = BTreeMap::new();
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
            map.insert(name, buf);
        }
        map
    };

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

#[cfg(any(target_arch = "wasm32", test))]
const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
#[cfg(any(target_arch = "wasm32", test))]
const CD_HEADER_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
#[cfg(any(target_arch = "wasm32", test))]
const LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

/// Erro do leitor ZIP mínimo fail-closed usado em `wasm32`.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MiniZipError {
    InvalidArchive(String),
    EntryRead(String),
    Decompress { name: String, reason: String },
    EntryTooLarge { name: String },
}

#[cfg(any(target_arch = "wasm32", test))]
impl std::fmt::Display for MiniZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArchive(msg) | Self::EntryRead(msg) => f.write_str(msg),
            Self::Decompress { name, reason } => {
                write!(f, "failed to decompress '{name}': {reason}")
            }
            Self::EntryTooLarge { name } => write!(f, "ZIP entry '{name}' exceeds size limit"),
        }
    }
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone)]
struct MiniZipCentralEntry {
    name: String,
    is_dir: bool,
    method: u16,
    crc32: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_header_offset: usize,
}

/// Entrada lida de [`MiniZipArchive`].
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MiniZipEntry {
    pub(crate) name: String,
    pub(crate) is_dir: bool,
    pub(crate) bytes: Vec<u8>,
}

#[cfg(any(target_arch = "wasm32", test))]
#[inline]
fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, MiniZipError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| MiniZipError::InvalidArchive("truncated ZIP u16 field".to_string()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[cfg(any(target_arch = "wasm32", test))]
#[inline]
fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, MiniZipError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| MiniZipError::InvalidArchive("truncated ZIP u32 field".to_string()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Leitor ZIP em memória mínimo e fail-closed para o bundle WASM do navegador.
///
/// Suporta exclusivamente Stored (método 0) e Deflated (método 8, via
/// `flate2::read::DeflateDecoder` / `miniz_oxide`), rejeitando arquivos
/// criptografados, ZIP64, multi-disco, métodos não suportados, estouros de
/// limite ou divergências de CRC-32 / tamanho descomprimido.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct MiniZipArchive<'a> {
    data: &'a [u8],
    cd_offset: usize,
    entries: Vec<MiniZipCentralEntry>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<'a> MiniZipArchive<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Result<Self, MiniZipError> {
        if data.len() < 22 {
            return Err(MiniZipError::InvalidArchive(
                "archive shorter than ZIP EOCD record".to_string(),
            ));
        }

        let min_eocd = data.len().saturating_sub(22 + usize::from(u16::MAX));
        let mut eocd_pos = None;
        for pos in (min_eocd..=data.len() - 22).rev() {
            if data[pos..pos + 4] == EOCD_SIG {
                let comment_len = usize::from(read_u16_le(data, pos + 20)?);
                if pos + 22 + comment_len == data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd_pos = eocd_pos.ok_or_else(|| {
            MiniZipError::InvalidArchive("missing ZIP End of Central Directory record".to_string())
        })?;

        let disk_num = read_u16_le(data, eocd_pos + 4)?;
        let cd_disk = read_u16_le(data, eocd_pos + 6)?;
        if disk_num != 0 || cd_disk != 0 {
            return Err(MiniZipError::InvalidArchive(
                "multi-disk ZIP archives are not supported".to_string(),
            ));
        }

        let disk_entries = read_u16_le(data, eocd_pos + 8)?;
        let total_entries = read_u16_le(data, eocd_pos + 10)?;
        if disk_entries != total_entries || total_entries == u16::MAX {
            return Err(MiniZipError::InvalidArchive(
                "invalid or ZIP64 entry count in EOCD".to_string(),
            ));
        }

        let cd_size_u32 = read_u32_le(data, eocd_pos + 12)?;
        let cd_offset_u32 = read_u32_le(data, eocd_pos + 16)?;
        if cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX {
            return Err(MiniZipError::InvalidArchive(
                "ZIP64 archives are not supported".to_string(),
            ));
        }
        let cd_size = cd_size_u32 as usize;
        let cd_offset = cd_offset_u32 as usize;
        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            MiniZipError::InvalidArchive("central directory overflow".to_string())
        })?;
        if cd_end > eocd_pos {
            return Err(MiniZipError::InvalidArchive(
                "central directory extends past EOCD".to_string(),
            ));
        }

        let mut entries = Vec::with_capacity(usize::from(total_entries));
        let mut pos = cd_offset;
        for _ in 0..total_entries {
            let header_end = pos.checked_add(46).ok_or_else(|| {
                MiniZipError::InvalidArchive("central directory header overflow".to_string())
            })?;
            if header_end > cd_end || data[pos..pos + 4] != CD_HEADER_SIG {
                return Err(MiniZipError::InvalidArchive(
                    "invalid central directory header signature".to_string(),
                ));
            }

            let flags = read_u16_le(data, pos + 8)?;
            if (flags & 0x0001) != 0 || (flags & 0x0040) != 0 {
                return Err(MiniZipError::InvalidArchive(
                    "encrypted ZIP entries are not supported".to_string(),
                ));
            }

            let method = read_u16_le(data, pos + 10)?;
            if method != 0 && method != 8 {
                return Err(MiniZipError::InvalidArchive(format!(
                    "unsupported ZIP compression method: {method}"
                )));
            }

            let crc32 = read_u32_le(data, pos + 16)?;
            let comp_size_u32 = read_u32_le(data, pos + 20)?;
            let uncomp_size_u32 = read_u32_le(data, pos + 24)?;
            let name_len = usize::from(read_u16_le(data, pos + 28)?);
            let extra_len = usize::from(read_u16_le(data, pos + 30)?);
            let comment_len = usize::from(read_u16_le(data, pos + 32)?);
            let local_offset_u32 = read_u32_le(data, pos + 42)?;
            if comp_size_u32 == u32::MAX
                || uncomp_size_u32 == u32::MAX
                || local_offset_u32 == u32::MAX
            {
                return Err(MiniZipError::InvalidArchive(
                    "ZIP64 entry fields are not supported".to_string(),
                ));
            }

            let name_end = header_end.checked_add(name_len).ok_or_else(|| {
                MiniZipError::InvalidArchive("entry name length overflow".to_string())
            })?;
            let next_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| {
                    MiniZipError::InvalidArchive("central directory entry overflow".to_string())
                })?;
            if next_pos > cd_end {
                return Err(MiniZipError::InvalidArchive(
                    "central directory entry truncated".to_string(),
                ));
            }

            let name = std::str::from_utf8(&data[header_end..name_end])
                .map_err(|e| MiniZipError::InvalidArchive(format!("non-UTF-8 entry name: {e}")))?
                .to_string();
            let is_dir = name.ends_with('/');

            entries.push(MiniZipCentralEntry {
                name,
                is_dir,
                method,
                crc32,
                comp_size: comp_size_u32 as usize,
                uncomp_size: uncomp_size_u32 as usize,
                local_header_offset: local_offset_u32 as usize,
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

    pub(crate) fn read_entry(
        &self,
        index: usize,
        max_entry_bytes: usize,
    ) -> Result<MiniZipEntry, MiniZipError> {
        let entry = self.entries.get(index).ok_or_else(|| {
            MiniZipError::EntryRead(format!("ZIP entry index {index} out of bounds"))
        })?;

        if entry.is_dir {
            return Ok(MiniZipEntry {
                name: entry.name.clone(),
                is_dir: true,
                bytes: Vec::new(),
            });
        }

        let lh = entry.local_header_offset;
        let lh_end = lh.checked_add(30).ok_or_else(|| {
            MiniZipError::EntryRead("local file header offset overflow".to_string())
        })?;
        if lh_end > self.cd_offset || self.data[lh..lh + 4] != LOCAL_HEADER_SIG {
            return Err(MiniZipError::EntryRead(
                "invalid local file header signature".to_string(),
            ));
        }

        let lh_name_len = usize::from(read_u16_le(self.data, lh + 26)?);
        let lh_extra_len = usize::from(read_u16_le(self.data, lh + 28)?);
        let data_start = lh_end
            .checked_add(lh_name_len)
            .and_then(|v| v.checked_add(lh_extra_len))
            .ok_or_else(|| MiniZipError::EntryRead("local data offset overflow".to_string()))?;
        let data_end = data_start.checked_add(entry.comp_size).ok_or_else(|| {
            MiniZipError::EntryRead("compressed data length overflow".to_string())
        })?;
        if data_end > self.cd_offset {
            return Err(MiniZipError::EntryRead(
                "compressed data extends past central directory".to_string(),
            ));
        }

        let compressed = &self.data[data_start..data_end];
        let bytes = match entry.method {
            0 => {
                if compressed.len() != entry.uncomp_size {
                    return Err(MiniZipError::Decompress {
                        name: entry.name.clone(),
                        reason: "stored entry size mismatch".to_string(),
                    });
                }
                if compressed.len() > max_entry_bytes {
                    return Err(MiniZipError::EntryTooLarge {
                        name: entry.name.clone(),
                    });
                }
                compressed.to_vec()
            }
            8 => {
                let mut decoder =
                    DeflateDecoder::new(compressed).take((max_entry_bytes + 1) as u64);
                let mut out = Vec::new();
                decoder
                    .read_to_end(&mut out)
                    .map_err(|e| MiniZipError::Decompress {
                        name: entry.name.clone(),
                        reason: e.to_string(),
                    })?;
                if out.len() > max_entry_bytes {
                    return Err(MiniZipError::EntryTooLarge {
                        name: entry.name.clone(),
                    });
                }
                if out.len() != entry.uncomp_size {
                    return Err(MiniZipError::Decompress {
                        name: entry.name.clone(),
                        reason: "deflated entry uncompressed size mismatch".to_string(),
                    });
                }
                out
            }
            other => {
                return Err(MiniZipError::EntryRead(format!(
                    "unsupported ZIP compression method: {other}"
                )));
            }
        };

        let actual_crc = crc32_ieee(&bytes);
        if actual_crc != entry.crc32 {
            return Err(MiniZipError::Decompress {
                name: entry.name.clone(),
                reason: format!(
                    "CRC-32 mismatch (expected {:#010x}, got {:#010x})",
                    entry.crc32, actual_crc
                ),
            });
        }

        Ok(MiniZipEntry {
            name: entry.name.clone(),
            is_dir: false,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mini_zip_reads_stored_and_deflated_archives_with_crc_verification() {
        let mut entries = BTreeMap::new();
        entries.insert("manifest.cbor".to_string(), b"hello-stored".to_vec());
        entries.insert("receipts/r1.cbor".to_string(), vec![0x42; 512]);
        let stored_zip = write_stored_zip(&entries).expect("stored zip");

        let arch = MiniZipArchive::new(&stored_zip).expect("parse stored zip");
        assert_eq!(arch.len(), 2);
        let e0 = arch.read_entry(0, 1024).expect("entry 0");
        assert_eq!(e0.name, "manifest.cbor");
        assert_eq!(e0.bytes, b"hello-stored");
        let e1 = arch.read_entry(1, 1024).expect("entry 1");
        assert_eq!(e1.name, "receipts/r1.cbor");
        assert_eq!(e1.bytes, vec![0x42; 512]);

        // Also test Deflated entries produced by zip::ZipWriter (native)
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer
                .start_file("deflated.txt", options)
                .expect("start_file");
            writer.write_all(&vec![b'A'; 4096]).expect("write_all");
            writer.finish().expect("finish");
        }
        let deflated_zip = cursor.into_inner();
        let d_arch = MiniZipArchive::new(&deflated_zip).expect("parse deflated zip");
        assert_eq!(d_arch.len(), 1);
        let d0 = d_arch.read_entry(0, 8192).expect("read deflated");
        assert_eq!(d0.name, "deflated.txt");
        assert_eq!(d0.bytes, vec![b'A'; 4096]);

        // Zip-bomb / size-limit fail-closed check
        let err = d_arch
            .read_entry(0, 1024)
            .expect_err("must reject oversize");
        assert!(matches!(err, MiniZipError::EntryTooLarge { .. }));
    }

    #[test]
    fn mini_zip_rejects_corrupted_crc_and_truncated_input() {
        assert!(MiniZipArchive::new(b"not-a-zip").is_err());

        let mut entries = BTreeMap::new();
        entries.insert("a.bin".to_string(), b"payload-12345".to_vec());
        let mut stored = write_stored_zip(&entries).expect("stored zip");
        // Flip 1 byte in the stored payload (right after 30 + 5 = 35 bytes local header)
        stored[35] ^= 0xFF;

        let arch = MiniZipArchive::new(&stored).expect("headers valid");
        let err = arch
            .read_entry(0, 1024)
            .expect_err("CRC mismatch must fail");
        assert!(matches!(err, MiniZipError::Decompress { .. }));
    }
}
