//! Utilitários de leitura/empacotamento ZIP Stored/Deflate, CRC-32 IEEE,
//! hash BLAKE3 auxiliar e adulteração determinística de recibos para pacotes `.ovb` v2.

use std::collections::BTreeMap;
use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Cursor, Write};

use flate2::read::DeflateDecoder;
#[cfg(not(target_arch = "wasm32"))]
use zip::write::SimpleFileOptions;
#[cfg(not(target_arch = "wasm32"))]
use zip::{CompressionMethod, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue};
use crate::error::VerifyError;
use crate::hash::blake3_hex;
use crate::ovb::{
    is_safe_archive_path, MAX_OVB_ARCHIVE_BYTES, MAX_OVB_ENTRIES, MAX_OVB_ENTRY_BYTES,
};

const EOCD_SIG: u32 = 0x0605_4B50;
const CDFH_SIG: u32 = 0x0201_4B50;
const LFH_SIG: u32 = 0x0403_4B50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

/// Erro ao ler ou descomprimir uma entrada ZIP de um pacote `.ovb`.
#[derive(Debug)]
pub(crate) enum OvbZipReadError {
    /// A entrada excedeu o limite máximo permitido em bytes.
    TooLarge,
    /// Falha de integridade, método não suportado ou erro de descompressão.
    Decompress(String),
}

/// Entrada validada de um arquivo ZIP `.ovb`.
pub(crate) struct OvbZipEntry<'a> {
    name: String,
    compression_method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    data: &'a [u8],
}

impl OvbZipEntry<'_> {
    /// Retorna `true` quando a entrada representa um diretório ZIP.
    #[must_use]
    pub(crate) fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    /// Nome da entrada em UTF-8 validado.
    #[must_use]
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Lê e valida (tamanho e CRC-32 IEEE) o conteúdo da entrada respeitando `max_bytes`.
    pub(crate) fn read_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, OvbZipReadError> {
        match self.compression_method {
            METHOD_STORED => {
                if self.compressed_size != self.uncompressed_size {
                    return Err(OvbZipReadError::Decompress(
                        "stored entry size mismatch".to_string(),
                    ));
                }
                if self.data.len() > max_bytes {
                    return Err(OvbZipReadError::TooLarge);
                }
                if crc32_ieee(self.data) != self.crc32 {
                    return Err(OvbZipReadError::Decompress(
                        "CRC-32 mismatch on stored entry".to_string(),
                    ));
                }
                Ok(self.data.to_vec())
            }
            METHOD_DEFLATED => {
                if self.uncompressed_size > max_bytes {
                    return Err(OvbZipReadError::TooLarge);
                }
                let mut decoder = DeflateDecoder::new(self.data).take((max_bytes + 1) as u64);
                let mut buf = Vec::new();
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| OvbZipReadError::Decompress(e.to_string()))?;
                if buf.len() > max_bytes {
                    return Err(OvbZipReadError::TooLarge);
                }
                if buf.len() != self.uncompressed_size {
                    return Err(OvbZipReadError::Decompress(
                        "uncompressed size mismatch".to_string(),
                    ));
                }
                if crc32_ieee(&buf) != self.crc32 {
                    return Err(OvbZipReadError::Decompress(
                        "CRC-32 mismatch on deflated entry".to_string(),
                    ));
                }
                Ok(buf)
            }
            other => Err(OvbZipReadError::Decompress(format!(
                "unsupported ZIP compression method: {other}"
            ))),
        }
    }
}

/// Leitor ZIP mínimo e *fail-closed* (Stored e Deflate) para pacotes `.ovb` v2,
/// evitando incluir o crate `zip` completo (~72 kB + `zlib-rs`) no bundle `wasm32`.
pub(crate) struct OvbZipArchive<'a> {
    entries: Vec<OvbZipEntry<'a>>,
}

impl<'a> OvbZipArchive<'a> {
    /// Analisa o diretório central e valida cada cabeçalho local do arquivo ZIP.
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 22 {
            return Err("ZIP archive too short".to_string());
        }

        let max_scan_start = data.len().saturating_sub(22 + usize::from(u16::MAX));
        let mut eocd_pos = None;
        for pos in (max_scan_start..=data.len() - 22).rev() {
            if read_u32_le(data, pos)? == EOCD_SIG {
                let comment_len = usize::from(read_u16_le(data, pos + 20)?);
                if pos + 22 + comment_len == data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd = eocd_pos.ok_or_else(|| "missing End of Central Directory record".to_string())?;

        let disk_num = read_u16_le(data, eocd + 4)?;
        let cd_disk = read_u16_le(data, eocd + 6)?;
        let entries_on_disk = read_u16_le(data, eocd + 8)?;
        let total_entries = read_u16_le(data, eocd + 10)?;
        let cd_size_u32 = read_u32_le(data, eocd + 12)?;
        let cd_offset_u32 = read_u32_le(data, eocd + 16)?;

        if disk_num != 0 || cd_disk != 0 || entries_on_disk != total_entries {
            return Err("multi-disk ZIP archives are not supported".to_string());
        }
        if total_entries == u16::MAX || cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX {
            return Err("ZIP64 archives are not supported".to_string());
        }

        let cd_offset = usize::try_from(cd_offset_u32)
            .map_err(|_| "ZIP central directory offset overflow".to_string())?;
        let cd_size = usize::try_from(cd_size_u32)
            .map_err(|_| "ZIP central directory size overflow".to_string())?;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| "ZIP central directory range overflow".to_string())?;
        if cd_end > eocd {
            return Err("ZIP central directory extends past EOCD".to_string());
        }

        let count = usize::from(total_entries);
        let mut entries = Vec::with_capacity(count.min(MAX_OVB_ENTRIES));
        let mut cursor = cd_offset;

        for _ in 0..count {
            if cursor.checked_add(46).is_none_or(|end| end > cd_end) {
                return Err("truncated ZIP central directory entry".to_string());
            }
            if read_u32_le(data, cursor)? != CDFH_SIG {
                return Err("invalid ZIP central directory header signature".to_string());
            }

            let flags = read_u16_le(data, cursor + 8)?;
            if (flags & FLAG_ENCRYPTED) != 0 {
                return Err("encrypted ZIP entries are not supported".to_string());
            }
            let compression_method = read_u16_le(data, cursor + 10)?;
            let crc32 = read_u32_le(data, cursor + 16)?;
            let comp_size_u32 = read_u32_le(data, cursor + 20)?;
            let uncomp_size_u32 = read_u32_le(data, cursor + 24)?;
            let name_len = usize::from(read_u16_le(data, cursor + 28)?);
            let extra_len = usize::from(read_u16_le(data, cursor + 30)?);
            let comment_len = usize::from(read_u16_le(data, cursor + 32)?);
            let local_offset_u32 = read_u32_le(data, cursor + 42)?;

            if comp_size_u32 == u32::MAX
                || uncomp_size_u32 == u32::MAX
                || local_offset_u32 == u32::MAX
            {
                return Err("ZIP64 entries are not supported".to_string());
            }

            let name_start = cursor + 46;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| "ZIP entry name range overflow".to_string())?;
            let next_cursor = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| "ZIP central directory entry length overflow".to_string())?;
            if next_cursor > cd_end {
                return Err(
                    "ZIP central directory entry extends past central directory".to_string()
                );
            }

            let name_bytes = &data[name_start..name_end];
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| "ZIP entry name is not valid UTF-8".to_string())?
                .to_string();

            let local_offset = usize::try_from(local_offset_u32)
                .map_err(|_| "ZIP local header offset overflow".to_string())?;
            let local_hdr_end = local_offset
                .checked_add(30)
                .ok_or_else(|| "ZIP local header range overflow".to_string())?;
            if local_hdr_end > cd_offset {
                return Err("ZIP local header extends past central directory".to_string());
            }
            if read_u32_le(data, local_offset)? != LFH_SIG {
                return Err("invalid ZIP local file header signature".to_string());
            }

            let l_flags = read_u16_le(data, local_offset + 6)?;
            let l_method = read_u16_le(data, local_offset + 8)?;
            let l_crc32 = read_u32_le(data, local_offset + 14)?;
            let l_comp_size = read_u32_le(data, local_offset + 18)?;
            let l_uncomp_size = read_u32_le(data, local_offset + 22)?;
            let l_name_len = usize::from(read_u16_le(data, local_offset + 26)?);
            let l_extra_len = usize::from(read_u16_le(data, local_offset + 28)?);

            if l_method != compression_method {
                return Err("ZIP header inconsistency: compression method mismatch".to_string());
            }
            if (l_flags & FLAG_DATA_DESCRIPTOR) == 0
                && (l_crc32 != crc32
                    || l_comp_size != comp_size_u32
                    || l_uncomp_size != uncomp_size_u32)
            {
                return Err(
                    "ZIP header inconsistency: local and central headers differ".to_string()
                );
            }

            let l_name_start = local_hdr_end;
            let l_name_end = l_name_start
                .checked_add(l_name_len)
                .ok_or_else(|| "ZIP local header name overflow".to_string())?;
            let data_start = l_name_end
                .checked_add(l_extra_len)
                .ok_or_else(|| "ZIP local header extra overflow".to_string())?;
            let compressed_size = usize::try_from(comp_size_u32)
                .map_err(|_| "ZIP compressed size overflow".to_string())?;
            let uncompressed_size = usize::try_from(uncomp_size_u32)
                .map_err(|_| "ZIP uncompressed size overflow".to_string())?;
            let data_end = data_start
                .checked_add(compressed_size)
                .ok_or_else(|| "ZIP entry payload range overflow".to_string())?;
            if data_end > cd_offset {
                return Err("ZIP entry payload extends past central directory".to_string());
            }
            if &data[l_name_start..l_name_end] != name_bytes {
                return Err("ZIP header inconsistency: file name mismatch".to_string());
            }

            entries.push(OvbZipEntry {
                name,
                compression_method,
                crc32,
                compressed_size,
                uncompressed_size,
                data: &data[data_start..data_end],
            });
            cursor = next_cursor;
        }

        Ok(Self { entries })
    }

    /// Número de entradas no diretório central.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Referência imutável às entradas analisadas.
    #[must_use]
    pub(crate) fn entries(&self) -> &[OvbZipEntry<'a>] {
        &self.entries
    }
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or_else(|| "unexpected EOF while reading ZIP u16".to_string())?
        .try_into()
        .map_err(|_| "unexpected EOF while reading ZIP u16".to_string())?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or_else(|| "unexpected EOF while reading ZIP u32".to_string())?
        .try_into()
        .map_err(|_| "unexpected EOF while reading ZIP u32".to_string())?;
    Ok(u32::from_le_bytes(bytes))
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

    let archive = OvbZipArchive::parse(bundle_bytes)
        .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
    let count = archive.len();
    if count == 0 || count > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(
            "ZIP entry count out of bounds".to_string(),
        ));
    }

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for file in archive.entries() {
        if file.is_dir() {
            continue;
        }
        let name = file.name().to_string();
        if !is_safe_archive_path(&name) {
            return Err(VerifyError::InvalidOvb(format!(
                "unsafe archive path: {name}"
            )));
        }
        let buf = file
            .read_bounded(MAX_OVB_ENTRY_BYTES)
            .map_err(|e| match e {
                OvbZipReadError::TooLarge => {
                    VerifyError::InvalidOvb("ZIP entry exceeds size limit".to_string())
                }
                OvbZipReadError::Decompress(msg) => VerifyError::InvalidOvb(msg),
            })?;
        entries.insert(name, buf);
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

    write_ovb_zip(&entries)
}

/// Empacota um mapa ordenado de entradas `.ovb` em ZIP (Deflate no host nativo;
/// Stored em `wasm32` para evitar código de compressão no bundle do navegador).
pub(crate) fn write_ovb_zip(entries: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, VerifyError> {
    #[cfg(target_arch = "wasm32")]
    {
        write_stored_zip(entries)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (path, content) in entries {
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

/// Computes standard IEEE 802.3 CRC-32 for ZIP entries.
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
    fn ovb_zip_roundtrips_stored_and_deflated_entries() {
        let mut entries = BTreeMap::new();
        entries.insert("manifest.cbor".to_string(), b"hello-manifest".to_vec());
        entries.insert("receipts/r0.cbor".to_string(), vec![0xAB; 2048]);

        let stored = write_stored_zip(&entries).expect("stored zip");
        let parsed_stored = OvbZipArchive::parse(&stored).expect("parse stored");
        assert_eq!(parsed_stored.len(), 2);
        for entry in parsed_stored.entries() {
            let content = entry.read_bounded(4096).expect("read stored");
            assert_eq!(content, entries[entry.name()]);
        }

        let deflated = write_ovb_zip(&entries).expect("deflated zip");
        let parsed_deflated = OvbZipArchive::parse(&deflated).expect("parse deflated");
        assert_eq!(parsed_deflated.len(), 2);
        for entry in parsed_deflated.entries() {
            let content = entry.read_bounded(4096).expect("read deflated");
            assert_eq!(content, entries[entry.name()]);
        }
    }

    #[test]
    fn ovb_zip_rejects_corrupted_crc_and_oversized_entry_fail_closed() {
        let mut entries = BTreeMap::new();
        entries.insert("data.bin".to_string(), vec![0x42; 512]);
        let mut archive_bytes = write_stored_zip(&entries).expect("stored zip");

        // Enforce max_bytes bound fail-closed.
        let parsed = OvbZipArchive::parse(&archive_bytes).expect("parse");
        assert!(matches!(
            parsed.entries()[0].read_bounded(128),
            Err(OvbZipReadError::TooLarge)
        ));

        // Flip 1 byte in stored payload (local header is 30 + len("data.bin") = 38 bytes).
        archive_bytes[38] ^= 0xFF;
        let parsed_bad = OvbZipArchive::parse(&archive_bytes).expect("parse structure");
        assert!(matches!(
            parsed_bad.entries()[0].read_bounded(1024),
            Err(OvbZipReadError::Decompress(_))
        ));
    }

    #[test]
    fn ovb_zip_rejects_header_inconsistency_and_encrypted_flag() {
        let mut entries = BTreeMap::new();
        entries.insert("a.txt".to_string(), b"abc".to_vec());
        let base = write_stored_zip(&entries).expect("stored zip");

        // Tamper local header compression method (offset 8..10) so it differs from central dir.
        let mut mismatch = base.clone();
        mismatch[8] = 8;
        assert!(OvbZipArchive::parse(&mismatch).is_err());

        // Set encrypted flag bit in central directory header (cd starts at 30 + 5 + 3 = 38, flags at +8).
        let mut encrypted = base;
        encrypted[38 + 8] |= 0x01;
        assert!(OvbZipArchive::parse(&encrypted).is_err());
    }
}
