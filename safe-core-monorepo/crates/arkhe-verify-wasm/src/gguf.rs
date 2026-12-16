//! Inspeção limitada de cabeçalho e metadados KV GGUF para execução client-side em WASM.

use arkhe_verify_primitives::gguf::{
    parse_gguf_header, GgufHeaderError, GGUF_HEADER_LEN, GGUF_MAGIC, GGUF_SUPPORTED_VERSIONS,
};
use serde::Serialize;

use crate::encoding::encode_hex;
use crate::hash::sha256_hex;

/// Tamanho máximo recomendado para leitura de prefixo GGUF no navegador (2 MiB).
pub const MAX_BROWSER_PREFIX_BYTES: usize = 2 * 1024 * 1024;

/// Tamanho máximo de arquivo para cálculo de digest SHA-256 completo no navegador (32 MiB).
pub const MAX_BROWSER_HASH_BYTES: u64 = 32 * 1024 * 1024;

/// Profundidade máxima de aninhamento de arrays GGUF suportada.
const MAX_GGUF_ARRAY_DEPTH: u8 = 4;

/// Escopo da inspeção GGUF realizada sobre os bytes entregues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GgufInspectionScope {
    /// Todos os bytes do arquivo foram recebidos dentro do limite suportado e o SHA-256 completo foi calculado.
    FullFile,
    /// Apenas um prefixo limitado foi inspecionado; o digest SHA-256 completo não foi calculado.
    PrefixOnly,
}

/// Relatório estrutural do cabeçalho GGUF de 24 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufHeaderReport {
    /// `true` somente se o cabeçalho inteiro é válido.
    pub ok: bool,
    /// `true` se os quatro primeiros bytes são `GGUF`.
    pub magic_ok: bool,
    /// Quantos bytes do prefixo foram entregues ao parser.
    pub available_bytes: usize,
    /// Versão GGUF declarada (2 ou 3), se presente.
    pub version: Option<u32>,
    /// Número de tensores declarado, se presente e não negativo.
    pub tensor_count: Option<u64>,
    /// Número de pares chave-valor de metadados declarado, se presente e não negativo.
    pub metadata_kv_count: Option<u64>,
    /// Causa legível da recusa, ou `None` se válido.
    pub error: Option<String>,
}

/// Entrada de metadados chave-valor (KV) extraída de forma limitada de um arquivo GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufMetadataEntry {
    /// Chave GGUF (por exemplo, `general.architecture`).
    pub key: String,
    /// Tipo GGUF legível (por exemplo, `string`, `uint32`, `array<string>`).
    pub value_type: String,
    /// Representação textual segura e limitada do valor.
    pub value: String,
    /// `true` se a chave ou o valor foram truncados pelo orçamento de memória.
    pub truncated: bool,
}

/// Limites explícitos de memória para a extração de metadados KV em WASM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufMetadataLimits {
    /// Número máximo de pares chave-valor mantidos no relatório.
    pub max_entries: usize,
    /// Comprimento máximo em bytes de cada chave mantida em memória.
    pub max_key_bytes: usize,
    /// Comprimento máximo em bytes de cada string de valor mantida em memória.
    pub max_string_value_bytes: usize,
    /// Número máximo de elementos exibidos em prévias de arrays.
    pub max_array_preview_elements: usize,
    /// Orçamento máximo de bytes escaneados na seção KV.
    pub max_metadata_bytes: u64,
}

impl Default for GgufMetadataLimits {
    fn default() -> Self {
        Self {
            max_entries: 512,
            max_key_bytes: 256,
            max_string_value_bytes: 512,
            max_array_preview_elements: 8,
            max_metadata_bytes: MAX_BROWSER_PREFIX_BYTES as u64,
        }
    }
}

/// Resultado JSON de [`inspect_gguf_prefix_inner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufPrefixInspection {
    /// Tamanho total do arquivo informado pelo chamador.
    pub bytes: u64,
    /// Escopo efetivo da inspeção (`full_file` ou `prefix_only`).
    pub inspection_scope: GgufInspectionScope,
    /// Digest SHA-256 em hex minúsculo quando o arquivo completo (até 32 MiB) foi fornecido.
    pub digest_hex: Option<String>,
    /// Veredito do cabeçalho GGUF de 24 bytes.
    pub header: GgufHeaderReport,
    /// Pares chave-valor extraídos dentro do orçamento limitado.
    pub metadata_entries: Vec<GgufMetadataEntry>,
    /// `true` se os metadados foram truncados por orçamento ou limite de prefixo.
    pub metadata_truncated: bool,
    /// Erro de leitura do bloco KV quando malformado.
    pub metadata_error: Option<String>,
}

/// Lê o cabeçalho GGUF de 24 bytes usando o parser compartilhado de `arkhe-verify-primitives`.
pub fn parse_header(bytes: &[u8]) -> GgufHeaderReport {
    let available_bytes = bytes.len();

    match parse_gguf_header(bytes) {
        Ok(header) => GgufHeaderReport {
            ok: true,
            magic_ok: true,
            available_bytes,
            version: Some(header.version),
            tensor_count: Some(header.tensor_count),
            metadata_kv_count: Some(header.metadata_kv_count),
            error: None,
        },
        Err(GgufHeaderError::TruncatedMagic { available_bytes }) => GgufHeaderReport {
            ok: false,
            magic_ok: false,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s), e o magic `GGUF` ocupa {}",
                GGUF_MAGIC.len()
            )),
        },
        Err(GgufHeaderError::InvalidMagic { found }) => GgufHeaderReport {
            ok: false,
            magic_ok: false,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "magic inválido: esperado `GGUF`, encontrado `{}` ({})",
                String::from_utf8_lossy(&found),
                encode_hex(&found)
            )),
        },
        Err(GgufHeaderError::TruncatedVersion { available_bytes }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s) — o campo de versão termina em 8"
            )),
        },
        Err(GgufHeaderError::UnsupportedVersion {
            version,
            swapped_endianness,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(unsupported_version_cause(version, swapped_endianness)),
        },
        Err(GgufHeaderError::NegativeTensorCount {
            version,
            raw_tensor_count,
            metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count: None,
            metadata_kv_count,
            error: Some(format!(
                "contador de tensores negativo: {raw_tensor_count} — o campo não é um u64 reinterpretado"
            )),
        },
        Err(GgufHeaderError::NegativeMetadataKvCount {
            version,
            tensor_count,
            raw_metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count,
            metadata_kv_count: None,
            error: Some(format!(
                "contador de pares chave-valor negativo: {raw_metadata_kv_count}"
            )),
        },
        Err(GgufHeaderError::TruncatedCounts {
            version,
            available_bytes,
            tensor_count,
            metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count,
            metadata_kv_count,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s), e o cabeçalho da versão {version} ocupa {GGUF_HEADER_LEN}"
            )),
        },
    }
}

fn unsupported_version_cause(version: u32, swapped_endianness: bool) -> String {
    if swapped_endianness {
        return format!(
            "versão {version} (0x{version:08X}) inesperada: a metade alta está preenchida, o que é o \
             padrão de um arquivo de endianness oposta — a versão 3 escrita ao contrário lê como 0x03000000"
        );
    }
    format!(
        "versão {version} não interpretada: esta casca lê as versões {GGUF_SUPPORTED_VERSIONS:?}, e os \
         contadores só são lidos nelas"
    )
}

/// Inspeciona o cabeçalho GGUF e extrai metadados KV limitados a partir de um prefixo em memória.
pub fn inspect_gguf_prefix_inner(
    prefix_bytes: &[u8],
    total_file_bytes: u64,
) -> GgufPrefixInspection {
    inspect_gguf_prefix_with_limits(
        prefix_bytes,
        total_file_bytes,
        GgufMetadataLimits::default(),
    )
}

/// Variante de [`inspect_gguf_prefix_inner`] com limites explícitos em [`GgufMetadataLimits`].
pub fn inspect_gguf_prefix_with_limits(
    prefix_bytes: &[u8],
    total_file_bytes: u64,
    limits: GgufMetadataLimits,
) -> GgufPrefixInspection {
    let prefix_len = prefix_bytes.len() as u64;
    let is_prefix_truncated = prefix_len < total_file_bytes;
    let full_file_within_hash_cap =
        prefix_len == total_file_bytes && total_file_bytes <= MAX_BROWSER_HASH_BYTES;

    let (inspection_scope, digest_hex) = if full_file_within_hash_cap {
        (
            GgufInspectionScope::FullFile,
            Some(sha256_hex(prefix_bytes)),
        )
    } else {
        (GgufInspectionScope::PrefixOnly, None)
    };

    let header = parse_header(prefix_bytes);
    let mut metadata_entries = Vec::new();
    let mut metadata_truncated = false;
    let mut metadata_error = None;

    if header.ok {
        let declared_kv_count = header.metadata_kv_count.unwrap_or(0);
        let mut cursor = SliceCursor::new(&prefix_bytes[GGUF_HEADER_LEN..], is_prefix_truncated);
        let mut budget = limits.max_metadata_bytes;

        for idx in 0..declared_kv_count {
            if metadata_entries.len() >= limits.max_entries {
                metadata_truncated = true;
                break;
            }
            if budget == 0 {
                metadata_truncated = true;
                break;
            }

            match read_kv_entry(&mut cursor, &limits, &mut budget) {
                KvStep::Entry(entry) => {
                    if entry.truncated {
                        metadata_truncated = true;
                    }
                    metadata_entries.push(entry);
                }
                KvStep::BudgetExceeded | KvStep::PrefixExhausted => {
                    metadata_truncated = true;
                    break;
                }
                KvStep::Malformed(reason) => {
                    metadata_error = Some(format!("metadados KV #{idx}: {reason}"));
                    break;
                }
            }
        }
    }

    GgufPrefixInspection {
        bytes: total_file_bytes,
        inspection_scope,
        digest_hex,
        header,
        metadata_entries,
        metadata_truncated,
        metadata_error,
    }
}

struct SliceCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    is_prefix_truncated: bool,
}

impl<'a> SliceCursor<'a> {
    fn new(bytes: &'a [u8], is_prefix_truncated: bool) -> Self {
        Self {
            bytes,
            offset: 0,
            is_prefix_truncated,
        }
    }

    fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    fn skip_exact(&mut self, len: u64) -> bool {
        let Ok(len_usize) = usize::try_from(len) else {
            return false;
        };
        let Some(end) = self.offset.checked_add(len_usize) else {
            return false;
        };
        if end > self.bytes.len() {
            return false;
        }
        self.offset = end;
        true
    }

    fn eof_step(&self, reason: &str) -> KvStep {
        if self.is_prefix_truncated {
            KvStep::PrefixExhausted
        } else {
            KvStep::Malformed(reason.to_string())
        }
    }

    fn eof_raw(&self, reason: &str) -> RawValue {
        if self.is_prefix_truncated {
            RawValue::PrefixExhausted
        } else {
            RawValue::Malformed(reason.to_string())
        }
    }
}

enum KvStep {
    Entry(GgufMetadataEntry),
    BudgetExceeded,
    PrefixExhausted,
    Malformed(String),
}

enum RawValue {
    Parsed {
        value_type: String,
        value: String,
        truncated: bool,
    },
    BudgetExceeded,
    PrefixExhausted,
    Malformed(String),
}

fn consume_budget(budget: &mut u64, needed: u64) -> bool {
    if needed > *budget {
        *budget = 0;
        return false;
    }
    *budget -= needed;
    true
}

fn read_u32_le_budget(cursor: &mut SliceCursor<'_>, budget: &mut u64) -> Result<u32, KvStep> {
    if !consume_budget(budget, 4) {
        return Err(KvStep::BudgetExceeded);
    }
    let Some(b) = cursor.read_exact(4) else {
        return Err(cursor.eof_step("fim inesperado ao ler u32"));
    };
    let arr: [u8; 4] = [b[0], b[1], b[2], b[3]];
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le_budget(cursor: &mut SliceCursor<'_>, budget: &mut u64) -> Result<u64, KvStep> {
    if !consume_budget(budget, 8) {
        return Err(KvStep::BudgetExceeded);
    }
    let Some(b) = cursor.read_exact(8) else {
        return Err(cursor.eof_step("fim inesperado ao ler u64"));
    };
    let arr: [u8; 8] = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    Ok(u64::from_le_bytes(arr))
}

fn read_bounded_gguf_string(
    cursor: &mut SliceCursor<'_>,
    max_keep: usize,
    budget: &mut u64,
) -> Result<(String, bool), KvStep> {
    let len = read_u64_le_budget(cursor, budget)?;
    if !consume_budget(budget, len) {
        return Err(KvStep::BudgetExceeded);
    }
    let keep = usize::try_from(len.min(max_keep as u64)).unwrap_or(max_keep);
    let Some(kept_bytes) = cursor.read_exact(keep) else {
        return Err(cursor.eof_step("fim inesperado durante leitura de string GGUF"));
    };
    let skipped = len.saturating_sub(keep as u64);
    if skipped > 0 && !cursor.skip_exact(skipped) {
        return Err(cursor.eof_step("fim inesperado ao ignorar cauda de string GGUF"));
    }
    let mut text = String::from_utf8_lossy(kept_bytes).into_owned();
    let truncated = len > max_keep as u64;
    if truncated {
        text.push('…');
    }
    Ok((text, truncated))
}

fn gguf_type_name(tag: u32) -> Option<&'static str> {
    match tag {
        0 => Some("uint8"),
        1 => Some("int8"),
        2 => Some("uint16"),
        3 => Some("int16"),
        4 => Some("uint32"),
        5 => Some("int32"),
        6 => Some("float32"),
        7 => Some("bool"),
        8 => Some("string"),
        9 => Some("array"),
        10 => Some("uint64"),
        11 => Some("int64"),
        12 => Some("float64"),
        _ => None,
    }
}

fn kv_err_to_raw(err: KvStep) -> RawValue {
    match err {
        KvStep::BudgetExceeded => RawValue::BudgetExceeded,
        KvStep::PrefixExhausted => RawValue::PrefixExhausted,
        KvStep::Malformed(msg) => RawValue::Malformed(msg),
        KvStep::Entry(_) => unreachable!(),
    }
}

fn read_gguf_value(
    cursor: &mut SliceCursor<'_>,
    tag: u32,
    limits: &GgufMetadataLimits,
    budget: &mut u64,
    depth: u8,
) -> RawValue {
    match tag {
        0 => {
            if !consume_budget(budget, 1) {
                return RawValue::BudgetExceeded;
            }
            let Some(b) = cursor.read_exact(1) else {
                return cursor.eof_raw("fim inesperado ao ler uint8");
            };
            RawValue::Parsed {
                value_type: "uint8".into(),
                value: b[0].to_string(),
                truncated: false,
            }
        }
        1 => {
            if !consume_budget(budget, 1) {
                return RawValue::BudgetExceeded;
            }
            let Some(b) = cursor.read_exact(1) else {
                return cursor.eof_raw("fim inesperado ao ler int8");
            };
            RawValue::Parsed {
                value_type: "int8".into(),
                value: (b[0] as i8).to_string(),
                truncated: false,
            }
        }
        2 => {
            if !consume_budget(budget, 2) {
                return RawValue::BudgetExceeded;
            }
            let Some(b) = cursor.read_exact(2) else {
                return cursor.eof_raw("fim inesperado ao ler uint16");
            };
            RawValue::Parsed {
                value_type: "uint16".into(),
                value: u16::from_le_bytes([b[0], b[1]]).to_string(),
                truncated: false,
            }
        }
        3 => {
            if !consume_budget(budget, 2) {
                return RawValue::BudgetExceeded;
            }
            let Some(b) = cursor.read_exact(2) else {
                return cursor.eof_raw("fim inesperado ao ler int16");
            };
            RawValue::Parsed {
                value_type: "int16".into(),
                value: i16::from_le_bytes([b[0], b[1]]).to_string(),
                truncated: false,
            }
        }
        4 => match read_u32_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "uint32".into(),
                value: v.to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        5 => match read_u32_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "int32".into(),
                value: (v as i32).to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        6 => match read_u32_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "float32".into(),
                value: f32::from_bits(v).to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        7 => {
            if !consume_budget(budget, 1) {
                return RawValue::BudgetExceeded;
            }
            let Some(b) = cursor.read_exact(1) else {
                return cursor.eof_raw("fim inesperado ao ler bool");
            };
            let text = match b[0] {
                0 => "false",
                1 => "true",
                other => {
                    return RawValue::Malformed(format!("valor booleano inválido: {other}"));
                }
            };
            RawValue::Parsed {
                value_type: "bool".into(),
                value: text.into(),
                truncated: false,
            }
        }
        8 => match read_bounded_gguf_string(cursor, limits.max_string_value_bytes, budget) {
            Ok((text, truncated)) => RawValue::Parsed {
                value_type: "string".into(),
                value: text,
                truncated,
            },
            Err(err) => kv_err_to_raw(err),
        },
        9 => {
            if depth >= MAX_GGUF_ARRAY_DEPTH {
                return RawValue::Malformed(
                    "profundidade de array GGUF excede o limite suportado".into(),
                );
            }
            let elem_tag = match read_u32_le_budget(cursor, budget) {
                Ok(v) => v,
                Err(err) => return kv_err_to_raw(err),
            };
            let Some(elem_name) = gguf_type_name(elem_tag) else {
                return RawValue::Malformed(format!(
                    "tipo de elemento de array desconhecido: {elem_tag}"
                ));
            };
            let count = match read_u64_le_budget(cursor, budget) {
                Ok(v) => v,
                Err(err) => return kv_err_to_raw(err),
            };

            let preview_limit = limits.max_array_preview_elements as u64;
            let mut preview = Vec::new();
            let mut truncated = count > preview_limit;

            let fixed_elem_width: Option<u64> = match elem_tag {
                0 | 1 | 7 => Some(1),
                2 | 3 => Some(2),
                4..=6 => Some(4),
                10..=12 => Some(8),
                _ => None,
            };

            let read_count = if fixed_elem_width.is_some() {
                count.min(preview_limit)
            } else {
                count
            };

            for idx in 0..read_count {
                match read_gguf_value(cursor, elem_tag, limits, budget, depth + 1) {
                    RawValue::Parsed {
                        value,
                        truncated: item_trunc,
                        ..
                    } => {
                        if item_trunc {
                            truncated = true;
                        }
                        if idx < preview_limit {
                            preview.push(value);
                        }
                    }
                    RawValue::BudgetExceeded => return RawValue::BudgetExceeded,
                    RawValue::PrefixExhausted => return RawValue::PrefixExhausted,
                    RawValue::Malformed(msg) => return RawValue::Malformed(msg),
                }
            }

            if let Some(width) = fixed_elem_width {
                let remaining = count.saturating_sub(read_count);
                if remaining > 0 {
                    let Some(skip_bytes) = remaining.checked_mul(width) else {
                        return RawValue::BudgetExceeded;
                    };
                    if !consume_budget(budget, skip_bytes) {
                        return RawValue::BudgetExceeded;
                    }
                    if !cursor.skip_exact(skip_bytes) {
                        return cursor.eof_raw("fim inesperado ao ignorar elementos de array GGUF");
                    }
                }
            }

            let summary = if truncated {
                format!("[{}, … ({count} items)]", preview.join(", "))
            } else {
                format!("[{}]", preview.join(", "))
            };
            RawValue::Parsed {
                value_type: format!("array<{elem_name}>"),
                value: summary,
                truncated,
            }
        }
        10 => match read_u64_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "uint64".into(),
                value: v.to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        11 => match read_u64_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "int64".into(),
                value: (v as i64).to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        12 => match read_u64_le_budget(cursor, budget) {
            Ok(v) => RawValue::Parsed {
                value_type: "float64".into(),
                value: f64::from_bits(v).to_string(),
                truncated: false,
            },
            Err(err) => kv_err_to_raw(err),
        },
        other => RawValue::Malformed(format!("tipo de metadado GGUF desconhecido: {other}")),
    }
}

fn read_kv_entry(
    cursor: &mut SliceCursor<'_>,
    limits: &GgufMetadataLimits,
    budget: &mut u64,
) -> KvStep {
    let (key, key_truncated) = match read_bounded_gguf_string(cursor, limits.max_key_bytes, budget)
    {
        Ok(v) => v,
        Err(step) => return step,
    };
    let value_tag = match read_u32_le_budget(cursor, budget) {
        Ok(v) => v,
        Err(step) => return step,
    };

    match read_gguf_value(cursor, value_tag, limits, budget, 0) {
        RawValue::Parsed {
            value_type,
            value,
            truncated,
        } => KvStep::Entry(GgufMetadataEntry {
            key,
            value_type,
            value,
            truncated: key_truncated || truncated,
        }),
        RawValue::BudgetExceeded => KvStep::BudgetExceeded,
        RawValue::PrefixExhausted => KvStep::PrefixExhausted,
        RawValue::Malformed(msg) => KvStep::Malformed(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_gguf_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    fn push_kv_str(buf: &mut Vec<u8>, key: &str, value: &str) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_gguf_str(buf, value);
    }

    fn push_kv_u32(buf: &mut Vec<u8>, key: &str, value: u32) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_kv_bool(buf: &mut Vec<u8>, key: &str, value: bool) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&7u32.to_le_bytes());
        buf.push(u8::from(value));
    }

    fn push_kv_u32_array(buf: &mut Vec<u8>, key: &str, items: &[u32]) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&9u32.to_le_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
        for item in items {
            buf.extend_from_slice(&item.to_le_bytes());
        }
    }

    fn build_valid_gguf_v3() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&GGUF_MAGIC);
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&0i64.to_le_bytes());
        buf.extend_from_slice(&5i64.to_le_bytes());
        push_kv_str(&mut buf, "general.architecture", "llama");
        push_kv_str(&mut buf, "general.name", "arkhe-sample-tiny-v3");
        push_kv_u32(&mut buf, "llama.context_length", 4096);
        push_kv_bool(&mut buf, "general.quantized", true);
        push_kv_u32_array(&mut buf, "sample.tags", &[1, 2, 3, 4]);
        buf
    }

    #[test]
    fn inspects_valid_full_file_within_32_mib_with_sha256() {
        let bytes = build_valid_gguf_v3();
        let report = inspect_gguf_prefix_inner(&bytes, bytes.len() as u64);

        assert_eq!(report.bytes, bytes.len() as u64);
        assert_eq!(report.inspection_scope, GgufInspectionScope::FullFile);
        assert_eq!(
            report.digest_hex.as_deref(),
            Some(sha256_hex(&bytes).as_str())
        );
        assert!(report.header.ok);
        assert_eq!(report.header.version, Some(3));
        assert_eq!(report.header.tensor_count, Some(0));
        assert_eq!(report.header.metadata_kv_count, Some(5));
        assert!(!report.metadata_truncated);
        assert!(report.metadata_error.is_none());
        assert_eq!(report.metadata_entries.len(), 5);
        assert_eq!(report.metadata_entries[0].key, "general.architecture");
        assert_eq!(report.metadata_entries[0].value, "llama");
        assert_eq!(report.metadata_entries[2].key, "llama.context_length");
        assert_eq!(report.metadata_entries[2].value_type, "uint32");
        assert_eq!(report.metadata_entries[2].value, "4096");
        assert_eq!(report.metadata_entries[3].value, "true");
        assert_eq!(report.metadata_entries[4].value_type, "array<uint32>");
        assert_eq!(report.metadata_entries[4].value, "[1, 2, 3, 4]");
    }

    #[test]
    fn marks_prefix_only_and_omits_digest_for_large_files() {
        let bytes = build_valid_gguf_v3();
        let declared_size = 4u64 * 1024 * 1024 * 1024;
        let report = inspect_gguf_prefix_inner(&bytes, declared_size);

        assert_eq!(report.bytes, declared_size);
        assert_eq!(report.inspection_scope, GgufInspectionScope::PrefixOnly);
        assert!(report.digest_hex.is_none());
        assert!(report.header.ok);
        assert_eq!(report.metadata_entries.len(), 5);
        assert!(!report.metadata_truncated);
        assert!(report.metadata_error.is_none());
    }

    #[test]
    fn treats_eof_inside_prefix_as_metadata_truncated_not_error() {
        let full = build_valid_gguf_v3();
        // Cut right in the middle of the 3rd KV entry while reporting full file size > prefix len.
        let prefix = &full[..80];
        let report = inspect_gguf_prefix_inner(prefix, 64 * 1024 * 1024);

        assert_eq!(report.inspection_scope, GgufInspectionScope::PrefixOnly);
        assert!(report.digest_hex.is_none());
        assert!(report.header.ok);
        assert!(report.metadata_truncated);
        assert!(report.metadata_error.is_none());
        assert!(!report.metadata_entries.is_empty());
    }

    #[test]
    fn reports_malformed_error_when_full_file_is_truncated_in_kv() {
        let full = build_valid_gguf_v3();
        let truncated = &full[..80];
        let report = inspect_gguf_prefix_inner(truncated, truncated.len() as u64);

        assert_eq!(report.inspection_scope, GgufInspectionScope::FullFile);
        assert!(report.digest_hex.is_some());
        assert!(report.header.ok);
        assert!(report.metadata_error.is_some());
    }

    #[test]
    fn enforces_string_and_array_and_entry_limits() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&GGUF_MAGIC);
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1i64.to_le_bytes());
        buf.extend_from_slice(&3i64.to_le_bytes());
        push_kv_str(&mut buf, "long.text", &"x".repeat(64));
        push_kv_u32_array(&mut buf, "long.array", &(0..32).collect::<Vec<u32>>());
        push_kv_u32(&mut buf, "third.key", 99);

        let limits = GgufMetadataLimits {
            max_entries: 2,
            max_key_bytes: 32,
            max_string_value_bytes: 12,
            max_array_preview_elements: 3,
            max_metadata_bytes: 4096,
        };
        let report = inspect_gguf_prefix_with_limits(&buf, buf.len() as u64, limits);

        assert!(report.header.ok);
        assert!(report.metadata_truncated);
        assert!(report.metadata_error.is_none());
        assert_eq!(report.metadata_entries.len(), 2);
        assert!(report.metadata_entries[0].truncated);
        assert!(report.metadata_entries[0].value.ends_with('…'));
        assert!(report.metadata_entries[1].truncated);
        assert_eq!(report.metadata_entries[1].value, "[0, 1, 2, … (32 items)]");
    }

    #[test]
    fn rejects_invalid_magic_and_swapped_endianness() {
        let bad_magic = b"NOT_GGUF_HEADER_BYTES_1234";
        let report = inspect_gguf_prefix_inner(bad_magic, bad_magic.len() as u64);
        assert!(!report.header.ok);
        assert!(!report.header.magic_ok);
        assert!(report.header.error.is_some());
        assert!(report.metadata_entries.is_empty());

        let mut swapped = Vec::new();
        swapped.extend_from_slice(&GGUF_MAGIC);
        swapped.extend_from_slice(&3u32.swap_bytes().to_le_bytes());
        swapped.extend_from_slice(&0i64.to_le_bytes());
        swapped.extend_from_slice(&0i64.to_le_bytes());
        let swapped_report = inspect_gguf_prefix_inner(&swapped, swapped.len() as u64);
        assert!(!swapped_report.header.ok);
        assert!(swapped_report.header.magic_ok);
        assert!(swapped_report
            .header
            .error
            .as_deref()
            .is_some_and(|e| e.contains("endianness")));
    }
}
