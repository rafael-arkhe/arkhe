//! Motor interno de leitura em streaming com controle de orçamento para
//! metadados KV GGUF.
//!
//! Este submódulo concentra as abstrações de leitura sequencial em passagem
//! única e o parser limitado de metadados (`HashingReader`, `KvStep`,
//! `RawValue`, `MAX_GGUF_ARRAY_DEPTH`, `consume_budget`, `read_u32_le_budget`,
//! `read_u64_le_budget`, `read_bounded_gguf_string`, `gguf_type_name`,
//! `read_gguf_value` e `read_kv_entry`), preservando 100% da API pública e dos
//! re-exports congelados em [`super`] (`gguf.rs`) e `lib.rs`.

use std::io::{self, Read};

use super::{GgufMetadataEntry, GgufMetadataLimits, Sha256Hasher, STREAM_CHUNK_SIZE};

/// Leitor interno que alimenta [`Sha256Hasher`] em todos os bytes consumidos
/// para garantir passagem única sem reler o fluxo.
pub(super) struct HashingReader<R> {
    inner: R,
    hasher: Sha256Hasher,
    pub(super) total_bytes: u64,
}

impl<R: Read> HashingReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256Hasher::new(),
            total_bytes: 0,
        }
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        self.hasher.update(&buf[..n]);
                        self.total_bytes = self.total_bytes.saturating_add(n as u64);
                    }
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    pub(super) fn read_up_to(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read_chunk(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(filled)
    }

    fn read_exact_opt(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        Ok(self.read_up_to(buf)? == buf.len())
    }

    fn skip_exact(&mut self, mut remaining: u64) -> io::Result<bool> {
        let mut scratch = [0u8; 4096];
        while remaining > 0 {
            let take = usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(4096);
            let n = self.read_chunk(&mut scratch[..take])?;
            if n == 0 {
                return Ok(false);
            }
            remaining -= n as u64;
        }
        Ok(true)
    }

    pub(super) fn drain_all(&mut self) -> io::Result<()> {
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            if self.read_chunk(&mut buf)? == 0 {
                return Ok(());
            }
        }
    }

    pub(super) fn finalize_hex(self) -> String {
        self.hasher.finalize_hex()
    }
}

pub(super) enum KvStep {
    Entry(GgufMetadataEntry),
    BudgetExceeded,
    Malformed(String),
}

enum RawValue {
    Parsed {
        value_type: String,
        value: String,
        truncated: bool,
    },
    BudgetExceeded,
    Malformed(String),
}

const MAX_GGUF_ARRAY_DEPTH: u8 = 4;

fn consume_budget(budget: &mut u64, needed: u64) -> bool {
    if needed > *budget {
        *budget = 0;
        return false;
    }
    *budget -= needed;
    true
}

fn read_u32_le_budget<R: Read>(
    stream: &mut HashingReader<R>,
    budget: &mut u64,
) -> io::Result<Result<u32, KvStep>> {
    if !consume_budget(budget, 4) {
        return Ok(Err(KvStep::BudgetExceeded));
    }
    let mut b = [0u8; 4];
    if !stream.read_exact_opt(&mut b)? {
        return Ok(Err(KvStep::Malformed("fim inesperado ao ler u32".into())));
    }
    Ok(Ok(u32::from_le_bytes(b)))
}

fn read_u64_le_budget<R: Read>(
    stream: &mut HashingReader<R>,
    budget: &mut u64,
) -> io::Result<Result<u64, KvStep>> {
    if !consume_budget(budget, 8) {
        return Ok(Err(KvStep::BudgetExceeded));
    }
    let mut b = [0u8; 8];
    if !stream.read_exact_opt(&mut b)? {
        return Ok(Err(KvStep::Malformed("fim inesperado ao ler u64".into())));
    }
    Ok(Ok(u64::from_le_bytes(b)))
}

fn read_bounded_gguf_string<R: Read>(
    stream: &mut HashingReader<R>,
    max_keep: usize,
    budget: &mut u64,
) -> io::Result<Result<(String, bool), KvStep>> {
    let len = match read_u64_le_budget(stream, budget)? {
        Ok(v) => v,
        Err(step) => return Ok(Err(step)),
    };
    if !consume_budget(budget, len) {
        return Ok(Err(KvStep::BudgetExceeded));
    }
    let keep = usize::try_from(len.min(max_keep as u64)).unwrap_or(max_keep);
    let mut kept_bytes = vec![0u8; keep];
    if keep > 0 && !stream.read_exact_opt(&mut kept_bytes)? {
        return Ok(Err(KvStep::Malformed(
            "fim inesperado durante leitura de string GGUF".into(),
        )));
    }
    let skipped = len.saturating_sub(keep as u64);
    if skipped > 0 && !stream.skip_exact(skipped)? {
        return Ok(Err(KvStep::Malformed(
            "fim inesperado ao ignorar cauda de string GGUF".into(),
        )));
    }
    let mut text = String::from_utf8_lossy(&kept_bytes).into_owned();
    let truncated = len > max_keep as u64;
    if truncated {
        text.push('…');
    }
    Ok(Ok((text, truncated)))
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

fn read_gguf_value<R: Read>(
    stream: &mut HashingReader<R>,
    tag: u32,
    limits: &GgufMetadataLimits,
    budget: &mut u64,
    depth: u8,
) -> io::Result<RawValue> {
    match tag {
        0 => {
            if !consume_budget(budget, 1) {
                return Ok(RawValue::BudgetExceeded);
            }
            let mut b = [0u8; 1];
            if !stream.read_exact_opt(&mut b)? {
                return Ok(RawValue::Malformed("fim inesperado ao ler uint8".into()));
            }
            Ok(RawValue::Parsed {
                value_type: "uint8".into(),
                value: b[0].to_string(),
                truncated: false,
            })
        }
        1 => {
            if !consume_budget(budget, 1) {
                return Ok(RawValue::BudgetExceeded);
            }
            let mut b = [0u8; 1];
            if !stream.read_exact_opt(&mut b)? {
                return Ok(RawValue::Malformed("fim inesperado ao ler int8".into()));
            }
            Ok(RawValue::Parsed {
                value_type: "int8".into(),
                value: (b[0] as i8).to_string(),
                truncated: false,
            })
        }
        2 => {
            if !consume_budget(budget, 2) {
                return Ok(RawValue::BudgetExceeded);
            }
            let mut b = [0u8; 2];
            if !stream.read_exact_opt(&mut b)? {
                return Ok(RawValue::Malformed("fim inesperado ao ler uint16".into()));
            }
            Ok(RawValue::Parsed {
                value_type: "uint16".into(),
                value: u16::from_le_bytes(b).to_string(),
                truncated: false,
            })
        }
        3 => {
            if !consume_budget(budget, 2) {
                return Ok(RawValue::BudgetExceeded);
            }
            let mut b = [0u8; 2];
            if !stream.read_exact_opt(&mut b)? {
                return Ok(RawValue::Malformed("fim inesperado ao ler int16".into()));
            }
            Ok(RawValue::Parsed {
                value_type: "int16".into(),
                value: i16::from_le_bytes(b).to_string(),
                truncated: false,
            })
        }
        4 => match read_u32_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "uint32".into(),
                value: v.to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        5 => match read_u32_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "int32".into(),
                value: (v as i32).to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        6 => match read_u32_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "float32".into(),
                value: f32::from_bits(v).to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        7 => {
            if !consume_budget(budget, 1) {
                return Ok(RawValue::BudgetExceeded);
            }
            let mut b = [0u8; 1];
            if !stream.read_exact_opt(&mut b)? {
                return Ok(RawValue::Malformed("fim inesperado ao ler bool".into()));
            }
            let text = match b[0] {
                0 => "false",
                1 => "true",
                other => {
                    return Ok(RawValue::Malformed(format!(
                        "valor booleano inválido: {other}"
                    )))
                }
            };
            Ok(RawValue::Parsed {
                value_type: "bool".into(),
                value: text.into(),
                truncated: false,
            })
        }
        8 => match read_bounded_gguf_string(stream, limits.max_string_value_bytes, budget)? {
            Ok((text, truncated)) => Ok(RawValue::Parsed {
                value_type: "string".into(),
                value: text,
                truncated,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        9 => {
            if depth >= MAX_GGUF_ARRAY_DEPTH {
                return Ok(RawValue::Malformed(
                    "profundidade de array GGUF excede o limite suportado".into(),
                ));
            }
            let elem_tag = match read_u32_le_budget(stream, budget)? {
                Ok(v) => v,
                Err(KvStep::BudgetExceeded) => return Ok(RawValue::BudgetExceeded),
                Err(KvStep::Malformed(msg)) => return Ok(RawValue::Malformed(msg)),
                Err(KvStep::Entry(_)) => unreachable!(),
            };
            let Some(elem_name) = gguf_type_name(elem_tag) else {
                return Ok(RawValue::Malformed(format!(
                    "tipo de elemento de array desconhecido: {elem_tag}"
                )));
            };
            let count = match read_u64_le_budget(stream, budget)? {
                Ok(v) => v,
                Err(KvStep::BudgetExceeded) => return Ok(RawValue::BudgetExceeded),
                Err(KvStep::Malformed(msg)) => return Ok(RawValue::Malformed(msg)),
                Err(KvStep::Entry(_)) => unreachable!(),
            };

            let preview_limit = limits.max_array_preview_elements as u64;
            let mut preview = Vec::new();
            let mut truncated = count > preview_limit;

            // Para arrays de escalares de largura fixa, pula rapidamente após a prévia.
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
                match read_gguf_value(stream, elem_tag, limits, budget, depth + 1)? {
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
                    RawValue::BudgetExceeded => return Ok(RawValue::BudgetExceeded),
                    RawValue::Malformed(msg) => return Ok(RawValue::Malformed(msg)),
                }
            }

            if let Some(width) = fixed_elem_width {
                let remaining = count.saturating_sub(read_count);
                if remaining > 0 {
                    let Some(skip_bytes) = remaining.checked_mul(width) else {
                        return Ok(RawValue::BudgetExceeded);
                    };
                    if !consume_budget(budget, skip_bytes) {
                        return Ok(RawValue::BudgetExceeded);
                    }
                    if !stream.skip_exact(skip_bytes)? {
                        return Ok(RawValue::Malformed(
                            "fim inesperado ao ignorar elementos de array GGUF".into(),
                        ));
                    }
                }
            }

            let summary = if truncated {
                format!("[{}, … ({count} items)]", preview.join(", "))
            } else {
                format!("[{}]", preview.join(", "))
            };
            Ok(RawValue::Parsed {
                value_type: format!("array<{elem_name}>"),
                value: summary,
                truncated,
            })
        }
        10 => match read_u64_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "uint64".into(),
                value: v.to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        11 => match read_u64_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "int64".into(),
                value: (v as i64).to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        12 => match read_u64_le_budget(stream, budget)? {
            Ok(v) => Ok(RawValue::Parsed {
                value_type: "float64".into(),
                value: f64::from_bits(v).to_string(),
                truncated: false,
            }),
            Err(KvStep::BudgetExceeded) => Ok(RawValue::BudgetExceeded),
            Err(KvStep::Malformed(msg)) => Ok(RawValue::Malformed(msg)),
            Err(KvStep::Entry(_)) => unreachable!(),
        },
        other => Ok(RawValue::Malformed(format!(
            "tipo de metadado GGUF desconhecido: {other}"
        ))),
    }
}

pub(super) fn read_kv_entry<R: Read>(
    stream: &mut HashingReader<R>,
    limits: &GgufMetadataLimits,
    budget: &mut u64,
) -> io::Result<KvStep> {
    let (key, key_truncated) = match read_bounded_gguf_string(stream, limits.max_key_bytes, budget)?
    {
        Ok(v) => v,
        Err(step) => return Ok(step),
    };
    let value_tag = match read_u32_le_budget(stream, budget)? {
        Ok(v) => v,
        Err(step) => return Ok(step),
    };

    match read_gguf_value(stream, value_tag, limits, budget, 0)? {
        RawValue::Parsed {
            value_type,
            value,
            truncated,
        } => Ok(KvStep::Entry(GgufMetadataEntry {
            key,
            value_type,
            value,
            truncated: key_truncated || truncated,
        })),
        RawValue::BudgetExceeded => Ok(KvStep::BudgetExceeded),
        RawValue::Malformed(msg) => Ok(KvStep::Malformed(msg)),
    }
}
