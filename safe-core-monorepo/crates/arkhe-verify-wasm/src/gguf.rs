//! Inspeção em streaming de modelos **GGUF** (v2/v3) e verificação de
//! atestações criptográficas (Ed25519 e ML-DSA-65) por digest SHA-256 em WASM.
//!
//! Este módulo expõe [`GgufStreamInspector`] (`#[wasm_bindgen]`) para ingestão
//! incremental de blocos arbitrários (por exemplo, blocos de 4 MiB transferidos
//! para um Web Worker), mantendo memória estritamente limitada mesmo em modelos
//! de vários gigabytes.

use arkhe_verify_primitives::gguf::{
    parse_gguf_header, GgufHeaderError, GGUF_HEADER_LEN, GGUF_MAGIC, GGUF_SUPPORTED_VERSIONS,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::attestation::{verify_parsed_attestation_inner, Attestation, AttestationReport};
use crate::encoding::{decode_base64, decode_fixed_hex, encode_hex, TrustRoot};
use crate::hash::{ct_eq_digest, sha256_bytes, verify_sha256_digest, Sha256Hasher, SHA256_LEN};

/// Limite máximo de tamanho de modelo para vinculação completa de payload
/// (`full_payload`, 256 MiB). Modelos maiores utilizam `streaming_digest`.
pub const MAX_FULL_PAYLOAD_BINDING_BYTES: u64 = 256 * 1024 * 1024;

const MAX_GGUF_ARRAY_DEPTH: u8 = 4;

/// Modo de vinculação utilizado ao verificar uma atestação contra um modelo GGUF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GgufBindingMode {
    /// Verificação de identidade completa do payload (até 256 MiB).
    FullPayload,
    /// Verificação em streaming por digest SHA-256 (acima de 256 MiB).
    StreamingDigest,
}

/// Veredito do cabeçalho GGUF de 24 bytes — espelho de `arkhe_verify::gguf::GgufHeaderReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufHeaderReport {
    /// `true` somente se o cabeçalho inteiro é válido.
    pub ok: bool,
    /// `true` se os quatro primeiros bytes são `GGUF`.
    pub magic_ok: bool,
    /// Quantos bytes foram entregues ao parser.
    pub available_bytes: usize,
    /// Versão GGUF declarada (2 ou 3), se presente.
    pub version: Option<u32>,
    /// Número de tensores, se presente e não negativo.
    pub tensor_count: Option<u64>,
    /// Número de pares chave-valor, se presente e não negativo.
    pub metadata_kv_count: Option<u64>,
    /// Causa da recusa, ou `None` se passou.
    pub error: Option<String>,
}

/// Uma entrada de metadados chave-valor (KV) extraída de um modelo GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufMetadataEntry {
    /// Chave GGUF (por exemplo, `general.architecture`).
    pub key: String,
    /// Tipo GGUF legível (por exemplo, `string`, `uint32`, `array<string>`).
    pub value_type: String,
    /// Representação textual segura e limitada do valor.
    pub value: String,
    /// `true` se o valor ou a chave foi truncado para respeitar o orçamento de memória.
    pub truncated: bool,
}

/// Limites explícitos de memória para extração limitada de metadados KV GGUF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufMetadataLimits {
    /// Número máximo de pares chave-valor armazenados no relatório.
    pub max_entries: usize,
    /// Comprimento máximo, em bytes, de cada chave mantida em memória.
    pub max_key_bytes: usize,
    /// Comprimento máximo, em bytes, de cada valor string mantido em memória.
    pub max_string_value_bytes: usize,
    /// Número máximo de elementos exibidos numa prévia de array.
    pub max_array_preview_elements: usize,
    /// Orçamento máximo de bytes escaneados na seção KV antes de encerrar a
    /// extração de metadados e drenar o restante do fluxo para o SHA-256.
    pub max_metadata_bytes: u64,
}

impl Default for GgufMetadataLimits {
    fn default() -> Self {
        Self {
            max_entries: 512,
            max_key_bytes: 256,
            max_string_value_bytes: 512,
            max_array_preview_elements: 8,
            max_metadata_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Resultado da inspeção em passagem única de um modelo GGUF em streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufStreamInspection {
    /// Número total de bytes ingeridos.
    pub bytes: u64,
    /// `SHA-256` sobre todos os bytes ingeridos, em hex minúsculo.
    pub digest_hex: String,
    /// Veredito do cabeçalho GGUF de 24 bytes.
    pub header: GgufHeaderReport,
    /// Entradas KV extraídas dentro dos limites configurados.
    pub metadata_entries: Vec<GgufMetadataEntry>,
    /// `true` se a lista de metadados atingiu limite de entradas, orçamento ou truncamento.
    pub metadata_truncated: bool,
    /// Causa legível caso a seção KV esteja truncada ou malformada.
    pub metadata_error: Option<String>,
}

/// Veredito da conferência de digest SHA-256 — espelho de `arkhe_verify::report::Sha256Report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufSha256Report {
    /// `true` se o digest calculado corresponde ao esperado.
    pub ok: bool,
    /// Digest esperado declarado pela atestação.
    pub expected_hex: String,
    /// Digest calculado sobre os bytes do modelo.
    pub computed_hex: String,
    /// Causa da divergência ou malformação, ou `None` se passou.
    pub error: Option<String>,
}

/// Veredito completo de verificação de atestação contra um modelo GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufAttestationReport {
    /// `true` somente se cabeçalho, digest, vinculação e pipeline de atestação passam.
    pub ok: bool,
    /// Cabeçalho lido dos bytes do modelo.
    pub header: GgufHeaderReport,
    /// Digest SHA-256 calculado dos bytes do modelo, em hex minúsculo.
    pub model_digest_hex: String,
    /// Digest declarado pela atestação (`payload_sha256_hex`), se interpretada.
    pub declared_payload_digest_hex: Option<String>,
    /// Conferência entre o digest do modelo e o digest declarado pela atestação.
    pub link: Option<GgufSha256Report>,
    /// `true` quando em modo `full_payload` e o payload decodificado corresponde ao modelo.
    pub payload_is_model: bool,
    /// Modo de vinculação utilizado (`full_payload` ou `streaming_digest`).
    pub binding_mode: GgufBindingMode,
    /// Relatório do pipeline de 4 estágios da atestação (Ed25519 ou ML-DSA-65).
    pub attestation: AttestationReport,
    /// Causa da recusa, ou `None` se passou.
    pub error: Option<String>,
}

/// Interpreta o cabeçalho GGUF v2/v3 de 24 bytes usando `arkhe-verify-primitives`.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorPhase {
    Header,
    Metadata,
    Draining,
}

/// Inspetor incremental com estado para arquivos GGUF em streaming via WASM.
///
/// Ingere blocos arbitrários via [`GgufStreamInspector::push_chunk`], valida o
/// cabeçalho de 24 bytes, extrai metadados KV com limites estritos de memória e
/// acumula `sha2::Sha256` em passagem única.
#[wasm_bindgen]
pub struct GgufStreamInspector {
    hasher: Sha256Hasher,
    total_bytes: u64,
    limits: GgufMetadataLimits,
    phase: InspectorPhase,
    header_buf: [u8; GGUF_HEADER_LEN],
    header_len: usize,
    header: Option<GgufHeaderReport>,
    declared_kv_count: u64,
    parsed_kv_count: u64,
    budget: u64,
    pending: Vec<u8>,
    metadata_entries: Vec<GgufMetadataEntry>,
    metadata_truncated: bool,
    metadata_error: Option<String>,
    finalized: bool,
}

#[wasm_bindgen]
impl GgufStreamInspector {
    /// Cria um novo inspetor GGUF em streaming com os limites padrão de memória.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::with_limits(GgufMetadataLimits::default())
    }

    /// Ingere um bloco arbitrário de bytes e devolve o total de bytes processados até agora.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> f64 {
        if self.finalized || chunk.is_empty() {
            return self.total_bytes as f64;
        }

        self.hasher.update(chunk);
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        let mut slice = chunk;

        if self.phase == InspectorPhase::Header {
            let need = (GGUF_HEADER_LEN - self.header_len).min(slice.len());
            self.header_buf[self.header_len..self.header_len + need]
                .copy_from_slice(&slice[..need]);
            self.header_len += need;
            slice = &slice[need..];

            if self.header_len == GGUF_HEADER_LEN {
                let parsed = parse_header(&self.header_buf);
                let kv_count = parsed.metadata_kv_count.unwrap_or(0);
                let header_ok = parsed.ok;
                self.header = Some(parsed);
                self.declared_kv_count = kv_count;
                if header_ok && kv_count > 0 {
                    self.phase = InspectorPhase::Metadata;
                } else {
                    self.phase = InspectorPhase::Draining;
                }
            }
        }

        if self.phase == InspectorPhase::Metadata && !slice.is_empty() {
            self.ingest_metadata_bytes(slice);
        }

        self.total_bytes as f64
    }

    /// Total de bytes já ingeridos pelo inspetor.
    pub fn bytes_processed(&self) -> f64 {
        self.total_bytes as f64
    }

    /// Finaliza o cálculo do digest, cabeçalho e metadados KV, devolvendo o
    /// [`GgufStreamInspection`] serializado em JSON (sem nunca lançar exceção).
    pub fn finalize_json(&mut self) -> String {
        let inspection = self.finalize_inner();
        serde_json::to_string(&inspection).unwrap_or_else(|_| {
            r#"{"bytes":0,"digest_hex":"","header":{"ok":false,"magic_ok":false,"available_bytes":0,"version":null,"tensor_count":null,"metadata_kv_count":null,"error":"falha ao serializar inspeção GGUF"},"metadata_entries":[],"metadata_truncated":false,"metadata_error":null}"#.to_string()
        })
    }
}

impl Default for GgufStreamInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl GgufStreamInspector {
    /// Cria um inspetor com limites explícitos em [`GgufMetadataLimits`].
    pub fn with_limits(limits: GgufMetadataLimits) -> Self {
        Self {
            hasher: Sha256Hasher::new(),
            total_bytes: 0,
            limits,
            phase: InspectorPhase::Header,
            header_buf: [0u8; GGUF_HEADER_LEN],
            header_len: 0,
            header: None,
            declared_kv_count: 0,
            parsed_kv_count: 0,
            budget: limits.max_metadata_bytes,
            pending: Vec::new(),
            metadata_entries: Vec::new(),
            metadata_truncated: false,
            metadata_error: None,
            finalized: false,
        }
    }

    fn enter_draining(&mut self) {
        self.phase = InspectorPhase::Draining;
        self.pending = Vec::new();
    }

    fn ingest_metadata_bytes(&mut self, mut slice: &[u8]) {
        // Alimenta o buffer em sub-blocos limitados para que `pending` nunca
        // ultrapasse `budget + 1` mesmo quando um único chunk de 4 MiB contém
        // metadados pequenos seguidos de gigabytes de tensores.
        while self.phase == InspectorPhase::Metadata && !slice.is_empty() {
            let max_buffer = usize::try_from(self.budget.saturating_add(1))
                .unwrap_or(usize::MAX)
                .min(64 * 1024);
            let headroom = max_buffer.saturating_sub(self.pending.len());
            if headroom == 0 {
                // O buffer já atingiu o teto local; tenta drenar primeiro.
                let progressed = self.drain_kv_entries(false);
                if self.phase != InspectorPhase::Metadata {
                    break;
                }
                if !progressed {
                    // Uma entrada única precisa de mais de 64 KiB (dentro do orçamento):
                    // expande até o limite total do orçamento restante.
                    let full_cap =
                        usize::try_from(self.budget.saturating_add(1)).unwrap_or(usize::MAX);
                    let extra = full_cap.saturating_sub(self.pending.len());
                    if extra == 0 {
                        self.metadata_truncated = true;
                        self.enter_draining();
                        break;
                    }
                    let take = slice.len().min(extra);
                    self.pending.extend_from_slice(&slice[..take]);
                    slice = &slice[take..];
                    self.drain_kv_entries(false);
                    continue;
                }
            }
            let take = slice.len().min(headroom.max(1));
            self.pending.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            self.drain_kv_entries(false);
        }
    }

    /// Tenta decodificar o máximo de entradas KV completas a partir de `self.pending`.
    /// Retorna `true` se consumiu pelo menos uma entrada.
    fn drain_kv_entries(&mut self, eof: bool) -> bool {
        let mut offset = 0usize;
        let mut progressed = false;

        while self.phase == InspectorPhase::Metadata {
            if self.parsed_kv_count >= self.declared_kv_count {
                self.enter_draining();
                break;
            }
            if self.metadata_entries.len() >= self.limits.max_entries {
                self.metadata_truncated = true;
                self.enter_draining();
                break;
            }
            if self.budget == 0 {
                self.metadata_truncated = true;
                self.enter_draining();
                break;
            }

            let available = &self.pending[offset..];
            if available.is_empty() && !eof {
                break;
            }

            let idx = self.parsed_kv_count;
            match try_parse_kv_entry(available, &self.limits, self.budget, eof) {
                ParseKvOutcome::Entry { entry, consumed } => {
                    if entry.truncated {
                        self.metadata_truncated = true;
                    }
                    self.metadata_entries.push(entry);
                    self.parsed_kv_count = self.parsed_kv_count.saturating_add(1);
                    self.budget = self.budget.saturating_sub(consumed as u64);
                    offset += consumed;
                    progressed = true;
                }
                ParseKvOutcome::NeedMore => {
                    if (available.len() as u64) > self.budget {
                        self.metadata_truncated = true;
                        self.enter_draining();
                    }
                    break;
                }
                ParseKvOutcome::BudgetExceeded => {
                    self.metadata_truncated = true;
                    self.enter_draining();
                    break;
                }
                ParseKvOutcome::Malformed(reason) => {
                    self.metadata_error = Some(format!("metadados KV #{idx}: {reason}"));
                    self.enter_draining();
                    break;
                }
            }
        }

        if self.phase == InspectorPhase::Metadata && offset > 0 {
            self.pending.drain(..offset);
        }

        progressed
    }

    /// Finaliza a inspeção e devolve o relatório tipado [`GgufStreamInspection`].
    pub fn finalize_inner(&mut self) -> GgufStreamInspection {
        self.finalized = true;

        let mut header = match self.header.take() {
            Some(h) => h,
            None => parse_header(&self.header_buf[..self.header_len]),
        };

        if self.phase == InspectorPhase::Metadata {
            self.drain_kv_entries(true);
        }

        self.enter_draining();

        let bytes = self.total_bytes;
        header.available_bytes = usize::try_from(bytes).unwrap_or(usize::MAX);

        let hasher = std::mem::take(&mut self.hasher);

        GgufStreamInspection {
            bytes,
            digest_hex: hasher.finalize_hex(),
            header,
            metadata_entries: std::mem::take(&mut self.metadata_entries),
            metadata_truncated: self.metadata_truncated,
            metadata_error: self.metadata_error.take(),
        }
    }
}

enum ParseKvOutcome {
    Entry {
        entry: GgufMetadataEntry,
        consumed: usize,
    },
    NeedMore,
    BudgetExceeded,
    Malformed(String),
}

enum ReadErr {
    NeedMore,
    BudgetExceeded,
    Malformed(String),
}

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
    budget: u64,
    eof: bool,
}

impl<'a> SliceReader<'a> {
    fn new(buf: &'a [u8], budget: u64, eof: bool) -> Self {
        Self {
            buf,
            pos: 0,
            budget,
            eof,
        }
    }

    fn consume_budget(&mut self, needed: u64) -> Result<(), ReadErr> {
        if needed > self.budget {
            self.budget = 0;
            return Err(ReadErr::BudgetExceeded);
        }
        self.budget -= needed;
        Ok(())
    }

    fn read_exact_slice(&mut self, len: usize, eof_msg: &str) -> Result<&'a [u8], ReadErr> {
        self.consume_budget(len as u64)?;
        let end = self.pos.checked_add(len).ok_or(ReadErr::BudgetExceeded)?;
        if end > self.buf.len() {
            return if self.eof {
                Err(ReadErr::Malformed(eof_msg.to_string()))
            } else {
                Err(ReadErr::NeedMore)
            };
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, eof_msg: &str) -> Result<u8, ReadErr> {
        Ok(self.read_exact_slice(1, eof_msg)?[0])
    }

    fn read_u16_le(&mut self, eof_msg: &str) -> Result<u16, ReadErr> {
        let s = self.read_exact_slice(2, eof_msg)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32_le(&mut self, eof_msg: &str) -> Result<u32, ReadErr> {
        let s = self.read_exact_slice(4, eof_msg)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_le(&mut self, eof_msg: &str) -> Result<u64, ReadErr> {
        let s = self.read_exact_slice(8, eof_msg)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn skip_exact(&mut self, count: u64, eof_msg: &str) -> Result<(), ReadErr> {
        self.consume_budget(count)?;
        let count_usize = usize::try_from(count).map_err(|_| ReadErr::BudgetExceeded)?;
        let end = self
            .pos
            .checked_add(count_usize)
            .ok_or(ReadErr::BudgetExceeded)?;
        if end > self.buf.len() {
            return if self.eof {
                Err(ReadErr::Malformed(eof_msg.to_string()))
            } else {
                Err(ReadErr::NeedMore)
            };
        }
        self.pos = end;
        Ok(())
    }

    fn read_bounded_string(&mut self, max_keep: usize) -> Result<(String, bool), ReadErr> {
        let len = self.read_u64_le("fim inesperado ao ler u64")?;
        self.consume_budget(len)?;
        let len_usize = usize::try_from(len).map_err(|_| ReadErr::BudgetExceeded)?;
        let end = self
            .pos
            .checked_add(len_usize)
            .ok_or(ReadErr::BudgetExceeded)?;
        if end > self.buf.len() {
            return if self.eof {
                Err(ReadErr::Malformed(
                    "fim inesperado durante leitura de string GGUF".to_string(),
                ))
            } else {
                Err(ReadErr::NeedMore)
            };
        }
        let keep = len_usize.min(max_keep);
        let kept_bytes = &self.buf[self.pos..self.pos + keep];
        self.pos = end;
        let mut text = String::from_utf8_lossy(kept_bytes).into_owned();
        let truncated = len > max_keep as u64;
        if truncated {
            text.push('…');
        }
        Ok((text, truncated))
    }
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

struct ParsedValue {
    value_type: String,
    value: String,
    truncated: bool,
}

fn read_gguf_value(
    reader: &mut SliceReader<'_>,
    tag: u32,
    limits: &GgufMetadataLimits,
    depth: u8,
) -> Result<ParsedValue, ReadErr> {
    match tag {
        0 => {
            let v = reader.read_u8("fim inesperado ao ler uint8")?;
            Ok(ParsedValue {
                value_type: "uint8".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        1 => {
            let v = reader.read_u8("fim inesperado ao ler int8")? as i8;
            Ok(ParsedValue {
                value_type: "int8".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        2 => {
            let v = reader.read_u16_le("fim inesperado ao ler uint16")?;
            Ok(ParsedValue {
                value_type: "uint16".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        3 => {
            let v = reader.read_u16_le("fim inesperado ao ler int16")? as i16;
            Ok(ParsedValue {
                value_type: "int16".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        4 => {
            let v = reader.read_u32_le("fim inesperado ao ler u32")?;
            Ok(ParsedValue {
                value_type: "uint32".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        5 => {
            let v = reader.read_u32_le("fim inesperado ao ler u32")? as i32;
            Ok(ParsedValue {
                value_type: "int32".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        6 => {
            let v = reader.read_u32_le("fim inesperado ao ler u32")?;
            Ok(ParsedValue {
                value_type: "float32".into(),
                value: f32::from_bits(v).to_string(),
                truncated: false,
            })
        }
        7 => {
            let b = reader.read_u8("fim inesperado ao ler bool")?;
            let text = match b {
                0 => "false",
                1 => "true",
                other => {
                    return Err(ReadErr::Malformed(format!(
                        "valor booleano inválido: {other}"
                    )))
                }
            };
            Ok(ParsedValue {
                value_type: "bool".into(),
                value: text.into(),
                truncated: false,
            })
        }
        8 => {
            let (text, truncated) = reader.read_bounded_string(limits.max_string_value_bytes)?;
            Ok(ParsedValue {
                value_type: "string".into(),
                value: text,
                truncated,
            })
        }
        9 => {
            if depth >= MAX_GGUF_ARRAY_DEPTH {
                return Err(ReadErr::Malformed(
                    "profundidade de array GGUF excede o limite suportado".into(),
                ));
            }
            let elem_tag = reader.read_u32_le("fim inesperado ao ler u32")?;
            let Some(elem_name) = gguf_type_name(elem_tag) else {
                return Err(ReadErr::Malformed(format!(
                    "tipo de elemento de array desconhecido: {elem_tag}"
                )));
            };
            let count = reader.read_u64_le("fim inesperado ao ler u64")?;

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
                let item = read_gguf_value(reader, elem_tag, limits, depth + 1)?;
                if item.truncated {
                    truncated = true;
                }
                if idx < preview_limit {
                    preview.push(item.value);
                }
            }

            if let Some(width) = fixed_elem_width {
                let remaining = count.saturating_sub(read_count);
                if remaining > 0 {
                    let skip_bytes = remaining
                        .checked_mul(width)
                        .ok_or(ReadErr::BudgetExceeded)?;
                    reader.skip_exact(
                        skip_bytes,
                        "fim inesperado ao ignorar elementos de array GGUF",
                    )?;
                }
            }

            let summary = if truncated {
                format!("[{}, … ({count} items)]", preview.join(", "))
            } else {
                format!("[{}]", preview.join(", "))
            };
            Ok(ParsedValue {
                value_type: format!("array<{elem_name}>"),
                value: summary,
                truncated,
            })
        }
        10 => {
            let v = reader.read_u64_le("fim inesperado ao ler u64")?;
            Ok(ParsedValue {
                value_type: "uint64".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        11 => {
            let v = reader.read_u64_le("fim inesperado ao ler u64")? as i64;
            Ok(ParsedValue {
                value_type: "int64".into(),
                value: v.to_string(),
                truncated: false,
            })
        }
        12 => {
            let v = reader.read_u64_le("fim inesperado ao ler u64")?;
            Ok(ParsedValue {
                value_type: "float64".into(),
                value: f64::from_bits(v).to_string(),
                truncated: false,
            })
        }
        other => Err(ReadErr::Malformed(format!(
            "tipo de metadado GGUF desconhecido: {other}"
        ))),
    }
}

fn try_parse_kv_entry(
    buf: &[u8],
    limits: &GgufMetadataLimits,
    budget: u64,
    eof: bool,
) -> ParseKvOutcome {
    let mut reader = SliceReader::new(buf, budget, eof);
    let result = (|| -> Result<GgufMetadataEntry, ReadErr> {
        let (key, key_truncated) = reader.read_bounded_string(limits.max_key_bytes)?;
        let value_tag = reader.read_u32_le("fim inesperado ao ler u32")?;
        let parsed = read_gguf_value(&mut reader, value_tag, limits, 0)?;
        Ok(GgufMetadataEntry {
            key,
            value_type: parsed.value_type,
            value: parsed.value,
            truncated: key_truncated || parsed.truncated,
        })
    })();

    match result {
        Ok(entry) => ParseKvOutcome::Entry {
            entry,
            consumed: reader.pos,
        },
        Err(ReadErr::NeedMore) => ParseKvOutcome::NeedMore,
        Err(ReadErr::BudgetExceeded) => ParseKvOutcome::BudgetExceeded,
        Err(ReadErr::Malformed(reason)) => ParseKvOutcome::Malformed(reason),
    }
}

/// Verifica uma atestação Ed25519 ou ML-DSA-65 contra o digest SHA-256 calculado
/// de um modelo GGUF e um trust root, suportando os modos `full_payload` (≤ 256 MiB)
/// e `streaming_digest` (> 256 MiB).
pub fn verify_gguf_attestation_digest_inner(
    header: GgufHeaderReport,
    model_digest_hex: &str,
    model_bytes: u64,
    attestation_json: &str,
    trust_root: &TrustRoot,
) -> GgufAttestationReport {
    let binding_mode = if model_bytes > MAX_FULL_PAYLOAD_BINDING_BYTES {
        GgufBindingMode::StreamingDigest
    } else {
        GgufBindingMode::FullPayload
    };

    let model_digest = match decode_fixed_hex::<SHA256_LEN>(model_digest_hex) {
        Ok(digest) => digest,
        Err(err) => {
            let message = format!("digest do modelo inválido: {err}");
            return GgufAttestationReport {
                ok: false,
                header,
                model_digest_hex: model_digest_hex.to_string(),
                declared_payload_digest_hex: None,
                link: None,
                payload_is_model: false,
                binding_mode,
                attestation: AttestationReport::rejected(message.clone()),
                error: Some(message),
            };
        }
    };

    let normalized_digest_hex = encode_hex(&model_digest);
    let parsed: Result<Attestation, _> = serde_json::from_str(attestation_json);

    let (declared_payload_digest_hex, link, payload_is_model, attestation) = match parsed {
        Ok(parsed_attestation) => {
            let declared = parsed_attestation.payload_sha256_hex.clone();

            let link_outcome = verify_sha256_digest(&model_digest, &declared);
            let link = GgufSha256Report {
                ok: link_outcome.is_ok(),
                expected_hex: declared.clone(),
                computed_hex: normalized_digest_hex.clone(),
                error: link_outcome.err().map(|err| err.to_string()),
            };

            let decoded_payload = decode_base64(&parsed_attestation.payload_b64);

            let payload_is_model = match binding_mode {
                GgufBindingMode::FullPayload => decoded_payload.as_ref().is_ok_and(|payload| {
                    payload.len() as u64 == model_bytes
                        && ct_eq_digest(&sha256_bytes(payload), &model_digest)
                }),
                GgufBindingMode::StreamingDigest => false,
            };

            let precomputed_digest = match binding_mode {
                GgufBindingMode::FullPayload => payload_is_model.then_some(model_digest),
                GgufBindingMode::StreamingDigest => Some(model_digest),
            };

            let attestation = verify_parsed_attestation_inner(
                &parsed_attestation,
                decoded_payload.as_deref(),
                precomputed_digest,
                trust_root,
            );

            (Some(declared), Some(link), payload_is_model, attestation)
        }
        Err(err) => (
            None,
            None,
            false,
            AttestationReport::rejected(format!("entrada: JSON inválido: {err}")),
        ),
    };

    let link_ok = link.as_ref().is_some_and(|l| l.ok);
    let binding_ok = match binding_mode {
        GgufBindingMode::FullPayload => payload_is_model,
        GgufBindingMode::StreamingDigest => true,
    };
    let ok = header.ok && link_ok && binding_ok && attestation.ok;

    let error = if ok {
        None
    } else if !header.ok {
        header
            .error
            .clone()
            .or_else(|| Some("cabeçalho GGUF inválido".to_string()))
    } else if declared_payload_digest_hex.is_none() {
        attestation
            .error
            .clone()
            .or_else(|| Some("atestação não interpretou: nenhum digest declarado".to_string()))
    } else if !link_ok {
        Some(format!(
            "link: o modelo não tem o digest que a atestação declara ({}); calculado: {}",
            declared_payload_digest_hex
                .as_deref()
                .unwrap_or("<atestação não interpretou>"),
            normalized_digest_hex
        ))
    } else if !binding_ok {
        Some(
            "link: o digest declarado confere, mas os bytes do payload da atestação não são os do \
             modelo — a atestação não atesta estes bytes"
                .to_string(),
        )
    } else {
        attestation
            .error
            .clone()
            .or_else(|| Some("atestação: pipeline recusado sem causa reportada".to_string()))
    };

    GgufAttestationReport {
        ok,
        header,
        model_digest_hex: normalized_digest_hex,
        declared_payload_digest_hex,
        link,
        payload_is_model,
        binding_mode,
        attestation,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::attestation_subject;
    use crate::encoding::WitnessJson;
    use crate::hash::sha256_hex;
    use crate::merkle::merkle_root_from_leaves;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};

    fn push_gguf_string(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn build_sample_gguf() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&GGUF_MAGIC);
        out.extend_from_slice(&3u32.to_le_bytes()); // v3
        out.extend_from_slice(&4i64.to_le_bytes()); // 4 tensors
        out.extend_from_slice(&5i64.to_le_bytes()); // 5 KV entries

        // 1: general.architecture = "llama" (string = 8)
        push_gguf_string(&mut out, "general.architecture");
        out.extend_from_slice(&8u32.to_le_bytes());
        push_gguf_string(&mut out, "llama");

        // 2: general.name = "Arkhe Demo Tiny-1M" (string = 8)
        push_gguf_string(&mut out, "general.name");
        out.extend_from_slice(&8u32.to_le_bytes());
        push_gguf_string(&mut out, "Arkhe Demo Tiny-1M");

        // 3: llama.context_length = 2048 (uint32 = 4)
        push_gguf_string(&mut out, "llama.context_length");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&2048u32.to_le_bytes());

        // 4: general.quantized = true (bool = 7)
        push_gguf_string(&mut out, "general.quantized");
        out.extend_from_slice(&7u32.to_le_bytes());
        out.push(1u8);

        // 5: general.tags = array<string> ["arkhe", "demo"] (array = 9, elem = 8)
        push_gguf_string(&mut out, "general.tags");
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&2u64.to_le_bytes());
        push_gguf_string(&mut out, "arkhe");
        push_gguf_string(&mut out, "demo");

        // Trailing tensor padding bytes
        out.extend_from_slice(&[0x5Au8; 32]);
        out
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    fn build_attestation_for_model(model: &[u8]) -> (String, String) {
        let digest = sha256_bytes(model);
        let root = merkle_root_from_leaves(&[model.to_vec()]);
        let subject = attestation_subject(&digest, &root, 0, 1);

        let signer_sig = signing_key(1).sign(&subject).to_bytes();
        let witnesses = [2u8, 3]
            .iter()
            .map(|&seed| WitnessJson {
                public_key_hex: public_hex(seed),
                signature_hex: encode_hex(&signing_key(seed).sign(&subject).to_bytes()),
            })
            .collect::<Vec<_>>();

        let attestation = serde_json::json!({
            "payload_b64": BASE64_STANDARD.encode(model),
            "payload_sha256_hex": encode_hex(&digest),
            "merkle_leaf_index": 0,
            "merkle_tree_size": 1,
            "merkle_proof_hex": "",
            "merkle_root_hex": encode_hex(&root),
            "signer_public_key_hex": public_hex(1),
            "signature_hex": encode_hex(&signer_sig),
            "witnesses": witnesses,
            "quorum_threshold": 2,
        });
        let trust_root = serde_json::json!([public_hex(1), public_hex(2), public_hex(3)]);
        (attestation.to_string(), trust_root.to_string())
    }

    #[test]
    fn streaming_inspector_matches_across_arbitrary_chunk_sizes() {
        let model = build_sample_gguf();
        let expected_digest = sha256_hex(&model);

        let mut single = GgufStreamInspector::new();
        single.push_chunk(&model);
        let single_report = single.finalize_inner();

        assert!(single_report.header.ok);
        assert_eq!(single_report.header.version, Some(3));
        assert_eq!(single_report.header.tensor_count, Some(4));
        assert_eq!(single_report.header.metadata_kv_count, Some(5));
        assert_eq!(single_report.digest_hex, expected_digest);
        assert_eq!(single_report.bytes, model.len() as u64);
        assert_eq!(single_report.metadata_entries.len(), 5);
        assert_eq!(
            single_report.metadata_entries[0].key,
            "general.architecture"
        );
        assert_eq!(single_report.metadata_entries[0].value, "llama");
        assert_eq!(single_report.metadata_entries[2].value, "2048");
        assert_eq!(single_report.metadata_entries[3].value, "true");
        assert_eq!(
            single_report.metadata_entries[4].value_type,
            "array<string>"
        );
        assert_eq!(single_report.metadata_entries[4].value, "[arkhe, demo]");
        assert!(!single_report.metadata_truncated);
        assert_eq!(single_report.metadata_error, None);

        // 1-byte chunks, 7-byte chunks, and 23-byte chunks (splitting the 24-byte header)
        for chunk_size in [1usize, 3, 7, 23, 64] {
            let mut inspector = GgufStreamInspector::new();
            for chunk in model.chunks(chunk_size) {
                inspector.push_chunk(chunk);
            }
            let report = inspector.finalize_inner();
            assert_eq!(
                report, single_report,
                "streaming mismatch for chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn streaming_inspector_enforces_metadata_budget_and_keeps_exact_sha256() {
        let model = build_sample_gguf();
        let expected_digest = sha256_hex(&model);

        let mut inspector = GgufStreamInspector::with_limits(GgufMetadataLimits {
            max_metadata_bytes: 40,
            ..GgufMetadataLimits::default()
        });
        for chunk in model.chunks(5) {
            inspector.push_chunk(chunk);
        }
        let report = inspector.finalize_inner();
        assert!(report.header.ok);
        assert!(report.metadata_truncated);
        assert_eq!(report.metadata_error, None);
        assert_eq!(report.digest_hex, expected_digest);
        assert_eq!(report.bytes, model.len() as u64);
    }

    #[test]
    fn streaming_inspector_reports_truncated_header_and_malformed_kv_without_panicking() {
        let mut short = GgufStreamInspector::new();
        short.push_chunk(b"GGUF\x03\x00");
        let report = short.finalize_inner();
        assert!(!report.header.ok);
        assert!(report.header.magic_ok);
        assert_eq!(report.bytes, 6);
        assert!(report.header.error.is_some());

        // Valid header declaring 1 KV entry, but stream ends immediately
        let mut truncated_kv = GgufStreamInspector::new();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&GGUF_MAGIC);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&0i64.to_le_bytes());
        bytes.extend_from_slice(&1i64.to_le_bytes());
        truncated_kv.push_chunk(&bytes);
        let kv_report = truncated_kv.finalize_inner();
        assert!(kv_report.header.ok);
        assert!(kv_report.metadata_error.is_some());
    }

    #[test]
    fn verify_gguf_attestation_digest_supports_full_payload_and_streaming_digest_modes() {
        let model = build_sample_gguf();
        let mut inspector = GgufStreamInspector::new();
        inspector.push_chunk(&model);
        let inspection = inspector.finalize_inner();

        let (attestation_json, trust_root_json) = build_attestation_for_model(&model);
        let trust_root = TrustRoot::parse(&trust_root_json).expect("trust root válido");

        // 1. Full payload mode (<= 256 MiB)
        let full = verify_gguf_attestation_digest_inner(
            inspection.header.clone(),
            &inspection.digest_hex,
            inspection.bytes,
            &attestation_json,
            &trust_root,
        );
        assert!(full.ok, "full_payload deveria passar: {:?}", full.error);
        assert_eq!(full.binding_mode, GgufBindingMode::FullPayload);
        assert!(full.payload_is_model);
        assert!(full.attestation.ok);

        // 2. Streaming digest mode (> 256 MiB): binds via computed digest without full payload bytes
        let streaming = verify_gguf_attestation_digest_inner(
            inspection.header.clone(),
            &inspection.digest_hex,
            MAX_FULL_PAYLOAD_BINDING_BYTES + 1024,
            &attestation_json,
            &trust_root,
        );
        assert!(
            streaming.ok,
            "streaming_digest deveria passar: {:?}",
            streaming.error
        );
        assert_eq!(streaming.binding_mode, GgufBindingMode::StreamingDigest);
        assert!(!streaming.payload_is_model);
        assert!(streaming.attestation.ok);

        // 3. Tampered digest fails cleanly
        let tampered_digest = "00".repeat(32);
        let failed = verify_gguf_attestation_digest_inner(
            inspection.header,
            &tampered_digest,
            inspection.bytes,
            &attestation_json,
            &trust_root,
        );
        assert!(!failed.ok);
        assert!(!failed.link.as_ref().expect("link").ok);
    }
}
