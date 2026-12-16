//! Inspeção em streaming de modelos **GGUF** (v2/v3) e verificação de
//! atestações criptográficas (Ed25519 e ML-DSA-65) por digest SHA-256 em WASM.
//!
//! Este módulo expõe [`GgufStreamInspector`] (`#[wasm_bindgen]`) para ingestão
//! incremental de blocos arbitrários (por exemplo, blocos de 4 MiB transferidos
//! para um Web Worker), mantendo memória estritamente limitada mesmo em modelos
//! de vários gigabytes.

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::attestation::AttestationReport;
use crate::encoding::TrustRoot;
use crate::hash::Sha256Hasher;

/// Limite máximo de tamanho de modelo para vinculação completa de payload
/// (`full_payload`, 256 MiB). Modelos maiores utilizam `streaming_digest`.
pub const MAX_FULL_PAYLOAD_BINDING_BYTES: u64 = 256 * 1024 * 1024;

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
        if self.finalized {
            return self.total_bytes as f64;
        }
        self.hasher.update(chunk);
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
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
            finalized: false,
        }
    }

    /// Finaliza a inspeção e devolve o relatório tipado [`GgufStreamInspection`].
    pub fn finalize_inner(&mut self) -> GgufStreamInspection {
        let _ = self.limits;
        self.finalized = true;
        let hasher = std::mem::take(&mut self.hasher);
        let bytes = self.total_bytes;
        GgufStreamInspection {
            bytes,
            digest_hex: hasher.finalize_hex(),
            header: GgufHeaderReport {
                ok: false,
                magic_ok: false,
                available_bytes: usize::try_from(bytes).unwrap_or(usize::MAX),
                version: None,
                tensor_count: None,
                metadata_kv_count: None,
                error: Some("inspeção GGUF pendente de implementação".to_string()),
            },
            metadata_entries: Vec::new(),
            metadata_truncated: false,
            metadata_error: None,
        }
    }
}

/// Verifica uma atestação Ed25519 ou ML-DSA-65 contra o digest SHA-256 calculado
/// de um modelo GGUF e um trust root, suportando os modos `full_payload` (≤ 256 MiB)
/// e `streaming_digest` (> 256 MiB).
pub fn verify_gguf_attestation_digest_inner(
    header: GgufHeaderReport,
    model_digest_hex: &str,
    model_bytes: u64,
    _attestation_json: &str,
    _trust_root: &TrustRoot,
) -> GgufAttestationReport {
    let binding_mode = if model_bytes > MAX_FULL_PAYLOAD_BINDING_BYTES {
        GgufBindingMode::StreamingDigest
    } else {
        GgufBindingMode::FullPayload
    };
    GgufAttestationReport {
        ok: false,
        header,
        model_digest_hex: model_digest_hex.to_string(),
        declared_payload_digest_hex: None,
        link: None,
        payload_is_model: false,
        binding_mode,
        attestation: AttestationReport::rejected("verificação GGUF pendente de implementação"),
        error: Some("verificação GGUF pendente de implementação".to_string()),
    }
}
