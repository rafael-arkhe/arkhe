//! Inspeção limitada de cabeçalho e metadados KV GGUF para execução client-side em WASM.

use serde::Serialize;

/// Tamanho máximo recomendado para leitura de prefixo GGUF no navegador (2 MiB).
pub const MAX_BROWSER_PREFIX_BYTES: usize = 2 * 1024 * 1024;

/// Tamanho máximo de arquivo para cálculo de digest SHA-256 completo no navegador (32 MiB).
pub const MAX_BROWSER_HASH_BYTES: u64 = 32 * 1024 * 1024;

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

/// Contrato de inspeção limitada de prefixo GGUF em memória.
pub fn inspect_gguf_prefix_inner(
    prefix_bytes: &[u8],
    total_file_bytes: u64,
) -> GgufPrefixInspection {
    inspect_gguf_prefix_with_limits(prefix_bytes, total_file_bytes, GgufMetadataLimits::default())
}

/// Variante com limites explícitos de memória para extração de metadados KV.
pub fn inspect_gguf_prefix_with_limits(
    prefix_bytes: &[u8],
    total_file_bytes: u64,
    _limits: GgufMetadataLimits,
) -> GgufPrefixInspection {
    GgufPrefixInspection {
        bytes: total_file_bytes,
        inspection_scope: GgufInspectionScope::PrefixOnly,
        digest_hex: None,
        header: GgufHeaderReport {
            ok: false,
            magic_ok: false,
            available_bytes: prefix_bytes.len(),
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some("inspeção GGUF ainda não implementada".to_string()),
        },
        metadata_entries: Vec::new(),
        metadata_truncated: false,
        metadata_error: None,
    }
}
