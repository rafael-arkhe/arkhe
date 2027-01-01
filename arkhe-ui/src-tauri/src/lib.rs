//! `arkhe-ui-app` — a app de verificação do Arkhe como **aplicativo
//! instalável** (Plano Arkhe OS, Fase 5).
//!
//! # O que este casco é
//!
//! Até à Fase 4 a app era uma página: `arkhe-ui/dist-app/`, com o verificador
//! em WebAssembly carregado pelo Vite. Aqui ela ganha o que faltava para ser um
//! aplicativo — uma janela nativa e um instalador — sem que a app passe a
//! depender disso. O `frontendDist` continua a ser `dist-app/`: **o mesmo
//! build**, embutido no binário em vez de servido.
//!
//! # Porque é que este casco fala com `arkhe-verify` em vez de com o wasm
//!
//! As duas rotas verificam com o **mesmo core**. A casca wasm
//! (`arkhe-verify-wasm`) e a casca nativa (`arkhe-verify`) chamam as mesmas
//! funções `*_inner`; é a arquitetura "um core, duas cascas". A diferença é o
//! que cada uma consegue fazer:
//!
//! - A casca wasm recebe os bytes que o **JavaScript** já tem em memória — o
//!   digest de um modelo de vários GB teria de passar inteiro pelo heap do
//!   webview antes de ser conferido.
//! - A casca nativa lê o arquivo no processo Rust (`inspect_gguf_model`),
//!   onde o descritor de arquivo existe. É a razão de o `arkhe-verify` ser
//!   deliberadamente `&[u8]`-only: sem `Path`, sem I/O, o core compila para
//!   wasm; quem lê o arquivo é quem chama — e quem chama aqui é este casco.
//!
//! Nada de verificação é reimplementado neste crate. `inspect_gguf_model`
//! chama `arkhe_verify::gguf::{model_digest, parse_header}` e devolve o
//! resultado; não há uma segunda leitura de cabeçalho GGUF nem uma segunda
//! computação de SHA-256 escritas aqui.
//!
//! # O que este casco **não** faz
//!
//! - Não expõe a atestação completa. O delegate natural seguinte é
//!   `arkhe_verify::gguf::verify_model_attestation`, que confere a ligação
//!   modelo ↔ atestação; esta fase expõe só a inspecção do modelo.
//! - O diálogo nativo de selecção de ficheiros é fornecido pelo
//!   `tauri-plugin-dialog` (com permissão `dialog:allow-open`); o comando
//!   [`inspect_gguf_model`] continua a receber o caminho como `String` do
//!   frontend e lê o ficheiro em streaming no processo Rust, sem passar bytes
//!   pelo IPC. Ver a nota de segurança em [`inspect_gguf_model`].
//! - Não traz arte. Existe um `icons/icon.ico` **provisório** — um losango
//!   geométrico gerado por aritmética, que existe porque o `tauri-build` o exige
//!   em tempo de build-script no Windows. Não é um recurso de marca e tem de ser
//!   substituído; ver `icons/PROVISORIO.md`.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_verify::gguf::{
    inspect_gguf_reader, verify_model_attestation_reader, GgufAttestationReport, GgufHeaderReport,
    GgufMetadataEntry,
};
use arkhe_verify::TrustRoot;
use serde::Serialize;
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

/// Código estável retornado quando um identificador de modelo não foi aprovado
/// pelo backend nativo nesta sessão ou foi revogado.
pub const ARKHE_GGUF_PATH_NOT_APPROVED: &str = "ARKHE_GGUF_PATH_NOT_APPROVED";

/// Código estável retornado quando um artefato de modelo usa extensão proibida
/// `.pkl`/`.pickle` ou contém cabeçalho/opcodes de Pickle (protocolos 0–5).
pub const ARKHE_UNSAFE_MODEL_FORMAT: &str = "ARKHE_UNSAFE_MODEL_FORMAT";
/// Evento nativo emitido pelo backend Rust durante o arrasto de arquivos GGUF
/// sobre a janela desktop, entregando apenas identificadores opacos aprovados.
pub const GGUF_DRAG_DROP_EVENT: &str = "arkhe://gguf-file-drop";

/// Endpoint loopback exclusivo da sonda local BitLLM (zero exfiltração).
pub const BITLLM_LOCAL_HEALTH_URL: &str = "http://127.0.0.1:7778/health";
const BITLLM_LOCAL_PORT: u16 = 7778;
const BITLLM_PROBE_TIMEOUT_MS: u64 = 1200;

/// Estado de saúde do runtime local BitLLM, alinhado a `EpistemicTopBarState['bitllmHealth']`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BitllmHealthStatus {
    Online,
    Offline,
    Degraded,
}

/// Resultado estruturado da sonda fail-closed `probe_bitllm_local`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BitllmLocalProbe {
    pub status: BitllmHealthStatus,
    pub endpoint: String,
    pub http_status: Option<u16>,
    pub detail: String,
}

fn parse_http_status_code(response: &str) -> Option<u16> {
    let first_line = response.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Executa a sonda HTTP/1.1 em loopback estrito (`127.0.0.1`), sem redirecionamentos
/// nem variáveis de proxy, garantindo zero exfiltração de dados para hosts externos.
pub fn probe_bitllm_loopback_addr(addr: SocketAddr, timeout: Duration) -> BitllmLocalProbe {
    let endpoint = BITLLM_LOCAL_HEALTH_URL.to_string();
    if !addr.ip().is_loopback() {
        return BitllmLocalProbe {
            status: BitllmHealthStatus::Offline,
            endpoint,
            http_status: None,
            detail:
                "Endereço rejeitado em modo fail-closed: somente loopback 127.0.0.1 é permitido."
                    .to_string(),
        };
    }

    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(err) => {
            return BitllmLocalProbe {
                status: BitllmHealthStatus::Offline,
                endpoint,
                http_status: None,
                detail: format!(
                    "BitLLM local inacessível em 127.0.0.1:7778 ({})",
                    err.kind()
                ),
            };
        }
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:7778\r\nConnection: close\r\n\r\n";
    if let Err(err) = stream.write_all(request) {
        return BitllmLocalProbe {
            status: BitllmHealthStatus::Offline,
            endpoint,
            http_status: None,
            detail: format!("Falha ao enviar sonda local BitLLM ({})", err.kind()),
        };
    }

    let mut buf = [0u8; 512];
    let bytes_read = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        Ok(_) => {
            return BitllmLocalProbe {
                status: BitllmHealthStatus::Degraded,
                endpoint,
                http_status: None,
                detail: "BitLLM local encerrou conexão sem resposta HTTP.".to_string(),
            };
        }
        Err(err) => {
            return BitllmLocalProbe {
                status: BitllmHealthStatus::Offline,
                endpoint,
                http_status: None,
                detail: format!("Falha ao ler resposta local BitLLM ({})", err.kind()),
            };
        }
    };

    let response = String::from_utf8_lossy(&buf[..bytes_read]);
    match parse_http_status_code(&response) {
        Some(200) => BitllmLocalProbe {
            status: BitllmHealthStatus::Online,
            endpoint,
            http_status: Some(200),
            detail: "BitLLM local operacional em http://127.0.0.1:7778/health.".to_string(),
        },
        Some(code) => BitllmLocalProbe {
            status: BitllmHealthStatus::Degraded,
            endpoint,
            http_status: Some(code),
            detail: format!("BitLLM local respondeu HTTP {code} (estado DEGRADED)."),
        },
        None => BitllmLocalProbe {
            status: BitllmHealthStatus::Degraded,
            endpoint,
            http_status: None,
            detail: "Resposta HTTP inválida da sonda local BitLLM.".to_string(),
        },
    }
}

/// Comando IPC fail-closed restrito exclusivamente a `http://127.0.0.1:7778/health`.
/// Não aceita URL externa nem parâmetros de destino (zero exfiltração).
#[tauri::command]
async fn probe_bitllm_local() -> BitllmLocalProbe {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, BITLLM_LOCAL_PORT));
    let timeout = Duration::from_millis(BITLLM_PROBE_TIMEOUT_MS);
    tauri::async_runtime::spawn_blocking(move || probe_bitllm_loopback_addr(addr, timeout))
        .await
        .unwrap_or_else(|_| BitllmLocalProbe {
            status: BitllmHealthStatus::Offline,
            endpoint: BITLLM_LOCAL_HEALTH_URL.to_string(),
            http_status: None,
            detail: "Falha interna ao agendar sonda local BitLLM (fail-closed OFFLINE)."
                .to_string(),
        })
}

/// Identificador opaco emitido pelo backend Rust para um arquivo regular
/// aprovado via diálogo nativo ou drag-and-drop nativo na sessão corrente.
pub type ApprovedModelHandle = String;

/// Seleção de modelo devolvida ao WebView após aprovação nativa pelo backend.
///
/// Expõe apenas o identificador opaco (`handle`) e o nome de exibição do arquivo
/// (`display_name`), sem expor caminhos arbitrários do sistema de arquivos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelSelection {
    pub handle: ApprovedModelHandle,
    pub display_name: String,
}

/// Payload estruturado emitido no evento [`GGUF_DRAG_DROP_EVENT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum GgufDragDropPayload {
    Enter,
    Over,
    Leave,
    Drop { selection: ModelSelection },
    Error { message: String },
}

/// O que a app recebe ao inspeccionar um modelo.
///
/// O digest e o cabeçalho vêm em campos **separados** pelo mesmo motivo que
/// `GgufModelReport` os separa no núcleo: os dois factos não se implicam. Um
/// arquivo truncado tem um digest perfeitamente calculável e um cabeçalho que
/// não interpreta, e quem chama precisa de ver qual dos dois falhou em vez de
/// um `false` só.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelInspection {
    /// Identificador opaco do arquivo aprovado nesta sessão.
    pub handle: ApprovedModelHandle,
    /// Nome de exibição do arquivo lido, ecoado de volta.
    pub path: String,
    /// Quantos bytes foram lidos. É o mesmo número que
    /// [`GgufHeaderReport::available_bytes`] — repetido no topo porque a
    /// aritmética do truncamento é a primeira coisa que se quer ver.
    pub bytes: u64,
    /// `SHA-256(model)`, em hex minúsculo.
    pub digest_hex: String,
    /// O cabeçalho lido dos **mesmos** bytes.
    pub header: GgufHeaderReport,
    /// Pares chave-valor de metadados GGUF extraídos na mesma passagem em
    /// streaming (limitados por teto de entradas e orçamento de bytes).
    pub metadata_entries: Vec<GgufMetadataEntry>,
    /// `true` quando a leitura de metadados atingiu algum limite de memória ou
    /// entradas e omitiu/abreviou dados para manter o uso de RAM controlado.
    pub metadata_truncated: bool,
    /// Causa de erro caso o bloco de metadados seja malformado ou truncado
    /// durante a leitura; não invalida o digest nem o cabeçalho já validado.
    pub metadata_error: Option<String>,
}

fn classify_io_error_code(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::NotFound => "ARKHE_GGUF_FILE_NOT_FOUND",
        std::io::ErrorKind::PermissionDenied => "ARKHE_GGUF_PERMISSION_DENIED",
        _ => "ARKHE_GGUF_READ_FAILED",
    }
}

const PICKLE_HEAD_BYTES_LIMIT: usize = 4096;

fn forbidden_pickle_extension(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_string_lossy();
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    for segment in trimmed.split('.').skip(1) {
        if segment.eq_ignore_ascii_case("pkl") {
            return Some(".pkl");
        }
        if segment.eq_ignore_ascii_case("pickle") {
            return Some(".pickle");
        }
    }
    None
}

fn is_valid_pickle_ident(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    rest.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn matches_global_or_inst_at(buf: &[u8]) -> Option<&'static str> {
    let (&op, rest) = buf.split_first()?;
    let label = match op {
        b'c' => "pickle_opcode_GLOBAL",
        b'i' => "pickle_opcode_INST",
        _ => return None,
    };
    let nl1 = rest.iter().position(|&b| b == b'\n')?;
    let module = rest[..nl1].strip_suffix(b"\r").unwrap_or(&rest[..nl1]);
    if !is_valid_pickle_ident(module) {
        return None;
    }
    let after_mod = &rest[nl1 + 1..];
    let nl2 = after_mod.iter().position(|&b| b == b'\n')?;
    let attr = after_mod[..nl2]
        .strip_suffix(b"\r")
        .unwrap_or(&after_mod[..nl2]);
    if !is_valid_pickle_ident(attr) {
        return None;
    }
    Some(label)
}

fn detect_pickle_magic_or_opcodes(head: &[u8]) -> Option<&'static str> {
    if head.is_empty() {
        return None;
    }
    // Protocolos 2–5 começam com opcode PROTO (0x80) seguido da versão 2..=5.
    if head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]) {
        let looks_like_safetensors =
            head.len() >= 9 && head[2..8] == [0; 6] && head[8] == b'{' && {
                let header_len = u64::from_le_bytes(head[..8].try_into().unwrap_or([0; 8]));
                (2..=100_000_000).contains(&header_len)
            };
        if !looks_like_safetensors {
            return Some(match head[1] {
                2 => "pickle_protocol_2_magic_bytes",
                3 => "pickle_protocol_3_magic_bytes",
                4 => "pickle_protocol_4_magic_bytes",
                _ => "pickle_protocol_5_magic_bytes",
            });
        }
    }

    // Protocolos 0–1: opcode GLOBAL (`c`) ou INST (`i`) no início do stream.
    if let Some(reason) = matches_global_or_inst_at(head) {
        return Some(reason);
    }

    // Protocolos 0–1 iniciando em MARK `(`, EMPTY_DICT `}` ou EMPTY_LIST `]`.
    if matches!(head[0], b'(' | b'}' | b']') {
        if head.starts_with(b"(dp") || head.starts_with(b"(lp") {
            return Some("pickle_protocol_0_stream");
        }
        if head.starts_with(b"}q") || head.starts_with(b"]q") {
            return Some("pickle_protocol_1_stream");
        }
        for (idx, &byte) in head.iter().enumerate() {
            if matches!(byte, b'c' | b'i')
                && (idx == 0 || matches!(head[idx - 1], b'(' | b'\n' | b'\'' | b'"'))
            {
                if let Some(reason) = matches_global_or_inst_at(&head[idx..]) {
                    return Some(reason);
                }
            }
        }
    }

    None
}

/// Valida em modo *fail-closed* que `path` não possui extensão `.pkl`/`.pickle`
/// (simples ou composta) nem cabeçalho/opcodes de Pickle (protocolos 0–5).
///
/// Retorna erro determinístico com o código `[ARKHE_UNSAFE_MODEL_FORMAT]` em
/// caso de violação.
pub fn reject_unsafe_pickle_artifact(path: &Path) -> Result<(), String> {
    let display_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("modelo.gguf");

    if let Some(ext) = forbidden_pickle_extension(path) {
        return Err(format!(
            "[{ARKHE_UNSAFE_MODEL_FORMAT}] formato pickle não permitido em {display_name}: extensão proibida ({ext})"
        ));
    }

    if !path.is_file() {
        return Ok(());
    }

    let file = std::fs::File::open(path).map_err(|err| {
        format!(
            "[{}] não foi possível inspecionar {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    let mut head = Vec::with_capacity(PICKLE_HEAD_BYTES_LIMIT);
    file.take(PICKLE_HEAD_BYTES_LIMIT as u64)
        .read_to_end(&mut head)
        .map_err(|err| {
            format!(
                "[{}] não foi possível inspecionar {display_name}: {err}",
                classify_io_error_code(&err)
            )
        })?;

    if let Some(reason) = detect_pickle_magic_or_opcodes(&head) {
        return Err(format!(
            "[{ARKHE_UNSAFE_MODEL_FORMAT}] formato pickle não permitido em {display_name}: assinatura detectada ({reason})"
        ));
    }

    Ok(())
}

fn mix_u64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[derive(Debug, Clone)]
struct ApprovedModelEntry {
    canonical_path: PathBuf,
    display_name: String,
}

/// Registro de sessão, seguro para acesso concorrente, que mapeia
/// identificadores opacos (`handle`) para caminhos canônicos de arquivos
/// regulares explicitamente aprovados pelo usuário via diálogo nativo ou
/// drag-and-drop nativo no backend Rust.
#[derive(Debug, Default)]
pub struct ApprovedModelRegistry {
    next_id: AtomicU64,
    entries: RwLock<HashMap<ApprovedModelHandle, ApprovedModelEntry>>,
}

impl ApprovedModelRegistry {
    fn generate_handle(&self) -> ApprovedModelHandle {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |duration| duration.as_nanos());
        let mixed = mix_u64(
            (nanos as u64)
                ^ ((nanos >> 64) as u64)
                ^ u64::from(std::process::id()).rotate_left(17)
                ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        format!("gguf-{seq:016x}-{mixed:016x}")
    }

    /// Canonicaliza `path`, valida que aponta para um arquivo regular e
    /// registra um identificador opaco para uso exclusivo nesta sessão.
    pub fn approve_path(&self, path: impl AsRef<Path>) -> Result<ModelSelection, String> {
        let input = path.as_ref();
        reject_unsafe_pickle_artifact(input)?;
        let display_fallback = input
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("modelo.gguf")
            .to_string();

        if let Some(ext) = forbidden_pickle_extension(input) {
            return Err(format!(
                "[{ARKHE_UNSAFE_MODEL_FORMAT}] formato pickle não permitido em {display_fallback}: extensão proibida ({ext})"
            ));
        }

        let canonical_path = std::fs::canonicalize(input).map_err(|err| {
            format!(
                "[{}] não foi possível ler {display_fallback}: {err}",
                classify_io_error_code(&err)
            )
        })?;

        let metadata = std::fs::metadata(&canonical_path).map_err(|err| {
            format!(
                "[{}] não foi possível ler {display_fallback}: {err}",
                classify_io_error_code(&err)
            )
        })?;
        if !metadata.is_file() {
            return Err(format!(
                "[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler {display_fallback}: o caminho não é um arquivo regular"
            ));
        }

        reject_unsafe_pickle_artifact(&canonical_path)?;

        let display_name = canonical_path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("modelo.gguf")
            .to_string();

        let handle = self.generate_handle();
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            handle.clone(),
            ApprovedModelEntry {
                canonical_path,
                display_name: display_name.clone(),
            },
        );

        Ok(ModelSelection {
            handle,
            display_name,
        })
    }

    /// Resolve um identificador opaco previamente aprovado para seu caminho
    /// canônico e nome de exibição. Rejeita qualquer identificador desconhecido,
    /// revogado ou caminho bruto com `[ARKHE_GGUF_PATH_NOT_APPROVED]`.
    pub fn resolve(&self, handle: &str) -> Result<(PathBuf, String), String> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(handle)
            .map(|entry| (entry.canonical_path.clone(), entry.display_name.clone()))
            .ok_or_else(|| {
                format!(
                    "[{ARKHE_GGUF_PATH_NOT_APPROVED}] identificador de modelo não aprovado ou revogado nesta sessão"
                )
            })
    }

    /// Revoga um identificador opaco da sessão corrente.
    pub fn revoke(&self, handle: &str) -> bool {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(handle).is_some()
    }
}

/// Abre o arquivo aprovado uma única vez e lê-o em blocos fixos de 64 KiB,
/// acumulando o digest SHA-256 incrementalmente, validando o cabeçalho e
/// extraindo os metadados KV com orçamento limitado de memória.
fn inspect_gguf_file(
    handle: ApprovedModelHandle,
    canonical_path: PathBuf,
    display_name: String,
) -> Result<ModelInspection, String> {
    let file = std::fs::File::open(&canonical_path).map_err(|err| {
        format!(
            "[{}] não foi possível ler {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    let metadata = file.metadata().map_err(|err| {
        format!(
            "[{}] não foi possível ler {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler {display_name}: o caminho não é um arquivo regular"
        ));
    }

    let report = inspect_gguf_reader(BufReader::new(file)).map_err(|err| {
        if err.kind() == std::io::ErrorKind::FileTooLarge {
            format!(
                "[ARKHE_GGUF_FILE_TOO_LARGE] não foi possível ler {display_name}: tamanho do arquivo excede o limite suportado"
            )
        } else {
            format!(
                "[{}] não foi possível ler {display_name}: {err}",
                classify_io_error_code(&err)
            )
        }
    })?;

    Ok(ModelInspection {
        handle,
        path: display_name,
        bytes: report.bytes,
        digest_hex: report.digest_hex,
        header: report.header,
        metadata_entries: report.metadata_entries,
        metadata_truncated: report.metadata_truncated,
        metadata_error: report.metadata_error,
    })
}

/// Abre o seletor nativo de arquivos no processo Rust, registra o caminho
/// canônico escolhido no [`ApprovedModelRegistry`] e devolve apenas o
/// identificador opaco e o nome de exibição ao WebView.
#[tauri::command]
async fn pick_gguf_model<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    registry: tauri::State<'_, ApprovedModelRegistry>,
    filter_name: Option<String>,
) -> Result<Option<ModelSelection>, String> {
    let label = filter_name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Modelo GGUF".to_string());
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .add_filter(label, &["gguf"])
        .pick_file(move |selected| {
            let _ = tx.send(selected);
        });
    let selected = tauri::async_runtime::spawn_blocking(move || rx.recv())
        .await
        .map_err(|err| {
            format!("[ARKHE_GGUF_READ_FAILED] falha ao aguardar seletor de arquivo: {err}")
        })?
        .map_err(|err| {
            format!("[ARKHE_GGUF_READ_FAILED] seletor de arquivo interrompido: {err}")
        })?;

    let Some(file_path) = selected else {
        return Ok(None);
    };
    let path_buf = file_path.into_path().map_err(|err| {
        format!(
            "[{ARKHE_GGUF_PATH_NOT_APPROVED}] caminho selecionado indisponível no sistema de arquivos local: {err}"
        )
    })?;
    let selection = registry.approve_path(&path_buf)?;
    Ok(Some(selection))
}

/// Lê um arquivo de modelo previamente aprovado do disco em streaming e devolve
/// o digest SHA-256 e `parse_header`.
///
/// Rejeita qualquer identificador desconhecido, revogado ou caminho arbitrário
/// fornecido pelo WebView com `[ARKHE_GGUF_PATH_NOT_APPROVED]`.
#[tauri::command]
async fn inspect_gguf_model(
    handle: ApprovedModelHandle,
    registry: tauri::State<'_, ApprovedModelRegistry>,
) -> Result<ModelInspection, String> {
    let (canonical_path, display_name) = registry.resolve(&handle)?;
    let display_for_err = display_name.clone();
    tauri::async_runtime::spawn_blocking(move || {
        inspect_gguf_file(handle, canonical_path, display_name)
    })
    .await
    .map_err(|err| {
        format!("[ARKHE_GGUF_READ_FAILED] não foi possível ler {display_for_err}: {err}")
    })?
}

/// Abre o arquivo do modelo aprovado e delega a verificação vinculada em
/// streaming (blocos fixos de 64 KiB) a
/// `arkhe_verify::gguf::verify_model_attestation_reader`.
fn verify_model_attestation_file(
    canonical_path: PathBuf,
    display_name: String,
    attestation_json: String,
    trust_root_json: String,
) -> Result<GgufAttestationReport, String> {
    let file = std::fs::File::open(&canonical_path).map_err(|err| {
        format!(
            "[{}] não foi possível ler {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    let metadata = file.metadata().map_err(|err| {
        format!(
            "[{}] não foi possível ler {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler {display_name}: o caminho não é um arquivo regular"
        ));
    }

    let trust_root = TrustRoot::parse(&trust_root_json).map_err(|err| {
        format!("[ARKHE_GGUF_INVALID_TRUST_ROOT] raiz de confiança inválida: {err}")
    })?;

    verify_model_attestation_reader(
        BufReader::new(file),
        metadata.len(),
        &attestation_json,
        &trust_root,
    )
    .map_err(|err| {
        format!(
            "[{}] não foi possível ler {display_name}: {err}",
            classify_io_error_code(&err)
        )
    })
}

/// Lê o modelo aprovado do disco em streaming (blocos de 64 KiB) e delega a
/// verificação vinculada (`header`, `link`, `payload_is_model`, `attestation`)
/// a `arkhe_verify::gguf::verify_model_attestation_reader`.
///
/// Rejeita qualquer identificador desconhecido, revogado ou caminho arbitrário
/// fornecido pelo WebView com `[ARKHE_GGUF_PATH_NOT_APPROVED]`.
#[tauri::command]
async fn verify_model_attestation(
    handle: ApprovedModelHandle,
    attestation_json: String,
    trust_root_json: String,
    registry: tauri::State<'_, ApprovedModelRegistry>,
) -> Result<GgufAttestationReport, String> {
    let (canonical_path, display_name) = registry.resolve(&handle)?;
    let display_for_err = display_name.clone();
    tauri::async_runtime::spawn_blocking(move || {
        verify_model_attestation_file(
            canonical_path,
            display_name,
            attestation_json,
            trust_root_json,
        )
    })
    .await
    .map_err(|err| {
        format!("[ARKHE_GGUF_READ_FAILED] não foi possível ler {display_for_err}: {err}")
    })?
}

fn handle_drag_drop_event<R: tauri::Runtime>(
    window: &tauri::Window<R>,
    drag_event: &tauri::DragDropEvent,
) {
    let payload = match drag_event {
        tauri::DragDropEvent::Enter { .. } => GgufDragDropPayload::Enter,
        tauri::DragDropEvent::Over { .. } => GgufDragDropPayload::Over,
        tauri::DragDropEvent::Leave => GgufDragDropPayload::Leave,
        tauri::DragDropEvent::Drop { paths, .. } => {
            let chosen = paths
                .iter()
                .find(|path| {
                    path.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("gguf"))
                })
                .or_else(|| paths.first());
            let Some(path) = chosen else {
                let _ = window.emit(GGUF_DRAG_DROP_EVENT, GgufDragDropPayload::Leave);
                return;
            };
            let registry = window.state::<ApprovedModelRegistry>();
            match registry.approve_path(path) {
                Ok(selection) => GgufDragDropPayload::Drop { selection },
                Err(message) => GgufDragDropPayload::Error { message },
            }
        }
        _ => return,
    };
    let _ = window.emit(GGUF_DRAG_DROP_EVENT, payload);
}

/// A fronteira do IPC: a lista dos comandos que o frontend pode invocar.
///
/// Um comando `#[tauri::command]` que não esteja nesta lista existe como função
/// mas não é invocável — é esta lista que é a fronteira, e é por isso que ela
/// fica ao lado da definição das funções.
///
/// # Porque é que isto está numa função, e não dentro do [`run`]
///
/// Para que o **registo** seja um só. `tests/ipc.rs` passa esta mesma função ao
/// runtime falso (`MockRuntime`) e despacha por ela, portanto remover um comando
/// daqui quebra os testes de despacho — não só a app. Se o `invoke_handler`
/// estivesse escrito em dois sítios (um aqui, outro no teste), o teste
/// continuaria verde a exercitar um registo que a app já não tem, que é a forma
/// mais silenciosa de um teste de integração deixar de valer.
///
/// Genérica sobre `R: tauri::Runtime` porque é isso que permite servir as duas
/// pontas: `tauri::Wry` (o `Builder::default` do [`run`]) e o `MockRuntime` dos
/// testes.
///
/// # Porque é que é `pub`
///
/// `pub` e não privada só para o alvo de integração a poder chamar: um
/// `tests/*.rs` é um crate à parte, que vê a API pública e mais nada, e
/// duplicar-lhe o `invoke_handler` era precisamente o que esta função existe
/// para evitar. Não é um alargamento gratuito da superfície — é a superfície
/// mínima que deixa o teste exercitar o registo **de produção**. (O comando em
/// si continua privado; o comentário de [`inspect_gguf_model`] explica porquê.)
///
/// O `#[must_use]` acompanha o de `Builder::invoke_handler`: ignorar o
/// resultado seria devolver um builder **sem** os comandos registados.
#[must_use]
pub fn registar_comandos<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder
        .manage(ApprovedModelRegistry::default())
        .invoke_handler(tauri::generate_handler![
            pick_gguf_model,
            inspect_gguf_model,
            verify_model_attestation,
            probe_bitllm_local
        ])
}

/// Arranca a janela da app.
///
/// Chamada pelo `src/main.rs`. O registo do que o frontend pode pedir vive em
/// [`registar_comandos`], partilhado com os testes.
///
/// # O provedor criptográfico do `rustls`, e porque é que ele é instalado aqui
///
/// A primeira instrução desta função não é do Tauri: é a escolha explícita do
/// `CryptoProvider` do processo. Sem ela o binário **aborta**.
///
/// O `rustls 0.23` recusa adivinhar quando a ambiguidade é real. Duas features
/// de provedor estão ligadas ao mesmo `rustls 0.23.45` — `aws_lc_rs` (via
/// `arkhe-verify` → `reqwest` → `hyper-rustls/aws-lc-rs`) e `ring` (via
/// `hashtree-blossom`, pelo plugin updater → `reqwest` →
/// `hyper-rustls/ring`) — e `from_crate_features()` só responde quando
/// **exactamente uma** está ligada. Com as duas devolve `None`, e o `None` cai
/// no `expect` de `get_default_or_install_from_crate_features`
/// (`rustls-0.23.45/src/crypto/mod.rs:249`). Com `panic = "abort"` no perfil de
/// release isso não é um erro recuperável: o processo morre. Foi assim que o
/// clique no botão do updater matou o 0.2.2, com a prova
/// `thread 'tokio-rt-worker' panicked at .../crypto/mod.rs:249`.
///
/// **Porque é que a chamada está aqui e não no `setup`.** O `setup` de um
/// plugin Tauri corre depois de o `Builder` estar construído, depois de o
/// plugin estar registado e depois de a janela existir — e o pânico foi
/// observado também **no arranque, sem clique nenhum**. Uma correcção posta no
/// `setup` deixaria de fora tudo o que corre antes dele, que é onde o pânico
/// apareceu. Aqui não sobra nada à frente: `main.rs` chama `run()` como
/// primeira instrução, portanto esta é a primeira coisa que este processo faz,
/// em qualquer fio.
///
/// Instalar no arranque e não junto do pedido que precisa dele é deliberado: o
/// provedor é um `OnceLock` de processo, partilhado por todos os fios, e o
/// pânico pode vir de qualquer um deles. Uma instalação por pedido seria uma
/// corrida em que o primeiro a chegar ganhasse — precisamente o
/// não-determinismo (2 de ~5 lançamentos) que se quer fechar.
///
/// **O `Result` é tratado, não escondido.** `install_default` devolve `Err`
/// quando já há um provedor instalado, e isso é benigno: significa que um
/// destes correu primeiro e o processo já está num estado utilizável. Não é
/// `unwrap` — um `unwrap` faria abortar exactamente no caso inofensivo. É a
/// mesma forma que o próprio `rustls` usa no seu autocaminho
/// (`crypto/mod.rs:255`, `let _ = provider.install_default();`).
///
/// A escolha é `ring` e não `aws-lc-rs` porque é `ring` que a cadeia nova já
/// traz; `aws-lc-rs` obrigaria a rever a árvore do `arkhe-verify`, que é código
/// verificado. É reversível: apagar esta instrução devolve o comportamento
/// anterior, que é abortar.
///
/// # O plugin de actualização, e porque é que ele não pode impedir o arranque
///
/// `tauri_plugin_hashtree_updater::init()` é registado **aqui** e não em
/// [`registar_comandos`]: essa função é a fronteira dos comandos *desta* app
/// (é o que `tests/ipc.rs` exercita com o `MockRuntime`), e um plugin traz o
/// seu próprio `invoke_handler` e a sua própria configuração — misturá-lo
/// mudaria o significado do registo que os testes provam sem lhes acrescentar
/// nada.
///
/// O `setup` do plugin (o único código que corre no arranque) limita-se a
/// guardar a `Config` no estado gerido: não resolve a referência, não abre
/// rede, não devolve `Err`. A resolução acontece só quando o frontend invoca
/// `plugin:hashtree-updater|check`, que é um `async fn` cujo erro é entregue ao
/// *chamador* como promessa rejeitada. Consequência que interessa ao requisito
/// "a app tem de continuar funcional offline": **não há caminho em que uma
/// resolução falhada chegue ao `expect` abaixo**. O `expect` continua a cobrir
/// apenas a falha de criação da janela.
///
/// O parágrafo anterior já era verdade no 0.2.2 e não evitou nada: o que
/// matava o arranque não era uma resolução falhada a chegar ao `expect` da
/// janela, era o `expect` do `rustls`, dentro da resolução, num fio de trabalho
/// do tokio — onde nenhum `expect` desta função o podia apanhar. É a razão de a
/// correcção estar na primeira linha, e não numa análise de caminhos.
///
/// O plugin trata ainda `ReleaseNotFound` e `ManifestNotFound` como
/// `Ok(None)` — "não há novidade", não erro (ver `updater.rs` do plugin). Só
/// os erros de rede/relay sobem, e só na chamada explícita.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let builder = registar_comandos(tauri::Builder::default())
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::DragDrop(drag_event) = event {
                handle_drag_drop_event(window, drag_event);
            }
        });

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_hashtree_updater::init());

    builder
        .run(tauri::generate_context!())
        .expect("falha ao arrancar a janela da app Arkhe");
}

#[cfg(test)]
mod tests {
    use super::*;

    // Este módulo guarda os testes **unitários**: chamam `inspect_gguf_model`
    // directamente, provando a função. O **despacho** — o mesmo comando pelo
    // `invoke_handler` registado — vive em `tests/ipc.rs`, porque só um alvo de
    // integração pode receber o manifesto do ComCtl32 v6 de que o
    // `tauri::test` precisa no Windows. O `build.rs` e o topo daquele ficheiro
    // explicam a cadeia toda.

    /// Cria um diretório raiz temporário único para isolar a allowlist de cada teste.
    fn raiz_temporaria(nome: &str) -> std::path::PathBuf {
        let unico = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio antes da epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-ui-app-root-{}-{unico}-{nome}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("criar diretório raiz de teste");
        dir
    }

    fn inspect_with_registry(
        registry: &ApprovedModelRegistry,
        handle: &str,
    ) -> Result<ModelInspection, String> {
        let (canonical_path, display_name) = registry.resolve(handle)?;
        inspect_gguf_file(handle.to_string(), canonical_path, display_name)
    }

    fn verify_with_registry(
        registry: &ApprovedModelRegistry,
        handle: &str,
        attestation_json: &str,
        trust_root_json: &str,
    ) -> Result<GgufAttestationReport, String> {
        let (canonical_path, display_name) = registry.resolve(handle)?;
        verify_model_attestation_file(
            canonical_path,
            display_name,
            attestation_json.to_string(),
            trust_root_json.to_string(),
        )
    }

    #[test]
    fn inspeciona_bytes_reais_do_disco() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("vazio");
        let caminho = raiz.join("vazio.gguf");
        std::fs::write(&caminho, b"").expect("escrever fixture");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let inspeccao = inspect_with_registry(&registry, &selection.handle).expect("ler a fixture");

        // `SHA-256("")`, do NIST.
        assert_eq!(inspeccao.handle, selection.handle);
        assert_eq!(inspeccao.path, selection.display_name);
        assert_eq!(
            inspeccao.digest_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(inspeccao.bytes, 0);
        assert!(!inspeccao.header.ok, "zero bytes não é um cabeçalho GGUF");

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn conteudo_invalido_nao_e_erro_de_leitura() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("magic-errado");
        let caminho = raiz.join("magic-errado.gguf");
        std::fs::write(&caminho, b"nao sou um gguf").expect("escrever fixture");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let inspeccao = inspect_with_registry(&registry, &selection.handle)
            .expect("conteúdo inválido não é Err");

        assert!(!inspeccao.header.magic_ok);
        assert!(!inspeccao.header.ok);
        assert!(
            inspeccao.header.error.is_some(),
            "a causa tem de vir preenchida"
        );
        assert_eq!(inspeccao.digest_hex.len(), 64);

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn caminho_inexistente_e_erro() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("nao-existe");
        let caminho = raiz.join("nao-existe.gguf");
        let erro = registry
            .approve_path(&caminho)
            .expect_err("caminho ausente tem de ser Err");
        assert!(
            erro.contains("[ARKHE_GGUF_FILE_NOT_FOUND]") && erro.contains("não foi possível ler"),
            "erro inesperado: {erro}"
        );
        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn directoria_e_erro() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("dir");
        let dir = raiz.join("pasta.gguf");
        std::fs::create_dir_all(&dir).expect("criar subdiretório de teste");
        let erro = registry
            .approve_path(&dir)
            .expect_err("diretório tem de ser Err");
        assert!(
            erro.contains("[ARKHE_GGUF_NOT_REGULAR_FILE]") && erro.contains("não foi possível ler"),
            "erro inesperado: {erro}"
        );
        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn rejeita_handle_desconhecido_revogado_ou_caminho_bruto() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("rejeitado");
        let caminho = raiz.join("rejeitado.gguf");
        std::fs::write(&caminho, synthetic_gguf_bytes()).expect("escrever fixture");

        let erro_caminho = inspect_with_registry(&registry, &caminho.to_string_lossy())
            .expect_err("caminho bruto");
        assert!(
            erro_caminho.contains("[ARKHE_GGUF_PATH_NOT_APPROVED]"),
            "erro inesperado: {erro_caminho}"
        );

        let selection = registry.approve_path(&caminho).expect("aprovar fixture");
        assert!(registry.revoke(&selection.handle));
        let erro_revogado =
            inspect_with_registry(&registry, &selection.handle).expect_err("handle revogado");
        assert!(
            erro_revogado.contains("[ARKHE_GGUF_PATH_NOT_APPROVED]"),
            "erro inesperado: {erro_revogado}"
        );

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    const TEST_GGUF_ATTESTATION_JSON: &str = r#"{"payload_b64":"R0dVRgMAAAABAAAAAAAAAAIAAAAAAAAAqrvM3Q==","payload_sha256_hex":"a55ef674ce3d379bbfe58c512d000f5379234a7353895221b30028df5e1a02fb","merkle_leaf_index":1,"merkle_tree_size":3,"merkle_proof_hex":"2f4cb6916fa42005660d363b5da123f6afda6e64f0297462c1e61352215d5ac9288d5fe50b01d49b25c1610e3979545e7795403e825a0e7031aafbd811b7cf4b","merkle_root_hex":"805bc1a03715dd31fcb0414d77264509e0e1fccb081a3184cdf38be8852bb54b","signer_public_key_hex":"d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","signature_hex":"a2b0f6ec682e2b20a785598ed17c3599a9bdfc12fd797484b75f3e3afff0d2f1dc9535b76aa0d9c174bdbc6a2878f41bd213634593e8579cc5a6706cae756509","witnesses":[{"public_key_hex":"511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","signature_hex":"b9e1b7760070972381f26ae104b58de1c8b336320b16daa4aad3bb923f1840da4afedc42a43501a42b719b8c0ed599127eab06e9459dd241ec6ddeb4e0aa6707"},{"public_key_hex":"31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc","signature_hex":"78ab24b5438b4bb61c9ff9448b82a7a62e77720298529abd454ac3aa9e1d3cc0771ba15dd405ff3e3f9aa4230958e58ff43d52c66f9f46a11ee173260bcd8d09"}],"quorum_threshold":2}"#;
    const TEST_GGUF_TRUST_ROOT_JSON: &str = r#"["d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc"]"#;

    fn synthetic_gguf_bytes() -> Vec<u8> {
        let mut bytes = Vec::with_capacity(28);
        bytes.extend_from_slice(&arkhe_verify::gguf::GGUF_MAGIC);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&1i64.to_le_bytes());
        bytes.extend_from_slice(&2i64.to_le_bytes());
        bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        bytes
    }

    #[test]
    fn verifica_atestacao_ligada_de_modelo_valido() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("gguf-valido");
        let caminho = raiz.join("gguf-valido.gguf");
        std::fs::write(&caminho, synthetic_gguf_bytes()).expect("escrever fixture");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let report = verify_with_registry(
            &registry,
            &selection.handle,
            TEST_GGUF_ATTESTATION_JSON,
            TEST_GGUF_TRUST_ROOT_JSON,
        )
        .expect("verificação ligada válida não é Err");

        assert!(report.ok);
        assert!(report.header.ok);
        assert!(report.link.as_ref().is_some_and(|link| link.ok));
        assert!(report.payload_is_model);
        assert!(report.attestation.ok);
        assert!(report.error.is_none());

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn verifica_atestacao_rejeita_modelo_divergente() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("gguf-divergente");
        let caminho = raiz.join("gguf-divergente.gguf");
        let mut alterado = synthetic_gguf_bytes();
        *alterado.last_mut().expect("bytes não vazios") ^= 0xFF;
        std::fs::write(&caminho, alterado).expect("escrever fixture");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let report = verify_with_registry(
            &registry,
            &selection.handle,
            TEST_GGUF_ATTESTATION_JSON,
            TEST_GGUF_TRUST_ROOT_JSON,
        )
        .expect("divergência de modelo é resultado, não Err");

        assert!(!report.ok);
        assert!(report.header.ok);
        assert!(report.link.as_ref().is_some_and(|link| !link.ok));
        assert!(!report.payload_is_model);
        assert!(report.error.is_some());

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    fn encode_hex_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn build_signed_attestation(payload: &[u8]) -> (String, String) {
        use base64::Engine as _;
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let digest: [u8; 32] = Sha256::digest(payload).into();
        let mut leaf_hasher = Sha256::new();
        leaf_hasher.update([0x00u8]);
        leaf_hasher.update(payload);
        let root: [u8; 32] = leaf_hasher.finalize().into();

        let leaf_index = 0u64;
        let tree_size = 1u64;
        let mut subject = Vec::with_capacity(20 + 32 + 32 + 16);
        subject.extend_from_slice(b"arkhe-attestation/v1");
        subject.extend_from_slice(&digest);
        subject.extend_from_slice(&root);
        subject.extend_from_slice(&leaf_index.to_be_bytes());
        subject.extend_from_slice(&tree_size.to_be_bytes());

        let key_for = |seed: u8| SigningKey::from_bytes(&[seed; 32]);
        let signer = key_for(1);
        let witness_a = key_for(2);
        let witness_b = key_for(3);

        let pub_hex = |k: &SigningKey| encode_hex_lower(k.verifying_key().as_bytes());
        let sig_hex = |k: &SigningKey| encode_hex_lower(&k.sign(&subject).to_bytes());

        let attestation_json = serde_json::json!({
            "payload_b64": base64::engine::general_purpose::STANDARD.encode(payload),
            "payload_sha256_hex": encode_hex_lower(&digest),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "merkle_proof_hex": "",
            "merkle_root_hex": encode_hex_lower(&root),
            "signer_public_key_hex": pub_hex(&signer),
            "signature_hex": sig_hex(&signer),
            "witnesses": [
                {
                    "public_key_hex": pub_hex(&witness_a),
                    "signature_hex": sig_hex(&witness_a),
                },
                {
                    "public_key_hex": pub_hex(&witness_b),
                    "signature_hex": sig_hex(&witness_b),
                },
            ],
            "quorum_threshold": 2,
        })
        .to_string();

        let trust_root_json =
            serde_json::json!([pub_hex(&signer), pub_hex(&witness_a), pub_hex(&witness_b)])
                .to_string();

        (attestation_json, trust_root_json)
    }

    #[test]
    fn verifica_atestacao_em_streaming_multi_bloco() {
        let total_len = 64 * 1024 * 2 + 123;
        let mut model = synthetic_gguf_bytes();
        model.resize(total_len, 0x5Au8);
        let (attestation_json, trust_root_json) = build_signed_attestation(&model);

        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("gguf-streaming");
        let caminho = raiz.join("gguf-streaming-multi-bloco.gguf");
        std::fs::write(&caminho, &model).expect("escrever fixture multi-bloco");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let report = verify_with_registry(
            &registry,
            &selection.handle,
            &attestation_json,
            &trust_root_json,
        )
        .expect("verificação em streaming acima de 64 KiB não é Err");

        assert!(report.ok);
        assert!(report.header.ok);
        assert_eq!(report.header.available_bytes, total_len);
        assert!(report.link.as_ref().is_some_and(|link| link.ok));
        assert!(report.payload_is_model);
        assert_eq!(
            report.binding_mode,
            arkhe_verify::gguf::GgufBindingMode::FullPayload
        );
        assert!(report.attestation.ok);
        assert!(report.error.is_none());

        // Altera um byte além do primeiro bloco de 64 KiB para confirmar que
        // todos os blocos são lidos, hasheados e comparados.
        let mut alterado = model;
        *alterado.last_mut().expect("bytes não vazios") ^= 0xFF;
        std::fs::write(&caminho, &alterado).expect("reescrever fixture alterada");

        let report_divergente = verify_with_registry(
            &registry,
            &selection.handle,
            &attestation_json,
            &trust_root_json,
        )
        .expect("divergência em streaming é resultado, não Err");

        assert!(!report_divergente.ok);
        assert!(report_divergente.header.ok);
        assert_eq!(report_divergente.header.available_bytes, total_len);
        assert!(report_divergente.link.as_ref().is_some_and(|link| !link.ok));
        assert!(!report_divergente.payload_is_model);
        assert!(report_divergente.error.is_some());

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn inspeciona_metadados_kv_em_streaming_no_disco() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&arkhe_verify::gguf::GGUF_MAGIC);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&4i64.to_le_bytes());
        bytes.extend_from_slice(&2i64.to_le_bytes());
        // general.architecture = "llama"
        let key1 = "general.architecture";
        let val1 = "llama";
        bytes.extend_from_slice(&(key1.len() as u64).to_le_bytes());
        bytes.extend_from_slice(key1.as_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&(val1.len() as u64).to_le_bytes());
        bytes.extend_from_slice(val1.as_bytes());
        // llama.context_length = 8192
        let key2 = "llama.context_length";
        bytes.extend_from_slice(&(key2.len() as u64).to_le_bytes());
        bytes.extend_from_slice(key2.as_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&8192u32.to_le_bytes());
        bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("gguf-kv");
        let caminho = raiz.join("gguf-com-kv.gguf");
        std::fs::write(&caminho, &bytes).expect("escrever fixture kv");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture kv");

        let inspection = inspect_with_registry(&registry, &selection.handle)
            .expect("inspecionar gguf com metadados");

        assert!(inspection.header.ok);
        assert_eq!(inspection.bytes, bytes.len() as u64);
        assert!(!inspection.metadata_truncated);
        assert!(inspection.metadata_error.is_none());
        assert_eq!(inspection.metadata_entries.len(), 2);
        assert_eq!(inspection.metadata_entries[0].key, "general.architecture");
        assert_eq!(inspection.metadata_entries[0].value, "llama");
        assert_eq!(inspection.metadata_entries[1].key, "llama.context_length");
        assert_eq!(inspection.metadata_entries[1].value, "8192");

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn verifica_atestacao_recusa_trust_root_invalido() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("gguf-tr-invalido");
        let caminho = raiz.join("gguf-tr-invalido.gguf");
        std::fs::write(&caminho, synthetic_gguf_bytes()).expect("escrever fixture");
        let selection = registry.approve_path(&caminho).expect("aprovar fixture");

        let erro = verify_with_registry(
            &registry,
            &selection.handle,
            TEST_GGUF_ATTESTATION_JSON,
            "nao e json",
        )
        .expect_err("raiz de confiança inválida tem de ser Err");

        assert!(
            erro.contains("[ARKHE_GGUF_INVALID_TRUST_ROOT]")
                && erro.contains("raiz de confiança inválida"),
            "erro inesperado: {erro}"
        );

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn aprovar_caminho_rejeita_modelos_pickle_fail_closed() {
        let registry = ApprovedModelRegistry::default();
        let raiz = raiz_temporaria("anti-pickle");

        let casos: &[(&str, &[u8])] = &[
            ("modelo.pkl", b"GGUF-fake"),
            ("modelo.pickle", b"GGUF-fake"),
            ("modelo.PKL", b"GGUF-fake"),
            ("checkpoint.PICKLE", b"GGUF-fake"),
            ("modelo.pkl.gguf", b"GGUF-fake"),
            ("modelo.pickle.bin", b"GGUF-fake"),
            ("disfarcado-proto2.gguf", b"\x80\x02}q\x00."),
            ("disfarcado-proto3.gguf", b"\x80\x03}q\x00."),
            (
                "disfarcado-proto4.gguf",
                b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
            ),
            (
                "disfarcado-proto5.gguf",
                b"\x80\x05\x95\x02\x00\x00\x00\x00\x00\x00\x00}\x94.",
            ),
            ("disfarcado-global.gguf", b"cos\nsystem\n(S'id'\ntR."),
        ];

        for (nome, conteudo) in casos {
            let caminho = raiz.join(nome);
            std::fs::write(&caminho, conteudo).expect("escrever fixture pickle");
            let erro = registry
                .approve_path(&caminho)
                .expect_err(&format!("{nome} deve ser rejeitado em modo fail-closed"));
            assert!(
                erro.contains(&format!("[{ARKHE_UNSAFE_MODEL_FORMAT}]")),
                "código de erro inesperado para {nome}: {erro}"
            );
        }

        // Controle positivo: GGUF válido continua sendo aprovado normalmente.
        let valido = raiz.join("valido.gguf");
        std::fs::write(&valido, synthetic_gguf_bytes()).expect("escrever fixture válida");
        let selection = registry
            .approve_path(&valido)
            .expect("GGUF legítimo deve continuar sendo aprovado");
        assert_eq!(selection.display_name, "valido.gguf");
        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }
}
