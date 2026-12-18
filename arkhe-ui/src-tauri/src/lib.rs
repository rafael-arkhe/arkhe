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

use std::io::BufReader;
use std::path::{Path, PathBuf};

use arkhe_verify::gguf::{
    inspect_gguf_reader, verify_model_attestation_reader, GgufAttestationReport, GgufHeaderReport,
    GgufMetadataEntry,
};
use arkhe_verify::TrustRoot;
use serde::Serialize;

/// Código de erro estável emitido quando um caminho de modelo `.gguf` viola a
/// allowlist de raízes permitidas, não possui extensão `.gguf` ou contém bytes NUL.
pub const ERR_GGUF_PATH_NOT_ALLOWED: &str = "ARKHE_GGUF_PATH_NOT_ALLOWED";

/// Diretórios raiz permitidos para leitura de modelos `.gguf` via IPC.
///
/// Gerenciado como estado Tauri (`tauri::State<'_, AllowedModelRoots>`) para
/// restringir `inspect_gguf_model` e `verify_model_attestation` a arquivos
/// `.gguf` canônicos contidos nessas raízes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedModelRoots {
    roots: Vec<PathBuf>,
}

impl AllowedModelRoots {
    /// Cria uma allowlist explícita a partir da lista de diretórios raiz fornecida.
    #[must_use]
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }

    /// Constrói a allowlist padrão de diretórios de modelos do usuário, somada
    /// a diretórios extras configurados em `ARKHE_ALLOWED_MODEL_DIRS`.
    #[must_use]
    pub fn default_roots() -> Self {
        let mut roots = Vec::new();

        if let Some(extra) = std::env::var_os("ARKHE_ALLOWED_MODEL_DIRS") {
            for dir in std::env::split_paths(&extra) {
                if !dir.as_os_str().is_empty() {
                    roots.push(dir);
                }
            }
        }

        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let home_dir = PathBuf::from(home);
            roots.push(home_dir.join("models"));
            roots.push(home_dir.join("Models"));
            roots.push(home_dir.join(".arkhe").join("models"));
            roots.push(home_dir.join(".cache").join("arkhe").join("models"));
            roots.push(home_dir.join(".ollama").join("models"));
            roots.push(home_dir.join(".lmstudio").join("models"));
            roots.push(home_dir.join(".cache").join("lm-studio").join("models"));
            roots.push(home_dir.join(".cache").join("huggingface").join("hub"));
        }

        if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME") {
            roots.push(PathBuf::from(xdg_data).join("arkhe").join("models"));
        } else if let Some(home) = std::env::var_os("HOME") {
            roots.push(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("arkhe")
                    .join("models"),
            );
        }

        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            roots.push(PathBuf::from(local_app_data).join("arkhe").join("models"));
        }

        Self { roots }
    }

    /// Retorna os diretórios raiz configurados nesta allowlist.
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }
}

fn has_gguf_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gguf"))
}

fn path_not_allowed_error(raw: &str, reason: &str) -> String {
    format!("[{ERR_GGUF_PATH_NOT_ALLOWED}] não foi possível ler {raw}: {reason}")
}

/// Valida e canonicaliza o caminho de um arquivo `.gguf` contra a allowlist de
/// diretórios raiz permitidos.
///
/// Rejeita com `[ARKHE_GGUF_PATH_NOT_ALLOWED]` qualquer caminho vazio, com
/// bytes NUL, sem extensão `.gguf`, fora das raízes canônicas permitidas ou
/// symlinks que escapem dessas raízes.
pub fn resolve_allowed_gguf_path(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(path_not_allowed_error(
            raw,
            "caminho vazio ou contendo byte NUL não é permitido",
        ));
    }

    let candidate = Path::new(raw);
    if !has_gguf_extension(candidate) {
        return Err(path_not_allowed_error(
            raw,
            "apenas arquivos com extensão .gguf são permitidos",
        ));
    }

    let canonical_roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    if canonical_roots.is_empty() {
        return Err(path_not_allowed_error(
            raw,
            "nenhum diretório raiz de modelos permitido está disponível",
        ));
    }

    match std::fs::canonicalize(candidate) {
        Ok(canonical) => {
            if !has_gguf_extension(&canonical) {
                return Err(path_not_allowed_error(
                    raw,
                    "o destino canônico do caminho não possui extensão .gguf",
                ));
            }
            if !canonical_roots
                .iter()
                .any(|root| canonical.starts_with(root))
            {
                return Err(path_not_allowed_error(
                    raw,
                    "caminho fora dos diretórios de modelos permitidos",
                ));
            }
            Ok(canonical)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(path_not_allowed_error(
                    raw,
                    "symlink inválido ou fora dos diretórios de modelos permitidos",
                ));
            }
            let parent_allowed = candidate
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .and_then(|parent| std::fs::canonicalize(parent).ok())
                .is_some_and(|canonical_parent| {
                    canonical_roots
                        .iter()
                        .any(|root| canonical_parent.starts_with(root))
                });
            if parent_allowed {
                Err(format!(
                    "[{}] não foi possível ler {raw}: {err}",
                    classify_io_error_code(&err)
                ))
            } else {
                Err(path_not_allowed_error(
                    raw,
                    "caminho fora dos diretórios de modelos permitidos",
                ))
            }
        }
        Err(_) => Err(path_not_allowed_error(
            raw,
            "caminho fora dos diretórios de modelos permitidos ou inacessível",
        )),
    }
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
    /// O caminho que foi lido, ecoado de volta.
    ///
    /// Ecoado de propósito: o frontend pode ter vários pedidos em voo, e a
    /// resposta sem o caminho obrigaria a correlacioná-los por ordem de
    /// chegada.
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

/// Abre o arquivo uma única vez e lê-o em blocos fixos de 64 KiB, acumulando
/// o digest SHA-256 incrementalmente, validando o cabeçalho e extraindo os
/// metadados KV com orçamento limitado de memória.
fn inspect_gguf_file(path: String, allowed_roots: &[PathBuf]) -> Result<ModelInspection, String> {
    let canonical_path = resolve_allowed_gguf_path(&path, allowed_roots)?;
    let file = std::fs::File::open(&canonical_path).map_err(|err| {
        format!(
            "[{}] não foi possível ler {path}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    let metadata = file.metadata().map_err(|err| {
        format!(
            "[{}] não foi possível ler {path}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler {path}: o caminho não é um arquivo regular"
        ));
    }

    let report = inspect_gguf_reader(BufReader::new(file)).map_err(|err| {
        if err.kind() == std::io::ErrorKind::FileTooLarge {
            format!(
                "[ARKHE_GGUF_FILE_TOO_LARGE] não foi possível ler {path}: tamanho do arquivo excede o limite suportado"
            )
        } else {
            format!(
                "[{}] não foi possível ler {path}: {err}",
                classify_io_error_code(&err)
            )
        }
    })?;

    Ok(ModelInspection {
        path,
        bytes: report.bytes,
        digest_hex: report.digest_hex,
        header: report.header,
        metadata_entries: report.metadata_entries,
        metadata_truncated: report.metadata_truncated,
        metadata_error: report.metadata_error,
    })
}

/// Lê um arquivo de modelo do disco em streaming e devolve o digest SHA-256 e `parse_header`.
///
/// # Porque é que esta função **não** é `pub` — e não deve passar a ser
///
/// `#[tauri::command]` num `pub fn` **não compila** (E0255). O macro gera um
/// `macro_rules! __cmd__<nome>` no módulo e, quando a função é `pub`,
/// acrescenta `#[macro_export]` ao macro e depois emite
/// `pub use {__cmd__<nome>, __tauri_command_name_<nome>};` para o macro ser
/// resolvível pelo mesmo caminho da função (`tauri-macros/src/command/wrapper.rs`,
/// linhas 163 e 351). O `pub use` reimporta para o mesmo módulo um macro que
/// acabou de ser definido ali — o mesmo nome, duas vezes, no espaço de nomes
/// de macros.
///
/// A visibilidade herdada (privada) é, por isso, a forma correcta, e é o que o
/// template da Tauri usa. Funciona porque `generate_handler!` é invocado no
/// [`run`], que está neste mesmo módulo: um comando privado é invocável pelo
/// registo e invisível fora dele, que é exactamente o que se quer de uma
/// fronteira de IPC.
///
/// # O I/O vive aqui, e é o ponto
///
/// `arkhe-verify` é `&[u8]`-only por desenho, para poder compilar para wasm.
/// Este comando é o lado que *tem* um sistema de ficheiros: lê o arquivo uma
/// vez em blocos de 64 KiB (fora do fio principal via `spawn_blocking`) e
/// entrega os mesmos bytes ao hasher incremental e ao parser do cabeçalho. Ler
/// uma vez pelo mesmo descritor evita a janela em que o digest e o cabeçalho
/// descreveriam arquivos diferentes (um ficheiro substituído entre as duas
/// leituras).
///
/// # Nota de segurança: o caminho é entrada não confiável
///
/// O `path` vem do frontend, e o frontend corre código que veio da rede. Este
/// comando lê **qualquer** caminho que lhe seja dado, com os privilégios do
/// utilizador — não há sandbox de ficheiros. É aceitável enquanto o frontend é
/// o `dist-app/` embutido neste binário (não há conteúdo remoto: `frontendDist`
/// é local e não há navegação externa), mas deixa de ser se a app carregar
/// conteúdo remoto ou executar JS de terceiros. A correcção nessa altura é uma
/// allowlist de raízes, não uma validação do caminho no frontend.
///
/// # Erros
///
/// O único `Err` é a falha de leitura (ficheiro ausente, sem permissão,
/// directoria). Um arquivo que **existe** mas não é um GGUF — ou é um GGUF
/// truncado — **não** é um erro: é um resultado, e vem em
/// [`ModelInspection::header`] com `ok: false` e a causa em `error`. Nunca
/// devolve `Err` por conteúdo.
#[tauri::command]
async fn inspect_gguf_model(
    path: String,
    allowed_roots: tauri::State<'_, AllowedModelRoots>,
) -> Result<ModelInspection, String> {
    let roots = allowed_roots.roots().to_vec();
    let path_for_err = path.clone();
    tauri::async_runtime::spawn_blocking(move || inspect_gguf_file(path, &roots))
        .await
        .map_err(|err| {
            format!("[ARKHE_GGUF_READ_FAILED] não foi possível ler {path_for_err}: {err}")
        })?
}

/// Abre o arquivo do modelo e delega a verificação vinculada em streaming
/// (blocos fixos de 64 KiB) a `arkhe_verify::gguf::verify_model_attestation_reader`.
fn verify_model_attestation_file(
    path: String,
    attestation_json: String,
    trust_root_json: String,
    allowed_roots: &[PathBuf],
) -> Result<GgufAttestationReport, String> {
    let canonical_path = resolve_allowed_gguf_path(&path, allowed_roots)?;
    let file = std::fs::File::open(&canonical_path).map_err(|err| {
        format!(
            "[{}] não foi possível ler {path}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    let metadata = file.metadata().map_err(|err| {
        format!(
            "[{}] não foi possível ler {path}: {err}",
            classify_io_error_code(&err)
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler {path}: o caminho não é um arquivo regular"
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
            "[{}] não foi possível ler {path}: {err}",
            classify_io_error_code(&err)
        )
    })
}

/// Lê o modelo do disco em streaming (blocos de 64 KiB) e delega a verificação
/// vinculada (`header`, `link`, `payload_is_model`, `attestation`) a
/// `arkhe_verify::gguf::verify_model_attestation_reader`.
#[tauri::command]
async fn verify_model_attestation(
    path: String,
    attestation_json: String,
    trust_root_json: String,
    allowed_roots: tauri::State<'_, AllowedModelRoots>,
) -> Result<GgufAttestationReport, String> {
    let roots = allowed_roots.roots().to_vec();
    let path_for_err = path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        verify_model_attestation_file(path, attestation_json, trust_root_json, &roots)
    })
    .await
    .map_err(|err| format!("[ARKHE_GGUF_READ_FAILED] não foi possível ler {path_for_err}: {err}"))?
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
    registar_comandos_com_raizes(builder, AllowedModelRoots::default_roots())
}

/// Registra os comandos IPC da aplicação com uma allowlist explícita de raízes
/// permitidas para leitura de arquivos `.gguf`.
#[must_use]
pub fn registar_comandos_com_raizes<R: tauri::Runtime>(
    builder: tauri::Builder<R>,
    allowed_roots: AllowedModelRoots,
) -> tauri::Builder<R> {
    builder
        .manage(allowed_roots)
        .invoke_handler(tauri::generate_handler![
            inspect_gguf_model,
            verify_model_attestation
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

    let builder = registar_comandos(tauri::Builder::default()).plugin(tauri_plugin_dialog::init());

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_process::init())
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

    /// O caminho feliz do delegate: os bytes que o comando lê no disco são os
    /// mesmos que o núcleo digere.
    ///
    /// O digest esperado é a constante conhecida de `SHA-256("")` e
    /// `SHA-256("GGUF")` — vinda de **fora** desta implementação, para que o
    /// teste não seja a implementação a concordar consigo mesma.
    #[test]
    fn inspeciona_bytes_reais_do_disco() {
        let raiz = raiz_temporaria("vazio");
        let caminho = raiz.join("vazio.gguf");
        std::fs::write(&caminho, b"").expect("escrever fixture");

        let inspeccao = inspect_gguf_file(
            caminho.to_string_lossy().into_owned(),
            std::slice::from_ref(&raiz),
        )
        .expect("ler a fixture");

        // `SHA-256("")`, do NIST.
        assert_eq!(
            inspeccao.digest_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(inspeccao.bytes, 0);
        assert!(!inspeccao.header.ok, "zero bytes não é um cabeçalho GGUF");

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    /// Conteúdo inválido é um **resultado**, não um erro: o comando só devolve
    /// `Err` quando a leitura falha.
    #[test]
    fn conteudo_invalido_nao_e_erro_de_leitura() {
        let raiz = raiz_temporaria("magic-errado");
        let caminho = raiz.join("magic-errado.gguf");
        std::fs::write(&caminho, b"nao sou um gguf").expect("escrever fixture");

        let inspeccao = inspect_gguf_file(
            caminho.to_string_lossy().into_owned(),
            std::slice::from_ref(&raiz),
        )
        .expect("conteúdo inválido não é Err");

        // `!magic_ok` em vez de `magic_ok == false`: o `clippy::bool_comparison`
        // recusa a segunda forma, e com `-D warnings` isso é erro. Era o único
        // lint do `--all-targets` deste pacote que já vinha de trás desta
        // tarefa; a asserção é a mesma.
        assert!(!inspeccao.header.magic_ok);
        assert!(!inspeccao.header.ok);
        assert!(
            inspeccao.header.error.is_some(),
            "a causa tem de vir preenchida"
        );
        // O digest é reportado mesmo com o cabeçalho recusado — o dado que
        // existe não é escondido pela falha.
        assert_eq!(inspeccao.digest_hex.len(), 64);

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    /// Um caminho `.gguf` ausente dentro da raiz permitida devolve `ARKHE_GGUF_FILE_NOT_FOUND`.
    #[test]
    fn caminho_inexistente_e_erro() {
        let raiz = raiz_temporaria("nao-existe");
        let caminho = raiz.join("nao-existe.gguf");
        let erro = inspect_gguf_file(
            caminho.to_string_lossy().into_owned(),
            std::slice::from_ref(&raiz),
        )
        .expect_err("caminho ausente tem de ser Err");
        assert!(
            erro.contains("[ARKHE_GGUF_FILE_NOT_FOUND]") && erro.contains("não foi possível ler"),
            "erro inesperado: {erro}"
        );
        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    /// Um diretório não é um arquivo legível e devolve o código estável de `Err`.
    #[test]
    fn directoria_e_erro() {
        let raiz = raiz_temporaria("dir");
        let dir = raiz.join("pasta.gguf");
        std::fs::create_dir_all(&dir).expect("criar subdiretório de teste");
        let erro = inspect_gguf_file(
            dir.to_string_lossy().into_owned(),
            std::slice::from_ref(&raiz),
        )
        .expect_err("diretório tem de ser Err");
        assert!(
            erro.contains("[ARKHE_GGUF_NOT_REGULAR_FILE]") && erro.contains("não foi possível ler"),
            "erro inesperado: {erro}"
        );
        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }

    #[test]
    fn resolve_allowed_gguf_path_rejeita_nul_extensao_e_fora_da_raiz() {
        let raiz = raiz_temporaria("allowlist-unit");
        let fora = raiz_temporaria("fora-unit");
        let arquivo_fora = fora.join("secreto.gguf");
        let arquivo_nao_gguf = raiz.join("notas.txt");
        std::fs::write(&arquivo_fora, synthetic_gguf_bytes()).expect("escrever arquivo fora");
        std::fs::write(&arquivo_nao_gguf, b"segredo").expect("escrever arquivo não gguf");

        let err_nul = resolve_allowed_gguf_path("modelo\0.gguf", std::slice::from_ref(&raiz))
            .expect_err("byte NUL deve ser rejeitado");
        assert!(err_nul.contains("[ARKHE_GGUF_PATH_NOT_ALLOWED]"));

        let err_ext = resolve_allowed_gguf_path(
            &arquivo_nao_gguf.to_string_lossy(),
            std::slice::from_ref(&raiz),
        )
        .expect_err("extensão não .gguf deve ser rejeitada");
        assert!(err_ext.contains("[ARKHE_GGUF_PATH_NOT_ALLOWED]"));

        let err_fora =
            resolve_allowed_gguf_path(&arquivo_fora.to_string_lossy(), std::slice::from_ref(&raiz))
                .expect_err("caminho fora da raiz deve ser rejeitado");
        assert!(err_fora.contains("[ARKHE_GGUF_PATH_NOT_ALLOWED]"));

        std::fs::remove_dir_all(&raiz).expect("remover raiz");
        std::fs::remove_dir_all(&fora).expect("remover fora");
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
        let raiz = raiz_temporaria("gguf-valido");
        let caminho = raiz.join("gguf-valido.gguf");
        std::fs::write(&caminho, synthetic_gguf_bytes()).expect("escrever fixture");

        let report = verify_model_attestation_file(
            caminho.to_string_lossy().into_owned(),
            TEST_GGUF_ATTESTATION_JSON.to_string(),
            TEST_GGUF_TRUST_ROOT_JSON.to_string(),
            std::slice::from_ref(&raiz),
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
        let raiz = raiz_temporaria("gguf-divergente");
        let caminho = raiz.join("gguf-divergente.gguf");
        let mut alterado = synthetic_gguf_bytes();
        *alterado.last_mut().expect("bytes não vazios") ^= 0xFF;
        std::fs::write(&caminho, alterado).expect("escrever fixture");

        let report = verify_model_attestation_file(
            caminho.to_string_lossy().into_owned(),
            TEST_GGUF_ATTESTATION_JSON.to_string(),
            TEST_GGUF_TRUST_ROOT_JSON.to_string(),
            std::slice::from_ref(&raiz),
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

        let raiz = raiz_temporaria("gguf-streaming");
        let caminho = raiz.join("gguf-streaming-multi-bloco.gguf");
        std::fs::write(&caminho, &model).expect("escrever fixture multi-bloco");

        let report = verify_model_attestation_file(
            caminho.to_string_lossy().into_owned(),
            attestation_json.clone(),
            trust_root_json.clone(),
            std::slice::from_ref(&raiz),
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

        let report_divergente = verify_model_attestation_file(
            caminho.to_string_lossy().into_owned(),
            attestation_json,
            trust_root_json,
            std::slice::from_ref(&raiz),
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

        let raiz = raiz_temporaria("gguf-kv");
        let caminho = raiz.join("gguf-com-kv.gguf");
        std::fs::write(&caminho, &bytes).expect("escrever fixture kv");

        let inspection = inspect_gguf_file(
            caminho.to_string_lossy().into_owned(),
            std::slice::from_ref(&raiz),
        )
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
        let raiz = raiz_temporaria("gguf-tr-invalido");
        let caminho = raiz.join("gguf-tr-invalido.gguf");
        std::fs::write(&caminho, synthetic_gguf_bytes()).expect("escrever fixture");

        let erro = verify_model_attestation_file(
            caminho.to_string_lossy().into_owned(),
            TEST_GGUF_ATTESTATION_JSON.to_string(),
            "nao e json".to_string(),
            std::slice::from_ref(&raiz),
        )
        .expect_err("raiz de confiança inválida tem de ser Err");

        assert!(
            erro.contains("[ARKHE_GGUF_INVALID_TRUST_ROOT]")
                && erro.contains("raiz de confiança inválida"),
            "erro inesperado: {erro}"
        );

        std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
    }
}
