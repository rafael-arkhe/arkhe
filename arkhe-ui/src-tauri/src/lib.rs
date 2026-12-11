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
//! - Não abre diálogo de ficheiros. O caminho chega como `String` do
//!   frontend; não há permissão de filesystem nem plugin de diálogo
//!   configurados. Ver a nota de segurança em [`inspect_gguf_model`].
//! - Não suporta atestação em memória acima de [`MAX_ATTESTATION_MODEL_BYTES`]
//!   (64 MiB), porque `arkhe_verify::gguf::verify_model_attestation` carrega os
//!   bytes do modelo e o `payload_b64` descodificado em memória. Para ficheiros
//!   maiores, `inspect_gguf_model` continua a fazer streaming em blocos de 64 KiB.
//! - Não traz arte. Existe um `icons/icon.ico` **provisório** — um losango
//!   geométrico gerado por aritmética, que existe porque o `tauri-build` o exige
//!   em tempo de build-script no Windows. Não é um recurso de marca e tem de ser
//!   substituído; ver `icons/PROVISORIO.md`.

use std::io::Read;

use arkhe_verify::gguf::{
    parse_header, verify_model_attestation, GgufAttestationReport, GgufHeaderReport, Sha256Hasher,
    HEADER_LEN,
};
use arkhe_verify::TrustRoot;
use serde::Serialize;

/// Tamanho fixo do buffer de leitura em streaming (64 KiB).
const INSPECT_CHUNK_BYTES: usize = 64 * 1024;

/// Limite rígido de tamanho (64 MiB) para leitura em memória em
/// `verify_gguf_attestation`.
///
/// `arkhe_verify::gguf::verify_model_attestation` carrega em memória tanto os
/// bytes do modelo como o `payload_b64` descodificado da atestação; impor este
/// tecto antes de ler o ficheiro evita esgotar a memória em modelos de vários
/// GB, que continuam a poder ser inspeccionados em streaming por
/// `inspect_gguf_model`.
pub const MAX_ATTESTATION_MODEL_BYTES: u64 = 64 * 1024 * 1024;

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
    pub bytes: usize,
    /// `SHA-256(model)`, em hex minúsculo — [`Sha256Hasher`].
    pub digest_hex: String,
    /// O cabeçalho lido dos **mesmos** bytes — [`parse_header`].
    pub header: GgufHeaderReport,
}

/// Abre o ficheiro uma única vez e lê-o em blocos fixos de 64 KiB, acumulando
/// o digest SHA-256 incrementalmente e copiando apenas os primeiros
/// [`HEADER_LEN`] (24) bytes para o parser do cabeçalho.
fn inspect_gguf_file(path: String) -> Result<ModelInspection, String> {
    let mut file =
        std::fs::File::open(&path).map_err(|err| format!("não foi possível ler {path}: {err}"))?;
    let mut buf = vec![0u8; INSPECT_CHUNK_BYTES];
    let mut header_buf = [0u8; HEADER_LEN];
    let mut header_len: usize = 0;
    let mut total_bytes: usize = 0;
    let mut hasher = Sha256Hasher::new();

    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("não foi possível ler {path}: {err}")),
        };

        let chunk = &buf[..read];
        if header_len < HEADER_LEN {
            let needed = HEADER_LEN - header_len;
            let take = needed.min(read);
            header_buf[header_len..header_len + take].copy_from_slice(&chunk[..take]);
            header_len += take;
        }

        hasher.update(chunk);
        total_bytes = total_bytes.checked_add(read).ok_or_else(|| {
            format!("não foi possível ler {path}: tamanho do ficheiro excede o limite suportado")
        })?;
    }

    let mut header = parse_header(&header_buf[..header_len]);
    header.available_bytes = total_bytes;

    Ok(ModelInspection {
        digest_hex: hasher.finalize_hex(),
        header,
        bytes: total_bytes,
        path,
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
async fn inspect_gguf_model(path: String) -> Result<ModelInspection, String> {
    let path_for_err = path.clone();
    tauri::async_runtime::spawn_blocking(move || inspect_gguf_file(path))
        .await
        .map_err(|err| format!("não foi possível ler {path_for_err}: {err}"))?
}

/// O que a app recebe ao verificar um modelo GGUF contra uma atestação.
///
/// Ecoa `path` e `bytes` no topo e achata (`#[serde(flatten)]`) todos os campos
/// de [`GgufAttestationReport`] (`ok`, `header`, `model_digest_hex`,
/// `declared_payload_digest_hex`, `link`, `payload_is_model`, `attestation`,
/// `error`) sem duplicar nenhuma lógica de verificação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelAttestation {
    /// O caminho que foi lido, ecoado de volta.
    pub path: String,
    /// Quantos bytes foram lidos do ficheiro do modelo.
    pub bytes: usize,
    /// O relatório completo produzido por `arkhe_verify::gguf::verify_model_attestation`.
    #[serde(flatten)]
    pub report: GgufAttestationReport,
}

/// Lê o ficheiro do modelo com limite explícito de tamanho, interpreta o trust
/// root e delega a verificação completa a [`verify_model_attestation`].
fn verify_gguf_attestation_file(
    path: String,
    attestation_json: String,
    trust_root_json: String,
    max_bytes: u64,
) -> Result<ModelAttestation, String> {
    let file =
        std::fs::File::open(&path).map_err(|err| format!("não foi possível ler {path}: {err}"))?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("não foi possível ler {path}: {err}"))?;

    if metadata.is_dir() {
        return Err(format!(
            "não foi possível ler {path}: o caminho é uma directoria"
        ));
    }

    let file_len = metadata.len();
    if file_len > max_bytes {
        return Err(format!(
            "não foi possível verificar {path}: o ficheiro tem {file_len} bytes, acima do limite de {max_bytes} bytes para atestação em memória; use a inspecção de modelo para ficheiros grandes"
        ));
    }

    let trust_root = TrustRoot::parse(&trust_root_json)
        .map_err(|err| format!("trust root inválido: {err}"))?;

    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("não foi possível ler {path}: {err}"))?;

    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "não foi possível verificar {path}: o ficheiro excede o limite de {max_bytes} bytes para atestação em memória; use a inspecção de modelo para ficheiros grandes"
        ));
    }

    let report = verify_model_attestation(&bytes, &attestation_json, &trust_root);
    Ok(ModelAttestation {
        path,
        bytes: bytes.len(),
        report,
    })
}

/// Lê um modelo GGUF do disco (até [`MAX_ATTESTATION_MODEL_BYTES`]) e verifica-o
/// contra `attestation_json` e `trust_root_json` delegando integralmente a
/// `arkhe_verify::gguf::verify_model_attestation`.
///
/// Mantida privada pela mesma razão de [`inspect_gguf_model`] (`#[tauri::command]`
/// gera um macro local no módulo e `pub` provoca E0255).
#[tauri::command]
async fn verify_gguf_attestation(
    path: String,
    attestation_json: String,
    trust_root_json: String,
) -> Result<ModelAttestation, String> {
    let path_for_err = path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        verify_gguf_attestation_file(
            path,
            attestation_json,
            trust_root_json,
            MAX_ATTESTATION_MODEL_BYTES,
        )
    })
    .await
    .map_err(|err| format!("não foi possível ler {path_for_err}: {err}"))?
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
    builder.invoke_handler(tauri::generate_handler![
        inspect_gguf_model,
        verify_gguf_attestation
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
    let _ = rustls::crypto::ring::default_provider().install_default();

    registar_comandos(tauri::Builder::default())
        .plugin(tauri_plugin_hashtree_updater::init())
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

    /// Um caminho único no directorio temporário, sem trazer uma dependência
    /// (`tempfile`) só para isto.
    fn caminho_temporario(nome: &str) -> std::path::PathBuf {
        let unico = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio antes da epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("arkhe-ui-app-{}-{unico}-{nome}", std::process::id()))
    }

    /// O caminho feliz do delegate: os bytes que o comando lê no disco são os
    /// mesmos que o núcleo digere.
    ///
    /// O digest esperado é a constante conhecida de `SHA-256("")` e
    /// `SHA-256("GGUF")` — vinda de **fora** desta implementação, para que o
    /// teste não seja a implementação a concordar consigo mesma.
    #[test]
    fn inspeciona_bytes_reais_do_disco() {
        let caminho = caminho_temporario("vazio.bin");
        std::fs::write(&caminho, b"").expect("escrever fixture");

        let inspeccao =
            tauri::async_runtime::block_on(inspect_gguf_model(caminho.to_string_lossy().into_owned()))
                .expect("ler a fixture");

        // `SHA-256("")`, do NIST.
        assert_eq!(
            inspeccao.digest_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(inspeccao.bytes, 0);
        assert!(!inspeccao.header.ok, "zero bytes não é um cabeçalho GGUF");

        std::fs::remove_file(&caminho).expect("remover fixture");
    }

    /// Conteúdo inválido é um **resultado**, não um erro: o comando só devolve
    /// `Err` quando a leitura falha.
    #[test]
    fn conteudo_invalido_nao_e_erro_de_leitura() {
        let caminho = caminho_temporario("magic-errado.bin");
        std::fs::write(&caminho, b"nao sou um gguf").expect("escrever fixture");

        let inspeccao =
            tauri::async_runtime::block_on(inspect_gguf_model(caminho.to_string_lossy().into_owned()))
                .expect("conteúdo inválido não é Err");

        // `!magic_ok` em vez de `magic_ok == false`: o `clippy::bool_comparison`
        // recusa a segunda forma, e com `-D warnings` isso é erro. Era o único
        // lint do `--all-targets` deste pacote que já vinha de trás desta
        // tarefa; a asserção é a mesma.
        assert!(!inspeccao.header.magic_ok);
        assert!(!inspeccao.header.ok);
        assert!(inspeccao.header.error.is_some(), "a causa tem de vir preenchida");
        // O digest é reportado mesmo com o cabeçalho recusado — o dado que
        // existe não é escondido pela falha.
        assert_eq!(inspeccao.digest_hex.len(), 64);

        std::fs::remove_file(&caminho).expect("remover fixture");
    }

    /// Um caminho que não existe é o único caso de `Err`.
    #[test]
    fn caminho_inexistente_e_erro() {
        let caminho = caminho_temporario("nao-existe.bin");
        let erro =
            tauri::async_runtime::block_on(inspect_gguf_model(caminho.to_string_lossy().into_owned()))
                .expect_err("caminho ausente tem de ser Err");
        assert!(erro.contains("não foi possível ler"), "erro inesperado: {erro}");
    }

    /// Uma directoria não é um ficheiro legível e devolve o mesmo formato de `Err`.
    #[test]
    fn directoria_e_erro() {
        let dir = std::env::temp_dir();
        let erro =
            tauri::async_runtime::block_on(inspect_gguf_model(dir.to_string_lossy().into_owned()))
                .expect_err("directoria tem de ser Err");
        assert!(erro.contains("não foi possível ler"), "erro inesperado: {erro}");
    }

    /// `verify_gguf_attestation_file` recusa ficheiros acima do tecto antes de
    /// os carregar em memória.
    #[test]
    fn atestacao_recusa_ficheiro_acima_do_limite() {
        let caminho = caminho_temporario("acima-do-limite.bin");
        std::fs::write(&caminho, [0u8; 32]).expect("escrever fixture");

        let erro = verify_gguf_attestation_file(
            caminho.to_string_lossy().into_owned(),
            "{}".to_string(),
            "[]".to_string(),
            16,
        )
        .expect_err("ficheiro acima do limite tem de ser recusado");
        assert!(
            erro.contains("acima do limite de 16 bytes"),
            "erro inesperado: {erro}"
        );

        std::fs::remove_file(&caminho).expect("remover fixture");
    }

    /// Uma directoria também é recusada em `verify_gguf_attestation`.
    #[test]
    fn atestacao_directoria_e_erro() {
        let dir = std::env::temp_dir();
        let erro = tauri::async_runtime::block_on(verify_gguf_attestation(
            dir.to_string_lossy().into_owned(),
            "{}".to_string(),
            "[]".to_string(),
        ))
        .expect_err("directoria tem de ser Err");
        assert!(erro.contains("não foi possível ler"), "erro inesperado: {erro}");
    }
}
