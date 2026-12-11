//! O **despacho do IPC** exercitado a sério, sem janela e sem sessão gráfica.
//!
//! # Porque é que isto vive em `tests/` e não no `lib.rs`
//!
//! Por uma razão de *linkagem*, não de gosto — e é uma razão que só se descobre
//! a correr. No Windows, qualquer teste que toque no `tauri::test` morre no
//! arranque do processo com `STATUS_ENTRYPOINT_NOT_FOUND` (`0xc0000139`) se
//! estiver no `mod tests` do `lib.rs`:
//!
//! 1. `tauri::test::mock_app`/`mock_builder` referenciam `InvokeMessage`, que
//!    traz `#[default_runtime(crate::Wry, wry)]` — o que arrasta o `tao` e o
//!    `muda` para dentro do binário de teste.
//! 2. O `tao` importa `TaskDialogIndirect`, que só existe no **ComCtl32 v6**, e
//!    o v6 só é ligado se o executável declarar a dependência no seu
//!    manifesto.
//! 3. O `tauri-build` compila esse manifesto, mas o liga **só aos binários**:
//!    por baixo do `tauri_winres` está o `embed-resource`, que emite
//!    `cargo:rustc-link-arg-bins=`
//!    (`embed-resource-3.0.11/src/lib.rs:443`).
//! 4. O `cargo:rustc-link-arg-tests=` que resolve isto **é rejeitado** se o
//!    pacote não tiver um alvo de teste — "The package arkhe-ui-app does not
//!    have a test target" — e o `mod tests` de uma `lib` **não** é um alvo de
//!    teste para efeitos deste directivo: é a compilação `--test` do alvo
//!    `lib`. Um ficheiro em `tests/` é que é.
//!
//! Medido, não deduzido: o `cargo test --lib` com este mesmo código falhava com
//! exit 127 e nenhum teste corrido; o erro só aparece no `mod.rs` do
//! `tauri::test` quando algo o referencia, e por isso não aparecia antes de
//! existir este teste. O `build.rs` traz a outra metade — compila o manifesto
//! para os alvos de teste.
//!
//! # O que os testes exercitam
//!
//! O `InvokeRequest` é entregue ao `Webview::on_message` — o mesmo método por
//! onde passa um pedido vindo do webview. Ficam cobertos: o registo
//! (`generate_handler!`, partilhado com o binário através de
//! [`arkhe_ui_app_lib::registar_comandos`]), a resolução do comando pelo nome,
//! o ACL, a desserialização do argumento e a serialização da resposta.
//!
//! # O que **não** exercitam
//!
//! O salto JavaScript→Rust. Não há `window.__TAURI_INTERNALS__`, não há o
//! `invoke` do `@tauri-apps/api`, não há motor JS de webview, não há
//! `tauri://localhost` a servir o `dist-app`, e o `invoke_key` é passado à mão em
//! vez de ter sido injectado no script de inicialização. Um erro de
//! serialização do lado do JS, um `postMessage` mal formado ou uma divergência
//! entre o nome do comando no bundle e no `generate_handler!` continuariam
//! invisíveis aqui. Nada disto é substituível sem uma sessão gráfica; o que
//! estes testes fazem é não deixar que a **metade Rust** da fronteira dependa de
//! a sessão gráfica existir.

use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;

/// Um caminho único no directorio temporário, sem trazer uma dependência
/// (`tempfile`) só para isto.
///
/// Duplicado do `mod tests` do `lib.rs` de propósito: um alvo de integração não
/// vê os `fn` privados do crate — só a API pública —, e exportar este helper
/// para poupar oito linhas seria alargar a superfície pública por causa de um
/// teste. A alternativa, escrever num caminho fixo, faria dois testes a
/// disputar o mesmo ficheiro quando correm em paralelo.
fn caminho_temporario(nome: &str) -> std::path::PathBuf {
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio antes da epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("arkhe-ui-app-ipc-{}-{unico}-{nome}", std::process::id()))
}

/// `SHA-256` dos bytes de [`bytes_gguf_valido`] (28 bytes), calculado **fora**
/// desta implementação — `hashlib` do Python sobre
/// `bytes.fromhex("474755460300000001000000000000000200000000000000aabbccdd")`.
///
/// É o mesmo critério das constantes do NIST usadas nos testes unitários do
/// `lib.rs`: o digest esperado não pode sair de `model_digest`, senão o teste
/// seria o core a concordar consigo mesmo.
const SHA256_GGUF_SINTETICO: &str =
    "a55ef674ce3d379bbfe58c512d000f5379234a7353895221b30028df5e1a02fb";

/// `SHA-256` dos primeiros 16 bytes de [`bytes_gguf_valido`] — o caso truncado.
/// Também calculado fora, e **diferente** do digest inteiro: é isso que prova
/// que o digest foi calculado sobre os bytes que existem no arquivo, e não
/// sobre os 28 que deviam existir.
const SHA256_GGUF_TRUNCADO: &str =
    "52bfb25ce7e1a146c29e0f026214a3064cea3df531d0a17f21c76329bc942d8b";

/// A fixture do caminho feliz: um GGUF **sintético** de 28 bytes.
///
/// 24 bytes de cabeçalho — magic `GGUF`, versão 3, 1 tensor, 2 pares
/// chave-valor, tudo little-endian como `read_u32`/`read_i64` do núcleo — mais 4
/// bytes de "dados", para que o digest tenha mais do que o cabeçalho para
/// digerir.
///
/// É o mínimo que faz `parse_header` devolver `ok`, e **não** é um modelo: o
/// leitor do núcleo confere 24 bytes de estrutura e não lê um byte do bloco de
/// dados (está dito no topo de `arkhe-verify/src/gguf.rs`). O teste afirma o que
/// o comando afirma — "este cabeçalho é interpretável e estes bytes têm este
/// digest" —, não "este é um modelo válido".
///
/// O magic vem da **constante do núcleo**, não de uma string escrita aqui: se o
/// core mudasse de magic, a fixture mudava com ele e as asserções de digest
/// falhavam alto, em vez de o teste ficar a testar outra coisa.
fn bytes_gguf_valido() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(28);
    bytes.extend_from_slice(&arkhe_verify::gguf::GGUF_MAGIC);
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&1i64.to_le_bytes());
    bytes.extend_from_slice(&2i64.to_le_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    bytes
}

/// A app de teste: runtime falso, o **mesmo** `invoke_handler` do binário e o
/// contexto **real**.
///
/// O `invoke_handler` vem de `arkhe_ui_app_lib::registar_comandos` — a função
/// que o `run()` do binário também usa. É isso que faz estes testes valerem
/// alguma coisa: desregistar `inspect_gguf_model` **lá** põe-nos vermelhos. Se
/// o registo fosse reescrito aqui, o teste continuaria verde a exercitar uma
/// lista que a app já não tem.
///
/// O contexto real (`tauri::generate_context!()`: o `tauri.conf.json` e o
/// `capabilities/default.json` desta app) é deliberado. A alternativa óbvia —
/// `tauri::test::mock_context(noop_assets())` — zera o ACL resolvido
/// (`Resolved::default()`, logo `has_app_acl: false`) e um teste sobre ela não
/// diria nada sobre a app que existe.
///
/// Medido, não presumido: com o contexto real o comando **também** passa. O
/// `tauri-build` só insere o manifesto de app (`__app-acl__`) quando há
/// permissões de app declaradas (`tauri-build-2.6.3/src/acl.rs:405-412`), e o
/// `build.rs` desta app chama `tauri_build::build()` sem atributos — por isso
/// `has_app_manifest()` é `false`, o ramo de ACL em
/// `tauri-2.11.5/src/webview/mod.rs:1823` não dispara, e o comando chega ao
/// handler mesmo não constando de `capabilities/default.json` (que só concede
/// `core:default`). É o que o comentário daquela capability afirma; estes
/// testes são a medição.
///
/// Usar o contexto real não acrescenta fragilidade ao build: o `run()` já
/// expande `generate_context!()`, portanto o crate já não compila sem o
/// `dist-app/`.
fn app_de_teste() -> tauri::App<MockRuntime> {
    arkhe_ui_app_lib::registar_comandos(mock_builder())
        .build(tauri::generate_context!())
        .expect("construir a app de teste")
}

/// A webview de onde se despacha, com o label do `tauri.conf.json` (`main`).
///
/// O label não é decorativo: é o que o resolver de ACL consulta por janela
/// (`resolve_access(cmd, window_label, webview_label, origin)`) quando há
/// manifesto de app.
///
/// Construí-la à mão é preciso porque o `build()` **não** cria as janelas do
/// config: quem as cria é o `setup`, que só corre dentro do event loop
/// (`tauri-2.11.5/src/app.rs:2521-2530`), e nós não corremos event loop nenhum.
fn webview_de_teste(app: &tauri::App<MockRuntime>) -> tauri::WebviewWindow<MockRuntime> {
    tauri::WebviewWindowBuilder::new(app, "main", Default::default())
        .build()
        .expect("criar a webview de teste")
}

/// O `url` a partir do qual o webview fala — tem de ser **local**.
///
/// `Webview::on_message` classifica a origem (`is_local_url`,
/// `tauri-2.11.5/src/webview/mod.rs:1698`) e um `url` remoto entra no ramo que
/// rejeita qualquer comando sem `remote` capability (`webview/mod.rs:1823-1829`):
/// seria recusado por uma razão que não a que se quer medir.
/// `http://tauri.localhost` no Windows/Android e `tauri://localhost` no resto é
/// o que o próprio `mod.rs` do `tauri::test` usa no exemplo público.
fn url_local() -> tauri::Url {
    let url = if cfg!(any(windows, target_os = "android")) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    };
    url.parse().expect("url local válida")
}

/// Despacha `cmd` pelo IPC com `corpo` no payload JSON — exactamente como o
/// frontend o envia — e devolve os **dois canais** da resposta como
/// `serde_json::Value`: `Ok(corpo)` e `Err(erro)`.
///
/// A distinção `Ok`/`Err` não é um detalhe do mock: `get_ipc_response` mapeia
/// `InvokeResponse::Ok` → `Ok` e `InvokeResponse::Err` → `Err`
/// (`tauri-2.11.5/src/test/mod.rs:310-311`), e é essa a divisão que o frontend
/// vê — `Ok` resolve a promessa, `Err` rejeita-a (o "isError" do lado do JS). Ou
/// seja: **o caso truncado deste conjunto é `Ok` com `header.ok == false`, e não
/// `Err`** — truncamento é resultado, não falha de chamada.
///
/// O `invoke_key` tem de ser o que o `mock_builder` instalou: o `on_message`
/// compara-o com o do manager e **retorna sem responder** se não bater certo
/// (`webview/mod.rs:1748-1761`), o que faria este helper rebentar no `recv` do
/// canal em vez de numa asserção — falha barulhenta, mas noutro sítio.
fn invocar(
    webview: &tauri::WebviewWindow<MockRuntime>,
    cmd: &str,
    corpo: serde_json::Value,
) -> Result<serde_json::Value, serde_json::Value> {
    get_ipc_response(
        webview,
        InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: url_local(),
            body: InvokeBody::Json(corpo),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|resposta| {
        resposta
            .deserialize::<serde_json::Value>()
            .expect("a resposta de um comando é JSON")
    })
}

/// 1. O caminho feliz, **pelo despacho**: o corpo vai como o frontend o envia
///    (`{ "path": ... }`) e a resposta traz o digest e o cabeçalho `ok`.
///
/// As asserções são sobre o JSON cru, não sobre um `ModelInspection`
/// desserializado, de propósito: é o JSON que o `gguf-adapter.ts` lê, e as
/// chaves (`digest_hex`, `header.ok`, …) são o contrato. Um round-trip pelo tipo
/// Rust passaria mesmo que o nome de um campo mudasse — este não. E o
/// `ModelInspection` só deriva `Serialize`; pôr-lhe `Deserialize` para agradar
/// ao teste seria mudar o tipo por causa do teste.
#[test]
fn despacho_do_caminho_feliz_traz_digest_e_cabecalho_ok() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("gguf-sintetico.bin");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(&webview, "inspect_gguf_model", serde_json::json!({"path": caminho}))
        .expect("um ficheiro legível é sucesso no IPC");

    assert_eq!(resposta["path"].as_str(), Some(caminho.as_str()));
    assert_eq!(resposta["bytes"].as_u64(), Some(28));
    assert_eq!(resposta["digest_hex"].as_str(), Some(SHA256_GGUF_SINTETICO));

    let cabecalho = &resposta["header"];
    assert_eq!(cabecalho["ok"].as_bool(), Some(true));
    assert_eq!(cabecalho["magic_ok"].as_bool(), Some(true));
    assert_eq!(cabecalho["available_bytes"].as_u64(), Some(28));
    assert_eq!(cabecalho["version"].as_u64(), Some(3));
    assert_eq!(cabecalho["tensor_count"].as_u64(), Some(1));
    assert_eq!(cabecalho["metadata_kv_count"].as_u64(), Some(2));
    assert!(
        cabecalho["error"].is_null(),
        "cabeçalho válido não tem causa de recusa: {}",
        cabecalho["error"]
    );

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 2. O caso truncado: 16 dos 24 bytes do cabeçalho.
///
/// Duas coisas são afirmadas ao mesmo tempo, e é essa a razão de o teste
/// existir: o **digest ainda vem** (dos bytes que existem — o valor é o do
/// truncado, não o do inteiro) e o **cabeçalho diz `ok: false` com causa**. A
/// resposta é `Ok`, não `Err`: conteúdo inválido é resultado. O `expect` do
/// helper é a tradução fiel do "não vira isError" — o `Err` de
/// `get_ipc_response` é o canal que rejeita a promessa do `invoke` no frontend.
#[test]
fn despacho_do_caso_truncado_e_resultado_e_nao_erro() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let mut truncado = bytes_gguf_valido();
    truncado.truncate(16);
    assert_eq!(truncado.len(), 16);

    let caminho = caminho_temporario("gguf-truncado.bin");
    std::fs::write(&caminho, &truncado).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(&webview, "inspect_gguf_model", serde_json::json!({"path": caminho}))
        .expect("um cabeçalho truncado não é erro de chamada — é resultado");

    assert_eq!(resposta["bytes"].as_u64(), Some(16));
    assert_eq!(resposta["digest_hex"].as_str(), Some(SHA256_GGUF_TRUNCADO));

    let cabecalho = &resposta["header"];
    assert_eq!(cabecalho["ok"].as_bool(), Some(false));
    assert_eq!(cabecalho["magic_ok"].as_bool(), Some(true), "o magic está lá");
    assert_eq!(cabecalho["available_bytes"].as_u64(), Some(16));
    assert_eq!(cabecalho["version"].as_u64(), Some(3));
    assert_eq!(cabecalho["tensor_count"].as_u64(), Some(1));
    assert!(
        cabecalho["metadata_kv_count"].is_null(),
        "os 8 bytes dos pares chave-valor não estavam no arquivo"
    );

    let causa = cabecalho["error"]
        .as_str()
        .expect("recusa sem causa é uma recusa inútil");
    assert!(
        causa.contains("truncado") && causa.contains("16"),
        "causa inesperada: {causa}"
    );

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 3. Um caminho que não existe: o comando devolve `Err`, e o IPC empacota-o no
///    canal de erro.
///
/// O empacotamento, medido: `Err(String)` vira
/// `InvokeError(serde_json::Value::String(msg))` — via
/// `impl<T: Serialize> From<T> for InvokeError`
/// (`tauri-2.11.5/src/ipc/mod.rs:240-245`) — e `get_ipc_response` devolve-o como
/// o `Err` de um `Result<_, serde_json::Value>`. Daí a asserção `as_str`: o erro
/// deste comando chega ao frontend como uma **string JSON**, não como um objeto.
#[test]
fn despacho_de_caminho_inexistente_chega_no_canal_de_erro() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("nao-existe-mesmo.bin")
        .to_string_lossy()
        .into_owned();

    let erro = invocar(&webview, "inspect_gguf_model", serde_json::json!({"path": caminho}))
        .expect_err("caminho ausente tem de ir pelo canal de erro do IPC");

    let texto = erro
        .as_str()
        .expect("o Err de um comando Result<_, String> é uma string JSON");
    assert!(
        texto.contains("não foi possível ler"),
        "erro inesperado: {texto}"
    );
}

/// 4. Um comando que não existe é rejeitado pelo **despachante**.
///
/// Este é o teste que fixa que os outros falam com o handler registado, e não
/// com uma função chamada à mão. A mensagem exacta (`Command X not found`) é a
/// de `manager.run_invoke_handler` devolver `false`
/// (`webview/mod.rs:1910-1911`); uma recusa por ACL diria outra coisa
/// (`Command X not allowed by ACL`), e uma recusa por `invoke_key` errado **não
/// responderia nada** — o `recv` do helper rebentava.
///
/// Vale a pena notar o que ele **não** é: o nome ausente aqui é
/// `inspect_gguf_model_ausente`, um comando que nunca existiu. Provar que o
/// caminho de rejeição é o do despachante é uma coisa; provar que o registo
/// **real** está coberto é outra, e essa é a do teste 1 (que passa pelo
/// `registar_comandos`). A prova de que estes testes **pegam** um comando
/// desregistado está no relatório da tarefa: foi medida removendo
/// `inspect_gguf_model` do `registar_comandos` e correndo a suite.
#[test]
fn despacho_rejeita_comando_desconhecido() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let erro = invocar(
        &webview,
        "inspect_gguf_model_ausente",
        serde_json::json!({"path": "irrelevante"}),
    )
    .expect_err("um comando não registado não pode ser despachado");

    assert_eq!(
        erro.as_str(),
        Some("Command inspect_gguf_model_ausente not found"),
        "a recusa tem de vir do despachante, não do ACL nem do payload"
    );
}

/// 5. A **forma do argumento**: o corpo vai exactamente como o frontend o envia
///    e a chave é lida; uma chave que não existe falha.
///
/// O `gguf-adapter.ts` chama `invoke('inspect_gguf_model', { path: CAMINHO })`, e
/// o teste JS daquele lado (`gguf-adapter.test.ts:79`) fixa essa chamada **do
/// lado do mock**. Isto fixa o outro lado da mesma fronteira, a sério:
/// `{ "path": ... }` chega ao `path: String` do comando.
///
/// A segunda metade — `{ "caminho": ... }` tem de falhar — é o que impede o
/// teste de ser complacente: sem ela, um corpo mal formado poderia passar se a
/// desserialização fosse ignorada. A mensagem mede também o **nome do comando no
/// fio**, que é o `stringify!` do identificador: `inspect_gguf_model`, em
/// snake_case.
///
/// # O que esta parte **não** cobre, e não vale a pena fingir que cobre
///
/// O `#[tauri::command]` aplica `heck::ToLowerCamelCase` ao nome dos argumentos
/// por omissão (`tauri-macros-2.6.3/src/command/wrapper.rs:506-511`), portanto
/// um parâmetro Rust `model_path` seria `modelPath` no fio. **Este teste não
/// exercita esse mapeamento**: `path` é uma palavra só e
/// `to_lower_camel_case("path") == "path"` — não há nada para mapear, e o que
/// passa passaria com qualquer política de renomeação. Cobri-lo exigiria um
/// comando com um argumento multi-palavra, que esta app não tem; forçar um aqui
/// seria testar um comando que não existe. Fica **por cobrir**, e está dito.
#[test]
fn despacho_le_a_chave_do_argumento_que_o_frontend_envia() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("gguf-chave.bin");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    // A chave certa: aceite, e o caminho vem ecoado.
    let resposta = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"path": caminho}),
    )
    .expect("`{ path }` é a forma que o comando declara");
    assert_eq!(resposta["path"].as_str(), Some(caminho.as_str()));

    // A chave errada: recusada na desserialização, com o nome do argumento e o
    // nome do comando na causa.
    let erro = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"caminho": caminho}),
    )
    .expect_err("uma chave que o comando não declara tem de falhar");
    assert_eq!(
        erro.as_str(),
        Some(
            "invalid args `path` for command `inspect_gguf_model`: \
             command inspect_gguf_model missing required key path"
        ),
        "a causa tem de nomear o argumento e o comando"
    );

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 6. Um GGUF sintético multi-bloco (1 MiB, 16 leituras de 64 KiB): valida que
///    o streaming incremental produz exactamente o mesmo digest que o núcleo
///    one-shot e reporta o tamanho completo em `bytes` e `header.available_bytes`.
#[test]
fn despacho_multi_bloco_preserva_digest_e_available_bytes() {
    const TOTAL_BYTES: usize = 1024 * 1024;

    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let mut bytes = Vec::with_capacity(TOTAL_BYTES);
    bytes.extend_from_slice(&arkhe_verify::gguf::GGUF_MAGIC);
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&4i64.to_le_bytes());
    bytes.extend_from_slice(&8i64.to_le_bytes());
    let body_len = TOTAL_BYTES - bytes.len();
    bytes.extend((0..body_len).map(|i| (i % 251) as u8));
    assert_eq!(bytes.len(), TOTAL_BYTES);

    let expected_digest = arkhe_verify::gguf::model_digest(&bytes);

    let caminho = caminho_temporario("gguf-1mib.bin");
    std::fs::write(&caminho, &bytes).expect("escrever fixture multi-bloco");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(&webview, "inspect_gguf_model", serde_json::json!({"path": caminho}))
        .expect("ficheiro multi-bloco legível é sucesso no IPC");

    assert_eq!(resposta["path"].as_str(), Some(caminho.as_str()));
    assert_eq!(resposta["bytes"].as_u64(), Some(TOTAL_BYTES as u64));
    assert_eq!(resposta["digest_hex"].as_str(), Some(expected_digest.as_str()));

    let cabecalho = &resposta["header"];
    assert_eq!(cabecalho["ok"].as_bool(), Some(true));
    assert_eq!(cabecalho["magic_ok"].as_bool(), Some(true));
    assert_eq!(cabecalho["available_bytes"].as_u64(), Some(TOTAL_BYTES as u64));
    assert_eq!(cabecalho["version"].as_u64(), Some(3));
    assert_eq!(cabecalho["tensor_count"].as_u64(), Some(4));
    assert_eq!(cabecalho["metadata_kv_count"].as_u64(), Some(8));
    assert!(cabecalho["error"].is_null());

    std::fs::remove_file(&caminho).expect("remover fixture multi-bloco");
}

// =========================================================================
// `verify_gguf_attestation` — despacho IPC do fluxo unificado modelo + atestação
// =========================================================================

fn signing_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn public_hex(seed: u8) -> String {
    arkhe_verify::encoding::encode_hex(signing_key(seed).verifying_key().as_bytes())
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    STANDARD.encode(bytes)
}

/// Constrói uma atestação válida de ponta a ponta (3 folhas RFC 6962, folha 1
/// atestada, signatário seed 1, quórum de 2 witnesses seeds 2 e 3) e o
/// correspondente `trust_root_json`.
fn atestacao_valida_para(payload: &[u8]) -> (String, String) {
    use ct_merkle::mem_backed_tree::MemoryBackedTree;
    use ed25519_dalek::Signer;
    use sha2::Sha256;

    let leaves: Vec<Vec<u8>> = vec![
        b"outro-artifact".to_vec(),
        payload.to_vec(),
        b"terceiro-artifact".to_vec(),
    ];
    let leaf_index = 1u64;

    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    for leaf in &leaves {
        tree.push(leaf.clone());
    }
    let tree_size = tree.len();
    let root = arkhe_verify::merkle_root_from_leaves(&leaves);
    let proof = tree.prove_inclusion(leaf_index as usize).as_bytes().to_vec();
    let digest_hex = arkhe_verify::gguf::model_digest(payload);

    let rascunho = serde_json::json!({
        "payload_b64": base64_encode(payload),
        "payload_sha256_hex": digest_hex,
        "merkle_leaf_index": leaf_index,
        "merkle_tree_size": tree_size,
        "merkle_proof_hex": arkhe_verify::encoding::encode_hex(&proof),
        "merkle_root_hex": arkhe_verify::encoding::encode_hex(&root),
        "signer_public_key_hex": public_hex(1),
        "signature_hex": "",
        "witnesses": [],
        "quorum_threshold": 2,
    })
    .to_string();

    let subject =
        arkhe_verify::attestation_subject(&rascunho).expect("subject canónico da atestação");
    let signature = signing_key(1).sign(&subject).to_bytes();
    let witnesses: Vec<serde_json::Value> = [2u8, 3]
        .iter()
        .map(|&seed| {
            serde_json::json!({
                "public_key_hex": public_hex(seed),
                "signature_hex": arkhe_verify::encoding::encode_hex(&signing_key(seed).sign(&subject).to_bytes()),
            })
        })
        .collect();

    let mut doc: serde_json::Value = serde_json::from_str(&rascunho).expect("parse rascunho");
    doc["signature_hex"] = serde_json::Value::String(arkhe_verify::encoding::encode_hex(&signature));
    doc["witnesses"] = serde_json::Value::Array(witnesses);

    let trust_root_json =
        serde_json::json!([public_hex(1), public_hex(2), public_hex(3)]).to_string();
    (doc.to_string(), trust_root_json)
}

/// 7. Caminho feliz de `verify_gguf_attestation` pelo despacho IPC:
///    argumentos em camelCase (`path`, `attestationJson`, `trustRootJson`),
///    cabeçalho válido, ligação confirmada e os 4 estágios da atestação a verde.
#[test]
fn despacho_verify_gguf_attestation_caminho_feliz() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let bytes = bytes_gguf_valido();
    let (attestation_json, trust_root_json) = atestacao_valida_para(&bytes);

    let caminho = caminho_temporario("gguf-atestado-ok.bin");
    std::fs::write(&caminho, &bytes).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": attestation_json,
            "trustRootJson": trust_root_json,
        }),
    )
    .expect("atestação válida é sucesso no IPC");

    assert_eq!(resposta["path"].as_str(), Some(caminho.as_str()));
    assert_eq!(resposta["bytes"].as_u64(), Some(28));
    assert_eq!(resposta["ok"].as_bool(), Some(true));
    assert_eq!(
        resposta["model_digest_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    assert_eq!(
        resposta["declared_payload_digest_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    assert_eq!(resposta["payload_is_model"].as_bool(), Some(true));
    assert!(resposta["error"].is_null());

    assert_eq!(resposta["header"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["header"]["magic_ok"].as_bool(), Some(true));
    assert_eq!(resposta["header"]["version"].as_u64(), Some(3));
    assert_eq!(resposta["header"]["tensor_count"].as_u64(), Some(1));
    assert_eq!(resposta["header"]["metadata_kv_count"].as_u64(), Some(2));

    assert_eq!(resposta["link"]["ok"].as_bool(), Some(true));
    assert_eq!(
        resposta["link"]["computed_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    assert_eq!(
        resposta["link"]["expected_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    assert!(resposta["link"]["error"].is_null());

    assert_eq!(resposta["attestation"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["sha256"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["signature"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["inclusion"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["quorum"].as_bool(), Some(true));
    assert!(resposta["attestation"]["error"].is_null());

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 8. Digest divergente: a atestação é válida para outro modelo, mas o ficheiro
///    em disco tem bytes diferentes → `Ok` com `ok: false`, `link.ok: false` e
///    `payload_is_model: false`.
#[test]
fn despacho_verify_gguf_attestation_digest_divergente() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let modelo_atestado = bytes_gguf_valido();
    let (attestation_json, trust_root_json) = atestacao_valida_para(&modelo_atestado);

    let mut modelo_adulterado = modelo_atestado;
    *modelo_adulterado.last_mut().expect("bytes") ^= 0xFF;

    let caminho = caminho_temporario("gguf-adulterado.bin");
    std::fs::write(&caminho, &modelo_adulterado).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": attestation_json,
            "trustRootJson": trust_root_json,
        }),
    )
    .expect("divergência de digest é veredito estruturado, não Err");

    assert_eq!(resposta["ok"].as_bool(), Some(false));
    assert_eq!(resposta["header"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["link"]["ok"].as_bool(), Some(false));
    assert_eq!(resposta["payload_is_model"].as_bool(), Some(false));
    assert_ne!(
        resposta["model_digest_hex"].as_str(),
        resposta["declared_payload_digest_hex"].as_str()
    );
    assert_eq!(
        resposta["declared_payload_digest_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    let causa = resposta["error"].as_str().expect("causa preenchida");
    assert!(causa.contains("digest"), "causa inesperada: {causa}");

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 9. Entrada JSON inválida:
///    - `attestationJson` malformado produz relatório `Ok` com `ok: false`,
///      `declared_payload_digest_hex: null`, `link: null` e erro de JSON.
///    - `trustRootJson` malformado falha no `TrustRoot::parse` via canal `Err`.
#[test]
fn despacho_verify_gguf_attestation_json_invalido() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("gguf-json-invalido.bin");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": "{nao e json",
            "trustRootJson": "[]",
        }),
    )
    .expect("attestationJson inválido devolve relatório estruturado");

    assert_eq!(resposta["ok"].as_bool(), Some(false));
    assert!(resposta["declared_payload_digest_hex"].is_null());
    assert!(resposta["link"].is_null());
    assert_eq!(resposta["payload_is_model"].as_bool(), Some(false));
    assert_eq!(resposta["attestation"]["ok"].as_bool(), Some(false));
    let causa = resposta["error"].as_str().expect("causa preenchida");
    assert!(causa.contains("JSON inválido"), "causa inesperada: {causa}");

    let erro_trust_root = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": "{}",
            "trustRootJson": "{nao e array",
        }),
    )
    .expect_err("trustRootJson inválido tem de falhar");
    let texto = erro_trust_root.as_str().expect("string JSON");
    assert!(
        texto.contains("trust root inválido"),
        "erro inesperado: {texto}"
    );

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 10. Caminho inexistente em `verify_gguf_attestation` chega no canal `Err`.
#[test]
fn despacho_verify_gguf_attestation_caminho_inexistente() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("nao-existe-atestacao.bin")
        .to_string_lossy()
        .into_owned();

    let erro = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": "{}",
            "trustRootJson": "[]",
        }),
    )
    .expect_err("caminho ausente tem de ir pelo canal de erro");

    let texto = erro.as_str().expect("string JSON");
    assert!(
        texto.contains("não foi possível ler"),
        "erro inesperado: {texto}"
    );
}

/// 11. Ficheiro acima do limite de 64 MiB (`MAX_ATTESTATION_MODEL_BYTES`) é
///     rejeitado antes da leitura em memória (usando ficheiro esparso `set_len`).
#[test]
fn despacho_verify_gguf_attestation_rejeita_ficheiro_acima_do_limite() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("gguf-grande-esparso.bin");
    let ficheiro = std::fs::File::create(&caminho).expect("criar fixture esparsa");
    ficheiro
        .set_len(arkhe_ui_app_lib::MAX_ATTESTATION_MODEL_BYTES + 1)
        .expect("definir tamanho esparso acima do limite");
    drop(ficheiro);
    let caminho = caminho.to_string_lossy().into_owned();

    let erro = invocar(
        &webview,
        "verify_gguf_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": "{}",
            "trustRootJson": "[]",
        }),
    )
    .expect_err("ficheiro acima de 64 MiB tem de ser recusado");

    let texto = erro.as_str().expect("string JSON");
    assert!(
        texto.contains("acima do limite"),
        "erro inesperado: {texto}"
    );

    std::fs::remove_file(&caminho).expect("remover fixture esparsa");
}

// =========================================================================
// `verify_model_attestation` — despacho IPC da verificação ligada
// =========================================================================

const IPC_GGUF_ATTESTATION_JSON: &str = r#"{"payload_b64":"R0dVRgMAAAABAAAAAAAAAAIAAAAAAAAAqrvM3Q==","payload_sha256_hex":"a55ef674ce3d379bbfe58c512d000f5379234a7353895221b30028df5e1a02fb","merkle_leaf_index":1,"merkle_tree_size":3,"merkle_proof_hex":"2f4cb6916fa42005660d363b5da123f6afda6e64f0297462c1e61352215d5ac9288d5fe50b01d49b25c1610e3979545e7795403e825a0e7031aafbd811b7cf4b","merkle_root_hex":"805bc1a03715dd31fcb0414d77264509e0e1fccb081a3184cdf38be8852bb54b","signer_public_key_hex":"d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","signature_hex":"a2b0f6ec682e2b20a785598ed17c3599a9bdfc12fd797484b75f3e3afff0d2f1dc9535b76aa0d9c174bdbc6a2878f41bd213634593e8579cc5a6706cae756509","witnesses":[{"public_key_hex":"511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","signature_hex":"b9e1b7760070972381f26ae104b58de1c8b336320b16daa4aad3bb923f1840da4afedc42a43501a42b719b8c0ed599127eab06e9459dd241ec6ddeb4e0aa6707"},{"public_key_hex":"31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc","signature_hex":"78ab24b5438b4bb61c9ff9448b82a7a62e77720298529abd454ac3aa9e1d3cc0771ba15dd405ff3e3f9aa4230958e58ff43d52c66f9f46a11ee173260bcd8d09"}],"quorum_threshold":2}"#;
const IPC_GGUF_TRUST_ROOT_JSON: &str = r#"["d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc"]"#;

/// 12. Despacho IPC de `verify_model_attestation` para o caminho feliz:
///     valida o registo em `registar_comandos`, o mapeamento camelCase dos
///     argumentos (`attestationJson`, `trustRootJson`) e o JSON do relatório.
#[test]
fn despacho_verify_model_attestation_caminho_feliz() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("gguf-atestado.bin");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect("verificação ligada válida é sucesso no IPC");

    assert_eq!(resposta["ok"].as_bool(), Some(true));
    assert_eq!(resposta["header"]["ok"].as_bool(), Some(true));
    assert_eq!(
        resposta["model_digest_hex"].as_str(),
        Some(SHA256_GGUF_SINTETICO)
    );
    assert_eq!(resposta["link"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["payload_is_model"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["sha256"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["signature"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["inclusion"].as_bool(), Some(true));
    assert_eq!(resposta["attestation"]["quorum"].as_bool(), Some(true));
    assert!(resposta["error"].is_null());

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 13. Despacho IPC de `verify_model_attestation` com modelo divergente:
///     devolve `Ok` com `ok: false`, `link.ok: false`, `payload_is_model: false`.
#[test]
fn despacho_verify_model_attestation_modelo_divergente() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let mut alterado = bytes_gguf_valido();
    *alterado.last_mut().expect("bytes não vazios") ^= 0x01;

    let caminho = caminho_temporario("gguf-divergente-ipc.bin");
    std::fs::write(&caminho, &alterado).expect("escrever fixture");
    let caminho = caminho.to_string_lossy().into_owned();

    let resposta = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect("modelo divergente devolve relatório, não Err");

    assert_eq!(resposta["ok"].as_bool(), Some(false));
    assert_eq!(resposta["header"]["ok"].as_bool(), Some(true));
    assert_eq!(resposta["link"]["ok"].as_bool(), Some(false));
    assert_eq!(resposta["payload_is_model"].as_bool(), Some(false));
    assert!(resposta["error"].as_str().is_some());

    std::fs::remove_file(&caminho).expect("remover fixture");
}

/// 14. Despacho IPC de `verify_model_attestation` com ficheiro ausente devolve Err.
#[test]
fn despacho_verify_model_attestation_caminho_inexistente_e_erro() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = caminho_temporario("nao-existe-verify.bin")
        .to_string_lossy()
        .into_owned();

    let erro = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "path": caminho,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect_err("caminho ausente tem de ir pelo canal de erro do IPC");

    let texto = erro.as_str().expect("erro como string JSON");
    assert!(
        texto.contains("não foi possível ler"),
        "erro inesperado: {texto}"
    );
}
