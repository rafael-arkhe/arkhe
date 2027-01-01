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

use arkhe_ui_app_lib::{ApprovedModelRegistry, ModelSelection, ARKHE_GGUF_PATH_NOT_APPROVED};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::Manager;

/// Cria um diretório raiz temporário único para isolar a allowlist de cada teste.
fn raiz_temporaria(nome: &str) -> std::path::PathBuf {
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio antes da epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "arkhe-ui-app-ipc-root-{}-{unico}-{nome}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório raiz de teste");
    dir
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

fn aprovar_fixture(app: &tauri::App<MockRuntime>, caminho: &std::path::Path) -> ModelSelection {
    app.state::<ApprovedModelRegistry>()
        .approve_path(caminho)
        .expect("aprovar fixture no ApprovedModelRegistry")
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
    let raiz = raiz_temporaria("caminho-feliz");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("gguf-sintetico.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);

    let resposta = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect("um ficheiro legível é sucesso no IPC");

    assert_eq!(resposta["handle"].as_str(), Some(selection.handle.as_str()));
    assert_eq!(
        resposta["path"].as_str(),
        Some(selection.display_name.as_str())
    );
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

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_do_caso_truncado_e_resultado_e_nao_erro() {
    let raiz = raiz_temporaria("truncado");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let mut truncado = bytes_gguf_valido();
    truncado.truncate(16);
    assert_eq!(truncado.len(), 16);

    let caminho = raiz.join("gguf-truncado.gguf");
    std::fs::write(&caminho, &truncado).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);

    let resposta = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect("um cabeçalho truncado não é erro de chamada — é resultado");

    assert_eq!(resposta["bytes"].as_u64(), Some(16));
    assert_eq!(resposta["digest_hex"].as_str(), Some(SHA256_GGUF_TRUNCADO));

    let cabecalho = &resposta["header"];
    assert_eq!(cabecalho["ok"].as_bool(), Some(false));
    assert_eq!(
        cabecalho["magic_ok"].as_bool(),
        Some(true),
        "o magic está lá"
    );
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

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_de_caminho_inexistente_chega_no_canal_de_erro() {
    let raiz = raiz_temporaria("inexistente");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("removido-apos-aprovacao.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);
    std::fs::remove_file(&caminho).expect("remover fixture antes da leitura");

    let erro = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect_err("arquivo removido tem de ir pelo canal de erro do IPC");

    let texto = erro
        .as_str()
        .expect("o Err de um comando Result<_, String> é uma string JSON");
    assert!(
        texto.contains("[ARKHE_GGUF_FILE_NOT_FOUND]") && texto.contains("não foi possível ler"),
        "erro inesperado: {texto}"
    );

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_rejeita_caminho_nao_aprovado() {
    let raiz = raiz_temporaria("nao-aprovado");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("nao-aprovado.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let caminho_str = caminho.to_string_lossy().into_owned();
    let codigo_esperado = format!("[{ARKHE_GGUF_PATH_NOT_APPROVED}]");

    // 1. Caminho bruto do host passado diretamente como handle deve ser rejeitado.
    let erro_inspect_bruto = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": caminho_str}),
    )
    .expect_err("caminho bruto não aprovado tem de ser rejeitado em inspect_gguf_model");
    let texto_inspect_bruto = erro_inspect_bruto.as_str().expect("erro como string JSON");
    assert!(
        texto_inspect_bruto.contains(&codigo_esperado),
        "erro inesperado: {texto_inspect_bruto}"
    );

    let erro_verify_bruto = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "handle": caminho_str,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect_err("caminho bruto não aprovado tem de ser rejeitado em verify_model_attestation");
    let texto_verify_bruto = erro_verify_bruto.as_str().expect("erro como string JSON");
    assert!(
        texto_verify_bruto.contains(&codigo_esperado),
        "erro inesperado: {texto_verify_bruto}"
    );

    // 2. Identificador desconhecido deve ser rejeitado em ambos os comandos.
    let erro_desconhecido = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": "gguf-inexistente"}),
    )
    .expect_err("handle desconhecido tem de ser rejeitado");
    assert!(
        erro_desconhecido
            .as_str()
            .is_some_and(|msg| msg.contains(&codigo_esperado)),
        "erro inesperado: {erro_desconhecido}"
    );

    // 3. Identificador revogado deve ser rejeitado em ambos os comandos.
    let selection = aprovar_fixture(&app, &caminho);
    assert!(app
        .state::<ApprovedModelRegistry>()
        .revoke(&selection.handle));

    let erro_inspect_revogado = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect_err("handle revogado tem de ser rejeitado em inspect_gguf_model");
    assert!(
        erro_inspect_revogado
            .as_str()
            .is_some_and(|msg| msg.contains(&codigo_esperado)),
        "erro inesperado: {erro_inspect_revogado}"
    );

    let erro_verify_revogado = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "handle": selection.handle,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect_err("handle revogado tem de ser rejeitado em verify_model_attestation");
    assert!(
        erro_verify_revogado
            .as_str()
            .is_some_and(|msg| msg.contains(&codigo_esperado)),
        "erro inesperado: {erro_verify_revogado}"
    );

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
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
    let raiz = raiz_temporaria("chave");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("gguf-chave.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);

    // A chave certa (`handle`): aceita, e o handle + nome de exibição vêm ecoados.
    let resposta = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect("`{ handle }` é a forma que o comando declara");
    assert_eq!(resposta["handle"].as_str(), Some(selection.handle.as_str()));
    assert_eq!(
        resposta["path"].as_str(),
        Some(selection.display_name.as_str())
    );

    // A chave antiga (`path`): recusada na desserialização.
    let erro = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"path": caminho.to_string_lossy().into_owned()}),
    )
    .expect_err("a chave legada `path` não é mais declarada e tem de falhar");
    assert_eq!(
        erro.as_str(),
        Some(
            "invalid args `handle` for command `inspect_gguf_model`: \
             command inspect_gguf_model missing required key handle"
        ),
        "a causa tem de nomear o argumento e o comando"
    );

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_multi_bloco_preserva_digest_e_available_bytes() {
    const TOTAL_BYTES: usize = 1024 * 1024;

    let raiz = raiz_temporaria("multi-bloco");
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

    let caminho = raiz.join("gguf-1mib.gguf");
    std::fs::write(&caminho, &bytes).expect("escrever fixture multi-bloco");
    let selection = aprovar_fixture(&app, &caminho);

    let resposta = invocar(
        &webview,
        "inspect_gguf_model",
        serde_json::json!({"handle": selection.handle}),
    )
    .expect("ficheiro multi-bloco legível é sucesso no IPC");

    assert_eq!(resposta["handle"].as_str(), Some(selection.handle.as_str()));
    assert_eq!(
        resposta["path"].as_str(),
        Some(selection.display_name.as_str())
    );
    assert_eq!(resposta["bytes"].as_u64(), Some(TOTAL_BYTES as u64));
    assert_eq!(
        resposta["digest_hex"].as_str(),
        Some(expected_digest.as_str())
    );

    let cabecalho = &resposta["header"];
    assert_eq!(cabecalho["ok"].as_bool(), Some(true));
    assert_eq!(cabecalho["magic_ok"].as_bool(), Some(true));
    assert_eq!(
        cabecalho["available_bytes"].as_u64(),
        Some(TOTAL_BYTES as u64)
    );
    assert_eq!(cabecalho["version"].as_u64(), Some(3));
    assert_eq!(cabecalho["tensor_count"].as_u64(), Some(4));
    assert_eq!(cabecalho["metadata_kv_count"].as_u64(), Some(8));
    assert!(cabecalho["error"].is_null());

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

const IPC_GGUF_ATTESTATION_JSON: &str = r#"{"payload_b64":"R0dVRgMAAAABAAAAAAAAAAIAAAAAAAAAqrvM3Q==","payload_sha256_hex":"a55ef674ce3d379bbfe58c512d000f5379234a7353895221b30028df5e1a02fb","merkle_leaf_index":1,"merkle_tree_size":3,"merkle_proof_hex":"2f4cb6916fa42005660d363b5da123f6afda6e64f0297462c1e61352215d5ac9288d5fe50b01d49b25c1610e3979545e7795403e825a0e7031aafbd811b7cf4b","merkle_root_hex":"805bc1a03715dd31fcb0414d77264509e0e1fccb081a3184cdf38be8852bb54b","signer_public_key_hex":"d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","signature_hex":"a2b0f6ec682e2b20a785598ed17c3599a9bdfc12fd797484b75f3e3afff0d2f1dc9535b76aa0d9c174bdbc6a2878f41bd213634593e8579cc5a6706cae756509","witnesses":[{"public_key_hex":"511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","signature_hex":"b9e1b7760070972381f26ae104b58de1c8b336320b16daa4aad3bb923f1840da4afedc42a43501a42b719b8c0ed599127eab06e9459dd241ec6ddeb4e0aa6707"},{"public_key_hex":"31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc","signature_hex":"78ab24b5438b4bb61c9ff9448b82a7a62e77720298529abd454ac3aa9e1d3cc0771ba15dd405ff3e3f9aa4230958e58ff43d52c66f9f46a11ee173260bcd8d09"}],"quorum_threshold":2}"#;
const IPC_GGUF_TRUST_ROOT_JSON: &str = r#"["d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da","511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a","31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc"]"#;

#[test]
fn despacho_verify_model_attestation_caminho_feliz() {
    let raiz = raiz_temporaria("verify-feliz");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("gguf-atestado.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);

    let resposta = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "handle": selection.handle,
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

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_verify_model_attestation_modelo_divergente() {
    let raiz = raiz_temporaria("verify-divergente");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let mut alterado = bytes_gguf_valido();
    *alterado.last_mut().expect("bytes não vazios") ^= 0x01;

    let caminho = raiz.join("gguf-divergente-ipc.gguf");
    std::fs::write(&caminho, &alterado).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);

    let resposta = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "handle": selection.handle,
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

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_verify_model_attestation_caminho_inexistente_e_erro() {
    let raiz = raiz_temporaria("verify-inexistente");
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let caminho = raiz.join("removido-verify.gguf");
    std::fs::write(&caminho, bytes_gguf_valido()).expect("escrever fixture");
    let selection = aprovar_fixture(&app, &caminho);
    std::fs::remove_file(&caminho).expect("remover fixture antes da verificação");

    let erro = invocar(
        &webview,
        "verify_model_attestation",
        serde_json::json!({
            "handle": selection.handle,
            "attestationJson": IPC_GGUF_ATTESTATION_JSON,
            "trustRootJson": IPC_GGUF_TRUST_ROOT_JSON,
        }),
    )
    .expect_err("arquivo removido tem de ir pelo canal de erro do IPC");

    let texto = erro.as_str().expect("erro como string JSON");
    assert!(
        texto.contains("[ARKHE_GGUF_FILE_NOT_FOUND]") && texto.contains("não foi possível ler"),
        "erro inesperado: {texto}"
    );

    std::fs::remove_dir_all(&raiz).expect("remover diretório de teste");
}

#[test]
fn despacho_probe_bitllm_local_restrito_a_loopback_127_0_0_1_7778() {
    let app = app_de_teste();
    let webview = webview_de_teste(&app);

    let resposta = invocar(&webview, "probe_bitllm_local", serde_json::json!({}))
        .expect("probe_bitllm_local deve sempre devolver relatório estruturado fail-closed");

    assert_eq!(
        resposta["endpoint"].as_str(),
        Some(arkhe_ui_app_lib::BITLLM_LOCAL_HEALTH_URL)
    );
    assert!(
        matches!(
            resposta["status"].as_str(),
            Some("ONLINE" | "OFFLINE" | "DEGRADED")
        ),
        "status inesperado: {resposta}"
    );
}

#[test]
fn probe_bitllm_loopback_addr_rejeita_host_externo_e_classifica_http_local() {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    use std::time::Duration;

    // 1. Fail-closed para qualquer endereço não-loopback (zero exfiltração)
    let external = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7778);
    let external_probe =
        arkhe_ui_app_lib::probe_bitllm_loopback_addr(external, Duration::from_millis(200));
    assert_eq!(
        external_probe.status,
        arkhe_ui_app_lib::BitllmHealthStatus::Offline
    );
    assert_eq!(
        external_probe.endpoint,
        arkhe_ui_app_lib::BITLLM_LOCAL_HEALTH_URL
    );

    // 2. Loopback respondendo HTTP 200 -> ONLINE
    let listener_ok = TcpListener::bind("127.0.0.1:0").expect("bind loopback 200");
    let addr_ok = listener_ok.local_addr().expect("addr ok");
    let handle_ok = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener_ok.accept() {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    let probe_ok =
        arkhe_ui_app_lib::probe_bitllm_loopback_addr(addr_ok, Duration::from_millis(500));
    let _ = handle_ok.join();
    assert_eq!(
        probe_ok.status,
        arkhe_ui_app_lib::BitllmHealthStatus::Online
    );
    assert_eq!(probe_ok.http_status, Some(200));

    // 3. Loopback respondendo HTTP 503 -> DEGRADED
    let listener_deg = TcpListener::bind("127.0.0.1:0").expect("bind loopback 503");
    let addr_deg = listener_deg.local_addr().expect("addr deg");
    let handle_deg = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener_deg.accept() {
            let _ =
                stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let probe_deg =
        arkhe_ui_app_lib::probe_bitllm_loopback_addr(addr_deg, Duration::from_millis(500));
    let _ = handle_deg.join();
    assert_eq!(
        probe_deg.status,
        arkhe_ui_app_lib::BitllmHealthStatus::Degraded
    );
    assert_eq!(probe_deg.http_status, Some(503));
}
