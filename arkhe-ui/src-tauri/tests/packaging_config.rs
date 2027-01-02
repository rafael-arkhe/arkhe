//! Testes automatizados da configuração de empacotamento Android (`.apk`) e
//! Windows (`.msi` via WiX / `.exe` via NSIS) em `arkhe-ui/src-tauri/`.

use std::path::Path;

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(relative: &str) -> serde_json::Value {
    let full = manifest_dir().join(relative);
    let raw = std::fs::read_to_string(&full)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", full.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("JSON inválido em {}: {err}", full.display()))
}

#[test]
fn tauri_conf_declara_windows_wix_e_nsis_validos() {
    let doc = read_json("tauri.conf.json");
    let bundle = &doc["bundle"];

    assert_eq!(bundle["active"].as_bool(), Some(true));

    let targets: Vec<&str> = bundle["targets"]
        .as_array()
        .expect("bundle.targets deve ser uma lista explícita")
        .iter()
        .map(|v| v.as_str().expect("alvo de bundle deve ser string"))
        .collect();
    assert!(targets.contains(&"msi"), "bundle.targets deve conter msi");
    assert!(targets.contains(&"nsis"), "bundle.targets deve conter nsis");
    assert!(
        targets.contains(&"deb") && targets.contains(&"appimage"),
        "bundle.targets deve preservar alvos Linux"
    );
    assert!(
        targets.contains(&"app") && targets.contains(&"dmg"),
        "bundle.targets deve preservar alvos macOS"
    );

    let windows = &bundle["windows"];
    assert_eq!(
        windows["webviewInstallMode"]["type"].as_str(),
        Some("downloadBootstrapper")
    );
    assert_eq!(
        windows["webviewInstallMode"]["silent"].as_bool(),
        Some(true)
    );

    let wix = &windows["wix"];
    let wix_languages: Vec<&str> = match &wix["language"] {
        serde_json::Value::String(lang) => vec![lang.as_str()],
        serde_json::Value::Array(langs) => langs
            .iter()
            .map(|v| v.as_str().expect("idioma WiX deve ser string"))
            .collect(),
        other => panic!("bundle.windows.wix.language inesperado: {other}"),
    };
    assert!(
        wix_languages.contains(&"pt-BR"),
        "WiX deve incluir o idioma pt-BR"
    );
    assert!(
        wix["upgradeCode"]
            .as_str()
            .is_some_and(|code| code.len() == 36 && code.contains('-')),
        "WiX deve declarar um upgradeCode UUID válido"
    );

    let nsis = &windows["nsis"];
    assert!(
        matches!(nsis["installMode"].as_str(), Some("currentUser" | "both")),
        "NSIS installMode deve ser currentUser ou both"
    );
    let nsis_languages: Vec<&str> = nsis["languages"]
        .as_array()
        .expect("bundle.windows.nsis.languages deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("idioma NSIS deve ser string"))
        .collect();
    assert!(
        nsis_languages.contains(&"PortugueseBR"),
        "NSIS deve incluir PortugueseBR"
    );
    assert!(
        nsis_languages.contains(&"English"),
        "NSIS deve incluir English"
    );
    let installer_icon = nsis["installerIcon"]
        .as_str()
        .expect("NSIS deve definir installerIcon");
    assert!(
        manifest_dir().join(installer_icon).is_file(),
        "ícone NSIS ausente no disco: {installer_icon}"
    );
}

#[test]
fn tauri_conf_declara_linux_deb_e_appimage_validos() {
    let doc = read_json("tauri.conf.json");
    let bundle = &doc["bundle"];

    let targets: Vec<&str> = bundle["targets"]
        .as_array()
        .expect("bundle.targets deve ser uma lista explícita")
        .iter()
        .map(|v| v.as_str().expect("alvo de bundle deve ser string"))
        .collect();
    assert!(targets.contains(&"deb"), "bundle.targets deve conter deb");
    assert!(
        targets.contains(&"appimage"),
        "bundle.targets deve conter appimage"
    );

    let linux = &bundle["linux"];
    let deb = &linux["deb"];
    let depends: Vec<&str> = deb["depends"]
        .as_array()
        .expect("bundle.linux.deb.depends deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("dependência deb deve ser string"))
        .collect();
    assert!(
        depends.iter().any(|dep| dep.contains("libwebkit2gtk")),
        "bundle.linux.deb.depends deve declarar libwebkit2gtk"
    );
    assert!(
        depends.iter().any(|dep| dep.contains("libgtk-3")),
        "bundle.linux.deb.depends deve declarar libgtk-3"
    );
    assert_eq!(deb["section"].as_str(), Some("utils"));
    assert_eq!(deb["priority"].as_str(), Some("optional"));

    let appimage = &linux["appimage"];
    assert_eq!(appimage["bundleMediaFramework"].as_bool(), Some(false));
}

#[test]
fn tauri_conf_declara_android_e_icones_existem_no_disco() {
    let doc = read_json("tauri.conf.json");
    let bundle = &doc["bundle"];

    let android = &bundle["android"];
    let min_sdk = android["minSdkVersion"]
        .as_u64()
        .expect("bundle.android.minSdkVersion deve ser inteiro");
    assert!(
        min_sdk >= 24,
        "Tauri v2 Android requer minSdkVersion >= 24 (atual: {min_sdk})"
    );
    assert!(
        android["versionCode"]
            .as_u64()
            .is_some_and(|code| (1..=2_100_000_000).contains(&code)),
        "bundle.android.versionCode deve estar na faixa válida do Android"
    );

    let icons = bundle["icon"]
        .as_array()
        .expect("bundle.icon deve ser uma lista");
    assert!(!icons.is_empty(), "bundle.icon não pode estar vazio");
    for icon in icons {
        let rel = icon.as_str().expect("caminho de ícone deve ser string");
        assert!(
            manifest_dir().join(rel).is_file(),
            "ícone declarado ausente no disco: {rel}"
        );
    }

    assert!(
        manifest_dir().join("icons/android").is_dir(),
        "diretório icons/android deve existir"
    );
    assert!(
        manifest_dir().join("android/proguard-rules.pro").is_file(),
        "android/proguard-rules.pro deve existir"
    );
    assert!(
        manifest_dir()
            .join("android/keystore.properties.example")
            .is_file(),
        "android/keystore.properties.example deve existir"
    );
}

#[test]
fn capabilities_separam_permissoes_comuns_e_exclusivas_de_desktop() {
    let default_cap = read_json("capabilities/default.json");
    let default_perms: Vec<&str> = default_cap["permissions"]
        .as_array()
        .expect("capabilities/default.json permissions deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("permissão deve ser string"))
        .collect();
    assert!(default_perms.contains(&"core:default"));
    assert!(default_perms.contains(&"dialog:allow-open"));
    assert!(
        !default_perms.contains(&"hashtree-updater:default"),
        "hashtree-updater deve ficar isolado em capabilities/desktop.json para não quebrar Android"
    );

    let desktop_cap = read_json("capabilities/desktop.json");
    assert_eq!(
        desktop_cap["local"].as_bool(),
        Some(true),
        "capabilities/desktop.json deve exigir local=true para restringir IPC à origem local (SA-I13)"
    );
    assert!(
        desktop_cap.get("remote").is_none(),
        "capabilities/desktop.json não deve liberar URLs remote para IPC desktop (SA-I13)"
    );
    let desktop_windows: Vec<&str> = desktop_cap["windows"]
        .as_array()
        .expect("capabilities/desktop.json windows deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("window deve ser string"))
        .collect();
    assert_eq!(
        desktop_windows,
        vec!["main"],
        "capabilities/desktop.json deve restringir IPC exclusivamente à janela main (sem wildcards)"
    );
    let desktop_platforms: Vec<&str> = desktop_cap["platforms"]
        .as_array()
        .expect("capabilities/desktop.json platforms deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("plataforma deve ser string"))
        .collect();
    assert_eq!(desktop_platforms, vec!["linux", "macOS", "windows"]);

    let desktop_perms: Vec<&str> = desktop_cap["permissions"]
        .as_array()
        .expect("capabilities/desktop.json permissions deve ser lista")
        .iter()
        .map(|v| v.as_str().expect("permissão deve ser string"))
        .collect();
    assert!(desktop_perms.contains(&"hashtree-updater:default"));
    assert!(desktop_perms.contains(&"process:allow-restart"));
    assert!(desktop_perms.contains(&"notification:allow-is-permission-granted"));
    assert!(desktop_perms.contains(&"notification:allow-request-permission"));
    assert!(desktop_perms.contains(&"notification:allow-notify"));
    assert!(
        !desktop_perms.contains(&"notification:default"),
        "capabilities/desktop.json deve conceder apenas permissões mínimas de notificação"
    );
    assert!(
        !default_perms
            .iter()
            .any(|perm| perm.starts_with("notification:")),
        "permissões de notificação desktop não devem vazar para capabilities/default.json"
    );
}

fn assert_strict_trusted_types_csp(csp: &str, source_label: &str) {
    let mut require_tt: Option<String> = None;
    let mut trusted_types: Option<String> = None;

    for raw_segment in csp.split(';') {
        let segment = raw_segment.trim();
        if segment.is_empty() {
            continue;
        }
        let mut parts = segment.split_whitespace();
        if let Some(name) = parts.next() {
            let value = parts.collect::<Vec<_>>().join(" ");
            match name.to_ascii_lowercase().as_str() {
                "require-trusted-types-for" => require_tt = Some(value),
                "trusted-types" => trusted_types = Some(value),
                _ => {}
            }
        }
    }

    assert_eq!(
        require_tt.as_deref(),
        Some("'script'"),
        "{source_label} deve exigir require-trusted-types-for 'script'"
    );
    assert_eq!(
        trusted_types.as_deref(),
        Some("arkhe-verify-worker"),
        "{source_label} deve restringir trusted-types apenas a arkhe-verify-worker"
    );
    assert!(
        !csp.to_ascii_lowercase().contains("allow-duplicates"),
        "{source_label} não deve permitir allow-duplicates"
    );
    assert!(
        !csp.to_ascii_lowercase().contains("trusted-types-eval"),
        "{source_label} não deve permitir 'trusted-types-eval'"
    );
    let tt_tokens: Vec<&str> = trusted_types
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    assert!(
        !tt_tokens
            .iter()
            .any(|tok| matches!(tok.to_ascii_lowercase().as_str(), "default" | "*")),
        "{source_label} não deve declarar política wildcard default em trusted-types"
    );
}

#[test]
fn tauri_conf_impoe_csp_estrito_e_desktop_html_sem_script_inline() {
    let doc = read_json("tauri.conf.json");
    let csp = doc["app"]["security"]["csp"]
        .as_str()
        .expect("app.security.csp deve ser uma string CSP não nula");
    assert_eq!(
        csp,
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; script-src-attr 'none'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; worker-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types arkhe-verify-worker"
    );
    assert_strict_trusted_types_csp(csp, "tauri.conf.json");

    let desktop_html_path = manifest_dir().join("../desktop.html");
    let desktop_html = std::fs::read_to_string(&desktop_html_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", desktop_html_path.display()));
    assert!(
        !desktop_html.contains("<script>"),
        "desktop.html não deve conter bloco <script> inline sob CSP estrito"
    );
    assert!(
        desktop_html.contains("http-equiv=\"Content-Security-Policy\""),
        "desktop.html deve declarar meta tag Content-Security-Policy alinhada ao CSP estrito"
    );
    assert!(
        desktop_html
            .contains("require-trusted-types-for 'script'; trusted-types arkhe-verify-worker"),
        "desktop.html deve exigir Trusted Types estrito (arkhe-verify-worker)"
    );
    assert!(
        desktop_html.contains("/src/app/desktop-bootstrap.ts"),
        "desktop.html deve carregar o módulo estático desktop-bootstrap.ts"
    );

    let index_html_path = manifest_dir().join("../index.html");
    let index_html = std::fs::read_to_string(&index_html_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", index_html_path.display()));
    assert!(
        index_html
            .contains("require-trusted-types-for 'script'; trusted-types arkhe-verify-worker"),
        "index.html deve exigir Trusted Types estrito (arkhe-verify-worker)"
    );

    let vite_config_path = manifest_dir().join("../vite.config.app.ts");
    let vite_config = std::fs::read_to_string(&vite_config_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", vite_config_path.display()));
    assert!(
        vite_config
            .contains("require-trusted-types-for 'script'; trusted-types arkhe-verify-worker"),
        "vite.config.app.ts deve exigir Trusted Types estrito (arkhe-verify-worker)"
    );
}
