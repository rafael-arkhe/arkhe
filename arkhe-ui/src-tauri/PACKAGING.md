# Empacotamento e Release — Web UI, Windows (`.msi` / `.exe`), Linux (`.deb` / `.AppImage`) e Android (`.apk`)

Este guia descreve como compilar, empacotar, assinar (opcionalmente) e verificar a entrega unificada do Arkhe UI para **Web UI** (`.tar.gz`), **Windows** (`.msi` via WiX e `.exe` via NSIS), **Linux** (`.deb` e `.AppImage`) e **Android** (`.apk`) a partir de `arkhe-ui/src-tauri/` e `arkhe-ui/scripts/package-installers.mjs`.

## Visão Geral da Configuração

A configuração principal vive em `arkhe-ui/src-tauri/tauri.conf.json`:

- **Windows Installer (`.msi` / WiX)** em `bundle.windows.wix`:
  - Idiomas: `pt-BR` e `en-US`.
  - `upgradeCode` determinístico (`c2643d28-2ce8-5d76-8279-d24d23eea356`) derivado de `org.arkhe-os.arkhe` para preservar atualizações limpas entre versões.
  - `webviewInstallMode`: `downloadBootstrapper` em modo silencioso (`silent: true`).
- **Executável Windows (`.exe` / NSIS)** em `bundle.windows.nsis`:
  - `installMode`: `both` (permite instalação por usuário ou para toda a máquina).
  - Idiomas: `PortugueseBR` e `English`, com seletor de idioma habilitado (`displayLanguageSelector: true`).
  - Ícones de instalação e desinstalação apontando para `icons/icon.ico`, compressão `lzma` e pasta `Arkhe` no Menu Iniciar.
- **Linux (`.deb` e `.AppImage`)** em `bundle.linux`:
  - `deb`: declara dependências GTK/WebKit2GTK (`libwebkit2gtk-4.1-0`, `libgtk-3-0`), `section: "utils"` e `priority: "optional"`.
  - `appimage`: `bundleMediaFramework: false` para manter o pacote enxuto e reproduzível.
- **Android (`.apk`)** em `bundle.android`:
  - `minSdkVersion`: `24` (Android 7.0+).
  - `versionCode`: `2003` (derivado da versão semântica `0.2.3`).
  - `debugApplicationIdSuffix`: `".debug"` (permite instalar builds de depuração lado a lado com a versão de release).
- **Compatibilidade multiplataforma**:
  - Os plugins exclusivos de desktop (`tauri-plugin-hashtree-updater` e `tauri-plugin-process`) ficam isolados sob `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]` no `Cargo.toml`, protegidos por `#[cfg(...)]` em `src/lib.rs` e declarados em `capabilities/desktop.json` (`platforms: ["linux", "macOS", "windows"]`).
  - O manifesto de testes ComCtl32 v6 em `build.rs` é compilado exclusivamente quando `CARGO_CFG_TARGET_OS == "windows"`.
  - A seção `plugins.hashtree-updater` permanece preservada integralmente para desktop conforme validado por `tests/updater_relays.rs`.
- **Isolamento Multi-Origem por Workspace (`SA-I13` / `*.localhost`) e Ressalva de Resolver OS/CLI (Linux/Docker)**:
  - Cada workspace (`ws-local-studio` → `studio.localhost`, `ws-audit-sandbox` → `audit.localhost`, `ws-gov-l10` → `gov-l10.localhost`) opera sob origem `*.localhost` própria (RFC 6761 + W3C Secure Contexts), impedindo compartilhamento de `localStorage` / `IndexedDB` e bloqueando proxies same-origin de superfícies terceiras (vetor `OpenHands#16492`).
  - Em `capabilities/desktop.json`, `"local": true` (sem bloco `"remote"`) e `"windows": ["main"]` garantem que o IPC Tauri rejeite qualquer origem remota, iframe ou proxy same-origin não autorizado, em paridade com `connect-src 'self'` e `frame-ancestors 'none'` em `tauri.conf.json`.
  - **Comportamento do resolver OS/CLI em Linux/Docker**: navegadores (Chromium/WebView2/WebKit) resolvem `*.localhost` nativamente para loopback (`127.0.0.1` / `::1`) sem configuração externa. Porém, ferramentas CLI/OS em Linux e contêineres Docker (`curl`, Node.js, Rust, Python) dependem do resolver do sistema operacional (`systemd-resolved` com `nss-myhostname` ou entradas explícitas em `/etc/hosts`). Em ambientes Docker mínimos sem `systemd-resolved`, adicione entradas `127.0.0.1 studio.localhost audit.localhost gov-l10.localhost` em `/etc/hosts` (ou `--add-host`) para chamadas CLI/daemon diretas.

## Pré-requisitos Locais

### Comuns (Windows e Android)

- Node.js e npm nas versões fixadas em `toolchain-manifest.json` na raiz do repositório.
- Rust (via `rustup`) e Cargo.
- Dependências instaladas em `arkhe-ui/`:

```bash
cd arkhe-ui
npm ci
```

### Windows (`.msi` e `.exe`)

- Windows 10/11 com Microsoft C++ Build Tools (MSVC) e WebView2 Runtime.
- O Tauri CLI baixa automaticamente as ferramentas WiX Toolset e NSIS quando não estiverem instaladas no sistema.

### Android (`.apk`)

- JDK 17 (`JAVA_HOME`).
- Android SDK (`ANDROID_HOME`) com `platform-tools`, `build-tools` e Android NDK (`NDK_HOME`).
- Alvos Rust Android instalados via `rustup`:

```bash
rustup target add \
  aarch64-linux-android \
  armv7-linux-androideabi \
  i686-linux-android \
  x86_64-linux-android
```

## Comandos de Build Local

Todos os comandos abaixo devem ser executados a partir do diretório `arkhe-ui/`.

### Windows (`.msi` via WiX e `.exe` via NSIS)

```bash
npm run tauri:build:windows
```

Os instaladores gerados ficam em:
- `arkhe-ui/src-tauri/target/release/bundle/msi/*.msi`
- `arkhe-ui/src-tauri/target/release/bundle/nsis/*.exe`

### Linux (`.deb` e `.AppImage`)

```bash
npm run tauri:build:linux
```

Os instaladores gerados ficam em:
- `arkhe-ui/src-tauri/target/release/bundle/deb/*.deb`
- `arkhe-ui/src-tauri/target/release/bundle/appimage/*.AppImage`

### Web UI (`.tar.gz`)

```bash
npm run build:app
node scripts/package-installers.mjs \
  --web-ui-dir dist-app \
  --out-dir dist-installers/web-ui \
  --require-targets web-ui \
  --require-extensions .tar.gz
```

### Android (`.apk`)

1. Inicialize o projeto Gradle Android (gera `arkhe-ui/src-tauri/gen/android/`, ignorado pelo Git):

```bash
npm run tauri:android:init
```

2. Opcionalmente, copie as regras de R8/ProGuard de `src-tauri/android/proguard-rules.pro` para o projeto gerado em `src-tauri/gen/android/app/proguard-rules.pro`.

3. Compile o `.apk`:

```bash
npm run tauri:android:build
```

Para compilar apenas para uma arquitetura específica (por exemplo, dispositivos ARM64 modernos):

```bash
npm run tauri:android:build -- --target aarch64
```

Os arquivos `.apk` gerados ficam em:
- `arkhe-ui/src-tauri/gen/android/app/build/outputs/apk/universal/release/*.apk`

## Assinatura de Instaladores (Opcional)

Nunca versione chaves privadas, keystores ou senhas no repositório.

### Assinatura Android (Keystore)

1. Gere uma keystore de release localmente (exemplo com `keytool`):

```bash
keytool -genkeypair -v \
  -keystore arkhe-release.keystore \
  -alias arkhe-release \
  -keyalg RSA -keysize 4096 -validity 10000
```

2. Use o modelo `arkhe-ui/src-tauri/android/keystore.properties.example` como referência para criar `arkhe-ui/src-tauri/gen/android/keystore.properties` (fora do controle de versão) ou assine o `.apk` produzido com `zipalign` + `apksigner`.

3. No GitHub Actions, configure os seguintes segredos de repositório (opcionais; sem eles o workflow produz um `.apk` de preview não assinado):
   - `ANDROID_KEYSTORE_BASE64`: conteúdo da keystore codificado em Base64.
   - `ANDROID_KEYSTORE_PASSWORD`: senha da keystore.
   - `ANDROID_KEY_ALIAS`: alias da chave.
   - `ANDROID_KEY_PASSWORD`: senha da chave privada.

### Assinatura Windows (Certificado Authenticode)

No GitHub Actions, configure opcionalmente os segredos abaixo para assinar `.msi` e `.exe` com `signtool.exe` (nunca expostos em pull requests):
- `WINDOWS_CERTIFICATE_BASE64`: certificado `.pfx` / `.p12` em Base64.
- `WINDOWS_CERTIFICATE_PASSWORD`: senha do certificado.
- `WINDOWS_TIMESTAMP_URL` (opcional): URL de servidor de carimbo de tempo RFC 3161 (padrão `http://timestamp.digicert.com`).

## Coleta e Verificação de Checksums (`SHA256SUMS` e `SHA256SUMS.json`)

Use o script portável `arkhe-ui/scripts/package-installers.mjs` para coletar os instaladores, gerar `SHA256SUMS` e `SHA256SUMS.json` e validar a integridade em modo fail-closed:

```bash
# Coletar instaladores Windows (.msi e .exe) e exigir ambas as extensões
node scripts/package-installers.mjs \
  --input-dir src-tauri/target/release/bundle/msi \
  --input-dir src-tauri/target/release/bundle/nsis \
  --out-dir dist-installers/windows \
  --require-extensions .msi,.exe

# Coletar instalador Android (.apk)
node scripts/package-installers.mjs \
  --input-dir src-tauri/gen/android/app/build/outputs/apk \
  --out-dir dist-installers/android \
  --require-extensions .apk

# Coletar instaladores Linux (.deb e .AppImage)
node scripts/package-installers.mjs \
  --input-dir src-tauri/target/release/bundle/deb \
  --input-dir src-tauri/target/release/bundle/appimage \
  --out-dir dist-installers/linux \
  --require-targets deb,appimage \
  --require-extensions .deb,.appimage

# Consolidar manifesto unificado (Web UI + Desktop/Mobile) e executar smoke test
node scripts/package-installers.mjs \
  --input-dir dist-installers/web-ui \
  --input-dir dist-installers/windows \
  --input-dir dist-installers/linux \
  --input-dir dist-installers/android \
  --out-dir dist-installers/release \
  --require-targets msi,exe,deb,appimage,apk,web-ui \
  --require-extensions .msi,.exe,.deb,.appimage,.apk,.tar.gz
node scripts/package-installers.mjs \
  --smoke \
  --web-ui-dir dist-app \
  --manifest-dir dist-installers/release \
  --require-targets msi,exe,deb,appimage,apk,web-ui

# Verificar integridade dos artefatos coletados
node scripts/package-installers.mjs --verify dist-installers/windows --require-extensions .msi,.exe
node scripts/package-installers.mjs --verify dist-installers/linux --require-targets deb,appimage --require-extensions .deb,.appimage
node scripts/package-installers.mjs --verify dist-installers/android --require-extensions .apk
```

Em ambientes Linux/macOS ou Git Bash, também é possível validar diretamente com `sha256sum`:

```bash
cd dist-installers/release && sha256sum --check --strict SHA256SUMS
```

## Workflow de CI/CD e Release

O workflow `.github/workflows/arkhe-ui-packaging.yml` automatiza todo o pipeline:

- **Disparo manual (`workflow_dispatch`)**: gera artefatos de Web UI (`.tar.gz`), Windows (`.msi`, `.exe`), Linux (`.deb`, `.AppImage`) e Android (`.apk`) com manifesto unificado `SHA256SUMS` e `SHA256SUMS.json`. Opcionalmente publica uma GitHub Release quando `publish_release: true` e `release_tag` forem informados.
- **Tags de release (`arkhe-ui-v*`)**: compila Web UI, Windows (`.msi` + `.exe`), Linux (`.deb` + `.AppImage`) e Android (`.apk`), consolida o manifesto único com smoke test, atesta proveniência SLSA e publica a GitHub Release por meio de `.github/workflows/reusable-release-publish.yml`.
