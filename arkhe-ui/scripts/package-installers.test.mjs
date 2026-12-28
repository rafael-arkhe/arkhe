import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  collectAndManifest,
  INTERFACE_FAMILIES,
  RELEASE_MANIFEST_SCHEMA_VERSION,
  RELEASE_TARGETS,
  runReleaseSmokeTest,
  SUPPORTED_EXTENSIONS,
  sha256FileHex,
  UNIFIED_MANIFEST_SCHEMA,
  verifyManifestDir,
} from './package-installers.mjs';
import {
  validateUnifiedManifestContract,
  validateUnifiedReleaseManifest,
} from './release-manifest-contract.mjs';

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(UI_ROOT, '..');

function createFixtureWebUiDir(baseDir) {
  const webUiDir = path.join(baseDir, 'dist-app-fixture');
  const assetsDir = path.join(webUiDir, 'assets');
  mkdirSync(assetsDir, { recursive: true });
  writeFileSync(
    path.join(webUiDir, 'index.html'),
    '<!doctype html><html lang="pt-BR"><head><title>Arkhe UI</title></head><body><div id="root"></div></body></html>\n',
    'utf8',
  );
  writeFileSync(path.join(assetsDir, 'index-fixture.js'), 'export const arkheReady = true;\n');
  writeFileSync(path.join(assetsDir, 'index-fixture.css'), 'body { color: #111; }\n');
  return webUiDir;
}

test('coleta artefatos Web UI, Windows, Linux e Android, gera SHA256SUMS/SHA256SUMS.json e valida integridade', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-test-'));
  try {
    const msiPath = path.join(root, 'Arkhe_0.2.3_x64_pt-BR.msi');
    const exePath = path.join(root, 'Arkhe_0.2.3_x64-setup.exe');
    const debPath = path.join(root, 'Arkhe_0.2.3_amd64.deb');
    const appImagePath = path.join(root, 'Arkhe_0.2.3_amd64.AppImage');
    const apkPath = path.join(root, 'app-universal-release.apk');
    const webUiDir = createFixtureWebUiDir(root);
    const destDir = path.join(root, 'dist');

    writeFileSync(path.join(root, 'ignored.txt'), 'ignorar');
    writeFileSync(msiPath, Buffer.from('fake-msi-payload'));
    writeFileSync(exePath, Buffer.from('fake-nsis-payload'));
    writeFileSync(debPath, Buffer.from('fake-deb-payload'));
    writeFileSync(appImagePath, Buffer.from('fake-appimage-payload'));
    writeFileSync(apkPath, Buffer.from('fake-apk-payload'));

    const { manifest, jsonPath, sumsPath } = collectAndManifest({
      inputDirs: [root],
      webUiDir,
      outDir: destDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });

    assert.equal(manifest.schemaVersion, RELEASE_MANIFEST_SCHEMA_VERSION);
    assert.equal(manifest.productName, 'Arkhe');
    assert.equal(manifest.identifier, 'org.arkhe-os.arkhe');
    assert.equal(manifest.artifacts.length, 6);
    assert.deepEqual(manifest.targets, [...RELEASE_TARGETS].sort());
    assert.ok(existsSync(jsonPath));
    assert.ok(existsSync(sumsPath));

    const verified = verifyManifestDir(
      destDir,
      ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
      RELEASE_TARGETS,
    );
    assert.equal(verified.artifacts.length, 6);
    assert.equal(
      verified.artifacts.find((a) => a.target === 'apk')?.sha256,
      sha256FileHex(apkPath),
    );
    assert.equal(
      verified.artifacts.find((a) => a.target === 'deb')?.sha256,
      sha256FileHex(debPath),
    );
    assert.equal(
      verified.artifacts.find((a) => a.target === 'appimage')?.sha256,
      sha256FileHex(appImagePath),
    );

    // Corromper um arquivo deve falhar fechado na verificação
    writeFileSync(path.join(destDir, 'app-universal-release.apk'), Buffer.from('corrupted'));
    assert.throws(
      () => verifyManifestDir(destDir, ['.apk'], ['apk']),
      /SHA-256 divergente|Tamanho divergente/,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('falha fechado quando extensão obrigatória está ausente', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-missing-'));
  try {
    writeFileSync(path.join(root, 'Arkhe_0.2.3_x64_pt-BR.msi'), Buffer.from('msi-only'));
    assert.throws(
      () =>
        collectAndManifest({
          inputDirs: [root],
          outDir: path.join(root, 'out'),
          requireExtensions: ['.msi', '.exe'],
        }),
      /Extensão obrigatória ausente: \.exe/,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('package.json declara todos os scripts de empacotamento Tauri esperados', () => {
  const pkg = JSON.parse(readFileSync(path.join(UI_ROOT, 'package.json'), 'utf8'));
  const scripts = pkg.scripts ?? {};

  assert.equal(scripts['tauri:build'], 'tauri build');
  assert.equal(scripts['tauri:build:windows'], 'tauri build --bundles msi,nsis');
  assert.equal(scripts['tauri:build:linux'], 'tauri build --bundles deb,appimage');
  assert.equal(scripts['tauri:android:init'], 'tauri android init');
  assert.equal(scripts['tauri:android:build'], 'tauri android build --apk');
  assert.equal(scripts['package:installers'], 'node scripts/package-installers.mjs');
});

test('consolida artefatos de Web UI, Windows, Linux e Android distintos ignorando manifestos parciais', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-multi-'));
  try {
    const webDir = path.join(root, 'web-ui');
    const winDir = path.join(root, 'windows');
    const linuxDir = path.join(root, 'linux');
    const androidDir = path.join(root, 'android');
    const releaseDir = path.join(root, 'release');

    const webUiBuild = createFixtureWebUiDir(root);
    collectAndManifest({
      inputDirs: [],
      webUiDir: webUiBuild,
      outDir: webDir,
      requireTargets: ['web-ui'],
      requireExtensions: ['.tar.gz'],
    });

    const winSrc = path.join(root, 'src-win');
    mkdirSync(winSrc, { recursive: true });
    writeFileSync(path.join(winSrc, 'Arkhe_0.2.3_x64_pt-BR.msi'), Buffer.from('fake-msi-payload'));
    writeFileSync(path.join(winSrc, 'Arkhe_0.2.3_x64-setup.exe'), Buffer.from('fake-nsis-payload'));
    collectAndManifest({
      inputDirs: [winSrc],
      outDir: winDir,
      requireTargets: ['msi', 'exe'],
      requireExtensions: ['.msi', '.exe'],
    });

    const linuxSrc = path.join(root, 'src-linux');
    mkdirSync(linuxSrc, { recursive: true });
    writeFileSync(path.join(linuxSrc, 'Arkhe_0.2.3_amd64.deb'), Buffer.from('fake-deb-payload'));
    writeFileSync(
      path.join(linuxSrc, 'Arkhe_0.2.3_amd64.AppImage'),
      Buffer.from('fake-appimage-payload'),
    );
    collectAndManifest({
      inputDirs: [linuxSrc],
      outDir: linuxDir,
      requireTargets: ['deb', 'appimage'],
      requireExtensions: ['.deb', '.appimage'],
    });

    const androidSrc = path.join(root, 'src-android');
    mkdirSync(androidSrc, { recursive: true });
    writeFileSync(path.join(androidSrc, 'app-universal-release.apk'), Buffer.from('fake-apk'));
    collectAndManifest({
      inputDirs: [androidSrc],
      outDir: androidDir,
      requireTargets: ['apk'],
      requireExtensions: ['.apk'],
    });

    const { manifest } = collectAndManifest({
      inputDirs: [webDir, winDir, linuxDir, androidDir],
      outDir: releaseDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });

    assert.equal(manifest.artifacts.length, 6);
    const verified = verifyManifestDir(
      releaseDir,
      ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
      RELEASE_TARGETS,
    );
    assert.deepEqual(verified.artifacts.map((item) => item.target).sort(), [
      'apk',
      'appimage',
      'deb',
      'exe',
      'msi',
      'web-ui',
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor: falha fechado se qualquer target unificado (msi, exe, deb, appimage, apk, web-ui) ou verificacao SHA-256 do manifesto for removida', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-consumer-'));
  try {
    const srcDir = path.join(root, 'src');
    mkdirSync(srcDir, { recursive: true });
    const webUiDir = createFixtureWebUiDir(root);

    const fixtureFiles = {
      msi: 'Arkhe_0.2.3_x64_pt-BR.msi',
      exe: 'Arkhe_0.2.3_x64-setup.exe',
      deb: 'Arkhe_0.2.3_amd64.deb',
      appimage: 'Arkhe_0.2.3_amd64.AppImage',
      apk: 'app-universal-release.apk',
    };
    for (const [target, fileName] of Object.entries(fixtureFiles)) {
      writeFileSync(path.join(srcDir, fileName), Buffer.from(`payload-${target}-valid`));
    }

    const releaseDir = path.join(root, 'release');
    const { manifest, jsonPath, sumsPath } = collectAndManifest({
      inputDirs: [srcDir],
      webUiDir,
      outDir: releaseDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });

    // 1. Contrato completo passa no smoke test integrado
    const smoke = runReleaseSmokeTest({
      webUiDir,
      manifestDir: releaseDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });
    assert.equal(smoke.ok, true);
    assert.deepEqual(smoke.manifest.targets, [...RELEASE_TARGETS].sort());

    // 2. Remover QUALQUER um dos 6 alvos canônicos deve falhar fechado
    for (const omittedTarget of RELEASE_TARGETS) {
      const partialManifest = {
        ...manifest,
        targets: manifest.targets.filter((target) => target !== omittedTarget),
        artifacts: manifest.artifacts.filter((entry) => entry.target !== omittedTarget),
      };
      assert.throws(
        () => validateUnifiedReleaseManifest(partialManifest, RELEASE_TARGETS),
        new RegExp(`Alvo obrigatório ausente no manifesto: ${omittedTarget}`),
        `remover alvo ${omittedTarget} deve falhar fechado`,
      );
    }

    // 3. Adulteração de SHA-256 em SHA256SUMS.json deve falhar fechado
    const originalJson = readFileSync(jsonPath, 'utf8');
    const tamperedManifest = JSON.parse(originalJson);
    const firstArtifact = tamperedManifest.artifacts[0];
    const flippedPrefix = firstArtifact.sha256.startsWith('0') ? 'f' : '0';
    firstArtifact.sha256 = `${flippedPrefix}${firstArtifact.sha256.slice(1)}`;
    writeFileSync(jsonPath, `${JSON.stringify(tamperedManifest, null, 2)}\n`, 'utf8');
    assert.throws(
      () => verifyManifestDir(releaseDir, [], RELEASE_TARGETS),
      /SHA-256 divergente/,
      'adulteração de SHA-256 no manifesto deve falhar fechado',
    );
    writeFileSync(jsonPath, originalJson, 'utf8');

    // 4. Remover SHA256SUMS deve falhar fechado
    rmSync(sumsPath);
    assert.throws(
      () => verifyManifestDir(releaseDir, [], RELEASE_TARGETS),
      /Arquivo de checksums ausente/,
      'ausência de SHA256SUMS deve falhar fechado',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('smoke test automatizado valida Web UI buildada, alvos tauri.conf.json e integridade do manifesto unificado', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-smoke-'));
  try {
    const srcDir = path.join(root, 'src');
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(path.join(srcDir, 'Arkhe_0.2.3_x64_pt-BR.msi'), Buffer.from('msi-bytes'));
    writeFileSync(path.join(srcDir, 'Arkhe_0.2.3_x64-setup.exe'), Buffer.from('exe-bytes'));
    writeFileSync(path.join(srcDir, 'Arkhe_0.2.3_amd64.deb'), Buffer.from('deb-bytes'));
    writeFileSync(path.join(srcDir, 'Arkhe_0.2.3_amd64.AppImage'), Buffer.from('appimage-bytes'));
    writeFileSync(path.join(srcDir, 'app-universal-release.apk'), Buffer.from('apk-bytes'));

    // Usa dist-app real se já estiver buildado; caso contrário usa fixture válida.
    const realDistApp = path.join(UI_ROOT, 'dist-app');
    const webUiDir = existsSync(path.join(realDistApp, 'index.html'))
      ? realDistApp
      : createFixtureWebUiDir(root);

    const releaseDir = path.join(root, 'release');
    collectAndManifest({
      inputDirs: [srcDir],
      webUiDir,
      outDir: releaseDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });

    const result = runReleaseSmokeTest({
      webUiDir,
      manifestDir: releaseDir,
      requireTargets: RELEASE_TARGETS,
      requireExtensions: ['.msi', '.exe', '.deb', '.appimage', '.apk', '.tar.gz'],
    });
    assert.equal(result.ok, true);
    assert.equal(result.webUi?.entrypoint, 'index.html');
    assert.ok((result.webUi?.fileCount ?? 0) >= 3);
    assert.ok(result.tauri.targets.includes('deb'));
    assert.ok(result.tauri.targets.includes('appimage'));
    assert.equal(result.manifest.artifacts.length, 6);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('workflow arkhe-ui-packaging.yml declara jobs Web UI, Windows, Linux, Android, consolidacao de manifesto e guardrails', () => {
  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-packaging.yml');
  assert.ok(existsSync(workflowPath), 'workflow arkhe-ui-packaging.yml deve existir');
  const raw = readFileSync(workflowPath, 'utf8');

  assert.match(raw, /workflow_dispatch:/);
  assert.match(raw, /arkhe-ui-v\*/);
  assert.match(raw, /package-web-ui:/);
  assert.match(raw, /package-linux:/);
  assert.match(raw, /package-windows:/);
  assert.match(raw, /package-android:/);
  assert.match(raw, /runs-on:\s*windows-latest/);
  assert.match(raw, /runs-on:\s*ubuntu-24\.04/);
  assert.match(raw, /runs-on:\s*ubuntu-latest/);
  assert.match(raw, /npm run build:app/);
  assert.match(raw, /tauri:build:linux/);
  assert.match(raw, /tauri:build:windows/);
  assert.match(raw, /tauri android init --ci/);
  assert.match(raw, /tauri android build --apk/);
  assert.match(raw, /reusable-release-publish\.yml/);
  assert.match(raw, /timeout-minutes:/);

  const prepareStart = raw.indexOf('  prepare-release:');
  const publishStart = raw.indexOf('  publish-release:');
  assert.ok(prepareStart !== -1 && publishStart > prepareStart);

  const prepareBlock = raw.slice(prepareStart, publishStart);
  const publishBlock = raw.slice(publishStart);

  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-web-ui-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-windows-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-linux-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-android-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /--require-targets\s+msi,exe,deb,appimage,apk,web-ui/);
  assert.match(prepareBlock, /--require-extensions\s+\.msi,\.exe,\.apk,\.deb,\.appimage,\.tar\.gz/);
  assert.match(prepareBlock, /--require-families\s+desktop-mobile,web-ui/);
  assert.match(prepareBlock, /--smoke/);
  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-release-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /permissions:\s*\n\s+contents:\s*read/);
  assert.doesNotMatch(prepareBlock, /contents:\s*write/);

  assert.match(
    publishBlock,
    /artifact_pattern:\s*arkhe-ui-installers-release-\$\{\{\s*github\.sha\s*\}\}/,
  );
  assert.doesNotMatch(publishBlock, /artifact_pattern:\s*arkhe-ui-installers-\*-/);
});

test('workflow arkhe-ui-ci.yml mantém gatilhos de tag WASM disjuntos entre publishers', () => {
  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-ci.yml');
  assert.ok(existsSync(workflowPath), 'workflow arkhe-ui-ci.yml deve existir');
  const raw = readFileSync(workflowPath, 'utf8');

  assert.match(raw, /node --test scripts\/package-installers\.test\.mjs/);

  const signedStart = raw.indexOf('  publish-wasm-release:');
  const chromaticStart = raw.indexOf('  chromatic:');
  const prebuiltPrepStart = raw.indexOf('  prepare-wasm-prebuilt-release:');
  const prebuiltPubStart = raw.indexOf('  publish-wasm-prebuilt:');
  const tauriTestsStart = raw.indexOf('  tauri-tests:');

  assert.ok(
    signedStart !== -1 &&
      chromaticStart > signedStart &&
      prebuiltPrepStart > chromaticStart &&
      prebuiltPubStart > prebuiltPrepStart &&
      tauriTestsStart > prebuiltPubStart,
  );

  const signedBlock = raw.slice(signedStart, chromaticStart);
  const prebuiltPrepBlock = raw.slice(prebuiltPrepStart, prebuiltPubStart);
  const prebuiltPubBlock = raw.slice(prebuiltPubStart, tauriTestsStart);

  assert.match(
    signedBlock,
    /if:\s*github\.event_name != 'pull_request' && startsWith\(github\.ref, 'refs\/tags\/arkhe-verify-wasm-v'\)/,
  );
  assert.match(
    prebuiltPrepBlock,
    /if:\s*github\.event_name == 'push' && \(github\.ref == 'refs\/heads\/main' \|\| startsWith\(github\.ref, 'refs\/tags\/v'\)\)/,
  );
  assert.match(
    prebuiltPubBlock,
    /if:\s*github\.event_name == 'push' && \(github\.ref == 'refs\/heads\/main' \|\| startsWith\(github\.ref, 'refs\/tags\/v'\)\)/,
  );
  assert.doesNotMatch(prebuiltPrepBlock, /startsWith\(github\.ref, 'refs\/tags\/'\)/);
  assert.doesNotMatch(prebuiltPubBlock, /startsWith\(github\.ref, 'refs\/tags\/'\)/);
});

test('workflow reusable-release-publish.yml falha fechado em colisões de arquivos entre artefatos', () => {
  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'reusable-release-publish.yml');
  assert.ok(existsSync(workflowPath), 'workflow reusable-release-publish.yml deve existir');
  const raw = readFileSync(workflowPath, 'utf8');

  assert.match(raw, /path:\s*release-staging/);
  assert.match(raw, /merge-multiple:\s*false/);
  assert.doesNotMatch(raw, /merge-multiple:\s*true/);
  assert.match(raw, /if \[\[ "\$rel_file" == "\$CHECKSUM_FILENAME" \]\]; then/);
  assert.match(raw, /if \[\[ -e "\$dest_path" \]\]; then/);
  assert.match(raw, /Colisao de arquivo detectada/);
});

test('test_package_installers_enforces_web_ui_and_linux_deb_appimage_sha256', () => {
  assert.equal(INTERFACE_FAMILIES.length, 6);
  for (const ext of ['.apk', '.msi', '.exe', '.deb', '.appimage', '.tar.gz', '.zip']) {
    assert.ok(SUPPORTED_EXTENSIONS.has(ext), `SUPPORTED_EXTENSIONS deve incluir ${ext}`);
  }

  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-unified-ui-test-'));
  try {
    const linuxDir = path.join(root, 'linux');
    const webUiDir = path.join(root, 'dist-app');
    const outDir = path.join(root, 'release');
    mkdirSync(linuxDir, { recursive: true });
    mkdirSync(path.join(webUiDir, 'assets'), { recursive: true });

    const debPath = path.join(linuxDir, 'arkhe_0.2.3_amd64.deb');
    const appImagePath = path.join(linuxDir, 'Arkhe_0.2.3_amd64.AppImage');
    writeFileSync(debPath, Buffer.from('!<arch>\nfake-deb-payload'));
    writeFileSync(appImagePath, Buffer.from('\x7fELFfake-appimage-payload'));
    writeFileSync(
      path.join(webUiDir, 'index.html'),
      '<!doctype html><html lang="pt-BR"><title>Arkhe</title></html>\n',
    );
    writeFileSync(path.join(webUiDir, 'assets', 'app.js'), 'export const arkhe = true;\n');

    const { manifest, jsonPath, sumsPath } = collectAndManifest({
      inputDirs: [linuxDir],
      webUiDir,
      outDir,
      requireExtensions: ['.deb', '.appimage', '.tar.gz'],
      requireFamilies: ['desktop-mobile', 'web-ui'],
    });

    assert.equal(manifest.schema, UNIFIED_MANIFEST_SCHEMA);
    assert.equal(manifest.schemaVersion, 1);
    assert.deepEqual(manifest.interfaceFamilies, ['desktop-mobile', 'web-ui']);
    assert.equal(manifest.smokeTests['desktop-mobile']?.status, 'pass');
    assert.equal(manifest.smokeTests['web-ui']?.status, 'pass');
    assert.equal(manifest.artifacts.length, 3);
    assert.ok(existsSync(jsonPath));
    assert.ok(existsSync(sumsPath));

    const debEntry = manifest.artifacts.find((a) => a.extension === '.deb');
    const appImageEntry = manifest.artifacts.find((a) => a.extension === '.appimage');
    const webUiEntry = manifest.artifacts.find((a) => a.family === 'web-ui');
    assert.ok(debEntry && appImageEntry && webUiEntry);
    assert.equal(debEntry.sha256, sha256FileHex(debPath));
    assert.equal(appImageEntry.sha256, sha256FileHex(appImagePath));
    assert.equal(webUiEntry.sha256, sha256FileHex(path.join(outDir, webUiEntry.file)));

    const verified = verifyManifestDir(outDir, ['.deb', '.appimage', '.tar.gz'], {
      requireFamilies: ['desktop-mobile', 'web-ui'],
      requireSmokeTests: true,
    });
    assert.equal(verified.artifacts.length, 3);

    // Falha fechada quando diretório Web UI não tem index.html
    const badWebDir = path.join(root, 'bad-web-ui');
    mkdirSync(badWebDir, { recursive: true });
    assert.throws(
      () =>
        collectAndManifest({
          inputDirs: [linuxDir],
          webUiDir: badWebDir,
          outDir: path.join(root, 'bad-out'),
        }),
      /index\.html ausente/,
    );

    // Falha fechada quando um artefato .deb é corrompido
    writeFileSync(path.join(outDir, debEntry.file), Buffer.from('corrupted-deb'));
    assert.throws(
      () =>
        verifyManifestDir(outDir, ['.deb', '.appimage', '.tar.gz'], {
          requireFamilies: ['desktop-mobile', 'web-ui'],
          requireSmokeTests: true,
        }),
      /SHA-256 divergente|Tamanho divergente/,
    );

    // Alinhamento de tauri.conf.json e workflow arkhe-ui-packaging.yml
    const tauriConf = JSON.parse(
      readFileSync(path.join(UI_ROOT, 'src-tauri', 'tauri.conf.json'), 'utf8'),
    );
    assert.ok(tauriConf.bundle?.targets?.includes('deb'));
    assert.ok(tauriConf.bundle?.targets?.includes('appimage'));
    assert.ok(tauriConf.bundle?.linux?.deb);
    assert.ok(tauriConf.bundle?.linux?.appimage);

    const workflowRaw = readFileSync(
      path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-packaging.yml'),
      'utf8',
    );
    assert.match(workflowRaw, /package-linux:/);
    assert.match(workflowRaw, /package-web-ui:/);
    assert.match(workflowRaw, /tauri:build:linux/);
    assert.match(workflowRaw, /--web-ui-dir\s+dist-app/);
    assert.match(
      workflowRaw,
      /--require-extensions\s+\.msi,\.exe,\.apk,\.deb,\.appimage,\.tar\.gz/,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function createValidReleaseFixture(root) {
  const srcDir = path.join(root, 'src');
  const releaseDir = path.join(root, 'release');
  mkdirSync(srcDir, { recursive: true });
  writeFileSync(path.join(srcDir, 'Arkhe_0.2.3_x64_pt-BR.msi'), Buffer.from('fake-msi-payload'));
  writeFileSync(path.join(srcDir, 'app-universal-release.apk'), Buffer.from('fake-apk-payload'));
  const result = collectAndManifest({
    inputDirs: [srcDir],
    outDir: releaseDir,
    requireTargets: ['msi', 'apk'],
    requireExtensions: ['.msi', '.apk'],
  });
  return { ...result, releaseDir };
}

test('consumidor fail-closed: rejeita path traversal (../outside.apk) em verifyManifestDir e validateUnifiedManifestContract', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-traversal-'));
  try {
    const { manifest, releaseDir, jsonPath, sumsPath } = createValidReleaseFixture(root);
    const outsidePayload = Buffer.from('outside-apk-payload');
    const outsidePath = path.join(root, 'outside.apk');
    writeFileSync(outsidePath, outsidePayload);

    const traversalManifest = {
      ...manifest,
      artifacts: manifest.artifacts.map((entry) =>
        entry.target === 'apk'
          ? {
              ...entry,
              file: '../outside.apk',
              bytes: outsidePayload.length,
              sha256: sha256FileHex(outsidePath),
            }
          : entry,
      ),
    };

    assert.throws(
      () => validateUnifiedManifestContract(traversalManifest, { requireTargets: ['msi', 'apk'] }),
      /traversal|inválido|caminho/i,
      'validateUnifiedManifestContract deve rejeitar ../outside.apk',
    );

    rmSync(path.join(releaseDir, 'app-universal-release.apk'));
    writeFileSync(jsonPath, `${JSON.stringify(traversalManifest, null, 2)}\n`, 'utf8');
    const sumsLines = [
      ...traversalManifest.artifacts.map((item) => `${item.sha256}  ${item.file}`),
      `${sha256FileHex(jsonPath)}  SHA256SUMS.json`,
    ];
    writeFileSync(sumsPath, `${sumsLines.join('\n')}\n`, 'utf8');

    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /traversal|inválido|caminho|fora do diretório/i,
      'verifyManifestDir deve rejeitar path traversal ../outside.apk',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita arquivo extra não listado (unlisted_backdoor.exe) no diretório de release', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-extra-'));
  try {
    const { releaseDir } = createValidReleaseFixture(root);
    writeFileSync(path.join(releaseDir, 'unlisted_backdoor.exe'), Buffer.from('malicious-payload'));

    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /extra|não listado|inesperad/i,
      'verifyManifestDir deve rejeitar arquivo extra não listado no manifesto',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita arquivos sensíveis (credentials.json, key.private.pem), subdiretórios e symlinks no diretório de release', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-secrets-'));
  try {
    const { releaseDir } = createValidReleaseFixture(root);

    for (const secretName of ['credentials.json', 'key.private.pem', 'accounts.json', '.env.local']) {
      const secretPath = path.join(releaseDir, secretName);
      writeFileSync(secretPath, 'sensitive-data', 'utf8');
      assert.throws(
        () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
        /sensível|segredo|não permitido/i,
        `verifyManifestDir deve rejeitar arquivo sensível ${secretName}`,
      );
      rmSync(secretPath);
    }

    // Subdiretório inesperado
    const unexpectedDir = path.join(releaseDir, 'nested-dir');
    mkdirSync(unexpectedDir);
    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /subdiretório|não-arquivo|inesperad/i,
      'verifyManifestDir deve rejeitar subdiretório inesperado',
    );
    rmSync(unexpectedDir, { recursive: true, force: true });

    // Symlink no diretório de release
    const externalFile = path.join(root, 'external-target.txt');
    writeFileSync(externalFile, 'external', 'utf8');
    const symlinkPath = path.join(releaseDir, 'link-extra.bin');
    symlinkSync(externalFile, symlinkPath);
    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /symlink/i,
      'verifyManifestDir deve rejeitar symlinks no diretório de release',
    );
    rmSync(symlinkPath);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita linha duplicada em SHA256SUMS omitindo um instalador', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-dup-sums-'));
  try {
    const { manifest, releaseDir, jsonPath, sumsPath } = createValidReleaseFixture(root);
    const msiEntry = manifest.artifacts.find((entry) => entry.target === 'msi');
    assert.ok(msiEntry);

    // Mantém a mesma quantidade total de linhas (3), mas duplica o .msi e omite o .apk
    const forgedSums = [
      `${msiEntry.sha256}  ${msiEntry.file}`,
      `${msiEntry.sha256}  ${msiEntry.file}`,
      `${sha256FileHex(jsonPath)}  SHA256SUMS.json`,
    ];
    writeFileSync(sumsPath, `${forgedSums.join('\n')}\n`, 'utf8');

    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /duplicad|SHA256SUMS/i,
      'verifyManifestDir deve rejeitar linha duplicada em SHA256SUMS omitindo um artefato',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita omissão de schema ou schemaVersion em validateUnifiedManifestContract', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-schema-'));
  try {
    const { manifest } = createValidReleaseFixture(root);

    const withoutSchema = { ...manifest };
    delete withoutSchema.schema;
    assert.throws(
      () => validateUnifiedManifestContract(withoutSchema, { requireTargets: ['msi', 'apk'] }),
      /Schema de manifesto/i,
      'validateUnifiedManifestContract deve rejeitar schema ausente (undefined)',
    );

    const withoutSchemaVersion = { ...manifest };
    delete withoutSchemaVersion.schemaVersion;
    assert.throws(
      () =>
        validateUnifiedManifestContract(withoutSchemaVersion, { requireTargets: ['msi', 'apk'] }),
      /schemaVersion/i,
      'validateUnifiedManifestContract deve rejeitar schemaVersion ausente (undefined)',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita chave JSON duplicada em SHA256SUMS.json', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-dup-json-'));
  try {
    const { releaseDir, jsonPath, sumsPath } = createValidReleaseFixture(root);
    const originalJson = readFileSync(jsonPath, 'utf8');
    const originalSums = readFileSync(sumsPath, 'utf8');

    // Injeta chave "schema" duplicada no objeto raiz de SHA256SUMS.json
    const dupRootJson = originalJson.replace(
      `"schema": "${UNIFIED_MANIFEST_SCHEMA}",`,
      `"schema": "forged-schema/v0",\n  "schema": "${UNIFIED_MANIFEST_SCHEMA}",`,
    );
    assert.notEqual(dupRootJson, originalJson);
    writeFileSync(jsonPath, dupRootJson, 'utf8');
    const updatedSums = originalSums.replace(
      /[0-9a-f]{64}  SHA256SUMS\.json/,
      `${sha256FileHex(jsonPath)}  SHA256SUMS.json`,
    );
    writeFileSync(sumsPath, updatedSums, 'utf8');

    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /chave.*duplicad|duplicad.*chave/i,
      'verifyManifestDir deve rejeitar chave JSON duplicada no objeto raiz de SHA256SUMS.json',
    );

    // Injeta chave duplicada com escape Unicode (\u0073ha256) dentro de objeto aninhado em artifacts
    const dupNestedJson = originalJson.replace(
      /"sha256": "([0-9a-f]{64})"/,
      '"\\u0073ha256": "0000000000000000000000000000000000000000000000000000000000000000",\n      "sha256": "$1"',
    );
    assert.notEqual(dupNestedJson, originalJson);
    writeFileSync(jsonPath, dupNestedJson, 'utf8');
    const updatedNestedSums = originalSums.replace(
      /[0-9a-f]{64}  SHA256SUMS\.json/,
      `${sha256FileHex(jsonPath)}  SHA256SUMS.json`,
    );
    writeFileSync(sumsPath, updatedNestedSums, 'utf8');

    assert.throws(
      () => verifyManifestDir(releaseDir, ['.msi', '.apk'], ['msi', 'apk']),
      /chave.*duplicad|duplicad.*chave/i,
      'verifyManifestDir deve rejeitar chave JSON duplicada em objeto aninhado de SHA256SUMS.json',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
