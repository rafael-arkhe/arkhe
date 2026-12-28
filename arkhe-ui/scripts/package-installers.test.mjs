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

const VALID_MAGIC_HEADERS = Object.freeze({
  msi: Buffer.from([0xd0, 0xcf, 0x11, 0xe0]),
  exe: Buffer.from([0x4d, 0x5a]),
  deb: Buffer.from('!<arch>\n', 'ascii'),
  appimage: Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
  apk: Buffer.from([0x50, 0x4b, 0x03, 0x04]),
  'tar.gz': Buffer.from([0x1f, 0x8b]),
});

function makeValidPayload(kind, suffix = 'valid-payload') {
  const header = VALID_MAGIC_HEADERS[kind];
  if (!header) {
    throw new Error(`Tipo de fixture desconhecido: ${kind}`);
  }
  return Buffer.concat([header, Buffer.from(suffix, 'utf8')]);
}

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
    writeFileSync(msiPath, makeValidPayload('msi', 'fake-msi-payload'));
    writeFileSync(exePath, makeValidPayload('exe', 'fake-nsis-payload'));
    writeFileSync(debPath, makeValidPayload('deb', 'fake-deb-payload'));
    writeFileSync(appImagePath, makeValidPayload('appimage', 'fake-appimage-payload'));
    writeFileSync(apkPath, makeValidPayload('apk', 'fake-apk-payload'));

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
    writeFileSync(
      path.join(root, 'Arkhe_0.2.3_x64_pt-BR.msi'),
      makeValidPayload('msi', 'msi-only'),
    );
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
    writeFileSync(
      path.join(winSrc, 'Arkhe_0.2.3_x64_pt-BR.msi'),
      makeValidPayload('msi', 'fake-msi-payload'),
    );
    writeFileSync(
      path.join(winSrc, 'Arkhe_0.2.3_x64-setup.exe'),
      makeValidPayload('exe', 'fake-nsis-payload'),
    );
    collectAndManifest({
      inputDirs: [winSrc],
      outDir: winDir,
      requireTargets: ['msi', 'exe'],
      requireExtensions: ['.msi', '.exe'],
    });

    const linuxSrc = path.join(root, 'src-linux');
    mkdirSync(linuxSrc, { recursive: true });
    writeFileSync(
      path.join(linuxSrc, 'Arkhe_0.2.3_amd64.deb'),
      makeValidPayload('deb', 'fake-deb-payload'),
    );
    writeFileSync(
      path.join(linuxSrc, 'Arkhe_0.2.3_amd64.AppImage'),
      makeValidPayload('appimage', 'fake-appimage-payload'),
    );
    collectAndManifest({
      inputDirs: [linuxSrc],
      outDir: linuxDir,
      requireTargets: ['deb', 'appimage'],
      requireExtensions: ['.deb', '.appimage'],
    });

    const androidSrc = path.join(root, 'src-android');
    mkdirSync(androidSrc, { recursive: true });
    writeFileSync(
      path.join(androidSrc, 'app-universal-release.apk'),
      makeValidPayload('apk', 'fake-apk'),
    );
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
      writeFileSync(path.join(srcDir, fileName), makeValidPayload(target, `payload-${target}-valid`));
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
    writeFileSync(
      path.join(srcDir, 'Arkhe_0.2.3_x64_pt-BR.msi'),
      makeValidPayload('msi', 'msi-bytes'),
    );
    writeFileSync(
      path.join(srcDir, 'Arkhe_0.2.3_x64-setup.exe'),
      makeValidPayload('exe', 'exe-bytes'),
    );
    writeFileSync(
      path.join(srcDir, 'Arkhe_0.2.3_amd64.deb'),
      makeValidPayload('deb', 'deb-bytes'),
    );
    writeFileSync(
      path.join(srcDir, 'Arkhe_0.2.3_amd64.AppImage'),
      makeValidPayload('appimage', 'appimage-bytes'),
    );
    writeFileSync(
      path.join(srcDir, 'app-universal-release.apk'),
      makeValidPayload('apk', 'apk-bytes'),
    );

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

function createMinimalValidReleaseDir(root) {
  const srcDir = path.join(root, 'src-hardening');
  const outDir = path.join(root, 'release-hardening');
  mkdirSync(srcDir, { recursive: true });
  writeFileSync(
    path.join(srcDir, 'Arkhe_0.2.3_x64_pt-BR.msi'),
    makeValidPayload('msi', 'msi-hardening'),
  );
  writeFileSync(
    path.join(srcDir, 'app-universal-release.apk'),
    makeValidPayload('apk', 'apk-hardening'),
  );
  const { manifest, jsonPath, sumsPath } = collectAndManifest({
    inputDirs: [srcDir],
    outDir,
    requireTargets: ['msi', 'apk'],
    requireExtensions: ['.msi', '.apk'],
  });
  return { outDir, manifest, jsonPath, sumsPath };
}

function rewriteManifestAndSums(outDir, rawJson) {
  const jsonPath = path.join(outDir, 'SHA256SUMS.json');
  const sumsPath = path.join(outDir, 'SHA256SUMS');
  writeFileSync(jsonPath, rawJson, 'utf8');
  const parsed = JSON.parse(rawJson);
  const lines = parsed.artifacts.map((item) => `${item.sha256}  ${item.file}`);
  lines.push(`${sha256FileHex(jsonPath)}  SHA256SUMS.json`);
  writeFileSync(sumsPath, `${lines.join('\n')}\n`, 'utf8');
}

test('consumidor fail-closed: rejeita chaves duplicadas em SHA256SUMS.json (scanner JSON O(N))', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-dup-json-'));
  try {
    const { outDir, jsonPath } = createMinimalValidReleaseDir(root);
    const originalRaw = readFileSync(jsonPath, 'utf8');

    // 1. Chave duplicada na raiz
    const dupTopRaw = originalRaw.replace(
      `"version": "0.2.3",`,
      `"version": "0.2.3",\n  "version": "0.2.3",`,
    );
    rewriteManifestAndSums(outDir, dupTopRaw);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /chave duplicada/i,
      'chave duplicada na raiz do manifesto deve falhar fechado',
    );

    // 2. Chave duplicada aninhada com escape Unicode (\u0073ha256 === sha256)
    const dupNestedRaw = originalRaw.replace(
      /"sha256": "([0-9a-f]{64})"/,
      '"\\u0073ha256": "$1",\n      "sha256": "$1"',
    );
    rewriteManifestAndSums(outDir, dupNestedRaw);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /chave duplicada/i,
      'chave duplicada aninhada com escape Unicode deve falhar fechado',
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: bloqueia path traversal e nomes reservados no manifesto e na verificação', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-traversal-'));
  try {
    const { outDir, manifest } = createMinimalValidReleaseDir(root);
    const escapedPath = path.join(root, 'escaped.msi');
    writeFileSync(escapedPath, makeValidPayload('msi', 'escaped-payload'));
    const escapedSha = sha256FileHex(escapedPath);
    const escapedBytes = readFileSync(escapedPath).length;

    const badNames = [
      '../escaped.msi',
      '../outside.apk',
      'subdir/Arkhe_0.2.3_x64_pt-BR.msi',
      '/tmp/Arkhe_0.2.3_x64_pt-BR.msi',
      '..\\escaped.msi',
      'SHA256SUMS.json',
      'SHA256SUMS',
    ];

    const msiEntry = manifest.artifacts.find((item) => item.target === 'msi');
    const apkEntry = manifest.artifacts.find((item) => item.target === 'apk');
    assert.ok(msiEntry && apkEntry);

    for (const badFile of badNames) {
      const tampered = {
        ...manifest,
        artifacts: [
          {
            ...msiEntry,
            file: badFile,
            sha256: escapedSha,
            bytes: escapedBytes,
          },
        ],
      };
      assert.throws(
        () => validateUnifiedManifestContract(tampered),
        /caminho inválido|path traversal|nome de arquivo inválido|reservado/i,
        `entry.file inseguro (${badFile}) deve falhar fechado no contrato`,
      );
    }

    // Também deve falhar fechado em verifyManifestDir se gravado no disco
    const traversalManifest = {
      ...manifest,
      artifacts: [
        {
          ...msiEntry,
          file: '../escaped.msi',
          sha256: escapedSha,
          bytes: escapedBytes,
        },
        apkEntry,
      ],
    };
    rewriteManifestAndSums(outDir, `${JSON.stringify(traversalManifest, null, 2)}\n`);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /caminho inválido|path traversal|nome de arquivo inválido/i,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita arquivos extras, subdiretórios, symlinks e segredos no diretório de release', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-dir-hygiene-'));
  try {
    const { outDir } = createMinimalValidReleaseDir(root);

    // 1. Arquivo extra não listado no manifesto
    const extraPath = path.join(outDir, 'extra-unverified.bin');
    writeFileSync(extraPath, Buffer.from('extra'));
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /Arquivo extra não listado/i,
    );
    rmSync(extraPath);

    // 2. Subdiretório inesperado
    const subDir = path.join(outDir, 'unexpected-subdir');
    mkdirSync(subDir);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /não é arquivo regular|subdiretório|inesperada/i,
    );
    rmSync(subDir, { recursive: true, force: true });

    // 3. Arquivo sensível/segredo (.env, .pem, credenciais, bancos locais)
    for (const secretName of [
      '.env',
      '.env.local',
      'signing-key.pem',
      'key.private.pem',
      'android-release.keystore',
      'credentials.json',
      'accounts.json',
      'intra.sqlite',
    ]) {
      const secretPath = path.join(outDir, secretName);
      writeFileSync(secretPath, 'SECRET=1\n', 'utf8');
      assert.throws(
        () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
        /segredo|sensível/i,
        `arquivo sensível ${secretName} deve falhar fechado`,
      );
      rmSync(secretPath);
    }

    // 4. Symlink no diretório de release (apontando para arquivo externo)
    const outsideFile = path.join(root, 'outside.txt');
    writeFileSync(outsideFile, 'outside', 'utf8');
    const linkPath = path.join(outDir, 'sneaky-link.txt');
    symlinkSync(outsideFile, linkPath);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /symlink/i,
    );
    rmSync(linkPath);

    // 5. Symlink substituindo um artefato listado no manifesto
    const msiPath = path.join(outDir, 'Arkhe_0.2.3_x64_pt-BR.msi');
    const msiBytes = readFileSync(msiPath);
    const externalMsi = path.join(root, 'external-copy.msi');
    writeFileSync(externalMsi, msiBytes);
    rmSync(msiPath);
    symlinkSync(externalMsi, msiPath);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /symlink/i,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita linhas duplicadas em SHA256SUMS (seenSumsFiles)', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-seen-sums-'));
  try {
    const { outDir, sumsPath } = createMinimalValidReleaseDir(root);
    const originalLines = readFileSync(sumsPath, 'utf8')
      .split(/\r?\n/)
      .filter(Boolean);
    assert.equal(originalLines.length, 3);

    // Mantém exatamente 3 linhas, mas duplica SHA256SUMS.json e omite um artefato
    const jsonLine = originalLines.find((l) => l.endsWith('  SHA256SUMS.json'));
    const firstArtifactLine = originalLines.find((l) => !l.endsWith('  SHA256SUMS.json'));
    assert.ok(jsonLine && firstArtifactLine);
    writeFileSync(sumsPath, `${[firstArtifactLine, jsonLine, jsonLine].join('\n')}\n`, 'utf8');

    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /duplicado em SHA256SUMS/i,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: exige schema e schemaVersion obrigatórios no manifesto', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-schema-req-'));
  try {
    const { outDir, manifest } = createMinimalValidReleaseDir(root);

    const withoutSchema = { ...manifest };
    delete withoutSchema.schema;
    assert.throws(
      () => validateUnifiedManifestContract(withoutSchema),
      /Schema de manifesto inválido ou ausente/i,
    );

    const withoutSchemaVersion = { ...manifest };
    delete withoutSchemaVersion.schemaVersion;
    assert.throws(
      () => validateUnifiedManifestContract(withoutSchemaVersion),
      /schemaVersion inválido ou ausente/i,
    );

    rewriteManifestAndSums(outDir, `${JSON.stringify(withoutSchema, null, 2)}\n`);
    assert.throws(
      () => verifyManifestDir(outDir, ['.msi', '.apk'], ['msi', 'apk']),
      /Schema de manifesto inválido ou ausente/i,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('consumidor fail-closed: rejeita magic bytes forjados ou truncados em buildSmokeTests e verifyManifestDir', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-magic-bytes-'));
  try {
    const cases = [
      {
        fileName: 'Arkhe_0.2.3_x64_pt-BR.msi',
        target: 'msi',
        ext: '.msi',
        truncated: Buffer.from([0xd0, 0xcf]),
      },
      {
        fileName: 'Arkhe_0.2.3_x64-setup.exe',
        target: 'exe',
        ext: '.exe',
        truncated: Buffer.from([0x4d]),
      },
      {
        fileName: 'Arkhe_0.2.3_amd64.deb',
        target: 'deb',
        ext: '.deb',
        truncated: Buffer.from('!<ar'),
      },
      {
        fileName: 'Arkhe_0.2.3_amd64.AppImage',
        target: 'appimage',
        ext: '.appimage',
        truncated: Buffer.from([0x7f, 0x45]),
      },
      {
        fileName: 'app-universal-release.apk',
        target: 'apk',
        ext: '.apk',
        truncated: Buffer.from([0x50, 0x4b]),
      },
      {
        fileName: 'arkhe-web-ui-0.2.3.tar.gz',
        target: 'web-ui',
        ext: '.tar.gz',
        truncated: Buffer.from([0x1f]),
      },
    ];

    for (const item of cases) {
      // 1. Cabeçalho forjado em collectAndManifest (buildSmokeTests)
      const forgedSrc = path.join(root, `forged-${item.target}`);
      mkdirSync(forgedSrc, { recursive: true });
      writeFileSync(path.join(forgedSrc, item.fileName), Buffer.from('NOT-A-VALID-BINARY-HEADER'));
      assert.throws(
        () =>
          collectAndManifest({
            inputDirs: [forgedSrc],
            outDir: path.join(root, `out-forged-${item.target}`),
            requireTargets: [item.target],
          }),
        /magic bytes|cabeçalho/i,
        `collectAndManifest deve rejeitar magic bytes forjados em ${item.fileName}`,
      );

      // 2. Cabeçalho truncado em collectAndManifest (buildSmokeTests)
      const truncSrc = path.join(root, `trunc-${item.target}`);
      mkdirSync(truncSrc, { recursive: true });
      writeFileSync(path.join(truncSrc, item.fileName), item.truncated);
      assert.throws(
        () =>
          collectAndManifest({
            inputDirs: [truncSrc],
            outDir: path.join(root, `out-trunc-${item.target}`),
            requireTargets: [item.target],
          }),
        /magic bytes|truncado|cabeçalho/i,
        `collectAndManifest deve rejeitar cabeçalho truncado em ${item.fileName}`,
      );

      // 3. Cabeçalho forjado em verifyManifestDir mesmo com SHA-256 e bytes recalculados
      const verifyDir = path.join(root, `verify-forged-${item.target}`);
      mkdirSync(verifyDir, { recursive: true });
      const forgedPayload = Buffer.from('FORGED-CONTENT-WITH-MATCHING-SHA256');
      const artifactPath = path.join(verifyDir, item.fileName);
      writeFileSync(artifactPath, forgedPayload);
      const forgedSha = sha256FileHex(artifactPath);
      const family = item.target === 'web-ui' ? 'web-ui' : 'desktop-mobile';
      const forgedManifest = {
        schema: UNIFIED_MANIFEST_SCHEMA,
        schemaVersion: RELEASE_MANIFEST_SCHEMA_VERSION,
        productName: 'Arkhe',
        version: '0.2.3',
        identifier: 'org.arkhe-os.arkhe',
        targets: [item.target],
        interfaceFamilies: [family],
        smokeTests: {
          [family]: {
            status: 'pass',
            command: 'node scripts/package-installers.mjs --verify',
            artifactsChecked: 1,
          },
        },
        artifacts: [
          {
            file: item.fileName,
            target: item.target,
            family,
            extension: item.ext,
            bytes: forgedPayload.length,
            sha256: forgedSha,
          },
        ],
      };
      rewriteManifestAndSums(verifyDir, `${JSON.stringify(forgedManifest, null, 2)}\n`);
      assert.throws(
        () => verifyManifestDir(verifyDir, [item.ext], [item.target]),
        /magic bytes|cabeçalho/i,
        `verifyManifestDir deve rejeitar magic bytes forjados em ${item.fileName} mesmo com SHA-256 coincidente`,
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
