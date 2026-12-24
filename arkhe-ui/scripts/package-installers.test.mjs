import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  collectAndManifest,
  INTERFACE_FAMILIES,
  SUPPORTED_EXTENSIONS,
  sha256FileHex,
  UNIFIED_MANIFEST_SCHEMA,
  verifyManifestDir,
} from './package-installers.mjs';

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(UI_ROOT, '..');

test('coleta artefatos .apk, .msi e .exe, gera SHA256SUMS/SHA256SUMS.json e valida integridade', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-test-'));
  try {
    const msiPath = path.join(root, 'Arkhe_0.2.3_x64_pt-BR.msi');
    const exePath = path.join(root, 'Arkhe_0.2.3_x64-setup.exe');
    const apkPath = path.join(root, 'app-universal-release.apk');
    const destDir = path.join(root, 'dist');

    writeFileSync(path.join(root, 'ignored.txt'), 'ignorar');
    writeFileSync(msiPath, Buffer.from('fake-msi-payload'));
    writeFileSync(exePath, Buffer.from('fake-nsis-payload'));
    writeFileSync(apkPath, Buffer.from('fake-apk-payload'));

    const { manifest, jsonPath, sumsPath } = collectAndManifest({
      inputDirs: [root],
      outDir: destDir,
      requireExtensions: ['.msi', '.exe', '.apk'],
    });

    assert.equal(manifest.schemaVersion, 1);
    assert.equal(manifest.productName, 'Arkhe');
    assert.equal(manifest.identifier, 'org.arkhe-os.arkhe');
    assert.equal(manifest.artifacts.length, 3);
    assert.ok(existsSync(jsonPath));
    assert.ok(existsSync(sumsPath));

    const verified = verifyManifestDir(destDir, ['.msi', '.exe', '.apk']);
    assert.equal(verified.artifacts.length, 3);
    assert.equal(
      verified.artifacts.find((a) => a.extension === '.apk')?.sha256,
      sha256FileHex(apkPath),
    );

    // Corromper um arquivo deve falhar fechado na verificação
    writeFileSync(path.join(destDir, 'app-universal-release.apk'), Buffer.from('corrupted'));
    assert.throws(
      () => verifyManifestDir(destDir, ['.apk']),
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
  assert.equal(scripts['tauri:android:init'], 'tauri android init');
  assert.equal(scripts['tauri:android:build'], 'tauri android build --apk');
  assert.equal(scripts['package:installers'], 'node scripts/package-installers.mjs');
});

test('consolida artefatos de diretórios Windows e Android distintos ignorando manifestos parciais', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'arkhe-pack-multi-'));
  try {
    const winDir = path.join(root, 'windows');
    const androidDir = path.join(root, 'android');
    const releaseDir = path.join(root, 'release');

    const winSrc = path.join(root, 'src-win');
    const androidSrc = path.join(root, 'src-android');
    mkdirSync(winSrc, { recursive: true });
    writeFileSync(path.join(winSrc, 'Arkhe_0.2.3_x64_pt-BR.msi'), Buffer.from('fake-msi-payload'));
    writeFileSync(path.join(winSrc, 'Arkhe_0.2.3_x64-setup.exe'), Buffer.from('fake-nsis-payload'));
    collectAndManifest({
      inputDirs: [winSrc],
      outDir: winDir,
      requireExtensions: ['.msi', '.exe'],
    });

    mkdirSync(androidSrc, { recursive: true });
    writeFileSync(path.join(androidSrc, 'app-universal-release.apk'), Buffer.from('fake-apk'));
    collectAndManifest({
      inputDirs: [androidSrc],
      outDir: androidDir,
      requireExtensions: ['.apk'],
    });

    const { manifest } = collectAndManifest({
      inputDirs: [winDir, androidDir],
      outDir: releaseDir,
      requireExtensions: ['.msi', '.exe', '.apk'],
    });

    assert.equal(manifest.artifacts.length, 3);
    const verified = verifyManifestDir(releaseDir, ['.msi', '.exe', '.apk']);
    assert.deepEqual(verified.artifacts.map((item) => item.extension).sort(), [
      '.apk',
      '.exe',
      '.msi',
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('workflow arkhe-ui-packaging.yml declara jobs Windows, Android, consolidação de manifesto e guardrails', () => {
  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-packaging.yml');
  assert.ok(existsSync(workflowPath), 'workflow arkhe-ui-packaging.yml deve existir');
  const raw = readFileSync(workflowPath, 'utf8');

  assert.match(raw, /workflow_dispatch:/);
  assert.match(raw, /arkhe-ui-v\*/);
  assert.match(raw, /runs-on:\s*windows-latest/);
  assert.match(raw, /runs-on:\s*ubuntu-latest/);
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

  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-windows-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /name:\s*arkhe-ui-installers-android-\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(prepareBlock, /--require-extensions\s+\.msi,\.exe,\.apk/);
  assert.match(
    prepareBlock,
    /--verify\s+dist-installers\/release\s+--require-extensions\s+\.msi,\.exe,\.apk/,
  );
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
