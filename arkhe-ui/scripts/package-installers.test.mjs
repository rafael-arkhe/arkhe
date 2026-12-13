import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  collectAndManifest,
  sha256FileHex,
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

test('workflow arkhe-ui-packaging.yml declara jobs Windows, Android, Release e guardrails', () => {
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
});
