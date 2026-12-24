#!/usr/bin/env node
/**
 * Coleta artefatos de empacotamento Tauri (`.apk`, `.msi`, `.exe`, `.deb`,
 * `.AppImage`) e o bundle `web-ui` (`.tar.gz`/`.zip`), gera `SHA256SUMS`
 * (formato compatível com `sha256sum --check --strict`) e `SHA256SUMS.json`
 * sob o contrato `arkhe-unified-release-manifest/v1`, e verifica integridade
 * e smoke tests em modo fail-closed.
 *
 * Usa apenas módulos nativos do Node (`node:crypto`, `node:fs`, `node:path`)
 * para execução portável em Linux, macOS e Windows.
 *
 * Uso:
 *   node scripts/package-installers.mjs [--input-dir <dir>]... [--web-ui-dir <dir>]
 *     [--out-dir <dir>] [--require-extensions .msi,.exe,.deb,.appimage,.tar.gz]
 *     [--require-families desktop-mobile,web-ui]
 *   node scripts/package-installers.mjs --verify <dir> [--require-extensions .apk]
 *     [--require-families desktop-mobile]
 */
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { createDeterministicTarGz } from './package-wasm-artifact.mjs';
import {
  classifyArtifact,
  getArtifactExtension,
  INTERFACE_FAMILIES,
  normalizeExtension,
  SUPPORTED_EXTENSIONS,
  UNIFIED_MANIFEST_SCHEMA,
  validateUnifiedManifestContract,
} from './release-manifest-contract.mjs';

export {
  classifyArtifact,
  getArtifactExtension,
  INTERFACE_FAMILIES,
  SUPPORTED_EXTENSIONS,
  UNIFIED_MANIFEST_SCHEMA,
  validateUnifiedManifestContract,
};

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const TAURI_CONF_PATH = path.join(UI_ROOT, 'src-tauri', 'tauri.conf.json');

const DEFAULT_INPUT_DIRS = [
  path.join(UI_ROOT, 'src-tauri', 'target', 'release', 'bundle', 'msi'),
  path.join(UI_ROOT, 'src-tauri', 'target', 'release', 'bundle', 'nsis'),
  path.join(UI_ROOT, 'src-tauri', 'target', 'release', 'bundle', 'deb'),
  path.join(UI_ROOT, 'src-tauri', 'target', 'release', 'bundle', 'appimage'),
  path.join(
    UI_ROOT,
    'src-tauri',
    'gen',
    'android',
    'app',
    'build',
    'outputs',
    'apk',
    'universal',
    'release',
  ),
];

function fail(message) {
  console.error(`[package:installers] ERRO: ${message}`);
  process.exit(1);
}

export function sha256FileHex(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex');
}

export function discoverInstallers(inputDirs) {
  const found = [];
  for (const dir of inputDirs) {
    if (!existsSync(dir)) {
      continue;
    }
    const stack = [dir];
    while (stack.length > 0) {
      const current = stack.pop();
      const entries = readdirSync(current, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
      for (const entry of entries) {
        const fullPath = path.join(current, entry.name);
        if (entry.isDirectory()) {
          stack.push(fullPath);
        } else if (entry.isFile()) {
          const ext = getArtifactExtension(entry.name);
          if (SUPPORTED_EXTENSIONS.has(ext) && classifyArtifact(entry.name) !== null) {
            found.push(fullPath);
          }
        }
      }
    }
  }
  return found.sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
}

export function loadTauriMetadata(tauriConfPath = TAURI_CONF_PATH) {
  if (!existsSync(tauriConfPath)) {
    return {
      productName: 'Arkhe',
      version: '0.0.0',
      identifier: 'org.arkhe-os.arkhe',
    };
  }
  const conf = JSON.parse(readFileSync(tauriConfPath, 'utf8'));
  return {
    productName: conf.productName ?? 'Arkhe',
    version: conf.version ?? '0.0.0',
    identifier: conf.identifier ?? 'org.arkhe-os.arkhe',
  };
}

export function packageWebUiBundle({ webUiDir, outDir, version }) {
  if (!existsSync(webUiDir) || !statSync(webUiDir).isDirectory()) {
    throw new Error(`Diretório Web UI ausente ou inválido: ${webUiDir}`);
  }
  const indexPath = path.join(webUiDir, 'index.html');
  if (!existsSync(indexPath)) {
    throw new Error(`Bundle Web UI inválido: index.html ausente em ${webUiDir}`);
  }

  const relFiles = [];
  const stack = [webUiDir];
  while (stack.length > 0) {
    const current = stack.pop();
    const entries = readdirSync(current, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile()) {
        const rel = path.relative(webUiDir, fullPath).split(path.sep).join('/');
        relFiles.push({ rel, fullPath });
      }
    }
  }
  relFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  if (relFiles.length === 0) {
    throw new Error(`Diretório Web UI vazio: ${webUiDir}`);
  }

  const tarEntries = relFiles.map(({ rel, fullPath }) => ({
    name: `web-ui/${rel}`,
    content: readFileSync(fullPath),
  }));

  mkdirSync(outDir, { recursive: true });
  const bundleName = `arkhe-web-ui-${version}.tar.gz`;
  const bundlePath = path.join(outDir, bundleName);
  writeFileSync(bundlePath, createDeterministicTarGz(tarEntries));
  return bundlePath;
}

function buildSmokeTests(artifacts, outDir) {
  const countsByFamily = new Map();
  for (const item of artifacts) {
    const filePath = path.join(outDir, item.file);
    const buf = readFileSync(filePath);
    if (buf.length === 0) {
      throw new Error(`Smoke test falhou: artefato vazio (${item.file}).`);
    }
    if (item.extension === '.tar.gz' && !(buf[0] === 0x1f && buf[1] === 0x8b)) {
      throw new Error(`Smoke test falhou: cabeçalho gzip inválido em ${item.file}.`);
    }
    countsByFamily.set(item.family, (countsByFamily.get(item.family) ?? 0) + 1);
  }

  const smokeTests = {};
  for (const [family, count] of [...countsByFamily.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    smokeTests[family] = {
      status: 'pass',
      command: 'node scripts/package-installers.mjs --verify',
      artifactsChecked: count,
    };
  }
  return smokeTests;
}

export function collectAndManifest({
  inputDirs = [],
  outDir,
  webUiDir = null,
  requireExtensions = [],
  requireFamilies = [],
  tauriConfPath = TAURI_CONF_PATH,
}) {
  const tauriMeta = loadTauriMetadata(tauriConfPath);
  const files = discoverInstallers(inputDirs);

  mkdirSync(outDir, { recursive: true });
  if (webUiDir) {
    files.push(packageWebUiBundle({ webUiDir, outDir, version: tauriMeta.version }));
  }

  if (files.length === 0) {
    throw new Error(
      `Nenhum instalador (.apk, .msi, .exe, .deb, .AppImage) ou bundle web-ui encontrado nos diretórios: ${inputDirs.join(', ')}`,
    );
  }

  const seenNames = new Set();
  const artifacts = [];

  for (const srcPath of files) {
    const fileName = path.basename(srcPath);
    if (seenNames.has(fileName)) {
      throw new Error(`Nome de artefato duplicado detectado: ${fileName}`);
    }
    seenNames.add(fileName);

    const destPath = path.join(outDir, fileName);
    if (path.resolve(srcPath) !== path.resolve(destPath)) {
      copyFileSync(srcPath, destPath);
    }

    const meta = classifyArtifact(fileName);
    if (!meta) {
      throw new Error(`Artefato não suportado: ${fileName}`);
    }
    const bytes = statSync(destPath).size;
    if (bytes === 0) {
      throw new Error(`Artefato vazio detectado: ${fileName}`);
    }

    artifacts.push({
      file: fileName,
      family: meta.family,
      platform: meta.platform,
      kind: meta.kind,
      extension: meta.extension,
      bytes,
      sha256: sha256FileHex(destPath),
    });
  }

  artifacts.sort((a, b) => a.file.localeCompare(b.file));

  const presentExtensions = new Set(artifacts.map((a) => a.extension));
  for (const reqExt of requireExtensions) {
    const normalized = normalizeExtension(reqExt);
    if (!presentExtensions.has(normalized)) {
      throw new Error(
        `Extensão obrigatória ausente: ${normalized}. Encontradas: ${[...presentExtensions].join(', ') || 'nenhuma'}`,
      );
    }
  }

  const interfaceFamilies = [...new Set(artifacts.map((a) => a.family))].sort();
  const smokeTests = buildSmokeTests(artifacts, outDir);

  const manifest = {
    schema: UNIFIED_MANIFEST_SCHEMA,
    schemaVersion: 1,
    productName: tauriMeta.productName,
    version: tauriMeta.version,
    identifier: tauriMeta.identifier,
    interfaceFamilies,
    smokeTests,
    artifacts,
  };

  validateUnifiedManifestContract(manifest, {
    requireExtensions,
    requireFamilies,
    requireSmokeTests: true,
  });

  const jsonPath = path.join(outDir, 'SHA256SUMS.json');
  writeFileSync(jsonPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  const sumsLines = artifacts.map((item) => `${item.sha256}  ${item.file}`);
  sumsLines.push(`${sha256FileHex(jsonPath)}  SHA256SUMS.json`);
  const sumsPath = path.join(outDir, 'SHA256SUMS');
  writeFileSync(sumsPath, `${sumsLines.join('\n')}\n`, 'utf8');

  return { manifest, jsonPath, sumsPath };
}

export function verifyManifestDir(
  targetDir,
  requireExtensions = [],
  { requireFamilies = [], requireSmokeTests = false } = {},
) {
  const jsonPath = path.join(targetDir, 'SHA256SUMS.json');
  const sumsPath = path.join(targetDir, 'SHA256SUMS');

  if (!existsSync(jsonPath)) {
    throw new Error(`Manifesto ausente: ${jsonPath}`);
  }
  if (!existsSync(sumsPath)) {
    throw new Error(`Arquivo de checksums ausente: ${sumsPath}`);
  }

  const manifest = JSON.parse(readFileSync(jsonPath, 'utf8'));
  validateUnifiedManifestContract(manifest, {
    requireExtensions,
    requireFamilies,
    requireSmokeTests,
  });

  const expectedByFile = new Map();

  for (const entry of manifest.artifacts) {
    const filePath = path.join(targetDir, entry.file);
    if (!existsSync(filePath)) {
      throw new Error(`Artefato listado não encontrado: ${entry.file}`);
    }
    const actualBytes = statSync(filePath).size;
    if (actualBytes !== entry.bytes) {
      throw new Error(
        `Tamanho divergente para ${entry.file}: esperado ${entry.bytes}, obtido ${actualBytes}`,
      );
    }
    const actualSha = sha256FileHex(filePath);
    if (actualSha !== entry.sha256) {
      throw new Error(
        `SHA-256 divergente para ${entry.file}: esperado ${entry.sha256}, obtido ${actualSha}`,
      );
    }
    expectedByFile.set(entry.file, entry.sha256);
  }
  expectedByFile.set('SHA256SUMS.json', sha256FileHex(jsonPath));

  const sumsLines = readFileSync(sumsPath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (sumsLines.length !== expectedByFile.size) {
    throw new Error(
      `SHA256SUMS possui ${sumsLines.length} linha(s), esperado ${expectedByFile.size}.`,
    );
  }

  for (const line of sumsLines) {
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!match) {
      throw new Error(`Linha inválida em SHA256SUMS: ${line}`);
    }
    const [, sha, fileName] = match;
    if (expectedByFile.get(fileName) !== sha) {
      throw new Error(`Divergência em SHA256SUMS para ${fileName}.`);
    }
  }

  return manifest;
}

function parseArgs(argv) {
  const inputDirs = [];
  let outDir = path.join(UI_ROOT, 'dist-installers');
  let webUiDir = null;
  let verifyDir = null;
  let requireExtensions = [];
  let requireFamilies = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--input-dir') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --input-dir.');
      }
      inputDirs.push(path.resolve(value));
    } else if (arg === '--web-ui-dir') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --web-ui-dir.');
      }
      webUiDir = path.resolve(value);
    } else if (arg === '--out-dir') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --out-dir.');
      }
      outDir = path.resolve(value);
    } else if (arg === '--verify') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --verify.');
      }
      verifyDir = path.resolve(value);
    } else if (arg === '--require-extensions') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --require-extensions.');
      }
      requireExtensions = value
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
    } else if (arg === '--require-families') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --require-families.');
      }
      requireFamilies = value
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        [
          'Uso:',
          '  node scripts/package-installers.mjs [--input-dir <dir>]... [--web-ui-dir <dir>] [--out-dir <dir>] [--require-extensions .msi,.exe,.deb,.appimage,.tar.gz] [--require-families desktop-mobile,web-ui]',
          '  node scripts/package-installers.mjs --verify <dir> [--require-extensions .apk] [--require-families desktop-mobile]',
        ].join('\n'),
      );
      process.exit(0);
    } else {
      fail(`Argumento desconhecido: ${arg}`);
    }
  }

  return {
    inputDirs: inputDirs.length > 0 || webUiDir ? inputDirs : DEFAULT_INPUT_DIRS,
    outDir,
    webUiDir,
    verifyDir,
    requireExtensions,
    requireFamilies,
  };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.verifyDir) {
      const manifest = verifyManifestDir(args.verifyDir, args.requireExtensions, {
        requireFamilies: args.requireFamilies,
        requireSmokeTests: args.requireFamilies.length > 0,
      });
      console.log(
        `[package:installers] Verificação OK (${manifest.artifacts.length} artefato(s) em ${args.verifyDir}).`,
      );
      return;
    }

    const { manifest, jsonPath, sumsPath } = collectAndManifest({
      inputDirs: args.inputDirs,
      outDir: args.outDir,
      webUiDir: args.webUiDir,
      requireExtensions: args.requireExtensions,
      requireFamilies: args.requireFamilies,
    });
    console.log(
      `[package:installers] ${manifest.artifacts.length} artefato(s) coletado(s) em ${args.outDir}.`,
    );
    console.log(`[package:installers] Manifesto JSON: ${jsonPath}`);
    console.log(`[package:installers] Checksums: ${sumsPath}`);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isEntrypoint) {
  main();
}
