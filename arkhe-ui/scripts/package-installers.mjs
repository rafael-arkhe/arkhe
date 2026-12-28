#!/usr/bin/env node
/**
 * Coleta artefatos de empacotamento unificado de Web UI (`.tar.gz`/`.zip`) e
 * Desktop/Mobile Tauri (`.msi`, `.exe`, `.deb`, `.AppImage`, `.apk`), gera
 * `SHA256SUMS` (compatível com `sha256sum --check --strict`) e o manifesto
 * unificado `SHA256SUMS.json` sob o contrato `arkhe-unified-release-manifest/v1`,
 * verifica integridade em modo fail-closed e executa smoke test automatizado
 * da Web UI buildada, alvos Tauri e manifesto.
 *
 * Usa apenas módulos nativos do Node (`node:crypto`, `node:fs`, `node:path`)
 * para execução portável em Linux, macOS e Windows.
 *
 * Uso:
 *   node scripts/package-installers.mjs [--input-dir <dir>]... [--web-ui-dir <dir>]
 *     [--out-dir <dir>] [--require-targets msi,exe,deb,appimage,apk,web-ui]
 *     [--require-extensions .msi,.exe,.apk,.deb,.appimage,.tar.gz]
 *     [--require-families desktop-mobile,web-ui]
 *   node scripts/package-installers.mjs --verify <dir>
 *     [--require-targets ...] [--require-extensions ...] [--require-families ...]
 *   node scripts/package-installers.mjs --smoke --manifest-dir <dir>
 *     [--web-ui-dir <dir>] [--require-targets ...] [--require-extensions ...]
 *     [--require-families ...]
 */
import { createHash } from 'node:crypto';
import {
  closeSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { createDeterministicTarGz } from './package-wasm-artifact.mjs';
import {
  assertSafeArtifactFileName,
  classifyArtifact,
  classifyReleaseArtifact,
  getArtifactExtension,
  getNormalizedExtension,
  INTERFACE_FAMILIES,
  MAGIC_PREFIXES_BY_EXT,
  MAX_MAGIC_PREFIX_BYTES,
  normalizeExtension,
  normalizeRequiredTargets,
  parseStrictJsonObject,
  RELEASE_MANIFEST_SCHEMA_VERSION,
  RELEASE_TARGETS,
  SUPPORTED_EXTENSIONS,
  TARGET_SPECS,
  UNIFIED_MANIFEST_SCHEMA,
  validateArtifactMagicBytes,
  validateUnifiedManifestContract,
  validateUnifiedReleaseManifest,
  WEB_UI_ARCHIVE_PREFIX,
} from './release-manifest-contract.mjs';

export {
  assertSafeArtifactFileName,
  classifyArtifact,
  classifyReleaseArtifact,
  getArtifactExtension,
  getNormalizedExtension,
  INTERFACE_FAMILIES,
  MAGIC_PREFIXES_BY_EXT,
  MAX_MAGIC_PREFIX_BYTES,
  parseStrictJsonObject,
  RELEASE_MANIFEST_SCHEMA_VERSION,
  RELEASE_TARGETS,
  SUPPORTED_EXTENSIONS,
  TARGET_SPECS,
  UNIFIED_MANIFEST_SCHEMA,
  validateArtifactMagicBytes,
  validateUnifiedManifestContract,
  validateUnifiedReleaseManifest,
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

/**
 * Verifica que o diretório de build da Web UI (`dist-app/`) contém uma
 * entrega válida, não vazia, com `index.html` (`pt-BR`) e assets JS/CSS.
 */
export function validateWebUiBuildDir(webUiDir) {
  if (!existsSync(webUiDir) || !statSync(webUiDir).isDirectory()) {
    throw new Error(`Diretório da Web UI buildada ausente ou inválido: ${webUiDir}`);
  }

  const indexPath = path.join(webUiDir, 'index.html');
  if (!existsSync(indexPath) || !statSync(indexPath).isFile()) {
    throw new Error(`Entrypoint index.html ausente na Web UI buildada: ${indexPath}`);
  }

  const indexHtml = readFileSync(indexPath, 'utf8');
  if (indexHtml.trim().length === 0) {
    throw new Error(`Entrypoint index.html vazio na Web UI buildada: ${indexPath}`);
  }
  if (!/<html\b[^>]*\blang=["']pt-BR["']/i.test(indexHtml)) {
    throw new Error('Web UI buildada deve declarar <html lang="pt-BR"> em index.html.');
  }

  const allFiles = [];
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
        const size = statSync(fullPath).size;
        if (size === 0) {
          throw new Error(`Asset vazio detectado na Web UI buildada: ${fullPath}`);
        }
        allFiles.push(path.relative(webUiDir, fullPath));
      }
    }
  }

  const hasJs = allFiles.some((file) => /\.(?:m?js)$/i.test(file));
  const hasCss = allFiles.some((file) => /\.css$/i.test(file));
  if (!hasJs) {
    throw new Error(`Web UI buildada em ${webUiDir} não contém assets JavaScript.`);
  }
  if (!hasCss) {
    throw new Error(`Web UI buildada em ${webUiDir} não contém assets CSS.`);
  }

  return {
    webUiDir,
    entrypoint: 'index.html',
    fileCount: allFiles.length,
    files: allFiles.sort(),
  };
}

/**
 * Empacota o diretório buildado da Web UI (`dist-app/`) em um arquivo `.tar.gz`
 * determinístico nomeado `arkhe-web-ui-<version>.tar.gz`.
 */
export function packageWebUiBundle({ webUiDir, outDir, version }) {
  if (!existsSync(webUiDir) || !statSync(webUiDir).isDirectory()) {
    throw new Error(`Diretório Web UI ausente ou inválido: ${webUiDir}`);
  }
  const indexPath = path.join(webUiDir, 'index.html');
  if (!existsSync(indexPath) || !statSync(indexPath).isFile()) {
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
  const bundleName = `${WEB_UI_ARCHIVE_PREFIX}${version}.tar.gz`;
  const bundlePath = path.join(outDir, bundleName);
  writeFileSync(bundlePath, createDeterministicTarGz(tarEntries));
  return bundlePath;
}

const SECRET_FILE_PATTERNS = [
  /^\.env(?:\..+)?$/i,
  /\.(?:pem|key|pfx|p12|keystore|jks|kdbx|p8|sqlite|sqlite3)$/i,
  /^(?:id_rsa|id_ed25519|id_ecdsa|credentials\.json|accounts\.json|intra\.sqlite|secrets?\..+)$/i,
];

function isForbiddenSecretFileName(fileName) {
  return SECRET_FILE_PATTERNS.some((pattern) => pattern.test(fileName));
}

function readFileHeaderBytes(filePath, maxBytes = MAX_MAGIC_PREFIX_BYTES) {
  const fd = openSync(filePath, 'r');
  try {
    const buffer = Buffer.alloc(maxBytes);
    const bytesRead = readSync(fd, buffer, 0, maxBytes, 0);
    return buffer.subarray(0, bytesRead);
  } finally {
    closeSync(fd);
  }
}

function buildSmokeTests(artifacts, outDir) {
  const countsByFamily = new Map();
  for (const item of artifacts) {
    const filePath = path.join(outDir, item.file);
    if (statSync(filePath).size === 0) {
      throw new Error(`Smoke test falhou: artefato vazio (${item.file}).`);
    }
    validateArtifactMagicBytes(item.file, readFileHeaderBytes(filePath));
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
  requireTargets = [],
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
      `Nenhum instalador (.apk, .msi, .exe, .deb, .AppImage) ou bundle web-ui (${WEB_UI_ARCHIVE_PREFIX}*.tar.gz) encontrado nos diretórios: ${inputDirs.join(', ')}`,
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
      throw new Error(`Artefato não suportado pelo contrato de release: ${fileName}`);
    }
    const bytes = statSync(destPath).size;
    if (bytes === 0) {
      throw new Error(`Artefato vazio detectado: ${fileName}`);
    }

    artifacts.push({
      file: fileName,
      target: meta.target,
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

  const targets = [...new Set(artifacts.map((a) => a.target))].sort();
  const interfaceFamilies = [...new Set(artifacts.map((a) => a.family))].sort();
  const smokeTests = buildSmokeTests(artifacts, outDir);

  const manifest = {
    schema: UNIFIED_MANIFEST_SCHEMA,
    schemaVersion: RELEASE_MANIFEST_SCHEMA_VERSION,
    productName: tauriMeta.productName,
    version: tauriMeta.version,
    identifier: tauriMeta.identifier,
    targets,
    interfaceFamilies,
    smokeTests,
    artifacts,
  };

  validateUnifiedManifestContract(manifest, {
    requireExtensions,
    requireFamilies,
    requireTargets,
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

export function verifyManifestDir(targetDir, requireExtensions = [], optionsOrTargets = {}) {
  const options = Array.isArray(optionsOrTargets)
    ? { requireTargets: optionsOrTargets }
    : (optionsOrTargets ?? {});
  const { requireTargets = [], requireFamilies = [], requireSmokeTests = false } = options;

  if (!existsSync(targetDir) || !statSync(targetDir).isDirectory()) {
    throw new Error(`Diretório de release ausente ou inválido: ${targetDir}`);
  }

  const resolvedTargetDir = path.resolve(targetDir);
  const jsonPath = path.join(resolvedTargetDir, 'SHA256SUMS.json');
  const sumsPath = path.join(resolvedTargetDir, 'SHA256SUMS');

  if (!existsSync(jsonPath)) {
    throw new Error(`Manifesto ausente: ${jsonPath}`);
  }
  if (!existsSync(sumsPath)) {
    throw new Error(`Arquivo de checksums ausente: ${sumsPath}`);
  }

  const jsonStat = lstatSync(jsonPath);
  if (jsonStat.isSymbolicLink() || !jsonStat.isFile()) {
    throw new Error('Symlink ou entrada inválida não permitida em SHA256SUMS.json.');
  }
  const sumsStat = lstatSync(sumsPath);
  if (sumsStat.isSymbolicLink() || !sumsStat.isFile()) {
    throw new Error('Symlink ou entrada inválida não permitida em SHA256SUMS.');
  }

  const manifest = parseStrictJsonObject(readFileSync(jsonPath, 'utf8'), 'SHA256SUMS.json');
  validateUnifiedManifestContract(manifest, {
    requireExtensions,
    requireFamilies,
    requireTargets,
    requireSmokeTests,
  });

  const expectedByFile = new Map();

  for (const entry of manifest.artifacts) {
    assertSafeArtifactFileName(entry.file);
    const filePath = path.resolve(resolvedTargetDir, entry.file);
    if (path.dirname(filePath) !== resolvedTargetDir) {
      throw new Error(`Caminho inválido (path traversal não permitido) para ${entry.file}.`);
    }
    if (!existsSync(filePath)) {
      throw new Error(`Artefato listado não encontrado: ${entry.file}`);
    }
    const fileStat = lstatSync(filePath);
    if (fileStat.isSymbolicLink()) {
      throw new Error(`Symlink não permitido no diretório de release: ${entry.file}`);
    }
    if (!fileStat.isFile()) {
      throw new Error(`Artefato listado não é arquivo regular: ${entry.file}`);
    }
    const actualBytes = fileStat.size;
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
    validateArtifactMagicBytes(entry.file, readFileHeaderBytes(filePath));
    expectedByFile.set(entry.file, entry.sha256);
  }
  expectedByFile.set('SHA256SUMS.json', sha256FileHex(jsonPath));

  const allowedFiles = new Set(['SHA256SUMS', 'SHA256SUMS.json', ...expectedByFile.keys()]);
  const dirEntries = readdirSync(resolvedTargetDir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const dirEntry of dirEntries) {
    const entryPath = path.join(resolvedTargetDir, dirEntry.name);
    const entryStat = lstatSync(entryPath);
    if (dirEntry.isSymbolicLink() || entryStat.isSymbolicLink()) {
      throw new Error(`Symlink não permitido no diretório de release: ${dirEntry.name}`);
    }
    if (isForbiddenSecretFileName(dirEntry.name)) {
      throw new Error(
        `Arquivo sensível/segredo não permitido no diretório de release: ${dirEntry.name}`,
      );
    }
    if (!dirEntry.isFile() || !entryStat.isFile()) {
      throw new Error(
        `Entrada inesperada (não é arquivo regular) no diretório de release: ${dirEntry.name}`,
      );
    }
    if (!allowedFiles.has(dirEntry.name)) {
      throw new Error(
        `Arquivo extra não listado no manifesto detectado no diretório de release: ${dirEntry.name}`,
      );
    }
  }

  const sumsLines = readFileSync(sumsPath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (sumsLines.length !== expectedByFile.size) {
    throw new Error(
      `SHA256SUMS possui ${sumsLines.length} linha(s), esperado ${expectedByFile.size}.`,
    );
  }

  const seenSumsFiles = new Set();
  for (const line of sumsLines) {
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!match) {
      throw new Error(`Linha inválida em SHA256SUMS: ${line}`);
    }
    const [, sha, fileName] = match;
    if (seenSumsFiles.has(fileName)) {
      throw new Error(`Arquivo duplicado em SHA256SUMS: ${fileName}`);
    }
    if (!expectedByFile.has(fileName) || expectedByFile.get(fileName) !== sha) {
      throw new Error(`Divergência em SHA256SUMS para ${fileName}.`);
    }
    seenSumsFiles.add(fileName);
  }

  if (seenSumsFiles.size !== expectedByFile.size) {
    throw new Error(
      `SHA256SUMS não cobre exatamente o conjunto de arquivos esperados (${seenSumsFiles.size}/${expectedByFile.size}).`,
    );
  }

  return manifest;
}

/**
 * Verifica que `tauri.conf.json` declara todos os alvos de empacotamento
 * desktop/mobile esperados (Windows `msi`/`nsis`, Linux `deb`/`appimage` e Android).
 */
export function verifyTauriPackagingTargets(tauriConfPath = TAURI_CONF_PATH) {
  if (!existsSync(tauriConfPath)) {
    throw new Error(`tauri.conf.json ausente: ${tauriConfPath}`);
  }
  const conf = JSON.parse(readFileSync(tauriConfPath, 'utf8'));
  const bundle = conf.bundle ?? {};
  const targets = Array.isArray(bundle.targets) ? bundle.targets : [];

  for (const requiredBundleTarget of ['msi', 'nsis', 'deb', 'appimage']) {
    if (!targets.includes(requiredBundleTarget)) {
      throw new Error(`Alvo Tauri obrigatório ausente em bundle.targets: ${requiredBundleTarget}`);
    }
  }
  if (!bundle.windows?.wix || !bundle.windows?.nsis) {
    throw new Error('Configuração bundle.windows (wix/nsis) incompleta em tauri.conf.json.');
  }
  if (!bundle.linux?.deb || !bundle.linux?.appimage) {
    throw new Error('Configuração bundle.linux (deb/appimage) incompleta em tauri.conf.json.');
  }
  if (!bundle.android?.minSdkVersion) {
    throw new Error('Configuração bundle.android incompleta em tauri.conf.json.');
  }

  return {
    version: conf.version,
    targets,
  };
}

/**
 * Smoke test automatizado de release unificada:
 * 1. Valida a Web UI buildada (`dist-app/`) quando `webUiDir` for informado;
 * 2. Valida os alvos de empacotamento em `tauri.conf.json`;
 * 3. Valida a integridade SHA-256 e cobertura de alvos/famílias do manifesto unificado.
 */
export function runReleaseSmokeTest({
  webUiDir = null,
  manifestDir,
  tauriConfPath = TAURI_CONF_PATH,
  requireTargets = RELEASE_TARGETS,
  requireExtensions = [],
  requireFamilies = [],
}) {
  const webUiSummary = webUiDir ? validateWebUiBuildDir(webUiDir) : null;
  const tauriSummary = verifyTauriPackagingTargets(tauriConfPath);
  const normalizedTargets = normalizeRequiredTargets(requireTargets);
  const manifest = verifyManifestDir(manifestDir, requireExtensions, {
    requireTargets: normalizedTargets,
    requireFamilies,
    requireSmokeTests: true,
  });

  return {
    ok: true,
    webUi: webUiSummary,
    tauri: tauriSummary,
    manifest,
  };
}

function parseCsvArg(value) {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseArgs(argv) {
  const inputDirs = [];
  let outDir = path.join(UI_ROOT, 'dist-installers');
  let webUiDir = null;
  let verifyDir = null;
  let smokeMode = false;
  let manifestDir = null;
  let requireExtensions = [];
  let requireTargets = [];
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
    } else if (arg === '--smoke') {
      smokeMode = true;
    } else if (arg === '--manifest-dir') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --manifest-dir.');
      }
      manifestDir = path.resolve(value);
    } else if (arg === '--require-extensions') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --require-extensions.');
      }
      requireExtensions = parseCsvArg(value);
    } else if (arg === '--require-targets') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --require-targets.');
      }
      requireTargets = parseCsvArg(value);
    } else if (arg === '--require-families') {
      const value = argv[++i];
      if (!value) {
        fail('Faltou valor para --require-families.');
      }
      requireFamilies = parseCsvArg(value);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        [
          'Uso:',
          '  node scripts/package-installers.mjs [--input-dir <dir>]... [--web-ui-dir <dir>] [--out-dir <dir>] [--require-targets ...] [--require-extensions ...] [--require-families ...]',
          '  node scripts/package-installers.mjs --verify <dir> [--require-targets ...] [--require-extensions ...] [--require-families ...]',
          '  node scripts/package-installers.mjs --smoke --manifest-dir <dir> [--web-ui-dir <dir>] [--require-targets ...] [--require-extensions ...] [--require-families ...]',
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
    smokeMode,
    manifestDir,
    requireExtensions,
    requireTargets,
    requireFamilies,
  };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.smokeMode) {
      const targetManifestDir = args.manifestDir ?? args.verifyDir ?? args.outDir;
      const result = runReleaseSmokeTest({
        webUiDir: args.webUiDir,
        manifestDir: targetManifestDir,
        requireTargets: args.requireTargets.length > 0 ? args.requireTargets : RELEASE_TARGETS,
        requireExtensions: args.requireExtensions,
        requireFamilies: args.requireFamilies,
      });
      console.log(
        `[package:installers] Smoke test OK (${result.manifest.artifacts.length} artefato(s), alvos: ${result.manifest.targets.join(', ')}).`,
      );
      return;
    }

    if (args.verifyDir) {
      const manifest = verifyManifestDir(args.verifyDir, args.requireExtensions, {
        requireTargets: args.requireTargets,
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
      requireTargets: args.requireTargets,
      requireFamilies: args.requireFamilies,
    });
    console.log(
      `[package:installers] ${manifest.artifacts.length} artefato(s) coletado(s) em ${args.outDir} (alvos: ${manifest.targets.join(', ')}).`,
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
