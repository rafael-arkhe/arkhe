/**
 * Contrato canônico e schema do manifesto unificado de release do Arkhe UI
 * cobrindo Web UI e Desktop/Mobile (`msi`, `exe`, `deb`, `appimage`, `apk`, `web-ui`).
 *
 * Mantém apenas módulos nativos do Node (`node:path`) para execução portável
 * em Linux, macOS e Windows sem dependências externas.
 */
import path from 'node:path';

export const RELEASE_MANIFEST_SCHEMA_VERSION = 2;

export const WEB_UI_ARCHIVE_PREFIX = 'arkhe-web-ui-';

export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

/**
 * Alvos canônicos de entrega unificada da release (Web UI + Desktop/Mobile).
 */
export const RELEASE_TARGETS = Object.freeze(['msi', 'exe', 'deb', 'appimage', 'apk', 'web-ui']);

/**
 * Especificação imutável de cada alvo de empacotamento e release.
 */
export const TARGET_SPECS = Object.freeze({
  msi: Object.freeze({
    target: 'msi',
    platform: 'windows',
    kind: 'wix-msi',
    extension: '.msi',
    tauriBundleTarget: 'msi',
  }),
  exe: Object.freeze({
    target: 'exe',
    platform: 'windows',
    kind: 'nsis-exe',
    extension: '.exe',
    tauriBundleTarget: 'nsis',
  }),
  deb: Object.freeze({
    target: 'deb',
    platform: 'linux',
    kind: 'linux-deb',
    extension: '.deb',
    tauriBundleTarget: 'deb',
  }),
  appimage: Object.freeze({
    target: 'appimage',
    platform: 'linux',
    kind: 'linux-appimage',
    extension: '.appimage',
    tauriBundleTarget: 'appimage',
  }),
  apk: Object.freeze({
    target: 'apk',
    platform: 'android',
    kind: 'apk',
    extension: '.apk',
    tauriBundleTarget: 'apk',
  }),
  'web-ui': Object.freeze({
    target: 'web-ui',
    platform: 'web',
    kind: 'web-ui-bundle',
    extension: '.tar.gz',
    tauriBundleTarget: null,
  }),
});

export const SUPPORTED_EXTENSIONS = new Set(
  Object.values(TARGET_SPECS).map((spec) => spec.extension),
);

/**
 * Extrai a extensão normalizada em minúsculas (suportando `.tar.gz`).
 */
export function getNormalizedExtension(fileName) {
  const lower = path.basename(String(fileName)).toLowerCase();
  if (lower.endsWith('.tar.gz')) {
    return '.tar.gz';
  }
  return path.extname(lower);
}

/**
 * Classifica um artefato de release conforme o contrato canônico de alvos.
 * Retorna `null` para arquivos que não pertencem ao conjunto suportado.
 */
export function classifyReleaseArtifact(fileName) {
  const baseName = path.basename(String(fileName));
  const lower = baseName.toLowerCase();
  const ext = getNormalizedExtension(baseName);

  if (ext === '.msi') {
    return TARGET_SPECS.msi;
  }
  if (ext === '.exe') {
    return TARGET_SPECS.exe;
  }
  if (ext === '.deb') {
    return TARGET_SPECS.deb;
  }
  if (ext === '.appimage') {
    return TARGET_SPECS.appimage;
  }
  if (ext === '.apk') {
    return TARGET_SPECS.apk;
  }
  if (ext === '.tar.gz' && lower.startsWith(WEB_UI_ARCHIVE_PREFIX)) {
    return TARGET_SPECS['web-ui'];
  }
  return null;
}

/**
 * Normaliza e valida uma lista de alvos obrigatórios em modo fail-closed.
 */
export function normalizeRequiredTargets(targets = []) {
  const normalized = [];
  for (const raw of targets) {
    const value = String(raw).trim().toLowerCase();
    if (!value) {
      continue;
    }
    if (!Object.hasOwn(TARGET_SPECS, value)) {
      throw new Error(
        `Alvo de release desconhecido: ${value}. Alvos suportados: ${RELEASE_TARGETS.join(', ')}`,
      );
    }
    if (!normalized.includes(value)) {
      normalized.push(value);
    }
  }
  return normalized;
}

/**
 * Valida estruturalmente um manifesto unificado de release (`SHA256SUMS.json`)
 * contra o contrato de schema, alvos canônicos e formato SHA-256.
 */
export function validateUnifiedReleaseManifest(manifest, requiredTargets = []) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('Manifesto de release inválido: objeto JSON esperado.');
  }
  if (manifest.schemaVersion !== RELEASE_MANIFEST_SCHEMA_VERSION) {
    throw new Error(
      `schemaVersion inválido no manifesto: esperado ${RELEASE_MANIFEST_SCHEMA_VERSION}, obtido ${manifest.schemaVersion}`,
    );
  }
  if (typeof manifest.productName !== 'string' || manifest.productName.trim() === '') {
    throw new Error('Manifesto de release inválido: productName ausente.');
  }
  if (typeof manifest.version !== 'string' || manifest.version.trim() === '') {
    throw new Error('Manifesto de release inválido: version ausente.');
  }
  if (typeof manifest.identifier !== 'string' || manifest.identifier.trim() === '') {
    throw new Error('Manifesto de release inválido: identifier ausente.');
  }
  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    throw new Error('SHA256SUMS.json não contém artefatos.');
  }

  const seenFiles = new Set();
  const presentTargets = new Set();

  for (const entry of manifest.artifacts) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('Entrada de artefato inválida no manifesto.');
    }
    if (typeof entry.file !== 'string' || entry.file.trim() === '') {
      throw new Error('Artefato sem nome de arquivo no manifesto.');
    }
    if (seenFiles.has(entry.file)) {
      throw new Error(`Artefato duplicado no manifesto: ${entry.file}`);
    }
    seenFiles.add(entry.file);

    const spec = TARGET_SPECS[entry.target];
    if (!spec) {
      throw new Error(`Alvo inválido no manifesto para ${entry.file}: ${entry.target}`);
    }
    const inferred = classifyReleaseArtifact(entry.file);
    if (!inferred || inferred.target !== spec.target) {
      throw new Error(
        `Classificação inconsistente no manifesto para ${entry.file}: target=${entry.target}`,
      );
    }
    if (entry.platform !== spec.platform || entry.kind !== spec.kind) {
      throw new Error(
        `Metadados platform/kind inconsistentes para ${entry.file}: esperado ${spec.platform}/${spec.kind}`,
      );
    }
    if (entry.extension !== spec.extension) {
      throw new Error(
        `Extensão inconsistente no manifesto para ${entry.file}: esperado ${spec.extension}, obtido ${entry.extension}`,
      );
    }
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0) {
      throw new Error(`Tamanho inválido no manifesto para ${entry.file}: ${entry.bytes}`);
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_HEX_REGEX.test(entry.sha256)) {
      throw new Error(`SHA-256 inválido no manifesto para ${entry.file}: ${entry.sha256}`);
    }

    presentTargets.add(entry.target);
  }

  if (!Array.isArray(manifest.targets)) {
    throw new Error('Manifesto de release inválido: campo targets deve ser uma lista.');
  }
  for (const target of presentTargets) {
    if (!manifest.targets.includes(target)) {
      throw new Error(`Campo targets do manifesto omitiu alvo presente: ${target}`);
    }
  }

  const normalizedRequired = normalizeRequiredTargets(requiredTargets);
  for (const reqTarget of normalizedRequired) {
    if (!presentTargets.has(reqTarget)) {
      throw new Error(
        `Alvo obrigatório ausente no manifesto: ${reqTarget}. Presentes: ${[...presentTargets].sort().join(', ') || 'nenhum'}`,
      );
    }
  }

  return manifest;
}
