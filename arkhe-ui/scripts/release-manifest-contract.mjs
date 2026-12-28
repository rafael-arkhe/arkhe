/**
 * Contrato canônico e schema do Manifesto Único de Release (`arkhe-unified-release-manifest/v1`)
 * cobrindo as 6 famílias de interface do ecossistema Arkhe e os 6 alvos canônicos de entrega
 * do Arkhe UI (`msi`, `exe`, `deb`, `appimage`, `apk`, `web-ui`), com integridade SHA-256
 * e smoke tests em modo fail-closed.
 *
 * Mantém apenas módulos nativos do Node (`node:path`) para execução portável
 * em Linux, macOS e Windows sem dependências externas.
 */
import path from 'node:path';

export const UNIFIED_MANIFEST_SCHEMA = 'arkhe-unified-release-manifest/v1';

export const RELEASE_MANIFEST_SCHEMA_VERSION = 1;

export const WEB_UI_ARCHIVE_PREFIX = 'arkhe-web-ui-';

export const WEB_UI_BUNDLE_RE = /^arkhe-web-ui-[A-Za-z0-9._+-]+\.(tar\.gz|zip)$/i;

export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export const INTERFACE_FAMILIES = Object.freeze([
  'web-ui',
  'desktop-mobile',
  'cli',
  'docker-compose',
  'api-http-grpc',
  'mcp-sdks',
]);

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
    family: 'desktop-mobile',
    platform: 'windows',
    kind: 'wix-msi',
    extension: '.msi',
    tauriBundleTarget: 'msi',
  }),
  exe: Object.freeze({
    target: 'exe',
    family: 'desktop-mobile',
    platform: 'windows',
    kind: 'nsis-exe',
    extension: '.exe',
    tauriBundleTarget: 'nsis',
  }),
  deb: Object.freeze({
    target: 'deb',
    family: 'desktop-mobile',
    platform: 'linux',
    kind: 'linux-deb',
    extension: '.deb',
    tauriBundleTarget: 'deb',
  }),
  appimage: Object.freeze({
    target: 'appimage',
    family: 'desktop-mobile',
    platform: 'linux',
    kind: 'linux-appimage',
    extension: '.appimage',
    tauriBundleTarget: 'appimage',
  }),
  apk: Object.freeze({
    target: 'apk',
    family: 'desktop-mobile',
    platform: 'android',
    kind: 'apk',
    extension: '.apk',
    tauriBundleTarget: 'apk',
  }),
  'web-ui': Object.freeze({
    target: 'web-ui',
    family: 'web-ui',
    platform: 'web',
    kind: 'web-ui-bundle',
    extension: '.tar.gz',
    tauriBundleTarget: null,
  }),
});

export const SUPPORTED_EXTENSIONS = new Set([
  '.apk',
  '.msi',
  '.exe',
  '.deb',
  '.appimage',
  '.tar.gz',
  '.zip',
]);

/**
 * Tabela imutável de assinaturas binárias (magic bytes) por extensão suportada.
 * Verificada em O(1) sobre o prefixo de até 8 bytes de cada artefato.
 */
export const MAGIC_PREFIXES_BY_EXT = Object.freeze({
  '.msi': Object.freeze({
    format: 'OLE2',
    bytes: Object.freeze([0xd0, 0xcf, 0x11, 0xe0]),
  }),
  '.exe': Object.freeze({
    format: 'PE',
    bytes: Object.freeze([0x4d, 0x5a]),
  }),
  '.deb': Object.freeze({
    format: 'ar',
    bytes: Object.freeze([0x21, 0x3c, 0x61, 0x72, 0x63, 0x68, 0x3e, 0x0a]),
  }),
  '.appimage': Object.freeze({
    format: 'ELF',
    bytes: Object.freeze([0x7f, 0x45, 0x4c, 0x46]),
  }),
  '.apk': Object.freeze({
    format: 'ZIP',
    bytes: Object.freeze([0x50, 0x4b, 0x03, 0x04]),
  }),
  '.tar.gz': Object.freeze({
    format: 'gzip',
    bytes: Object.freeze([0x1f, 0x8b]),
  }),
  '.zip': Object.freeze({
    format: 'ZIP',
    bytes: Object.freeze([0x50, 0x4b, 0x03, 0x04]),
  }),
});

export const MAX_MAGIC_PREFIX_BYTES = 8;

const RESERVED_MANIFEST_FILES = new Set(['SHA256SUMS', 'SHA256SUMS.json']);

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Valida em O(1) os magic bytes do cabeçalho de um artefato conforme sua extensão.
 */
export function validateArtifactMagicBytes(fileName, headerBytes) {
  const ext = getArtifactExtension(fileName);
  const spec = Object.hasOwn(MAGIC_PREFIXES_BY_EXT, ext) ? MAGIC_PREFIXES_BY_EXT[ext] : null;
  if (!spec) {
    throw new Error(
      `Formato de artefato sem assinatura magic bytes registrada: ${fileName} (${ext || 'sem extensão'}).`,
    );
  }
  if (!headerBytes || headerBytes.length < spec.bytes.length) {
    throw new Error(
      `Cabeçalho binário (magic bytes) truncado em ${fileName}: esperado formato ${spec.format} (${spec.bytes.length} byte(s)), obtido ${headerBytes?.length ?? 0} byte(s).`,
    );
  }
  for (let i = 0; i < spec.bytes.length; i++) {
    if (headerBytes[i] !== spec.bytes[i]) {
      throw new Error(
        `Cabeçalho binário (magic bytes) inválido em ${fileName}: esperado formato ${spec.format} (${ext}).`,
      );
    }
  }
}

/**
 * Valida em modo fail-closed que `fileName` é um nome de arquivo plano seguro
 * (sem path traversal, separadores de diretório, caracteres de controle ou nomes reservados).
 */
export function assertSafeArtifactFileName(fileName) {
  if (typeof fileName !== 'string' || fileName.length === 0 || fileName.trim() !== fileName) {
    throw new Error(`Nome de arquivo inválido no manifesto: ${String(fileName)}`);
  }
  for (let i = 0; i < fileName.length; i++) {
    const code = fileName.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      throw new Error(`Nome de arquivo inválido (caractere de controle): ${fileName}`);
    }
  }
  if (
    fileName === '.' ||
    fileName === '..' ||
    fileName.includes('/') ||
    fileName.includes('\\') ||
    path.posix.basename(fileName) !== fileName ||
    path.win32.basename(fileName) !== fileName
  ) {
    throw new Error(`Caminho inválido (path traversal não permitido) no manifesto: ${fileName}`);
  }
  if (RESERVED_MANIFEST_FILES.has(fileName)) {
    throw new Error(`Nome de arquivo reservado não permitido como artefato: ${fileName}`);
  }
}

export const validateSafeArtifactFileName = assertSafeArtifactFileName;

/**
 * Faz parse estrito de um objeto JSON em O(N), rejeitando chaves duplicadas
 * (inclusive com escapes Unicode) e chaves reservadas de protótipo.
 */
export function parseStrictJsonObject(rawJson, contextLabel = 'SHA256SUMS.json') {
  if (typeof rawJson !== 'string') {
    throw new Error(`${contextLabel} inválido: conteúdo textual JSON esperado.`);
  }
  const parsed = JSON.parse(rawJson);

  const stack = [];
  const len = rawJson.length;
  let i = 0;

  while (i < len) {
    const ch = rawJson[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }
    if (ch === '{') {
      stack.push({ type: 'object', keys: new Set(), expectKey: true });
      i++;
      continue;
    }
    if (ch === '}') {
      stack.pop();
      i++;
      continue;
    }
    if (ch === '[') {
      stack.push({ type: 'array' });
      i++;
      continue;
    }
    if (ch === ']') {
      stack.pop();
      i++;
      continue;
    }
    if (ch === ',') {
      const top = stack[stack.length - 1];
      if (top?.type === 'object') {
        top.expectKey = true;
      }
      i++;
      continue;
    }
    if (ch === ':') {
      const top = stack[stack.length - 1];
      if (top?.type === 'object') {
        top.expectKey = false;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i++;
      while (i < len) {
        if (rawJson[i] === '\\') {
          i += 2;
          continue;
        }
        if (rawJson[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      const top = stack[stack.length - 1];
      if (top?.type === 'object' && top.expectKey) {
        const key = JSON.parse(rawJson.slice(start, i));
        if (FORBIDDEN_JSON_KEYS.has(key)) {
          throw new Error(`${contextLabel} inválido: chave proibida detectada (${key}).`);
        }
        if (top.keys.has(key)) {
          throw new Error(`${contextLabel} inválido: chave duplicada detectada (${key}).`);
        }
        top.keys.add(key);
        top.expectKey = false;
      }
      continue;
    }
    i++;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${contextLabel} inválido: objeto JSON esperado.`);
  }
  return parsed;
}

/**
 * Extrai a extensão normalizada em minúsculas (suportando `.tar.gz`).
 */
export function getArtifactExtension(fileName) {
  const lower = path.basename(String(fileName)).toLowerCase();
  if (lower.endsWith('.tar.gz')) {
    return '.tar.gz';
  }
  return path.extname(lower);
}

export const getNormalizedExtension = getArtifactExtension;

export function normalizeExtension(ext) {
  const trimmed = String(ext).trim().toLowerCase();
  if (!trimmed) {
    return '';
  }
  return trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
}

/**
 * Classifica um artefato de release conforme o contrato canônico de alvos e famílias.
 * Retorna `null` para arquivos que não pertencem ao conjunto suportado.
 */
export function classifyArtifact(fileName) {
  const baseName = path.basename(String(fileName));
  const ext = getArtifactExtension(baseName);

  if (ext === '.apk') {
    return TARGET_SPECS.apk;
  }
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
  if ((ext === '.tar.gz' || ext === '.zip') && WEB_UI_BUNDLE_RE.test(baseName)) {
    return {
      ...TARGET_SPECS['web-ui'],
      extension: ext,
    };
  }
  return null;
}

export const classifyReleaseArtifact = classifyArtifact;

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
 * Valida o contrato estrutural do manifesto único de release em modo fail-closed.
 *
 * Verifica schema, integridade dos campos SHA-256/bytes de cada artefato,
 * cobertura das extensões, alvos e famílias obrigatórias e aprovação dos smoke tests.
 */
export function validateUnifiedManifestContract(
  manifest,
  {
    requireExtensions = [],
    requireFamilies = [],
    requireTargets = [],
    requireSmokeTests = false,
  } = {},
) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Manifesto de release inválido: objeto JSON esperado.');
  }
  if (manifest.schema !== UNIFIED_MANIFEST_SCHEMA) {
    throw new Error(
      `Schema de manifesto inválido ou ausente: esperado ${UNIFIED_MANIFEST_SCHEMA}, obtido ${String(manifest.schema)}`,
    );
  }
  if (manifest.schemaVersion !== RELEASE_MANIFEST_SCHEMA_VERSION) {
    throw new Error(
      `schemaVersion inválido ou ausente no manifesto: esperado ${RELEASE_MANIFEST_SCHEMA_VERSION}, obtido ${String(manifest.schemaVersion)}`,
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
  const presentExtensions = new Set();
  const presentFamilies = new Set();
  const presentTargets = new Set();

  for (const entry of manifest.artifacts) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('Entrada de artefato sem nome de arquivo válido.');
    }
    assertSafeArtifactFileName(entry.file);
    if (seenFiles.has(entry.file)) {
      throw new Error(`Artefato duplicado no manifesto: ${entry.file}`);
    }
    seenFiles.add(entry.file);

    if (typeof entry.sha256 !== 'string' || !SHA256_HEX_REGEX.test(entry.sha256)) {
      throw new Error(`SHA-256 inválido no manifesto para ${entry.file}.`);
    }
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0) {
      throw new Error(`Tamanho inválido no manifesto para ${entry.file}.`);
    }

    const ext = getArtifactExtension(entry.file);
    presentExtensions.add(ext);

    const inferred = classifyArtifact(entry.file);
    if (!inferred) {
      throw new Error(`Artefato não suportado pelo contrato de release: ${entry.file}`);
    }
    const target = entry.target ?? inferred?.target;
    if (target !== undefined) {
      const spec = TARGET_SPECS[target];
      if (!spec) {
        throw new Error(`Alvo inválido no manifesto para ${entry.file}: ${target}`);
      }
      if (inferred && inferred.target !== spec.target) {
        throw new Error(
          `Classificação inconsistente no manifesto para ${entry.file}: target=${target}`,
        );
      }
      if (entry.platform !== undefined && entry.platform !== spec.platform) {
        throw new Error(
          `Metadados platform/kind inconsistentes para ${entry.file}: esperado ${spec.platform}/${spec.kind}`,
        );
      }
      if (entry.kind !== undefined && entry.kind !== spec.kind) {
        throw new Error(
          `Metadados platform/kind inconsistentes para ${entry.file}: esperado ${spec.platform}/${spec.kind}`,
        );
      }
      if (entry.extension !== undefined && entry.extension !== ext) {
        throw new Error(
          `Extensão inconsistente no manifesto para ${entry.file}: esperado ${ext}, obtido ${entry.extension}`,
        );
      }
      presentTargets.add(target);
    }

    const family = entry.family ?? inferred?.family;
    if (family) {
      if (!INTERFACE_FAMILIES.includes(family)) {
        throw new Error(`Família de interface desconhecida no manifesto: ${family}`);
      }
      presentFamilies.add(family);
    }
  }

  if (manifest.targets !== undefined) {
    if (!Array.isArray(manifest.targets)) {
      throw new Error('Manifesto de release inválido: campo targets deve ser uma lista.');
    }
    for (const target of presentTargets) {
      if (!manifest.targets.includes(target)) {
        throw new Error(`Campo targets do manifesto omitiu alvo presente: ${target}`);
      }
    }
  }

  for (const reqExt of requireExtensions) {
    const normalized = normalizeExtension(reqExt);
    if (!presentExtensions.has(normalized)) {
      throw new Error(`Extensão obrigatória ausente na verificação: ${normalized}`);
    }
  }

  for (const reqFamily of requireFamilies) {
    if (!INTERFACE_FAMILIES.includes(reqFamily)) {
      throw new Error(`Família obrigatória desconhecida: ${reqFamily}`);
    }
    if (!presentFamilies.has(reqFamily)) {
      throw new Error(`Família de interface obrigatória ausente: ${reqFamily}`);
    }
  }

  const normalizedRequiredTargets = normalizeRequiredTargets(requireTargets);
  for (const reqTarget of normalizedRequiredTargets) {
    if (!presentTargets.has(reqTarget)) {
      throw new Error(
        `Alvo obrigatório ausente no manifesto: ${reqTarget}. Presentes: ${[...presentTargets].sort().join(', ') || 'nenhum'}`,
      );
    }
  }

  if (requireSmokeTests || manifest.smokeTests !== undefined) {
    if (!manifest.smokeTests || typeof manifest.smokeTests !== 'object') {
      throw new Error('Contrato exige resultados de smokeTests no manifesto.');
    }
    const familiesToCheck = requireFamilies.length > 0 ? requireFamilies : [...presentFamilies];
    for (const family of familiesToCheck) {
      const smoke = manifest.smokeTests[family];
      if (smoke?.status !== 'pass') {
        throw new Error(`Smoke test obrigatório ausente ou reprovado para família: ${family}`);
      }
    }
  }

  return {
    presentExtensions,
    presentFamilies,
    presentTargets,
  };
}

/**
 * Valida estruturalmente um manifesto unificado de release (`SHA256SUMS.json`)
 * contra o contrato de schema, alvos canônicos e formato SHA-256.
 */
export function validateUnifiedReleaseManifest(manifest, requiredTargets = []) {
  validateUnifiedManifestContract(manifest, {
    requireTargets: requiredTargets,
  });
  return manifest;
}
