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

function skipJsonWhitespace(text, index) {
  let i = index;
  while (i < text.length) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
    } else {
      break;
    }
  }
  return i;
}

function scanJsonStringEnd(text, start, label) {
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '"') {
      return i + 1;
    }
    if (text.charCodeAt(i) < 0x20) {
      throw new Error(`${label}: caractere de controle não escapado em string JSON.`);
    }
    i += 1;
  }
  throw new Error(`${label}: string JSON não terminada.`);
}

function scanJsonPrimitiveEnd(text, start, label) {
  if (text.startsWith('true', start)) {
    return start + 4;
  }
  if (text.startsWith('false', start)) {
    return start + 5;
  }
  if (text.startsWith('null', start)) {
    return start + 4;
  }
  const ch = text[start];
  if (ch === '-' || (ch >= '0' && ch <= '9')) {
    let i = start + 1;
    while (i < text.length) {
      const c = text[i];
      if ((c >= '0' && c <= '9') || c === '.' || c === 'e' || c === 'E' || c === '+' || c === '-') {
        i += 1;
      } else {
        break;
      }
    }
    return i;
  }
  throw new Error(`${label}: token JSON inesperado na posição ${start}.`);
}

/**
 * Scanner JSON estrito de passagem única O(N) em tempo e O(D) em espaço auxiliar
 * (profundidade de aninhamento) que rejeita chaves duplicadas em qualquer nível
 * de objeto antes de delegar o parsing final a `JSON.parse`.
 */
export function parseStrictJsonObject(rawText, label = 'JSON') {
  if (typeof rawText !== 'string') {
    throw new Error(`${label}: conteúdo textual JSON esperado.`);
  }

  const stack = [];
  let expectRoot = true;
  let done = false;
  let i = skipJsonWhitespace(rawText, 0);

  while (i < rawText.length) {
    if (done) {
      throw new Error(`${label}: conteúdo excedente após objeto JSON.`);
    }

    if (expectRoot) {
      if (rawText[i] !== '{') {
        throw new Error(`${label}: objeto JSON esperado.`);
      }
      stack.push({ type: 'object', state: 'keyOrEnd', keys: new Set() });
      expectRoot = false;
      i = skipJsonWhitespace(rawText, i + 1);
      continue;
    }

    const top = stack[stack.length - 1];

    if (top.type === 'object') {
      if (top.state === 'keyOrEnd' || top.state === 'key') {
        if (top.state === 'keyOrEnd' && rawText[i] === '}') {
          stack.pop();
          i = skipJsonWhitespace(rawText, i + 1);
          if (stack.length === 0) {
            done = true;
          } else {
            stack[stack.length - 1].state = 'commaOrEnd';
          }
          continue;
        }
        if (rawText[i] !== '"') {
          throw new Error(`${label}: chave de objeto JSON esperada na posição ${i}.`);
        }
        const end = scanJsonStringEnd(rawText, i, label);
        const key = JSON.parse(rawText.slice(i, end));
        if (top.keys.has(key)) {
          throw new Error(`${label}: chave JSON duplicada detectada: "${key}".`);
        }
        top.keys.add(key);
        top.state = 'colon';
        i = skipJsonWhitespace(rawText, end);
        continue;
      }

      if (top.state === 'colon') {
        if (rawText[i] !== ':') {
          throw new Error(`${label}: esperado ":" após chave JSON na posição ${i}.`);
        }
        top.state = 'value';
        i = skipJsonWhitespace(rawText, i + 1);
        continue;
      }

      if (top.state === 'commaOrEnd') {
        if (rawText[i] === ',') {
          top.state = 'key';
          i = skipJsonWhitespace(rawText, i + 1);
          continue;
        }
        if (rawText[i] === '}') {
          stack.pop();
          i = skipJsonWhitespace(rawText, i + 1);
          if (stack.length === 0) {
            done = true;
          } else {
            stack[stack.length - 1].state = 'commaOrEnd';
          }
          continue;
        }
        throw new Error(`${label}: esperado "," ou "}" na posição ${i}.`);
      }
    }

    if (top.type === 'array') {
      if (top.state === 'valueOrEnd' && rawText[i] === ']') {
        stack.pop();
        i = skipJsonWhitespace(rawText, i + 1);
        if (stack.length === 0) {
          done = true;
        } else {
          stack[stack.length - 1].state = 'commaOrEnd';
        }
        continue;
      }

      if (top.state === 'commaOrEnd') {
        if (rawText[i] === ',') {
          top.state = 'value';
          i = skipJsonWhitespace(rawText, i + 1);
          continue;
        }
        if (rawText[i] === ']') {
          stack.pop();
          i = skipJsonWhitespace(rawText, i + 1);
          if (stack.length === 0) {
            done = true;
          } else {
            stack[stack.length - 1].state = 'commaOrEnd';
          }
          continue;
        }
        throw new Error(`${label}: esperado "," ou "]" na posição ${i}.`);
      }
    }

    const ch = rawText[i];
    if (ch === '{') {
      stack.push({ type: 'object', state: 'keyOrEnd', keys: new Set() });
      i = skipJsonWhitespace(rawText, i + 1);
    } else if (ch === '[') {
      stack.push({ type: 'array', state: 'valueOrEnd' });
      i = skipJsonWhitespace(rawText, i + 1);
    } else if (ch === '"') {
      const end = scanJsonStringEnd(rawText, i, label);
      top.state = 'commaOrEnd';
      i = skipJsonWhitespace(rawText, end);
    } else {
      const end = scanJsonPrimitiveEnd(rawText, i, label);
      top.state = 'commaOrEnd';
      i = skipJsonWhitespace(rawText, end);
    }
  }

  if (!done || stack.length !== 0) {
    throw new Error(`${label}: JSON truncado ou malformado.`);
  }

  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label}: objeto JSON esperado.`);
  }
  return parsed;
}

/**
 * Valida em O(1) que o nome de arquivo de um artefato é um nome simples seguro,
 * sem separadores de diretório, `..` ou path traversal.
 */
export function validateSafeArtifactFileName(fileName) {
  if (typeof fileName !== 'string' || fileName.trim().length === 0) {
    throw new Error('Entrada de artefato sem nome de arquivo válido.');
  }
  if (
    fileName !== fileName.trim() ||
    fileName.includes('/') ||
    fileName.includes('\\') ||
    fileName.includes('..') ||
    fileName.includes('\0') ||
    fileName === '.' ||
    path.basename(fileName) !== fileName
  ) {
    throw new Error(`Caminho de artefato inválido ou path traversal detectado: ${fileName}`);
  }
}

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
      `Schema de manifesto ausente ou inválido: esperado ${UNIFIED_MANIFEST_SCHEMA}, obtido ${String(manifest.schema)}`,
    );
  }
  if (manifest.schemaVersion !== RELEASE_MANIFEST_SCHEMA_VERSION) {
    throw new Error(
      `schemaVersion ausente ou inválido no manifesto: esperado ${RELEASE_MANIFEST_SCHEMA_VERSION}, obtido ${String(manifest.schemaVersion)}`,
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
    validateSafeArtifactFileName(entry.file);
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
