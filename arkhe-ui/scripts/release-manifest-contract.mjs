/**
 * Contrato canônico do Manifesto Único de Release (`arkhe-unified-release-manifest/v1`).
 *
 * Define a matriz das 6 famílias de interface do ecossistema Arkhe, os campos
 * obrigatórios de integridade SHA-256 e smoke test, e a interface do verificador
 * em modo fail-closed para os artefatos de `arkhe-ui` (Web UI + Desktop/Mobile).
 */
import path from 'node:path';

export const UNIFIED_MANIFEST_SCHEMA = 'arkhe-unified-release-manifest/v1';

export const INTERFACE_FAMILIES = Object.freeze([
  'web-ui',
  'desktop-mobile',
  'cli',
  'docker-compose',
  'api-http-grpc',
  'mcp-sdks',
]);

export const SUPPORTED_EXTENSIONS = new Set([
  '.apk',
  '.msi',
  '.exe',
  '.deb',
  '.appimage',
  '.tar.gz',
  '.zip',
]);

export const WEB_UI_BUNDLE_RE = /^arkhe-web-ui-[A-Za-z0-9._+-]+\.(tar\.gz|zip)$/i;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function getArtifactExtension(fileName) {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.tar.gz')) {
    return '.tar.gz';
  }
  return path.extname(lower);
}

export function normalizeExtension(ext) {
  const trimmed = ext.trim().toLowerCase();
  if (!trimmed) {
    return '';
  }
  return trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
}

export function classifyArtifact(fileName) {
  const ext = getArtifactExtension(fileName);
  if (ext === '.apk') {
    return {
      family: 'desktop-mobile',
      platform: 'android',
      kind: 'apk',
      extension: '.apk',
    };
  }
  if (ext === '.msi') {
    return {
      family: 'desktop-mobile',
      platform: 'windows',
      kind: 'wix-msi',
      extension: '.msi',
    };
  }
  if (ext === '.exe') {
    return {
      family: 'desktop-mobile',
      platform: 'windows',
      kind: 'nsis-exe',
      extension: '.exe',
    };
  }
  if (ext === '.deb') {
    return {
      family: 'desktop-mobile',
      platform: 'linux',
      kind: 'linux-deb',
      extension: '.deb',
    };
  }
  if (ext === '.appimage') {
    return {
      family: 'desktop-mobile',
      platform: 'linux',
      kind: 'linux-appimage',
      extension: '.appimage',
    };
  }
  if ((ext === '.tar.gz' || ext === '.zip') && WEB_UI_BUNDLE_RE.test(fileName)) {
    return {
      family: 'web-ui',
      platform: 'web',
      kind: 'web-ui-bundle',
      extension: ext,
    };
  }
  return null;
}

/**
 * Valida o contrato estrutural do manifesto único de release em modo fail-closed.
 *
 * Verifica schema, integridade dos campos SHA-256/bytes de cada artefato,
 * cobertura das extensões e famílias obrigatórias e aprovação dos smoke tests.
 */
export function validateUnifiedManifestContract(
  manifest,
  { requireExtensions = [], requireFamilies = [], requireSmokeTests = false } = {},
) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('Manifesto de release inválido: objeto JSON esperado.');
  }
  if (manifest.schema !== undefined && manifest.schema !== UNIFIED_MANIFEST_SCHEMA) {
    throw new Error(
      `Schema de manifesto inválido: esperado ${UNIFIED_MANIFEST_SCHEMA}, obtido ${String(manifest.schema)}`,
    );
  }
  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    throw new Error('SHA256SUMS.json não contém artefatos.');
  }

  const presentExtensions = new Set();
  const presentFamilies = new Set();

  for (const entry of manifest.artifacts) {
    if (!entry || typeof entry.file !== 'string' || entry.file.length === 0) {
      throw new Error('Entrada de artefato sem nome de arquivo válido.');
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_HEX_RE.test(entry.sha256)) {
      throw new Error(`SHA-256 inválido no manifesto para ${entry.file}.`);
    }
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0) {
      throw new Error(`Tamanho inválido no manifesto para ${entry.file}.`);
    }

    const ext = getArtifactExtension(entry.file);
    presentExtensions.add(ext);

    const family = entry.family ?? classifyArtifact(entry.file)?.family;
    if (family) {
      if (!INTERFACE_FAMILIES.includes(family)) {
        throw new Error(`Família de interface desconhecida no manifesto: ${family}`);
      }
      presentFamilies.add(family);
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

  if (requireSmokeTests || manifest.smokeTests !== undefined) {
    if (!manifest.smokeTests || typeof manifest.smokeTests !== 'object') {
      throw new Error('Contrato exige resultados de smokeTests no manifesto.');
    }
    const familiesToCheck =
      requireFamilies.length > 0 ? requireFamilies : [...presentFamilies];
    for (const family of familiesToCheck) {
      const smoke = manifest.smokeTests[family];
      if (!smoke || smoke.status !== 'pass') {
        throw new Error(
          `Smoke test obrigatório ausente ou reprovado para família: ${family}`,
        );
      }
    }
  }

  return {
    presentExtensions,
    presentFamilies,
  };
}
