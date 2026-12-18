/**
 * Catálogo local de perfis predefinidos de trust root e armazenamento versionado
 * no navegador (`localStorage`).
 *
 * Princípios:
 * - Zero pedidos de rede: tudo permanece no dispositivo do cliente.
 * - Os perfis predefinidos (`BUILT_IN_TRUST_ROOT_PRESETS`) são só de leitura e
 *   nunca podem ser sobrescritos pelo utilizador.
 * - Nenhuma decodificação hex ou validação de comprimento de chaves Ed25519 é
 *   reimplementada aqui: essa responsabilidade pertence exclusivamente ao
 *   `TrustRoot::parse` em `arkhe-verify-wasm`.
 * - Se `localStorage` estiver bloqueado ou corrompido, degrada de forma limpa
 *   para o perfil predefinido oficial e devolve um aviso não-bloqueante em
 *   português europeu.
 */

import { PT_BR } from '../i18n/pt-BR';
import type { MessageCatalog } from '../i18n/types';
import { DEMO_OVB_SIGNER_PUBLIC_KEY_HEX } from './ovb-demo-fixture';
import { VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';

export const TRUST_ROOT_STORAGE_KEY = 'arkhe.trust-root-profiles.v1';
export const TRUST_ROOT_STORAGE_VERSION = 1 as const;
export const MAX_IMPORT_BYTES = 5 * 1024 * 1024;
export const SESSION_PROFILE_ID_PREFIX = 'session-';

export type TrustRootProfileScope = 'preset' | 'custom' | 'session';

export interface TrustRootProfile {
  id: string;
  name: string;
  description: string;
  trustRootJson: string;
  readonly: boolean;
  scope?: TrustRootProfileScope;
  createdAt?: string;
}

export interface StoredTrustRootState {
  customProfiles: TrustRootProfile[];
  activeProfileId: string;
  storageAvailable: boolean;
  notice: string | null;
}

interface PersistedPayloadV1 {
  version: 1;
  activeProfileId: string;
  customProfiles: Array<{
    id: string;
    name: string;
    description: string;
    trustRootJson: string;
    createdAt: string;
  }>;
}

/**
 * Chaves públicas Ed25519 (32 bytes em hex) e chave pública ML-DSA-65 (1952
 * bytes em hex) do signatário de demonstração embutido no perfil padrão.
 */
export const OFFICIAL_RELEASE_TRUST_ROOT_JSON = JSON.stringify([
  '43a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c',
  '66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a',
  '0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d',
  DEMO_OVB_SIGNER_PUBLIC_KEY_HEX,
]);

export const DEFAULT_PRESET_ID = 'arkhe-official';
export const DEV_LOCAL_PRESET_ID = 'dev-local';

export function getBuiltInTrustRootPresets(
  catalog: MessageCatalog = PT_BR,
): readonly TrustRootProfile[] {
  return Object.freeze([
    Object.freeze({
      id: DEFAULT_PRESET_ID,
      name: catalog.trustRoots.presets.officialName,
      description: catalog.trustRoots.presets.officialDescription,
      trustRootJson: OFFICIAL_RELEASE_TRUST_ROOT_JSON,
      readonly: true,
      scope: 'preset' as const,
    }),
    Object.freeze({
      id: DEV_LOCAL_PRESET_ID,
      name: catalog.trustRoots.presets.devLocalName,
      description: catalog.trustRoots.presets.devLocalDescription,
      trustRootJson: VALID_SAMPLE_TRUST_ROOT_JSON,
      readonly: true,
      scope: 'preset' as const,
    }),
  ]);
}

export const BUILT_IN_TRUST_ROOT_PRESETS: readonly TrustRootProfile[] =
  getBuiltInTrustRootPresets(PT_BR);

export function getDefaultPreset(catalog: MessageCatalog = PT_BR): TrustRootProfile {
  return getBuiltInTrustRootPresets(catalog)[0];
}

export function isBuiltInPresetId(id: string): boolean {
  return BUILT_IN_TRUST_ROOT_PRESETS.some((preset) => preset.id === id);
}

export function isSessionProfileId(id: string): boolean {
  return id.startsWith(SESSION_PROFILE_ID_PREFIX);
}

export function isSessionProfile(profile: Pick<TrustRootProfile, 'id' | 'scope'>): boolean {
  return profile.scope === 'session' || isSessionProfileId(profile.id);
}

export function findProfileById(
  customProfiles: readonly TrustRootProfile[],
  id: string,
  catalog: MessageCatalog = PT_BR,
): TrustRootProfile | undefined {
  return (
    getBuiltInTrustRootPresets(catalog).find((preset) => preset.id === id) ??
    customProfiles.find((profile) => profile.id === id)
  );
}

function getBrowserStorage(explicitStorage?: Storage | null): {
  storage: Storage | null;
  blocked: boolean;
} {
  if (explicitStorage !== undefined) {
    return { storage: explicitStorage, blocked: explicitStorage === null };
  }
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return { storage: null, blocked: true };
    }
    return { storage: window.localStorage, blocked: false };
  } catch {
    return { storage: null, blocked: true };
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parsePersistedCustomProfiles(
  raw: unknown,
  catalog: MessageCatalog,
): TrustRootProfile[] | null {
  if (!Array.isArray(raw)) return null;
  const seenIds = new Set<string>(BUILT_IN_TRUST_ROOT_PRESETS.map((p) => p.id));
  const profiles: TrustRootProfile[] = [];

  for (const entry of raw) {
    if (!isRecord(entry)) return null;
    if (
      typeof entry.id !== 'string' ||
      typeof entry.name !== 'string' ||
      typeof entry.trustRootJson !== 'string'
    ) {
      return null;
    }
    const id = entry.id.trim();
    const name = entry.name.trim();
    if (id === '' || name === '' || seenIds.has(id)) {
      return null;
    }
    seenIds.add(id);
    profiles.push({
      id,
      name,
      description:
        typeof entry.description === 'string' && entry.description.trim() !== ''
          ? entry.description.trim()
          : catalog.trustRoots.defaultCustomDescription,
      trustRootJson: entry.trustRootJson,
      readonly: false,
      scope: 'custom',
      createdAt: typeof entry.createdAt === 'string' ? entry.createdAt : undefined,
    });
  }

  return profiles;
}

/**
 * Carrega os perfis personalizados e a última seleção a partir do
 * `localStorage` versionado. Nunca lança.
 */
export function loadTrustRootStore(
  explicitStorage?: Storage | null,
  catalog: MessageCatalog = PT_BR,
): StoredTrustRootState {
  const { storage, blocked } = getBrowserStorage(explicitStorage);
  if (!storage || blocked) {
    return {
      customProfiles: [],
      activeProfileId: DEFAULT_PRESET_ID,
      storageAvailable: false,
      notice: catalog.trustRoots.notices.storageUnavailable,
    };
  }

  let raw: string | null;
  try {
    raw = storage.getItem(TRUST_ROOT_STORAGE_KEY);
  } catch {
    return {
      customProfiles: [],
      activeProfileId: DEFAULT_PRESET_ID,
      storageAvailable: false,
      notice: catalog.trustRoots.notices.storageBlocked,
    };
  }

  if (raw === null || raw.trim() === '') {
    return {
      customProfiles: [],
      activeProfileId: DEFAULT_PRESET_ID,
      storageAvailable: true,
      notice: null,
    };
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed) || parsed.version !== TRUST_ROOT_STORAGE_VERSION) {
      return {
        customProfiles: [],
        activeProfileId: DEFAULT_PRESET_ID,
        storageAvailable: true,
        notice: catalog.trustRoots.notices.corruptedReset,
      };
    }

    const customProfiles = parsePersistedCustomProfiles(parsed.customProfiles, catalog);
    if (customProfiles === null) {
      return {
        customProfiles: [],
        activeProfileId: DEFAULT_PRESET_ID,
        storageAvailable: true,
        notice: catalog.trustRoots.notices.corruptedReset,
      };
    }

    const candidateActiveId =
      typeof parsed.activeProfileId === 'string' ? parsed.activeProfileId : DEFAULT_PRESET_ID;
    const activeExists = findProfileById(customProfiles, candidateActiveId, catalog) !== undefined;

    return {
      customProfiles,
      activeProfileId: activeExists ? candidateActiveId : DEFAULT_PRESET_ID,
      storageAvailable: true,
      notice: null,
    };
  } catch {
    return {
      customProfiles: [],
      activeProfileId: DEFAULT_PRESET_ID,
      storageAvailable: true,
      notice: catalog.trustRoots.notices.corruptedReset,
    };
  }
}

/**
 * Persiste os perfis personalizados e a seleção ativa no `localStorage`.
 * Nunca lança.
 */
export function saveTrustRootStore(
  state: { customProfiles: readonly TrustRootProfile[]; activeProfileId: string },
  explicitStorage?: Storage | null,
  catalog: MessageCatalog = PT_BR,
): { ok: boolean; notice: string | null } {
  const { storage, blocked } = getBrowserStorage(explicitStorage);
  if (!storage || blocked) {
    return {
      ok: false,
      notice: catalog.trustRoots.notices.saveUnavailable,
    };
  }

  const persistedActiveId = isSessionProfileId(state.activeProfileId)
    ? DEFAULT_PRESET_ID
    : state.activeProfileId;

  const payload: PersistedPayloadV1 = {
    version: TRUST_ROOT_STORAGE_VERSION,
    activeProfileId: persistedActiveId,
    customProfiles: state.customProfiles
      .filter((profile) => !profile.readonly && !isSessionProfile(profile))
      .map((profile) => ({
        id: profile.id,
        name: profile.name,
        description: profile.description,
        trustRootJson: profile.trustRootJson,
        createdAt: profile.createdAt ?? new Date().toISOString(),
      })),
  };

  try {
    storage.setItem(TRUST_ROOT_STORAGE_KEY, JSON.stringify(payload));
    return { ok: true, notice: null };
  } catch {
    return {
      ok: false,
      notice: catalog.trustRoots.notices.saveFailed,
    };
  }
}

function generateProfileId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `custom-${crypto.randomUUID()}`;
  }
  return `custom-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

export function createCustomProfile(
  name: string,
  trustRootJson: string,
  description?: string,
  catalog: MessageCatalog = PT_BR,
): TrustRootProfile {
  return {
    id: generateProfileId(),
    name: name.trim(),
    description: description ?? catalog.trustRoots.defaultCustomDescription,
    trustRootJson,
    readonly: false,
    scope: 'custom',
    createdAt: new Date().toISOString(),
  };
}

/**
 * Renomeia um perfil editável (personalizado ou temporário de sessão) em uma lista,
 * preservando predefinições integradas e perfis somente leitura intactos.
 */
export function renameCustomProfile(
  profiles: readonly TrustRootProfile[],
  id: string,
  nextName: string,
): TrustRootProfile[] {
  const trimmed = nextName.trim();
  if (trimmed === '' || isBuiltInPresetId(id)) {
    return [...profiles];
  }
  return profiles.map((profile) =>
    profile.id === id && !profile.readonly ? { ...profile, name: trimmed } : profile,
  );
}

/**
 * Atualiza o JSON de um perfil editável (personalizado ou temporário de sessão) em uma lista,
 * preservando predefinições integradas e perfis somente leitura intactos.
 */
export function updateCustomProfileJson(
  profiles: readonly TrustRootProfile[],
  id: string,
  trustRootJson: string,
): TrustRootProfile[] {
  if (isBuiltInPresetId(id)) {
    return [...profiles];
  }
  return profiles.map((profile) =>
    profile.id === id && !profile.readonly ? { ...profile, trustRootJson } : profile,
  );
}

/**
 * Remove um perfil editável (personalizado ou temporário de sessão) de uma lista,
 * preservando predefinições integradas intactas.
 */
export function deleteCustomProfile(
  profiles: readonly TrustRootProfile[],
  id: string,
): TrustRootProfile[] {
  if (isBuiltInPresetId(id)) {
    return [...profiles];
  }
  return profiles.filter((profile) => profile.id !== id);
}

/**
 * Formata o nome de arquivo de exportação seguro a partir do nome do perfil.
 */
export function buildExportFilename(profileName: string): string {
  const slug = profileName
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `${slug || 'trust-root'}-trust-root.json`;
}

/**
 * Sugere um nome legível de perfil a partir do nome do arquivo importado.
 */
export function suggestProfileNameFromFilename(
  filename: string,
  catalog: MessageCatalog = PT_BR,
): string {
  const base = filename.replace(/\.json$/i, '').trim();
  return base === '' ? catalog.trustRoots.defaultImportedName : base;
}

/**
 * Lê um arquivo JSON local para importação de raiz de confiança, sem pedidos de rede.
 * A validação criptográfica e de formato das chaves é delegada ao WASM pelo chamador.
 */
export async function readTrustRootImportFile(
  file: File,
  catalog: MessageCatalog = PT_BR,
): Promise<{ ok: true; text: string; suggestedName: string } | { ok: false; error: string }> {
  if (file.size > MAX_IMPORT_BYTES) {
    return {
      ok: false,
      error: catalog.trustRoots.importErrors.fileTooLarge(file.name),
    };
  }
  try {
    const text = await file.text();
    return {
      ok: true,
      text: text.trim(),
      suggestedName: suggestProfileNameFromFilename(file.name, catalog),
    };
  } catch {
    return {
      ok: false,
      error: catalog.trustRoots.importErrors.readFailed(file.name),
    };
  }
}

/**
 * Serializa o JSON de um perfil para exportação limpa (array JSON formatado
 * quando o JSON é válido; texto bruto caso contrário).
 */
export function formatTrustRootForExport(trustRootJson: string): string {
  try {
    const parsed: unknown = JSON.parse(trustRootJson);
    return `${JSON.stringify(parsed, null, 2)}\n`;
  } catch {
    return trustRootJson;
  }
}
