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
 * Chave pública ML-DSA-65 (FIPS 204, 1952 bytes em hex) do signatário
 * determinístico (--seed 2026) usado para assinar `demo.ovb`.
 */
export const DEMO_OVB_SIGNER_PUBLIC_KEY_HEX =
  'efaff533126eab1eb4193c17f4d14eb441b5c28e972d75be9379477125f41c7a31de646745d0f0a0ab931f12bcc1661607823a5f92e055be6c58539a68e5a2eb47881dbf58a35f41276d68b7073f4ea6eb774399376ddcc84edba744a46854e38cf17c8c7973759561265d2a1c554cbe4294dfc88a11d803f7243fd6339845f8ab4c1eb2bee4b8d9643c5aedd37a3bf68b1bec63c314b811744c2a450b6dda3e3ecf2fefc4ccd148e4915bc89e1e9b5d60d27ff8c39dfcf9310b5bc6428ca6edd2fc19ff47ad4e17434c8f00a5288a9bd5cd2734c6c9b2499b2aa99f20c8cef5ef77c1300ce00aa895838f98d22a44dc39a9b245a3ec77c8f1a5dd613990042edcaa3b4fb04e63cf58a4857079171af211488d465909fc8874577daf6e80a3f1b4cccc182e627ddd927f9e492579970786db296571d47819c36f3d9d1dac0568dd9a58752bbf264e7d5d560ae6e5d6f521d8eaa2890b9e9dae5feec2600e19d81b20495c4efc8be26103b9068c96a6992ba565deb5d504c813b4b8a5d64b4b39b216ff91922f340886f956668ef8aee5c0199437920cb0552300d8873e228e2d8bbd0c43fa10eb2a254bb243cbfdd11eb60457f45202dd0dc24c2d86bdf8b75d4d926651787f94a29b9b9c38ea1657cc35a014c2c8b4d934d523f5f66a8b9ca97fd9d73966da8d22bf1b107d6bd6d37c08ab6da141713e82a66de5eeb51a580f1879c875e7d9a6b28d4df71ae829a25df4b6145011d90738b2127793d29c11c0369fe1be52c4a7bf17fd2d63c055963b484acd8a6a434f625e537821bb6bd859e66ac56b22bfe5c80407760fc8c0413d67e919ccb7696050fe95101e20500cc730d99e7e2185542dbae91819f9b19a29c9d51d1c2a4983d9030d60d356fdca89a693034e260f875d7695248c79b0cc29e3425d4c11d6018ed3e0214b07d7b42a16597af574b974c057441c83940d796ab047a7948b135283b409ef256dd67ca3d4d62d11d8557aae3d019ea8452f74ee390a86dcc3715642d8c369b839e5f9eb51bbc315ffd7caa19b5926bedf8d42b65567c060ee6649bb1d0a555d727821939844163bacbc06489decfdd3d33c0fa61daea39530721a5f01d8445ffb441df12f30b8604a6f89bf3d298472dfde099c3941cf5ef7a1d23813d976f3c1746991a5357a92bad5753c67bafd103dad45478d6ac3e196bd17870da013be7a726fdccc931077e05fd0e1e0f601f68a5bf5c4636afff146855882e2751a71e292b097e413e9e5c1c942ebfd1e034ee150aa04e3ed886aff70925061eea66918df9a6c8b28c883a9bf8b14ada013263cacb3715ff684a42a4efe9b98d83db7055cb000e3802adad4b1a8a6cd3a01b4e8c7772ee9bb64a8dbbafa51c66bbc644c9172589ffd4c9a4680d41a9997304d5d506ee213eb0d348517f8a6e1ce8083a5ceb523c290e07c1096bddb4180c8b075bb8bd7779460bae774a8fe74eb21049ff118dacae35cf528cdba3b44176aabf18f7ca5f473c70f60b64a169cb782d70672876ba5c6aacc60b219e525bf622e184edb901e4576c60261083c226bc60b412bc5cc0efb49cc99eeedac1a7179ef8c275aa1102a19f2b3bb5170fa37e9320dd6181f4ba1c9f0669a6ea0a77767d7e908776d646ec787d4590f215c02658fc169faf58fa0a54c9971e02a5f3fe2eec48cc34591dab3e8604825e69259b89df1e747cb8c76a0f96abb05619da56dda87dcac6ce7032c3ba7972b277412f663a71cbef4e6b079c1891715cd50791c8fe1134867afb93efa6186f079d6f2bd66210ffa436aa928fe7e8030b42556cdc278c30780aff4e2ac9a43622e11ec4b5b7a67d0ec4ed2c7f101fd5621552cc5d79211d95da58b8f8d6e58703397fa4b71e97fee6a80c510d38d3a05eff9d469f7479fee3fef1b7949b00d11ebf6d75b145b4a0b57153c971e95fb7a3a80d94b81e166cbc2deb2893fdd906c92873d112ac3f1a407c42db6d4685bb93244564ab4ec0dd8d2a5dc62422e87138aaea176935c7ea85319e088755961602947372611277af9ee6cff50dc9a17599fe059799de2a09dd9ebef5f7c5c37ecf253831ae2c311ff4591cbdb8ba45e5023db928e31c1e8490806bb0a54b62abc8aec2ba888518fc0112255dc1c5d7a05fa6f66f46bf543af834e22334fbe11787af8b7a2eea3abc491c377a4ea623a4d892c16684b320fc55121fe598894bcf078141367d30c1410bd93ab9ca0d0680fad23dd406fa0bb1c983ded7e2779da5c6babef80ec01b9268fb6b627e169b0b1e4d95dbcdc56cb7cd68610e94e7cd1e61c01e93973eb9190427aeb72440da3d6f088afb23d6732149f2c219d56de1e50e5820f7bc82aad3a330965723d3e7498e0956f5f613dc676d22dbb738acf5e7ffa589a7da2db07f44421eecde491f3097a8cb94438bf23005e630f52e23b88a34d213408ca49436cb5dd10dd67126f4e98ab01e0ef90ba2a6d46b227edd732dcd5d8eef326a097cc23451c7250e30310dfc07cd22a03553fe305a05aac626eed096d155009f7101aff7632fb59686c4de6b22e086ecafe982bdcfe3cda50da63294fef29c0fbcf756ed740bb03d67ae2fd6fcbd6191fd0dd7518bced8c91dcc5d4a6b3a6d6953c8f4cc23e83cd4891f37505fe486261ff57a8b6106c5a2a504d9fdcd12d2bec2bd95e3836c77312103e0e345f7ee1b17b06bcd9b858907dfa5ece53998178b57e516735f6838877a826bb7da1d09adfe3ca08';

/** Trust root JSON contendo a chave pública ML-DSA-65 do pacote `demo.ovb`. */
export const DEMO_OVB_TRUST_ROOT_JSON = JSON.stringify([DEMO_OVB_SIGNER_PUBLIC_KEY_HEX]);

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
