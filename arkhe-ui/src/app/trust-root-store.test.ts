import { describe, expect, it } from 'vitest';

import {
  BUILT_IN_TRUST_ROOT_PRESETS,
  buildExportFilename,
  createCustomProfile,
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  deleteCustomProfile,
  formatTrustRootForExport,
  isSessionProfile,
  loadTrustRootStore,
  readTrustRootImportFile,
  renameCustomProfile,
  saveTrustRootStore,
  suggestProfileNameFromFilename,
  TRUST_ROOT_STORAGE_KEY,
  updateCustomProfileJson,
} from './trust-root-store';

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
  };
}

describe('trust-root-store', () => {
  it('inclui os perfis predefinidos oficiais e locais como só de leitura', () => {
    expect(BUILT_IN_TRUST_ROOT_PRESETS.map((p) => p.id)).toEqual([
      DEFAULT_PRESET_ID,
      DEV_LOCAL_PRESET_ID,
    ]);
    for (const preset of BUILT_IN_TRUST_ROOT_PRESETS) {
      expect(preset.readonly).toBe(true);
      expect(preset.scope).toBe('built-in');
      expect(isSessionProfile(preset)).toBe(false);
      expect(preset.name.length).toBeGreaterThan(0);
      expect(preset.description.length).toBeGreaterThan(0);
      expect(() => JSON.parse(preset.trustRootJson)).not.toThrow();
    }
  });

  it('selecciona o perfil predefinido oficial quando o armazenamento está vazio', () => {
    const storage = createMemoryStorage();
    const state = loadTrustRootStore(storage);
    expect(state).toEqual({
      customProfiles: [],
      activeProfileId: DEFAULT_PRESET_ID,
      storageAvailable: true,
      notice: null,
    });
  });

  it('persiste e restaura perfis personalizados e a última selecção activa', () => {
    const storage = createMemoryStorage();
    const custom = createCustomProfile('Equipa Auditoria', `["${'1'.repeat(64)}"]`);

    const saveResult = saveTrustRootStore(
      { customProfiles: [custom], activeProfileId: custom.id },
      storage,
    );
    expect(saveResult).toEqual({ ok: true, notice: null });

    const reloaded = loadTrustRootStore(storage);
    expect(reloaded.storageAvailable).toBe(true);
    expect(reloaded.notice).toBeNull();
    expect(reloaded.activeProfileId).toBe(custom.id);
    expect(reloaded.customProfiles).toHaveLength(1);
    expect(reloaded.customProfiles[0]).toMatchObject({
      id: custom.id,
      name: 'Equipa Auditoria',
      trustRootJson: custom.trustRootJson,
      readonly: false,
      scope: 'custom',
    });
    expect(isSessionProfile(custom)).toBe(false);
    expect(
      isSessionProfile({
        id: 'session-123',
        name: 'Session Snapshot',
        description: 'Temp',
        trustRootJson: '[]',
        readonly: true,
        scope: 'session',
      }),
    ).toBe(true);
  });

  it('degrada de forma limpa quando o armazenamento contém JSON corrompido ou versão inválida', () => {
    const corrupt = createMemoryStorage({ [TRUST_ROOT_STORAGE_KEY]: '{json quebrado' });
    const stateCorrupt = loadTrustRootStore(corrupt);
    expect(stateCorrupt.activeProfileId).toBe(DEFAULT_PRESET_ID);
    expect(stateCorrupt.customProfiles).toEqual([]);
    expect(stateCorrupt.notice).toContain('corrompidos');

    const badVersion = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: JSON.stringify({
        version: 99,
        activeProfileId: 'x',
        customProfiles: [],
      }),
    });
    const stateBadVersion = loadTrustRootStore(badVersion);
    expect(stateBadVersion.activeProfileId).toBe(DEFAULT_PRESET_ID);
    expect(stateBadVersion.notice).toContain('corrompidos');
  });

  it('degrada de forma limpa quando localStorage está bloqueado ou indisponível', () => {
    const stateNull = loadTrustRootStore(null);
    expect(stateNull.storageAvailable).toBe(false);
    expect(stateNull.activeProfileId).toBe(DEFAULT_PRESET_ID);
    expect(stateNull.notice).toContain('indisponível');

    const throwingStorage = {
      ...createMemoryStorage(),
      getItem() {
        throw new Error('SecurityError');
      },
      setItem() {
        throw new Error('QuotaExceededError');
      },
    } as Storage;

    const loaded = loadTrustRootStore(throwingStorage);
    expect(loaded.storageAvailable).toBe(false);
    expect(loaded.activeProfileId).toBe(DEFAULT_PRESET_ID);
    expect(loaded.notice).toContain('bloqueado');

    const saved = saveTrustRootStore(
      { customProfiles: [], activeProfileId: DEFAULT_PRESET_ID },
      throwingStorage,
    );
    expect(saved.ok).toBe(false);
    expect(saved.notice).toContain('armazenamento local');
  });

  it('permite renomear, actualizar e eliminar perfis personalizados mas protege perfis predefinidos', () => {
    const custom = createCustomProfile('Inicial', '[]');
    const renamed = renameCustomProfile([custom], custom.id, 'Equipa QA');
    expect(renamed[0].name).toBe('Equipa QA');

    const updated = updateCustomProfileJson(renamed, custom.id, '["aa"]');
    expect(updated[0].trustRootJson).toBe('["aa"]');

    // Tentar alterar ou eliminar um predefinido não produz efeitos
    expect(renameCustomProfile(updated, DEFAULT_PRESET_ID, 'Hack')).toEqual(updated);
    expect(updateCustomProfileJson(updated, DEFAULT_PRESET_ID, '[]')).toEqual(updated);
    expect(deleteCustomProfile(updated, DEFAULT_PRESET_ID)).toEqual(updated);

    const afterDelete = deleteCustomProfile(updated, custom.id);
    expect(afterDelete).toEqual([]);
  });

  it('gera nomes de exportação e lê ficheiros locais de importação', async () => {
    expect(buildExportFilename('Equipa Auditoria (PT)')).toBe(
      'equipa-auditoria-pt-trust-root.json',
    );
    expect(suggestProfileNameFromFilename('auditoria.json')).toBe('auditoria');
    expect(formatTrustRootForExport('["a","b"]')).toBe('[\n  "a",\n  "b"\n]\n');

    const file = new File(['["aaaa"]'], 'equipa-externa.json', { type: 'application/json' });
    const imported = await readTrustRootImportFile(file);
    expect(imported).toEqual({
      ok: true,
      text: '["aaaa"]',
      suggestedName: 'equipa-externa',
    });
  });
});
