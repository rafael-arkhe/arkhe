import { useLocale } from '@arkhe/ui';
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import type { MessageCatalog } from '../i18n/types';
import {
  createCustomProfile,
  DEFAULT_PRESET_ID,
  deleteCustomProfile,
  findProfileById,
  getBuiltInTrustRootPresets,
  getDefaultPreset,
  loadTrustRootStore,
  renameCustomProfile,
  saveTrustRootStore,
  type TrustRootProfile,
  updateCustomProfileJson,
} from './trust-root-store';

type TrustRootNoticeKey = keyof MessageCatalog['trustRoots']['notices'];

function resolveNoticeKey(
  notice: string | null,
  catalog: MessageCatalog,
): TrustRootNoticeKey | null {
  if (notice === null) return null;
  const entries = Object.entries(catalog.trustRoots.notices) as Array<[TrustRootNoticeKey, string]>;
  for (const [key, value] of entries) {
    if (value === notice) return key;
  }
  return null;
}

export interface TrustRootContextValue {
  presets: readonly TrustRootProfile[];
  customProfiles: readonly TrustRootProfile[];
  activeProfileId: string;
  activeProfile: TrustRootProfile;
  storageAvailable: boolean;
  notice: string | null;
  selectProfile: (id: string) => void;
  createProfile: (
    name: string,
    trustRootJson: string,
    description?: string,
    activate?: boolean,
  ) => TrustRootProfile;
  renameProfile: (id: string, nextName: string) => void;
  updateProfileJson: (id: string, trustRootJson: string) => void;
  deleteProfile: (id: string) => void;
}

const TrustRootContext = createContext<TrustRootContextValue | null>(null);

export interface TrustRootProviderProps {
  children: ReactNode;
  /** Armazenamento injetável para testes determinísticos de persistência e fallback. */
  storage?: Storage | null;
}

export function TrustRootProvider({ children, storage }: TrustRootProviderProps) {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const initialState = useMemo(() => loadTrustRootStore(storage, catalogRef.current), [storage]);

  const [customProfiles, setCustomProfiles] = useState<TrustRootProfile[]>(
    () => initialState.customProfiles,
  );
  const [activeProfileId, setActiveProfileId] = useState<string>(
    () => initialState.activeProfileId,
  );
  const [storageAvailable, setStorageAvailable] = useState<boolean>(
    () => initialState.storageAvailable,
  );
  const [noticeKey, setNoticeKey] = useState<TrustRootNoticeKey | null>(() =>
    resolveNoticeKey(initialState.notice, catalogRef.current),
  );
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(() =>
    resolveNoticeKey(initialState.notice, catalogRef.current) ? null : initialState.notice,
  );

  // Sincroniza quando a referência de storage muda (ex.: testes trocando props).
  const initialMountRef = useRef(true);
  useEffect(() => {
    if (initialMountRef.current) {
      initialMountRef.current = false;
      return;
    }
    const next = loadTrustRootStore(storage, catalogRef.current);
    setCustomProfiles(next.customProfiles);
    setActiveProfileId(next.activeProfileId);
    setStorageAvailable(next.storageAvailable);
    const key = resolveNoticeKey(next.notice, catalogRef.current);
    setNoticeKey(key);
    setFallbackNotice(key ? null : next.notice);
  }, [storage]);

  const stateRef = useRef({ customProfiles, activeProfileId });
  stateRef.current = { customProfiles, activeProfileId };

  const persist = useCallback(
    (nextCustomProfiles: TrustRootProfile[], nextActiveProfileId: string) => {
      const currentCatalog = catalogRef.current;
      const result = saveTrustRootStore(
        { customProfiles: nextCustomProfiles, activeProfileId: nextActiveProfileId },
        storage,
        currentCatalog,
      );
      if (!result.ok) {
        setStorageAvailable(false);
        const key = resolveNoticeKey(result.notice, currentCatalog);
        setNoticeKey(key);
        setFallbackNotice(key ? null : result.notice);
      } else {
        setStorageAvailable(true);
        setNoticeKey(null);
        setFallbackNotice(null);
      }
    },
    [storage],
  );

  const presets = useMemo(() => getBuiltInTrustRootPresets(catalog), [catalog]);

  const activeProfile = useMemo(
    () => findProfileById(customProfiles, activeProfileId, catalog) ?? getDefaultPreset(catalog),
    [customProfiles, activeProfileId, catalog],
  );

  const notice = useMemo(() => {
    if (noticeKey !== null) {
      return catalog.trustRoots.notices[noticeKey];
    }
    return fallbackNotice;
  }, [noticeKey, fallbackNotice, catalog]);

  const selectProfile = useCallback(
    (id: string) => {
      const { customProfiles: currentProfiles } = stateRef.current;
      const found = findProfileById(currentProfiles, id, catalogRef.current);
      if (!found) return;
      stateRef.current = { customProfiles: currentProfiles, activeProfileId: found.id };
      setActiveProfileId(found.id);
      persist(currentProfiles, found.id);
    },
    [persist],
  );

  const createProfile = useCallback(
    (
      name: string,
      trustRootJson: string,
      description?: string,
      activate = true,
    ): TrustRootProfile => {
      const trimmedDescription = description?.trim();
      const created = createCustomProfile(
        name,
        trustRootJson,
        trimmedDescription && trimmedDescription !== '' ? trimmedDescription : undefined,
        catalogRef.current,
      );
      const nextProfiles = [...stateRef.current.customProfiles, created];
      const nextActiveId = activate ? created.id : stateRef.current.activeProfileId;
      stateRef.current = { customProfiles: nextProfiles, activeProfileId: nextActiveId };
      setCustomProfiles(nextProfiles);
      if (activate) {
        setActiveProfileId(nextActiveId);
      }
      persist(nextProfiles, nextActiveId);
      return created;
    },
    [persist],
  );

  const renameProfile = useCallback(
    (id: string, nextName: string) => {
      const nextProfiles = renameCustomProfile(stateRef.current.customProfiles, id, nextName);
      stateRef.current = {
        customProfiles: nextProfiles,
        activeProfileId: stateRef.current.activeProfileId,
      };
      setCustomProfiles(nextProfiles);
      persist(nextProfiles, stateRef.current.activeProfileId);
    },
    [persist],
  );

  const updateProfileJson = useCallback(
    (id: string, trustRootJson: string) => {
      const nextProfiles = updateCustomProfileJson(
        stateRef.current.customProfiles,
        id,
        trustRootJson,
      );
      stateRef.current = {
        customProfiles: nextProfiles,
        activeProfileId: stateRef.current.activeProfileId,
      };
      setCustomProfiles(nextProfiles);
      persist(nextProfiles, stateRef.current.activeProfileId);
    },
    [persist],
  );

  const deleteProfile = useCallback(
    (id: string) => {
      const nextProfiles = deleteCustomProfile(stateRef.current.customProfiles, id);
      const nextActiveId =
        stateRef.current.activeProfileId === id
          ? DEFAULT_PRESET_ID
          : stateRef.current.activeProfileId;
      stateRef.current = { customProfiles: nextProfiles, activeProfileId: nextActiveId };
      setCustomProfiles(nextProfiles);
      setActiveProfileId(nextActiveId);
      persist(nextProfiles, nextActiveId);
    },
    [persist],
  );

  const value = useMemo<TrustRootContextValue>(
    () => ({
      presets,
      customProfiles,
      activeProfileId: activeProfile.id,
      activeProfile,
      storageAvailable,
      notice,
      selectProfile,
      createProfile,
      renameProfile,
      updateProfileJson,
      deleteProfile,
    }),
    [
      presets,
      customProfiles,
      activeProfile,
      storageAvailable,
      notice,
      selectProfile,
      createProfile,
      renameProfile,
      updateProfileJson,
      deleteProfile,
    ],
  );

  return <TrustRootContext.Provider value={value}>{children}</TrustRootContext.Provider>;
}

export function useOptionalTrustRoots(): TrustRootContextValue | null {
  return useContext(TrustRootContext);
}

export function useTrustRoots(): TrustRootContextValue {
  const ctx = useContext(TrustRootContext);
  if (ctx === null) {
    throw new Error('useTrustRoots deve ser usado dentro de <TrustRootProvider>.');
  }
  return ctx;
}
