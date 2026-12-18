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
  isSessionProfileId,
  loadTrustRootStore,
  renameCustomProfile,
  SESSION_PROFILE_ID_PREFIX,
  saveTrustRootStore,
  type TrustRootProfile,
  updateCustomProfileJson,
} from './trust-root-store';
import {
  getCachedTrustRootValidation,
  isAbortError,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export type TrustRootValidationState =
  | { readonly status: 'loading' }
  | {
      readonly status: 'valid';
      readonly keyCount: number;
      readonly fingerprints: readonly string[];
    }
  | {
      readonly status: 'invalid';
      readonly error: string | null;
    }
  | {
      readonly status: 'unverified';
      readonly error?: string | null;
    };

function toTrustRootValidationState(
  result: TrustRootValidation | null | undefined,
): TrustRootValidationState {
  if (!result || typeof result.ok !== 'boolean') {
    return { status: 'unverified' };
  }
  if (result.ok && result.keyCount > 0) {
    return {
      status: 'valid',
      keyCount: result.keyCount,
      fingerprints: result.fingerprints,
    };
  }
  return { status: 'invalid', error: result.error };
}

function getInitialActiveValidation(
  verifyApi: VerifyApi | null,
  wasmLoading: boolean,
  trustRootJson: string,
): TrustRootValidationState {
  if (wasmLoading) {
    return { status: 'loading' };
  }
  if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
    return { status: 'unverified' };
  }
  const cached = getCachedTrustRootValidation(verifyApi, trustRootJson);
  if (cached !== undefined) {
    return toTrustRootValidationState(cached);
  }
  return { status: 'loading' };
}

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

function generateSessionProfileId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${SESSION_PROFILE_ID_PREFIX}${crypto.randomUUID()}`;
  }
  return `${SESSION_PROFILE_ID_PREFIX}${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

export interface TrustRootContextValue {
  presets: readonly TrustRootProfile[];
  customProfiles: readonly TrustRootProfile[];
  sessionProfiles: readonly TrustRootProfile[];
  activeProfileId: string;
  activeProfile: TrustRootProfile;
  activeValidation: TrustRootValidationState;
  previousProfileId: string | null;
  storageAvailable: boolean;
  notice: string | null;
  selectProfile: (id: string) => void;
  createProfile: (
    name: string,
    trustRootJson: string,
    description?: string,
    activate?: boolean,
  ) => TrustRootProfile;
  createSessionProfile: (
    name: string,
    trustRootJson: string,
    activate?: boolean,
  ) => TrustRootProfile;
  promoteSessionProfile: (id: string) => void;
  renameProfile: (id: string, nextName: string) => void;
  updateProfileJson: (id: string, trustRootJson: string) => void;
  deleteProfile: (id: string) => void;
}

const TrustRootContext = createContext<TrustRootContextValue | null>(null);

export interface TrustRootProviderProps {
  children: ReactNode;
  /** Armazenamento injetável para testes determinísticos de persistência e fallback. */
  storage?: Storage | null;
  /** Instância opcional da API WASM usada para validar a raiz de confiança ativa. */
  verifyApi?: VerifyApi | null;
  /** Indica se o verificador WASM ainda está carregando ou se recuperando. */
  wasmLoading?: boolean;
}

export function TrustRootProvider({
  children,
  storage,
  verifyApi = null,
  wasmLoading = false,
}: TrustRootProviderProps) {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const initialState = useMemo(() => loadTrustRootStore(storage, catalogRef.current), [storage]);

  const [customProfiles, setCustomProfiles] = useState<TrustRootProfile[]>(
    () => initialState.customProfiles,
  );
  const [sessionProfiles, setSessionProfiles] = useState<TrustRootProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string>(
    () => initialState.activeProfileId,
  );
  const [previousProfileId, setPreviousProfileId] = useState<string | null>(null);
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
    setSessionProfiles([]);
    setActiveProfileId(next.activeProfileId);
    setPreviousProfileId(null);
    setStorageAvailable(next.storageAvailable);
    const key = resolveNoticeKey(next.notice, catalogRef.current);
    setNoticeKey(key);
    setFallbackNotice(key ? null : next.notice);
  }, [storage]);

  const stateRef = useRef({ customProfiles, sessionProfiles, activeProfileId, previousProfileId });
  stateRef.current = { customProfiles, sessionProfiles, activeProfileId, previousProfileId };

  const persist = useCallback(
    (nextCustomProfiles: TrustRootProfile[], nextActiveProfileId: string) => {
      const currentCatalog = catalogRef.current;
      const isSessionActive = stateRef.current.sessionProfiles.some(
        (profile) => profile.id === nextActiveProfileId,
      );
      const persistedActiveId = isSessionActive
        ? (stateRef.current.previousProfileId ?? DEFAULT_PRESET_ID)
        : nextActiveProfileId;
      const result = saveTrustRootStore(
        { customProfiles: nextCustomProfiles, activeProfileId: persistedActiveId },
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
    () =>
      findProfileById(customProfiles, activeProfileId, catalog) ??
      sessionProfiles.find((profile) => profile.id === activeProfileId) ??
      getDefaultPreset(catalog),
    [customProfiles, sessionProfiles, activeProfileId, catalog],
  );

  const [activeValidation, setActiveValidation] = useState<TrustRootValidationState>(() =>
    getInitialActiveValidation(verifyApi, wasmLoading, activeProfile.trustRootJson),
  );

  useEffect(() => {
    if (wasmLoading) {
      setActiveValidation({ status: 'loading' });
      return;
    }
    if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setActiveValidation({ status: 'unverified' });
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, activeProfile.trustRootJson);
    if (cached !== undefined) {
      setActiveValidation(toTrustRootValidationState(cached));
      return;
    }

    setActiveValidation({ status: 'loading' });
    const controller = new AbortController();
    let cancelled = false;
    void validateTrustRootManaged(verifyApi, activeProfile.trustRootJson, {
      signal: controller.signal,
    }).then(
      (result) => {
        if (!cancelled && !controller.signal.aborted) {
          setActiveValidation(toTrustRootValidationState(result));
        }
      },
      (error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) {
          return;
        }
        setActiveValidation({
          status: 'unverified',
          error: error instanceof Error ? error.message : String(error),
        });
      },
    );

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [verifyApi, wasmLoading, activeProfile.trustRootJson]);

  const notice = useMemo(() => {
    if (noticeKey !== null) {
      return catalog.trustRoots.notices[noticeKey];
    }
    return fallbackNotice;
  }, [noticeKey, fallbackNotice, catalog]);

  const selectProfile = useCallback(
    (id: string) => {
      const {
        customProfiles: currentProfiles,
        sessionProfiles: currentSessions,
        activeProfileId: currentActiveId,
        previousProfileId: currentPreviousId,
      } = stateRef.current;
      const persistentMatch = findProfileById(currentProfiles, id, catalogRef.current);
      if (persistentMatch) {
        stateRef.current = {
          customProfiles: currentProfiles,
          sessionProfiles: currentSessions,
          activeProfileId: persistentMatch.id,
          previousProfileId: null,
        };
        setActiveProfileId(persistentMatch.id);
        setPreviousProfileId(null);
        persist(currentProfiles, persistentMatch.id);
        return;
      }

      const sessionMatch = currentSessions.find((profile) => profile.id === id);
      if (!sessionMatch) return;
      const currentIsSession = currentSessions.some((profile) => profile.id === currentActiveId);
      const nextPreviousId = currentIsSession ? currentPreviousId : currentActiveId;
      stateRef.current = {
        customProfiles: currentProfiles,
        sessionProfiles: currentSessions,
        activeProfileId: sessionMatch.id,
        previousProfileId: nextPreviousId,
      };
      setActiveProfileId(sessionMatch.id);
      setPreviousProfileId(nextPreviousId);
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
      const nextPreviousId = activate ? null : stateRef.current.previousProfileId;
      stateRef.current = {
        customProfiles: nextProfiles,
        sessionProfiles: stateRef.current.sessionProfiles,
        activeProfileId: nextActiveId,
        previousProfileId: nextPreviousId,
      };
      setCustomProfiles(nextProfiles);
      if (activate) {
        setActiveProfileId(nextActiveId);
        setPreviousProfileId(null);
      }
      persist(nextProfiles, nextActiveId);
      return created;
    },
    [persist],
  );

  const createSessionProfile = useCallback(
    (name: string, trustRootJson: string, activate = true): TrustRootProfile => {
      const currentCatalog = catalogRef.current;
      const trimmedName = name.trim();
      const created: TrustRootProfile = {
        id: generateSessionProfileId(),
        name: trimmedName !== '' ? trimmedName : currentCatalog.trustRoots.defaultImportedName,
        description: currentCatalog.trustRoots.defaultSessionDescription,
        trustRootJson,
        readonly: false,
        scope: 'session',
        createdAt: new Date().toISOString(),
      };
      const {
        customProfiles: currentProfiles,
        sessionProfiles: currentSessions,
        activeProfileId: currentActiveId,
        previousProfileId: currentPreviousId,
      } = stateRef.current;
      const nextSessions = [...currentSessions, created];
      const currentIsSession = currentSessions.some((profile) => profile.id === currentActiveId);
      const nextActiveId = activate ? created.id : currentActiveId;
      const nextPreviousId = activate
        ? currentIsSession
          ? currentPreviousId
          : currentActiveId
        : currentPreviousId;

      stateRef.current = {
        customProfiles: currentProfiles,
        sessionProfiles: nextSessions,
        activeProfileId: nextActiveId,
        previousProfileId: nextPreviousId,
      };
      setSessionProfiles(nextSessions);
      if (activate) {
        setActiveProfileId(nextActiveId);
        setPreviousProfileId(nextPreviousId);
      }
      return created;
    },
    [],
  );

  const promoteSessionProfile = useCallback(
    (id: string) => {
      const {
        customProfiles: currentProfiles,
        sessionProfiles: currentSessions,
        activeProfileId: currentActiveId,
        previousProfileId: currentPreviousId,
      } = stateRef.current;
      const target = currentSessions.find((profile) => profile.id === id);
      if (!target) return;

      const promoted = createCustomProfile(
        target.name,
        target.trustRootJson,
        undefined,
        catalogRef.current,
      );
      const nextProfiles = [...currentProfiles, promoted];
      const nextSessions = currentSessions.filter((profile) => profile.id !== id);
      const wasActive = currentActiveId === id;
      const nextActiveId = wasActive ? promoted.id : currentActiveId;
      const nextPreviousId = wasActive ? null : currentPreviousId;

      stateRef.current = {
        customProfiles: nextProfiles,
        sessionProfiles: nextSessions,
        activeProfileId: nextActiveId,
        previousProfileId: nextPreviousId,
      };
      setCustomProfiles(nextProfiles);
      setSessionProfiles(nextSessions);
      if (wasActive) {
        setActiveProfileId(nextActiveId);
        setPreviousProfileId(null);
      }
      persist(nextProfiles, nextActiveId);
    },
    [persist],
  );

  const renameProfile = useCallback(
    (id: string, nextName: string) => {
      const { customProfiles: currentProfiles, sessionProfiles: currentSessions } =
        stateRef.current;
      if (isSessionProfileId(id) || currentSessions.some((profile) => profile.id === id)) {
        const nextSessions = renameCustomProfile(currentSessions, id, nextName);
        stateRef.current = {
          ...stateRef.current,
          sessionProfiles: nextSessions,
        };
        setSessionProfiles(nextSessions);
        return;
      }
      const nextProfiles = renameCustomProfile(currentProfiles, id, nextName);
      stateRef.current = {
        ...stateRef.current,
        customProfiles: nextProfiles,
      };
      setCustomProfiles(nextProfiles);
      persist(nextProfiles, stateRef.current.activeProfileId);
    },
    [persist],
  );

  const updateProfileJson = useCallback(
    (id: string, trustRootJson: string) => {
      const { customProfiles: currentProfiles, sessionProfiles: currentSessions } =
        stateRef.current;
      if (isSessionProfileId(id) || currentSessions.some((profile) => profile.id === id)) {
        const nextSessions = updateCustomProfileJson(currentSessions, id, trustRootJson);
        stateRef.current = {
          ...stateRef.current,
          sessionProfiles: nextSessions,
        };
        setSessionProfiles(nextSessions);
        return;
      }
      const nextProfiles = updateCustomProfileJson(currentProfiles, id, trustRootJson);
      stateRef.current = {
        ...stateRef.current,
        customProfiles: nextProfiles,
      };
      setCustomProfiles(nextProfiles);
      persist(nextProfiles, stateRef.current.activeProfileId);
    },
    [persist],
  );

  const deleteProfile = useCallback(
    (id: string) => {
      const {
        customProfiles: currentProfiles,
        sessionProfiles: currentSessions,
        activeProfileId: currentActiveId,
        previousProfileId: currentPreviousId,
      } = stateRef.current;
      if (isSessionProfileId(id) || currentSessions.some((profile) => profile.id === id)) {
        const nextSessions = deleteCustomProfile(currentSessions, id);
        const wasActive = currentActiveId === id;
        let nextActiveId = currentActiveId;
        let nextPreviousId = currentPreviousId === id ? null : currentPreviousId;
        if (wasActive) {
          const fallbackExists =
            currentPreviousId !== null &&
            (findProfileById(currentProfiles, currentPreviousId, catalogRef.current) !==
              undefined ||
              nextSessions.some((profile) => profile.id === currentPreviousId));
          nextActiveId = fallbackExists ? currentPreviousId : DEFAULT_PRESET_ID;
          nextPreviousId = null;
        }
        stateRef.current = {
          ...stateRef.current,
          sessionProfiles: nextSessions,
          activeProfileId: nextActiveId,
          previousProfileId: nextPreviousId,
        };
        setSessionProfiles(nextSessions);
        setActiveProfileId(nextActiveId);
        setPreviousProfileId(nextPreviousId);
        return;
      }
      const nextProfiles = deleteCustomProfile(currentProfiles, id);
      const nextActiveId = currentActiveId === id ? DEFAULT_PRESET_ID : currentActiveId;
      const nextPreviousId = currentPreviousId === id ? DEFAULT_PRESET_ID : currentPreviousId;
      stateRef.current = {
        ...stateRef.current,
        customProfiles: nextProfiles,
        activeProfileId: nextActiveId,
        previousProfileId: nextPreviousId,
      };
      setCustomProfiles(nextProfiles);
      setActiveProfileId(nextActiveId);
      setPreviousProfileId(nextPreviousId);
      persist(nextProfiles, nextActiveId);
    },
    [persist],
  );

  const value = useMemo<TrustRootContextValue>(
    () => ({
      presets,
      customProfiles,
      sessionProfiles,
      activeProfileId: activeProfile.id,
      activeProfile,
      activeValidation,
      previousProfileId,
      storageAvailable,
      notice,
      selectProfile,
      createProfile,
      createSessionProfile,
      promoteSessionProfile,
      renameProfile,
      updateProfileJson,
      deleteProfile,
    }),
    [
      presets,
      customProfiles,
      sessionProfiles,
      activeProfile,
      activeValidation,
      previousProfileId,
      storageAvailable,
      notice,
      selectProfile,
      createProfile,
      createSessionProfile,
      promoteSessionProfile,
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
