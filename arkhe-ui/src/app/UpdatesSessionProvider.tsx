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

import {
  checkForUpdate,
  installUpdate,
  relaunchApp,
  type UpdateCheck,
  type UpdateDownloadProgress,
  type UpdateInfo,
  updaterRuntimeAvailable,
} from './updater-adapter';
import { useGuardedAsync } from './useGuardedAsync';

export const UPDATE_CHECK_TIMEOUT_MS = 15_000;

export type UpdateInstallState =
  | { kind: 'idle' }
  | { kind: 'confirming' }
  | { kind: 'installing'; progress: UpdateDownloadProgress | null }
  | {
      kind: 'installed';
      version: string;
      relaunchStatus: 'idle' | 'relaunching' | 'failed';
      relaunchError?: string;
    }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

export type UpdateRelaunchState = 'idle' | 'restarting' | 'failed';

export interface UpdatesSessionContextValue {
  runtimeAvailable: boolean;
  isChecking: boolean;
  checkResult: UpdateCheck | null;
  installState: UpdateInstallState;
  relaunchState: UpdateRelaunchState;
  checkForUpdates: () => Promise<void>;
  beginInstallConfirmation: () => void;
  cancelInstallConfirmation: () => void;
  runInstall: (update: UpdateInfo) => Promise<void>;
  relaunch: () => Promise<void>;
}

function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  return `${timeoutMs}ms`;
}

/**
 * Controlador de ciclo de vida das verificações e instalações de atualização.
 *
 * Mantém a postura offline-first do Arkhe: nenhuma consulta de rede é
 * disparada ao montar o provedor ou o painel.
 */
export function useUpdatesSessionController(): UpdatesSessionContextValue {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const runtimeAvailable = updaterRuntimeAvailable();
  const { isRunning: isChecking, run: runCheck } =
    useGuardedAsync<UpdateCheck>(UPDATE_CHECK_TIMEOUT_MS);

  const [checkResult, setCheckResult] = useState<UpdateCheck | null>(null);
  const [installState, setInstallState] = useState<UpdateInstallState>({ kind: 'idle' });
  const [relaunchState, setRelaunchState] = useState<UpdateRelaunchState>('idle');

  const mountedRef = useRef(true);
  const installSeqRef = useRef(0);
  const isInstallingRef = useRef(false);
  isInstallingRef.current = installState.kind === 'installing';
  const relaunchStateRef = useRef<UpdateRelaunchState>(relaunchState);
  relaunchStateRef.current = relaunchState;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const checkForUpdates = useCallback(async () => {
    if (isInstallingRef.current) return;

    setInstallState({ kind: 'idle' });
    setRelaunchState('idle');
    installSeqRef.current += 1;

    if (!updaterRuntimeAvailable()) {
      setCheckResult({ kind: 'unavailable' });
      return;
    }

    const outcome = await runCheck(({ signal, timeoutMs }) =>
      checkForUpdate({
        signal,
        timeoutMs,
        catalog: catalogRef.current,
      }),
    );

    if (outcome.status === 'unmounted' || outcome.status === 'cancelled') {
      return;
    }

    if (outcome.status === 'timed-out') {
      setCheckResult({
        kind: 'failed',
        message: catalogRef.current.errors.adapter.updaterTimeout(
          formatTimeoutDuration(outcome.timeoutMs),
        ),
      });
      return;
    }

    if (outcome.value.kind === 'cancelled') {
      return;
    }

    setCheckResult(outcome.value);
  }, [runCheck]);

  const beginInstallConfirmation = useCallback(() => {
    setInstallState({ kind: 'confirming' });
  }, []);

  const cancelInstallConfirmation = useCallback(() => {
    setInstallState({ kind: 'idle' });
  }, []);

  const runInstall = useCallback(async (update: UpdateInfo) => {
    const seq = ++installSeqRef.current;
    setRelaunchState('idle');
    setInstallState({ kind: 'installing', progress: null });

    const result = await installUpdate(
      update,
      (progress) => {
        if (!mountedRef.current || installSeqRef.current !== seq) return;
        setInstallState({ kind: 'installing', progress });
      },
      catalogRef.current,
    );

    if (!mountedRef.current || installSeqRef.current !== seq) return;

    if (result.kind === 'installed') {
      setInstallState({
        kind: 'installed',
        version: result.update.version,
        relaunchStatus: 'idle',
      });
      return;
    }

    if (result.kind === 'unavailable') {
      setInstallState({ kind: 'unavailable' });
      return;
    }

    setInstallState({ kind: 'failed', message: result.message });
  }, []);

  const relaunch = useCallback(async () => {
    if (relaunchStateRef.current === 'restarting') return;
    setRelaunchState('restarting');
    const result = await relaunchApp();
    if (!mountedRef.current) return;
    if (result.kind !== 'relaunching') {
      setRelaunchState('failed');
    }
  }, []);

  return useMemo<UpdatesSessionContextValue>(
    () => ({
      runtimeAvailable,
      isChecking,
      checkResult,
      installState,
      relaunchState,
      checkForUpdates,
      beginInstallConfirmation,
      cancelInstallConfirmation,
      runInstall,
      relaunch,
    }),
    [
      runtimeAvailable,
      isChecking,
      checkResult,
      installState,
      relaunchState,
      checkForUpdates,
      beginInstallConfirmation,
      cancelInstallConfirmation,
      runInstall,
      relaunch,
    ],
  );
}

const UpdatesSessionContext = createContext<UpdatesSessionContextValue | null>(null);

export interface UpdatesSessionProviderProps {
  children: ReactNode;
}

export function UpdatesSessionProvider({ children }: UpdatesSessionProviderProps) {
  const value = useUpdatesSessionController();
  return <UpdatesSessionContext.Provider value={value}>{children}</UpdatesSessionContext.Provider>;
}

export function useOptionalUpdatesSession(): UpdatesSessionContextValue | null {
  return useContext(UpdatesSessionContext);
}
