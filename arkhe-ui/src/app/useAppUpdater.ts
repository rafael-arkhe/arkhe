import { useLocale } from '@arkhe/ui';
import { useCallback, useEffect, useRef, useState } from 'react';
import { UPDATE_CHECK_TIMEOUT_MS } from './UpdatesPanel';
import {
  checkForUpdate,
  DEFAULT_APP_VERSION,
  installUpdate,
  relaunchApp,
  type UpdateCheck,
  type UpdateDownloadProgress,
  type UpdateInfo,
  type UpdateInstallResult,
  updaterRuntimeAvailable,
} from './updater-adapter';
import { useGuardedAsync } from './useGuardedAsync';

export const UPDATE_CHECK_ON_STARTUP_STORAGE_KEY = 'arkhe.updates.checkOnStartup';

export type UpdateInstallState =
  | { kind: 'idle' }
  | { kind: 'confirming' }
  | { kind: 'installing'; progress: UpdateDownloadProgress | null }
  | { kind: 'installed'; version: string }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

export type UpdateRelaunchState =
  | { kind: 'idle' }
  | { kind: 'relaunching' }
  | { kind: 'failed'; message: string };

export interface AppUpdaterController {
  runtimeAvailable: boolean;
  currentVersion: string;
  checkOnStartup: boolean;
  setCheckOnStartup: (enabled: boolean) => void;
  isChecking: boolean;
  isInstalling: boolean;
  checkResult: UpdateCheck | null;
  effectiveResult: UpdateCheck | null;
  hasUpdateAvailable: boolean;
  availableVersion: string | null;
  installState: UpdateInstallState;
  relaunchState: UpdateRelaunchState;
  checkNow: () => Promise<void>;
  requestInstall: () => void;
  cancelConfirmInstall: () => void;
  confirmInstall: (update: UpdateInfo) => Promise<void>;
  cancelInstall: () => void;
  restartNow: () => Promise<void>;
}

function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  return `${timeoutMs}ms`;
}

export function readCheckOnStartupPreference(): boolean {
  try {
    return window.localStorage.getItem(UPDATE_CHECK_ON_STARTUP_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function writeCheckOnStartupPreference(enabled: boolean): void {
  try {
    window.localStorage.setItem(UPDATE_CHECK_ON_STARTUP_STORAGE_KEY, enabled ? 'true' : 'false');
  } catch {
    // Storage may be unavailable in restricted contexts; fail silently.
  }
}

/**
 * Shared updater state hook for the topbar update indicator and slide-over
 * `UpdatesDrawer`.
 *
 * Keeps strict offline-first safety: `checkOnStartup` defaults to `false` and
 * never triggers any network/IPC call in browser runtime.
 */
export function useAppUpdater(): AppUpdaterController {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const runtimeAvailable = updaterRuntimeAvailable();
  const { isRunning: isChecking, run: runCheck } =
    useGuardedAsync<UpdateCheck>(UPDATE_CHECK_TIMEOUT_MS);
  const {
    isRunning: isInstallingAsync,
    run: runInstall,
    cancel: cancelGuardedInstall,
  } = useGuardedAsync<UpdateInstallResult>();

  const [checkOnStartup, setCheckOnStartupState] = useState<boolean>(() =>
    readCheckOnStartupPreference(),
  );
  const [checkResult, setCheckResult] = useState<UpdateCheck | null>(null);
  const [installState, setInstallState] = useState<UpdateInstallState>({ kind: 'idle' });
  const [relaunchState, setRelaunchState] = useState<UpdateRelaunchState>({ kind: 'idle' });

  const mountedRef = useRef(true);
  const startupCheckTriggeredRef = useRef(false);
  const installSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isInstalling = isInstallingAsync || installState.kind === 'installing';

  const setCheckOnStartup = useCallback((enabled: boolean) => {
    setCheckOnStartupState(enabled);
    writeCheckOnStartupPreference(enabled);
  }, []);

  const checkNow = useCallback(async () => {
    if (isInstalling) return;

    setInstallState({ kind: 'idle' });
    setRelaunchState({ kind: 'idle' });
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
  }, [isInstalling, runCheck]);

  // Opt-in silent desktop-only check on mount when persisted toggle is enabled.
  useEffect(() => {
    if (startupCheckTriggeredRef.current) return;
    startupCheckTriggeredRef.current = true;

    if (!checkOnStartup || !updaterRuntimeAvailable()) {
      return;
    }

    void runCheck(({ signal, timeoutMs }) =>
      checkForUpdate({
        signal,
        timeoutMs,
        catalog: catalogRef.current,
      }),
    ).then((outcome) => {
      if (!mountedRef.current) return;
      if (outcome.status === 'resolved' && outcome.value.kind !== 'cancelled') {
        setCheckResult(outcome.value);
      } else if (outcome.status === 'timed-out') {
        setCheckResult({
          kind: 'failed',
          message: catalogRef.current.errors.adapter.updaterTimeout(
            formatTimeoutDuration(outcome.timeoutMs),
          ),
        });
      }
    });
  }, [checkOnStartup, runCheck]);

  const requestInstall = useCallback(() => {
    if (isChecking || isInstalling) return;
    setRelaunchState({ kind: 'idle' });
    setInstallState({ kind: 'confirming' });
  }, [isChecking, isInstalling]);

  const cancelConfirmInstall = useCallback(() => {
    setInstallState({ kind: 'idle' });
  }, []);

  const confirmInstall = useCallback(
    async (update: UpdateInfo) => {
      const seq = ++installSeqRef.current;
      setRelaunchState({ kind: 'idle' });
      setInstallState({ kind: 'installing', progress: null });

      const outcome = await runInstall(({ signal }) =>
        installUpdate(
          update,
          (progress) => {
            if (!mountedRef.current || signal.aborted || installSeqRef.current !== seq) return;
            setInstallState({ kind: 'installing', progress });
          },
          catalogRef.current,
        ),
      );

      if (!mountedRef.current || installSeqRef.current !== seq) return;

      if (outcome.status === 'unmounted' || outcome.status === 'cancelled') {
        setInstallState({ kind: 'idle' });
        return;
      }

      if (outcome.status === 'timed-out') {
        setInstallState({
          kind: 'failed',
          message: catalogRef.current.errors.adapter.updaterTimeout(
            formatTimeoutDuration(outcome.timeoutMs),
          ),
        });
        return;
      }

      const result = outcome.value;
      if (result.kind === 'installed') {
        setInstallState({ kind: 'installed', version: result.update.version });
        return;
      }

      if (result.kind === 'unavailable') {
        setInstallState({ kind: 'unavailable' });
        return;
      }

      setInstallState({ kind: 'failed', message: result.message });
    },
    [runInstall],
  );

  const cancelInstall = useCallback(() => {
    installSeqRef.current += 1;
    cancelGuardedInstall();
    setInstallState({ kind: 'idle' });
  }, [cancelGuardedInstall]);

  const restartNow = useCallback(async () => {
    setRelaunchState({ kind: 'relaunching' });
    const result = await relaunchApp();
    if (!mountedRef.current) return;

    if (result.kind === 'relaunching') {
      return;
    }

    if (result.kind === 'unavailable') {
      setRelaunchState({
        kind: 'failed',
        message: catalogRef.current.app.updateResultCard.restartFailedNotice,
      });
      return;
    }

    setRelaunchState({ kind: 'failed', message: result.message });
  }, []);

  const effectiveResult: UpdateCheck | null =
    checkResult ?? (!runtimeAvailable ? { kind: 'unavailable' } : null);

  const currentVersion =
    checkResult && (checkResult.kind === 'available' || checkResult.kind === 'current')
      ? checkResult.update.currentVersion
      : DEFAULT_APP_VERSION;

  const hasUpdateAvailable = checkResult?.kind === 'available';
  const availableVersion = checkResult?.kind === 'available' ? checkResult.update.version : null;

  return {
    runtimeAvailable,
    currentVersion,
    checkOnStartup,
    setCheckOnStartup,
    isChecking,
    isInstalling,
    checkResult,
    effectiveResult,
    hasUpdateAvailable,
    availableVersion,
    installState,
    relaunchState,
    checkNow,
    requestInstall,
    cancelConfirmInstall,
    confirmInstall,
    cancelInstall,
    restartNow,
  };
}
