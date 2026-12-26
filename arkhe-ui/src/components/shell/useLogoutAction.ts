'use client';

import { useCallback, useEffect, useRef, useState } from 'react';

export const DEFAULT_LOGOUT_ERROR_MESSAGE = 'Não foi possível encerrar a sessão. Tente novamente.';

export interface UseLogoutActionOptions {
  /** Executa o encerramento de sessão (ex.: chamada à API, limpeza de cache e redirecionamento). */
  readonly onLogout: () => Promise<void>;
  /** Mensagem exibida quando o encerramento de sessão falha. */
  readonly errorMessage?: string;
}

export interface UseLogoutActionResult {
  readonly logoutBusy: boolean;
  readonly logoutError: string;
  readonly handleLogout: () => Promise<boolean>;
  readonly clearLogoutError: () => void;
}

/**
 * Encapsula a ação fail-closed de encerramento de sessão para os shells Arkhe:
 * previne reentrância concorrente, limpa erro anterior antes de executar e libera
 * `logoutBusy` no bloco `finally`.
 */
export function useLogoutAction({
  onLogout,
  errorMessage = DEFAULT_LOGOUT_ERROR_MESSAGE,
}: UseLogoutActionOptions): UseLogoutActionResult {
  const [logoutBusy, setLogoutBusy] = useState(false);
  const [logoutError, setLogoutError] = useState('');
  const busyRef = useRef(false);
  const mountedRef = useRef(true);
  const onLogoutRef = useRef(onLogout);
  const errorMessageRef = useRef(errorMessage);

  onLogoutRef.current = onLogout;
  errorMessageRef.current = errorMessage;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const clearLogoutError = useCallback(() => {
    if (mountedRef.current) {
      setLogoutError('');
    }
  }, []);

  const handleLogout = useCallback(async (): Promise<boolean> => {
    if (busyRef.current) {
      return false;
    }
    busyRef.current = true;
    setLogoutBusy(true);
    setLogoutError('');
    try {
      await onLogoutRef.current();
      return true;
    } catch {
      if (mountedRef.current) {
        setLogoutError(errorMessageRef.current);
      }
      return false;
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setLogoutBusy(false);
      }
    }
  }, []);

  return {
    logoutBusy,
    logoutError,
    handleLogout,
    clearLogoutError,
  };
}
