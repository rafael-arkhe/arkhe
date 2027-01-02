import { useLocale } from '@arkhe/ui';
import { ExternalLink } from 'lucide-react';
import { type RefObject, useCallback, useEffect, useRef, useState } from 'react';

import { type MappedError, mapWasmLoadError } from '../error-mapper';
import type { VerifyApi } from '../verify-adapter';

export { TechnicalDetails } from '@arkhe/ui';

/**
 * Canonical `data-testid` contract for top-level `VerifierShell` navigation tabs.
 */
export const VERIFIER_SHELL_TAB_TEST_IDS = {
  ovb: 'nav-tab-ovb',
  'legacy-json': 'nav-tab-legacy-json',
  gguf: 'nav-tab-gguf',
  'trust-roots': 'nav-tab-trust-roots',
  updates: 'nav-tab-updates',
  'usf-studio': 'nav-tab-usf-studio',
  'cognitive-composer': 'nav-tab-cognitive-composer',
} as const;

/**
 * Canonical `data-testid` contract for verifier accessibility and error-recovery hooks.
 */
export const VERIFIER_A11Y_TEST_IDS = {
  trustRootTrigger: 'trust-root-topbar-trigger',
  ovbErrorBanner: 'ovb-error-banner',
  legacyFailureCard: 'legacy-failure-card',
  legacyFailureDetailsPrefix: 'legacy-failure',
  ovbBatchWorkspace: 'ovb-batch-workspace',
  ovbAuditConsole: 'ovb-audit-console',
  ovbTamperButton: 'btn-tamper-ovb',
  ovbRestoreButton: 'btn-restore-ovb',
  ovbCheckDetailSuffix: '-detail',
} as const;

const MODAL_FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export interface ModalFocusTrapOptions {
  /** Indica se o diálogo/drawer modal está aberto e deve reter o foco do teclado. */
  open: boolean;
  /** Referência ao contêiner do diálogo que delimita o ciclo de foco. */
  containerRef: RefObject<HTMLElement | null>;
  /** Callback acionado ao pressionar `Escape` enquanto o modal está aberto. */
  onClose: () => void;
  /** Elemento opcional que recebe foco inicial ao abrir (fallback: primeiro focável). */
  initialFocusRef?: RefObject<HTMLElement | null>;
  /** Elemento alternativo caso o acionador original seja desmontado antes do fechamento. */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  /** Restaura o foco ao elemento acionador (ou fallback) ao fechar. Padrão: `true`. */
  restoreFocusOnClose?: boolean;
  /** Pausa os ouvintes de teclado (`Tab`/`Escape`) sem fechar ou restaurar foco (ex.: diálogo aninhado). */
  paused?: boolean;
}

/**
 * Retorna os elementos focáveis visíveis e habilitados dentro de um contêiner modal,
 * excluindo elementos ocultos, desabilitados, `tabindex="-1"` ou sob ancestrais inertes.
 */
export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(MODAL_FOCUSABLE_SELECTOR)).filter(
    (el) => {
      if (el.hidden || el.hasAttribute('disabled')) return false;
      if (el.getAttribute('tabindex') === '-1') return false;
      if (el.getAttribute('aria-hidden') === 'true') return false;
      if (el.closest('[hidden], [aria-hidden="true"], [inert]') !== null) return false;
      return true;
    },
  );
}

/**
 * Hook compartilhado de focus trap modal (WCAG 2.2 SC 2.1.1, 2.1.2 e 2.4.3):
 * - captura o elemento acionador ao abrir e move o foco para dentro do diálogo;
 * - mantém `Tab` e `Shift+Tab` em ciclo fechado dentro de `containerRef`;
 * - fecha via `Escape` chamando `onClose`;
 * - restaura o foco ao acionador (ou `fallbackFocusRef`) ao fechar.
 */
export function useModalFocusTrap({
  open,
  containerRef,
  onClose,
  initialFocusRef,
  fallbackFocusRef,
  restoreFocusOnClose = true,
  paused = false,
}: ModalFocusTrapOptions): void {
  const invokerRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const restoreFocus = useCallback(() => {
    const target = invokerRef.current;
    invokerRef.current = null;
    if (!restoreFocusOnClose) return;
    if (target?.isConnected) {
      target.focus();
    } else if (fallbackFocusRef?.current?.isConnected) {
      fallbackFocusRef.current.focus();
    }
  }, [fallbackFocusRef, restoreFocusOnClose]);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      wasOpenRef.current = true;
      const activeEl =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      invokerRef.current = activeEl && activeEl !== document.body ? activeEl : null;

      const initialTarget = initialFocusRef?.current;
      if (initialTarget?.isConnected) {
        initialTarget.focus();
      } else if (containerRef.current) {
        getFocusableElements(containerRef.current)[0]?.focus();
      }
      return;
    }

    if (!open && wasOpenRef.current) {
      wasOpenRef.current = false;
      restoreFocus();
    }
  }, [open, containerRef, initialFocusRef, restoreFocus]);

  useEffect(() => {
    return () => {
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        restoreFocus();
      }
    };
  }, [restoreFocus]);

  useEffect(() => {
    if (!open || paused) return;

    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onCloseRef.current();
        return;
      }

      if (event.key !== 'Tab') return;

      const container = containerRef.current;
      if (!container) return;

      const focusables = getFocusableElements(container);
      if (focusables.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!first || !last) {
        event.preventDefault();
        return;
      }

      const current = document.activeElement;
      if (event.shiftKey) {
        if (current === first || !container.contains(current)) {
          event.preventDefault();
          last.focus();
        }
      } else if (current === last || !container.contains(current)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, paused, containerRef]);
}

export type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'recovering'; api: VerifyApi; attempt: number; maxAttempts: number; reason: string }
  | { kind: 'failed'; error: MappedError; api?: VerifyApi };

export function useWasmVerifier(): {
  wasm: WasmState;
  onRetryWasm: () => void;
  onRestartVerifier: () => void;
} {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const activeApiRef = useRef<VerifyApi | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally retriggers worker initialization
  useEffect(() => {
    let cancelled = false;
    let activeApi: VerifyApi | null = null;
    let unsubscribeLifecycle: (() => void) | null = null;
    import('../verify-adapter')
      .then(({ loadVerify }) => loadVerify())
      .then(
        (api) => {
          if (cancelled) {
            api?.dispose?.();
            return;
          }
          activeApi = api;
          activeApiRef.current = api;
          setWasm({ kind: 'ready', api });

          unsubscribeLifecycle =
            api.onLifecycleChange?.((event) => {
              if (cancelled) return;
              if (event.kind === 'ready') {
                setWasm({ kind: 'ready', api });
                return;
              }
              if (event.kind === 'recovering') {
                setWasm({
                  kind: 'recovering',
                  api,
                  attempt: event.attempt,
                  maxAttempts: event.maxAttempts,
                  reason: event.reason,
                });
                return;
              }
              setWasm({
                kind: 'failed',
                api,
                error: mapWasmLoadError(new Error(event.reason), catalogRef.current),
              });
            }) ?? null;
        },
        (error: unknown) => {
          if (!cancelled) {
            activeApiRef.current = null;
            setWasm({ kind: 'failed', error: mapWasmLoadError(error, catalogRef.current) });
          }
        },
      );
    return () => {
      cancelled = true;
      unsubscribeLifecycle?.();
      if (activeApiRef.current === activeApi) {
        activeApiRef.current = null;
      }
      activeApi?.dispose?.();
    };
  }, [wasmAttempt]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    const currentApi = activeApiRef.current;
    if (currentApi && typeof currentApi.restart === 'function') {
      void currentApi.restart().catch((error: unknown) => {
        setWasm({
          kind: 'failed',
          api: currentApi,
          error: mapWasmLoadError(error, catalogRef.current),
        });
      });
      return;
    }
    setWasm({ kind: 'loading' });
    setWasmAttempt((n) => n + 1);
  }, [wasm.kind]);

  return { wasm, onRetryWasm, onRestartVerifier: onRetryWasm };
}

export function Spinner() {
  return (
    <svg className="app-spinner" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <circle
        className="app-spinner__track"
        cx="8"
        cy="8"
        r="6"
        stroke="currentColor"
        strokeWidth="2"
      />
      <path
        className="app-spinner__arc"
        d="M14 8a6 6 0 0 0-6-6"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function IndeterminateProgress({ label }: { label: string }) {
  return (
    <div className="app-progress-bar" role="progressbar" aria-label={label} aria-busy="true">
      <div className="app-progress-bar__indicator" />
    </div>
  );
}

export function TroubleshootingLink({
  href,
  testId = 'troubleshooting-docs-link',
}: {
  href: string;
  testId?: string;
}) {
  const { catalog } = useLocale();
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="ovb-docs-link"
      data-testid={testId}
      title={catalog.app.technicalDetails.troubleshootingLinkAriaLabel}
    >
      <span>{catalog.app.technicalDetails.troubleshootingLinkLabel}</span>
      <ExternalLink size={13} strokeWidth={1.75} aria-hidden="true" />
    </a>
  );
}
