import { useLocale } from '@arkhe/ui';
import { ExternalLink } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';

import { type MappedError, mapWasmLoadError } from '../error-mapper';
import type { VerifyApi } from '../verify-adapter';

export { TechnicalDetails, type TechnicalDetailsProps } from '@arkhe/ui';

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
            api.dispose?.();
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
