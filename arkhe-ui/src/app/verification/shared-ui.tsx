import { useLocale } from '@arkhe/ui';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import { type MappedError, mapWasmLoadError } from '../error-mapper';
import { loadVerify, type VerifyApi } from '../verify-adapter';

export type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

export function useWasmVerifier(): {
  wasm: WasmState;
  onRetryWasm: () => void;
} {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally retriggers worker initialization
  useEffect(() => {
    let cancelled = false;
    let activeApi: VerifyApi | null = null;
    loadVerify().then(
      (api) => {
        if (cancelled) {
          api.dispose?.();
          return;
        }
        activeApi = api;
        setWasm({ kind: 'ready', api });
      },
      (error: unknown) => {
        if (!cancelled) {
          setWasm({ kind: 'failed', error: mapWasmLoadError(error, catalogRef.current) });
        }
      },
    );
    return () => {
      cancelled = true;
      activeApi?.dispose?.();
    };
  }, [wasmAttempt]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((n) => n + 1);
  }, [wasm.kind]);

  return { wasm, onRetryWasm };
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

export interface TechnicalDetailsProps {
  detail: string;
  ariaLabel: string;
}

export function TechnicalDetails({ detail, ariaLabel }: TechnicalDetailsProps) {
  const { catalog } = useLocale();
  const [open, setOpen] = useState(false);
  const panelId = useId();

  return (
    <div className="app-tech-details">
      <button
        type="button"
        className="app-tech-details__trigger"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? (
          <ChevronDown size={14} className="app-tech-details__chevron" aria-hidden="true" />
        ) : (
          <ChevronRight size={14} className="app-tech-details__chevron" aria-hidden="true" />
        )}
        <span>{catalog.app.technicalDetails.toggleLabel}</span>
      </button>
      <div id={panelId} className="app-tech-details__panel" hidden={!open}>
        {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
        <pre
          className="app-failure__detail"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
          tabIndex={0}
          role="region"
          aria-label={ariaLabel}
        >
          {detail}
        </pre>
      </div>
    </div>
  );
}
