import {
  Button,
  LocaleSelector,
  ThemeToggle,
  TopNav,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import { ArrowLeftRight, KeyRound } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';

import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { TechnicalDetails, useWasmVerifier } from './verification/shared-ui';
import type { TrustRootValidation } from './verify-adapter';

type VerifierMode = 'ovb' | 'legacy-json';

const MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS = 2;

function AppShell() {
  const { catalog } = useLocale();
  const { activeProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>('ovb');
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [validations, setValidations] = useState<Record<string, TrustRootValidation>>({});
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const validatedKeysRef = useRef<Set<string>>(new Set());
  const queuedValidationsRef = useRef<string[]>([]);
  const queuedSetRef = useRef<Set<string>>(new Set());
  const inFlightValidationsRef = useRef<Set<string>>(new Set());
  const wasmRef = useRef(wasm);
  wasmRef.current = wasm;
  const mountedRef = useRef(true);

  useEffect(() => {
    document.title =
      mode === 'ovb' ? catalog.app.documentTitles.ovb : catalog.app.documentTitles.legacy;
  }, [mode, catalog]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      queuedValidationsRef.current.length = 0;
      queuedSetRef.current.clear();
    };
  }, []);

  useEffect(() => {
    for (const key of Object.keys(validations)) {
      validatedKeysRef.current.add(key);
    }
  }, [validations]);

  const drainValidationQueue = useCallback(() => {
    if (!mountedRef.current) return;
    const currentWasm = wasmRef.current;
    if (currentWasm.kind !== 'ready' || typeof currentWasm.api.validateTrustRoot !== 'function') {
      return;
    }
    const api = currentWasm.api;

    while (
      inFlightValidationsRef.current.size < MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS &&
      queuedValidationsRef.current.length > 0
    ) {
      const nextJson = queuedValidationsRef.current.shift();
      if (nextJson === undefined) break;
      queuedSetRef.current.delete(nextJson);

      if (validatedKeysRef.current.has(nextJson) || inFlightValidationsRef.current.has(nextJson)) {
        continue;
      }

      inFlightValidationsRef.current.add(nextJson);
      void Promise.resolve(api.validateTrustRoot(nextJson))
        .then((result) => {
          validatedKeysRef.current.add(nextJson);
          if (!mountedRef.current) return;
          setValidations((prev) =>
            Object.hasOwn(prev, nextJson) ? prev : { ...prev, [nextJson]: result },
          );
        })
        .catch(() => undefined)
        .finally(() => {
          inFlightValidationsRef.current.delete(nextJson);
          drainValidationQueue();
        });
    }
  }, []);

  useEffect(() => {
    if (wasm.kind === 'ready') {
      drainValidationQueue();
    }
  }, [wasm, drainValidationQueue]);

  const onEnsureValidated = useCallback(
    (trustRootJson: string) => {
      if (wasm.kind !== 'ready' || typeof wasm.api.validateTrustRoot !== 'function') return;
      if (
        validatedKeysRef.current.has(trustRootJson) ||
        inFlightValidationsRef.current.has(trustRootJson) ||
        queuedSetRef.current.has(trustRootJson)
      ) {
        return;
      }
      queuedSetRef.current.add(trustRootJson);
      queuedValidationsRef.current.push(trustRootJson);
      drainValidationQueue();
    },
    [wasm, drainValidationQueue],
  );

  return (
    <div className="ovb-app">
      <a className="ovb-skip-link" href="#ovb-main">
        {catalog.app.ovb.skipToMain}
      </a>

      {/* Top Navigation Bar */}
      <TopNav
        skipToMainHref="#ovb-main"
        skipToMainLabel={catalog.app.ovb.skipToMain}
        showModeToggle={false}
        showSearch={false}
        statusSlot={null}
        navigation={
          <nav className="ovb-nav" aria-label={catalog.app.ovb.navAriaLabel}>
            <button
              type="button"
              data-testid="nav-tab-ovb"
              className={`ovb-nav__item ${mode === 'ovb' ? 'ovb-nav__item--active' : ''}`}
              aria-current={mode === 'ovb' ? 'page' : undefined}
              onClick={() => setMode('ovb')}
            >
              {catalog.app.ovb.navVerifier}
            </button>
            <button
              type="button"
              className={`ovb-nav__item ${mode === 'legacy-json' ? 'ovb-nav__item--active' : ''}`}
              aria-current={mode === 'legacy-json' ? 'page' : undefined}
              onClick={() => setMode(mode === 'ovb' ? 'legacy-json' : 'ovb')}
            >
              {catalog.app.ovb.navSwitchMode}
            </button>
          </nav>
        }
        actions={
          <>
            <LocaleSelector />
            <button
              ref={topbarTriggerRef}
              type="button"
              className="ovb-pill ovb-pill--brand ovb-topbar-trigger"
              data-testid="trust-root-topbar-trigger"
              aria-label={catalog.trustRoots.topbar.pillAriaLabel(activeProfile.name)}
              aria-haspopup="dialog"
              aria-expanded={drawerOpen}
              onClick={() => setDrawerOpen(true)}
            >
              <KeyRound size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.trustRoots.topbar.pillLabel(activeProfile.name)}</span>
            </button>
            <ThemeToggle />
          </>
        }
      />

      {/* Main Workspace */}
      <main id="ovb-main" tabIndex={-1} className="ovb-main">
        {/* Page Header */}
        <section className="ovb-header">
          <div className="ovb-header__row">
            <div className="ovb-header__titles">
              <h1 className="ovb-header__title">{catalog.app.ovb.title}</h1>
              <p className="ovb-header__subtitle">{catalog.app.ovb.subtitle}</p>
            </div>
            <div className="ovb-header__badges" role="status" aria-live="polite">
              <span
                className={`ovb-pill ${
                  wasm.kind === 'ready'
                    ? 'ovb-pill--verified'
                    : wasm.kind === 'failed'
                      ? 'ovb-pill--error'
                      : 'ovb-pill--pending'
                }`}
                data-testid="wasm-status-badge"
              >
                <span className="ovb-pill__dot" aria-hidden="true" />
                {wasm.kind === 'ready'
                  ? catalog.app.ovb.wasmReady
                  : wasm.kind === 'failed'
                    ? catalog.app.ovb.wasmFailed
                    : wasm.kind === 'recovering'
                      ? catalog.app.ovb.wasmRecovering
                      : catalog.app.ovb.wasmLoading}
              </span>
              <span className="ovb-pill ovb-pill--brand">{catalog.app.ovb.pqcBadge}</span>
            </div>
          </div>

          <div>
            <button
              type="button"
              className="ovb-mode-link"
              data-testid="toggle-legacy-mode"
              onClick={() => setMode(mode === 'ovb' ? 'legacy-json' : 'ovb')}
            >
              <ArrowLeftRight size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>
                {mode === 'ovb' ? catalog.app.ovb.switchToLegacy : catalog.app.ovb.switchToOvb}
              </span>
            </button>
          </div>
        </section>

        {wasm.kind === 'failed' && (
          <section className="ovb-card ovb-card--error" role="alert">
            <div className="ovb-card__header">
              <h2 className="ovb-card__title">{catalog.app.wasmFailedCard.title}</h2>
              <Button type="button" variant="secondary" onClick={onRetryWasm}>
                {catalog.app.wasmFailedCard.retryButton}
              </Button>
            </div>
            <p className="ovb-text-muted">{wasm.error.summary}</p>
            <p className="ovb-text-muted">{wasm.error.hint}</p>
            <TechnicalDetails
              detail={wasm.error.rawDetail}
              ariaLabel={catalog.app.wasmFailedCard.detailsAriaLabel}
            />
          </section>
        )}

        {mode === 'ovb' ? (
          <OvbVerifierPanel
            wasm={wasm}
            trustRootJson={activeProfile.trustRootJson}
            onOpenTrustRoots={() => setDrawerOpen(true)}
            onAnnounceResult={announce}
          />
        ) : (
          <LegacyAttestationPanel
            wasm={wasm}
            initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
            trustRootJson={activeProfile.trustRootJson}
            defaultManualEditorOpen
            onAnnounceResult={(message) => {
              if (message) {
                announce(message, 'polite');
              }
            }}
          />
        )}
      </main>

      <TrustRootDrawer
        open={drawerOpen}
        mode={mode}
        verifyApi={wasm.kind === 'ready' ? wasm.api : null}
        validations={validations}
        onEnsureValidated={onEnsureValidated}
        onClose={() => setDrawerOpen(false)}
        returnFocusRef={topbarTriggerRef}
      />
    </div>
  );
}

export function App() {
  const existingContext = useOptionalTrustRoots();
  if (existingContext !== null) {
    return <AppShell />;
  }
  return (
    <TrustRootProvider>
      <AppShell />
    </TrustRootProvider>
  );
}
