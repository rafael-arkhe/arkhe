import { Button, ThemeToggle, TopNav, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { useCallback, useRef, useState } from 'react';

import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { TechnicalDetails, useWasmVerifier } from './verification/shared-ui';
import type { TrustRootValidation } from './verify-adapter';

type VerifierMode = 'ovb' | 'legacy-json';

function AppShell() {
  const { catalog } = useLocale();
  const { activeProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>('ovb');
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [validations, setValidations] = useState<Record<string, TrustRootValidation>>({});
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const inFlightValidationsRef = useRef<Set<string>>(new Set());

  const onEnsureValidated = useCallback(
    (trustRootJson: string) => {
      if (wasm.kind !== 'ready' || typeof wasm.api.validateTrustRoot !== 'function') return;
      if (inFlightValidationsRef.current.has(trustRootJson)) return;
      inFlightValidationsRef.current.add(trustRootJson);
      void wasm.api
        .validateTrustRoot(trustRootJson)
        .then((result) => {
          setValidations((prev) =>
            prev[trustRootJson] ? prev : { ...prev, [trustRootJson]: result },
          );
        })
        .catch(() => undefined)
        .finally(() => {
          inFlightValidationsRef.current.delete(trustRootJson);
        });
    },
    [wasm],
  );

  return (
    <div className="ovb-app">
      {/* Top Navigation Bar */}
      <TopNav
        skipToMainHref="#ovb-main"
        skipToMainLabel={catalog.app.ovb.skipToMain}
        showModeToggle={false}
        showSearch={false}
        statusSlot={
          <button
            ref={topbarTriggerRef}
            type="button"
            className="ovb-pill ovb-pill--brand ovb-trust-root-trigger"
            data-testid="trust-root-topbar-trigger"
            aria-label={catalog.trustRoots.topbar.pillAriaLabel(activeProfile.name)}
            aria-haspopup="dialog"
            aria-expanded={drawerOpen}
            onClick={() => setDrawerOpen(true)}
          >
            <KeyRound size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.trustRoots.topbar.pillLabel(activeProfile.name)}</span>
          </button>
        }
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
              data-testid="nav-tab-legacy"
              className={`ovb-nav__item ${mode === 'legacy-json' ? 'ovb-nav__item--active' : ''}`}
              aria-current={mode === 'legacy-json' ? 'page' : undefined}
              onClick={() => setMode('legacy-json')}
            >
              {catalog.app.ovb.navLegacyJson}
            </button>
          </nav>
        }
        actions={<ThemeToggle />}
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
            onRestartVerifier={onRestartVerifier}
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
