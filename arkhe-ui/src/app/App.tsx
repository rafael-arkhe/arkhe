import { Button, LocaleSelector, ThemeToggle, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { ArrowLeftRight, ShieldCheck } from 'lucide-react';
import { useState } from 'react';

import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { TechnicalDetails, useWasmVerifier } from './verification/shared-ui';

type VerifierMode = 'ovb' | 'legacy-json';

export function App() {
  const { catalog } = useLocale();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>('ovb');
  const { wasm, onRetryWasm } = useWasmVerifier();

  return (
    <div className="ovb-app">
      <a className="ovb-skip-link" href="#ovb-main">
        {catalog.app.ovb.skipToMain}
      </a>

      {/* Top Navigation Bar */}
      <header className="ovb-topbar">
        <div className="ovb-topbar__inner">
          <div className="ovb-topbar__left">
            <div className="ovb-brand">
              <span className="ovb-brand__dot" aria-hidden="true" />
              <span className="ovb-brand__name">{catalog.shell.brand}</span>
            </div>
            <nav className="ovb-nav" aria-label={catalog.app.ovb.navAriaLabel}>
              <button
                type="button"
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
          </div>
          <div className="ovb-topbar__right">
            <span className="ovb-topbar__icon" title={catalog.app.ovb.topbarShieldTitle}>
              <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
            </span>
            <LocaleSelector />
            <ThemeToggle />
          </div>
        </div>
      </header>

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
          <OvbVerifierPanel wasm={wasm} onAnnounceResult={announce} />
        ) : (
          <LegacyAttestationPanel
            wasm={wasm}
            initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
            initialTrustRootJson={VALID_SAMPLE_TRUST_ROOT_JSON}
            defaultManualEditorOpen
            onAnnounceResult={(message) => {
              if (message) {
                announce(message, 'polite');
              }
            }}
          />
        )}
      </main>
    </div>
  );
}
