import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { useEffect, useMemo, useState } from 'react';

import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { useWasmVerifier } from './verification/shared-ui';

type VerifierMode = 'ovb' | 'legacy-json';

function AppShell() {
  const { catalog } = useLocale();
  const { activeProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>('ovb');
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  useEffect(() => {
    document.title =
      mode === 'ovb' ? catalog.app.documentTitles.ovb : catalog.app.documentTitles.legacy;
  }, [mode, catalog]);

  const tabs = useMemo<readonly VerifierShellTab<VerifierMode>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: 'nav-tab-ovb' },
      { id: 'legacy-json', label: catalog.app.ovb.navSwitchMode, testId: 'nav-tab-legacy-json' },
    ],
    [catalog.app.ovb.navSwitchMode, catalog.app.ovb.navVerifier],
  );

  const pageHeader = (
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
  );

  return (
    <VerifierShell
      tabs={tabs}
      activeTab={mode}
      onTabChange={setMode}
      idPrefix="web-shell"
      navAriaLabel={catalog.app.ovb.navAriaLabel}
      skipToMainLabel={catalog.app.ovb.skipToMain}
      header={pageHeader}
      wasm={wasm}
      onRetryWasm={onRetryWasm}
    >
      <TabPanel value="ovb">
        <OvbVerifierPanel
          wasm={wasm}
          onRestartVerifier={onRestartVerifier}
          onAnnounceResult={announce}
        />
      </TabPanel>

      <TabPanel value="legacy-json">
        <LegacyAttestationPanel
          wasm={wasm}
          initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
          trustRootJson={activeProfile.trustRootJson}
          trustRootProfilesSlot={
            <TrustRootSelector verifyApi={wasm.kind === 'ready' ? wasm.api : null} />
          }
          defaultManualEditorOpen
          onAnnounceResult={(message) => {
            if (message) {
              announce(message, 'polite');
            }
          }}
        />
      </TabPanel>
    </VerifierShell>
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
