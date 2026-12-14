import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { useCallback, useEffect, useMemo, useState } from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { TrustRootsView } from './TrustRootsView';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { useWasmVerifier } from './verification/shared-ui';

type VerifierMode = 'ovb' | 'legacy-json' | 'trust-roots';

function AppShell() {
  const { catalog } = useLocale();
  const { activeProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>('ovb');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [legacyTrustRootJson, setLegacyTrustRootJson] = useState(activeProfile.trustRootJson);
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  useEffect(() => {
    if (activeProfile.id) {
      setLegacyTrustRootJson(activeProfile.trustRootJson);
    }
  }, [activeProfile.id, activeProfile.trustRootJson]);

  const openTrustRoots = useCallback(() => {
    setMode('trust-roots');
  }, []);

  useEffect(() => {
    document.title =
      mode === 'legacy-json' ? catalog.app.documentTitles.legacy : catalog.app.documentTitles.ovb;
  }, [mode, catalog]);

  const tabs = useMemo<readonly VerifierShellTab<VerifierMode>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: 'nav-tab-ovb' },
      { id: 'legacy-json', label: catalog.app.ovb.navSwitchMode, testId: 'nav-tab-legacy-json' },
      {
        id: 'trust-roots',
        label: catalog.app.workflows.trustRoots.navLabel,
        testId: 'nav-tab-trust-roots',
      },
    ],
    [
      catalog.app.ovb.navSwitchMode,
      catalog.app.ovb.navVerifier,
      catalog.app.workflows.trustRoots.navLabel,
    ],
  );

  const headerCopy = useMemo(() => {
    switch (mode) {
      case 'trust-roots':
        return {
          title: catalog.app.workflows.trustRoots.title,
          subtitle: catalog.app.workflows.trustRoots.lede,
        };
      case 'legacy-json':
        return {
          title: catalog.app.workflows.verify.title,
          subtitle: catalog.app.workflows.verify.lede,
        };
      default:
        return {
          title: catalog.app.ovb.title,
          subtitle: catalog.app.ovb.subtitle,
        };
    }
  }, [
    mode,
    catalog.app.ovb.subtitle,
    catalog.app.ovb.title,
    catalog.app.workflows.trustRoots.lede,
    catalog.app.workflows.trustRoots.title,
    catalog.app.workflows.verify.lede,
    catalog.app.workflows.verify.title,
  ]);

  const pageHeader = (
    <section className="ovb-header">
      <div className="ovb-header__row">
        <div className="ovb-header__titles">
          <h1 className="ovb-header__title">{headerCopy.title}</h1>
          <p className="ovb-header__subtitle">{headerCopy.subtitle}</p>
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
    <>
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
        trustRootDrawerOpen={drawerOpen}
        onOpenTrustRoots={openTrustRoots}
        trustRootTriggerRef={topbarTriggerRef}
      >
        <TabPanel value="ovb" keepMounted={mode !== 'legacy-json'}>
          <OvbVerifierPanel
            wasm={wasm}
            onOpenTrustRoots={() => setMode('trust-roots')}
            onRestartVerifier={onRestartVerifier}
            onAnnounceResult={announce}
          />
        </TabPanel>

        <TabPanel value="legacy-json">
          <LegacyAttestationPanel
            wasm={wasm}
            initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
            trustRootJson={legacyTrustRootJson}
            onTrustRootJsonChange={setLegacyTrustRootJson}
            trustRootProfilesSlot={
              <TrustRootSelector
                verifyApi={wasm.kind === 'ready' ? wasm.api : null}
                trustRootJson={legacyTrustRootJson}
                onTrustRootJsonChange={setLegacyTrustRootJson}
              />
            }
            onAnnounceResult={(message) => {
              if (message) {
                announce(message, 'polite');
              }
            }}
          />
        </TabPanel>

      <TabPanel value="legacy-json">
        <LegacyAttestationPanel
          wasm={wasm}
          initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
          trustRootJson={activeProfile.trustRootJson}
          hideTrustRootEditor={true}
          trustRootProfilesSlot={
            <ActiveTrustRootStrip
              verifyApi={wasm.kind === 'ready' ? wasm.api : null}
              onOpenTrustRoots={openTrustRoots}
              testIdPrefix="legacy"
            />
          }
        />
      </TabPanel>

      <TabPanel value="trust-roots">
        <TrustRootsView verifyApi={wasm.kind === 'ready' ? wasm.api : null} />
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
