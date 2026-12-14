import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { TrustRootsView } from './TrustRootsView';
import { UpdatesView } from './UpdatesView';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { useWasmVerifier } from './verification/shared-ui';

export const GGUF_INSPECT_TIMEOUT_MS = 30_000;
export const UPDATE_CHECK_TIMEOUT_MS = 15_000;

type DesktopTab = 'ovb' | 'legacy-json' | 'gguf' | 'trust-roots' | 'updates';

function DesktopAppShell() {
  const { catalog } = useLocale();
  const { activeProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  const [activeTab, setActiveTab] = useState<DesktopTab>('ovb');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [legacyTrustRootJson, setLegacyTrustRootJson] = useState(activeProfile.trustRootJson);
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [ggufModels, setGgufModels] = useState<GgufSessionModel[]>([]);
  const [selectedGgufModelId, setSelectedGgufModelId] = useState<string | null>(null);

  useEffect(() => {
    if (activeProfile.id) {
      setLegacyTrustRootJson(activeProfile.trustRootJson);
    }
  }, [activeProfile.id, activeProfile.trustRootJson]);

  const openTrustRoots = useCallback(() => {
    setDrawerOpen(true);
  }, []);

  const closeTrustRoots = useCallback(() => {
    setDrawerOpen(false);
  }, []);

  const handleAddOrUpdateGgufModel = useCallback((model: GgufSessionModel) => {
    setGgufModels((prev) => {
      const idx = prev.findIndex((item) => item.id === model.id);
      if (idx === -1) {
        return [model, ...prev];
      }
      const next = [...prev];
      next[idx] = model;
      return next;
    });
    setSelectedGgufModelId(model.id);
  }, []);

  const tabs = useMemo<readonly VerifierShellTab<DesktopTab>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: 'nav-tab-ovb' },
      { id: 'legacy-json', label: catalog.app.ovb.navSwitchMode, testId: 'nav-tab-legacy-json' },
      { id: 'gguf', label: catalog.app.workflows.gguf.navLabel, testId: 'nav-tab-gguf' },
      {
        id: 'trust-roots',
        label: catalog.app.workflows.trustRoots.navLabel,
        testId: 'nav-tab-trust-roots',
      },
      { id: 'updates', label: catalog.app.workflows.updates.navLabel, testId: 'nav-tab-updates' },
    ],
    [
      catalog.app.ovb.navSwitchMode,
      catalog.app.ovb.navVerifier,
      catalog.app.workflows.gguf.navLabel,
      catalog.app.workflows.trustRoots.navLabel,
      catalog.app.workflows.updates.navLabel,
    ],
  );

  const headerCopy = useMemo(() => {
    switch (activeTab) {
      case 'gguf':
        return {
          title: catalog.app.workflows.gguf.title,
          subtitle: catalog.app.workflows.gguf.lede,
        };
      case 'trust-roots':
        return {
          title: catalog.app.workflows.trustRoots.title,
          subtitle: catalog.app.workflows.trustRoots.lede,
        };
      case 'updates':
        return {
          title: catalog.app.workflows.updates.title,
          subtitle: catalog.app.workflows.updates.lede,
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
    activeTab,
    catalog.app.ovb.subtitle,
    catalog.app.ovb.title,
    catalog.app.workflows.gguf.lede,
    catalog.app.workflows.gguf.title,
    catalog.app.workflows.trustRoots.lede,
    catalog.app.workflows.trustRoots.title,
    catalog.app.workflows.updates.lede,
    catalog.app.workflows.updates.title,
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
          <span className="ovb-pill ovb-pill--brand">{catalog.app.desktop.versionLabel}</span>
        </div>
      </div>
    </section>
  );

  return (
    <>
      <VerifierShell
        tabs={tabs}
        activeTab={activeTab}
        onTabChange={setActiveTab}
        idPrefix="desktop-shell"
        navAriaLabel={catalog.app.ovb.navAriaLabel}
        skipToMainLabel={catalog.app.ovb.skipToMain}
        header={pageHeader}
        wasm={wasm}
        onRetryWasm={onRetryWasm}
        trustRootDrawerOpen={drawerOpen}
        onOpenTrustRoots={openTrustRoots}
        trustRootTriggerRef={topbarTriggerRef}
        dataTestId="desktop-app"
      >
        <TabPanel value="ovb" keepMounted={activeTab !== 'legacy-json'}>
          <OvbVerifierPanel
            wasm={wasm}
            onOpenTrustRoots={() => setActiveTab('trust-roots')}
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
            defaultManualEditorOpen
            onAnnounceResult={(message) => {
              if (message) {
                announce(message, 'polite');
              }
            }}
          />
        </TabPanel>

        <TabPanel value="gguf">
          <GgufWorkbenchView
            models={ggufModels}
            selectedModelId={selectedGgufModelId}
            onAddOrUpdateModel={handleAddOrUpdateGgufModel}
            onSelectModel={setSelectedGgufModelId}
            defaultTrustRootJson={activeProfile.trustRootJson}
          />
        </TabPanel>

        <TabPanel value="trust-roots">
          <TrustRootsView verifyApi={wasm.kind === 'ready' ? wasm.api : null} />
        </TabPanel>

        <TabPanel value="updates">
          <UpdatesView />
        </TabPanel>
      </VerifierShell>

      <TrustRootDrawer
        open={drawerOpen}
        onClose={closeTrustRoots}
        verifyApi={wasm.kind === 'ready' ? wasm.api : null}
        fallbackFocusRef={topbarTriggerRef}
      />
    </>
  );
}

export function DesktopApp() {
  const existingContext = useOptionalTrustRoots();
  if (existingContext !== null) {
    return <DesktopAppShell />;
  }
  return (
    <TrustRootProvider>
      <DesktopAppShell />
    </TrustRootProvider>
  );
}
