import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { useCallback, useMemo, useRef, useState } from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID } from './trust-root-store';
import { UpdatesSessionProvider, useOptionalUpdatesSession } from './UpdatesSessionProvider';
import { UpdatesView } from './UpdatesView';
import {
  useOptionalVerificationSession,
  VerificationSessionProvider,
} from './VerificationSessionProvider';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { useWasmVerifier, type WasmState } from './verification/shared-ui';

export const GGUF_INSPECT_TIMEOUT_MS = 30_000;
export const UPDATE_CHECK_TIMEOUT_MS = 15_000;

type DesktopTab = 'ovb' | 'legacy-json' | 'gguf' | 'updates';

interface DesktopAppShellProps {
  wasm: WasmState;
  onRetryWasm: () => void;
  onRestartVerifier: () => void;
}

function DesktopAppShell({ wasm, onRetryWasm, onRestartVerifier }: DesktopAppShellProps) {
  const { catalog } = useLocale();
  const { activeProfile, createSessionProfile, previousProfileId, selectProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();

  const [activeTab, setActiveTab] = useState<DesktopTab>('ovb');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [ggufModels, setGgufModels] = useState<GgufSessionModel[]>([]);
  const [selectedGgufModelId, setSelectedGgufModelId] = useState<string | null>(null);

  const openTrustRoots = useCallback(() => {
    setDrawerOpen(true);
  }, []);

  const closeTrustRoots = useCallback(() => {
    setDrawerOpen(false);
  }, []);

  const handleImportLegacyTrustRootFile = useCallback(
    (name: string, trustRootJson: string) => {
      createSessionProfile(name, trustRootJson, true);
    },
    [createSessionProfile],
  );

  const handleRevertLegacyTrustRootOverride = useCallback(() => {
    selectProfile(previousProfileId ?? DEFAULT_PRESET_ID);
  }, [previousProfileId, selectProfile]);

  const handleSelectLegacySampleTrustRoot = useCallback(() => {
    selectProfile(DEV_LOCAL_PRESET_ID);
  }, [selectProfile]);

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

  const handleRemoveGgufModel = useCallback((id: string) => {
    setGgufModels((prev) => {
      const next = prev.filter((item) => item.id !== id);
      setSelectedGgufModelId((current) => (current === id ? (next[0]?.id ?? null) : current));
      return next;
    });
  }, []);

  const handleClearGgufModels = useCallback(() => {
    setGgufModels([]);
    setSelectedGgufModelId(null);
  }, []);

  const tabs = useMemo<readonly VerifierShellTab<DesktopTab>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: 'nav-tab-ovb' },
      { id: 'legacy-json', label: catalog.app.ovb.navSwitchMode, testId: 'nav-tab-legacy-json' },
      { id: 'gguf', label: catalog.app.workflows.gguf.navLabel, testId: 'nav-tab-gguf' },
      { id: 'updates', label: catalog.app.workflows.updates.navLabel, testId: 'nav-tab-updates' },
    ],
    [
      catalog.app.ovb.navSwitchMode,
      catalog.app.ovb.navVerifier,
      catalog.app.workflows.gguf.navLabel,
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
        <TabPanel value="ovb">
          <OvbVerifierPanel
            wasm={wasm}
            onOpenTrustRoots={openTrustRoots}
            onRestartVerifier={onRestartVerifier}
            onAnnounceResult={announce}
          />
        </TabPanel>

        <TabPanel value="legacy-json">
          <LegacyAttestationPanel
            wasm={wasm}
            initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
            trustRootJson={activeProfile.trustRootJson}
            hideTrustRootEditor={true}
            onImportTrustRootFile={handleImportLegacyTrustRootFile}
            onRevertTrustRootOverride={handleRevertLegacyTrustRootOverride}
            onSelectSampleTrustRoot={handleSelectLegacySampleTrustRoot}
            trustRootProfilesSlot={
              <ActiveTrustRootStrip
                verifyApi={wasm.kind === 'ready' ? wasm.api : null}
                wasmLoading={wasm.kind === 'loading'}
                onOpenTrustRoots={openTrustRoots}
                testIdPrefix="legacy-active-trust-root"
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
            onRemoveModel={handleRemoveGgufModel}
            onClearModels={handleClearGgufModels}
            defaultTrustRootJson={activeProfile.trustRootJson}
            verifyApi={wasm.kind === 'ready' ? wasm.api : null}
            wasmLoading={wasm.kind === 'loading'}
            onOpenTrustRoots={openTrustRoots}
          />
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
  const existingTrustRoots = useOptionalTrustRoots();
  const existingVerificationSession = useOptionalVerificationSession();
  const existingUpdatesSession = useOptionalUpdatesSession();
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  let content = (
    <DesktopAppShell wasm={wasm} onRetryWasm={onRetryWasm} onRestartVerifier={onRestartVerifier} />
  );
  if (existingUpdatesSession === null) {
    content = <UpdatesSessionProvider>{content}</UpdatesSessionProvider>;
  }
  if (existingVerificationSession === null) {
    content = <VerificationSessionProvider>{content}</VerificationSessionProvider>;
  }
  if (existingTrustRoots === null) {
    content = (
      <TrustRootProvider
        verifyApi={wasm.kind === 'ready' ? wasm.api : null}
        wasmLoading={wasm.kind === 'loading' || wasm.kind === 'recovering'}
      >
        {content}
      </TrustRootProvider>
    );
  }
  return content;
}
