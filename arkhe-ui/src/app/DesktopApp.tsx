import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import {
  type BitllmHealthStatus,
  buildDefaultCommandPaletteActions,
  type CommandPaletteAction,
  DEFAULT_EPISTEMIC_TOP_BAR_STATE,
  DEFAULT_WORKSPACE_ID,
  type EpistemicTopBarState,
  probeBitllmLocalSafe,
} from './epistemic-top-bar';
import { PreregSummaryCard, type PreregSummaryCardProps } from './PreregSummaryCard';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID } from './trust-root-store';
import { UpdatesSessionProvider, useOptionalUpdatesSession } from './UpdatesSessionProvider';
import { useGgufSessionState } from './useGgufSessionState';
import type { UsfAgiModalId } from './usf-agi-model';
import type { UsfViewId } from './usf-studio-model';
import {
  useOptionalVerificationSession,
  VerificationSessionProvider,
} from './VerificationSessionProvider';
import { VERIFIER_SHELL_TAB_TEST_IDS, VerifierShell, type VerifierShellTab } from './VerifierShell';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { useWasmVerifier, type WasmState } from './verification/shared-ui';
import {
  buildUsfViewSearch,
  buildVerifierModeSearch,
  parseUsfViewSearch,
  parseVerifierMode,
} from './verifier-mode';

export type { OfflineReplicationVerificationResult } from './offline-replication-verifier';

const LegacyAttestationPanel = lazy(() =>
  import('./verification/LegacyAttestationPanel').then((mod) => ({
    default: mod.LegacyAttestationPanel,
  })),
);

const OfflineReplicationVerifier = lazy(() =>
  import('./offline-replication-verifier').then((mod) => ({
    default: mod.OfflineReplicationVerifier,
  })),
);

const TrustRootDrawer = lazy(() =>
  import('./TrustRootDrawer').then((mod) => ({
    default: mod.TrustRootDrawer,
  })),
);

const TrustRootsView = lazy(() =>
  import('./TrustRootsView').then((mod) => ({
    default: mod.TrustRootsView,
  })),
);

const GgufWorkbenchView = lazy(() =>
  import('./GgufWorkbenchView').then((mod) => ({
    default: mod.GgufWorkbenchView,
  })),
);

const UpdatesView = lazy(() =>
  import('./UpdatesView').then((mod) => ({
    default: mod.UpdatesView,
  })),
);

const UsfStudioView = lazy(() =>
  import('./UsfStudioView').then((mod) => ({
    default: mod.UsfStudioView,
  })),
);

export type DesktopTab = 'ovb' | 'legacy-json' | 'gguf' | 'trust-roots' | 'updates' | 'usf-studio';

export interface DesktopAppProps {
  /** Metadados do manifesto pré-registrado exibidos no resumo do cabeçalho. */
  preregSummary?: PreregSummaryCardProps | null;
}

interface DesktopAppShellProps {
  wasm: WasmState;
  onRetryWasm: () => void;
  onRestartVerifier: () => void;
  preregSummary?: PreregSummaryCardProps | null;
}

function DesktopAppShell({
  wasm,
  onRetryWasm,
  onRestartVerifier,
  preregSummary,
}: DesktopAppShellProps) {
  const { catalog } = useLocale();
  const { activeProfile, createSessionProfile, previousProfileId, selectProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();

  const [activeTab, setActiveTab] = useState<DesktopTab>(() =>
    typeof window !== 'undefined' && parseVerifierMode(window.location.search) === 'usf-studio'
      ? 'usf-studio'
      : 'ovb',
  );
  const [usfView, setUsfView] = useState<UsfViewId>(() =>
    typeof window !== 'undefined' && parseVerifierMode(window.location.search) === 'usf-studio'
      ? parseUsfViewSearch(window.location.search)
      : 'workspace',
  );
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerMounted, setDrawerMounted] = useState(false);
  const [workspaceId, setWorkspaceId] = useState<string>(DEFAULT_WORKSPACE_ID);
  const [bitllmHealth, setBitllmHealth] = useState<BitllmHealthStatus>(
    DEFAULT_EPISTEMIC_TOP_BAR_STATE.bitllmHealth,
  );
  const [requestedAgiModal, setRequestedAgiModal] = useState<{
    readonly id: UsfAgiModalId;
    readonly nonce: number;
  } | null>(null);
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const ggufSession = useGgufSessionState();

  useEffect(() => {
    let active = true;
    void probeBitllmLocalSafe().then((probe) => {
      if (active) {
        setBitllmHealth(probe.status);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const openTrustRoots = useCallback(() => {
    setDrawerMounted(true);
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

  const handleTabChange = useCallback((nextTab: DesktopTab) => {
    setActiveTab(nextTab);
    if (nextTab !== 'usf-studio') {
      setUsfView('workspace');
    }
    if (typeof window === 'undefined') return;
    const nextSearch = buildVerifierModeSearch(
      window.location.search,
      nextTab === 'updates' ? 'ovb' : nextTab,
    );
    if (nextSearch !== window.location.search) {
      window.history.replaceState(
        window.history.state,
        '',
        `${window.location.pathname}${nextSearch}${window.location.hash}`,
      );
    }
  }, []);

  const handleUsfViewChange = useCallback((nextView: UsfViewId) => {
    setUsfView(nextView);
    if (typeof window === 'undefined') return;
    const nextSearch = buildUsfViewSearch(window.location.search, nextView);
    if (nextSearch !== window.location.search) {
      window.history.replaceState(
        window.history.state,
        '',
        `${window.location.pathname}${nextSearch}${window.location.hash}`,
      );
    }
  }, []);

  const commandActions = useMemo(() => buildDefaultCommandPaletteActions(), []);

  const epistemicState = useMemo<EpistemicTopBarState>(
    () => ({
      ...DEFAULT_EPISTEMIC_TOP_BAR_STATE,
      bitllmHealth,
      workspaceId,
    }),
    [bitllmHealth, workspaceId],
  );

  const handleSelectWorkspace = useCallback(
    (nextWorkspaceId: string) => {
      setWorkspaceId(nextWorkspaceId);
      announce(`Workspace isolado alterado para ${nextWorkspaceId}.`, 'polite');
    },
    [announce],
  );

  const handleExecuteCommand = useCallback(
    (action: CommandPaletteAction) => {
      const target = action.target;
      if (!target) return;
      if (target.kind === 'workspace') {
        handleSelectWorkspace(target.workspaceId);
        return;
      }
      if (target.kind === 'usf-view') {
        handleTabChange('usf-studio');
        handleUsfViewChange(target.viewId);
        return;
      }
      if (target.kind === 'agi-modal') {
        handleTabChange('usf-studio');
        handleUsfViewChange(target.viewId);
        setRequestedAgiModal((prev) => ({
          id: target.modalId,
          nonce: (prev?.nonce ?? 0) + 1,
        }));
      }
    },
    [handleSelectWorkspace, handleTabChange, handleUsfViewChange],
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handlePopState = () => {
      const nextMode = parseVerifierMode(window.location.search);
      setActiveTab(nextMode);
      setUsfView(
        nextMode === 'usf-studio' ? parseUsfViewSearch(window.location.search) : 'workspace',
      );
    };
    window.addEventListener('popstate', handlePopState);
    return () => {
      window.removeEventListener('popstate', handlePopState);
    };
  }, []);

  const tabs = useMemo<readonly VerifierShellTab<DesktopTab>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: VERIFIER_SHELL_TAB_TEST_IDS.ovb },
      {
        id: 'legacy-json',
        label: catalog.app.ovb.navSwitchMode,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['legacy-json'],
      },
      {
        id: 'gguf',
        label: catalog.app.workflows.gguf.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS.gguf,
      },
      {
        id: 'trust-roots',
        label: catalog.app.workflows.trustRoots.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['trust-roots'],
      },
      {
        id: 'updates',
        label: catalog.app.workflows.updates.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS.updates,
      },
      {
        id: 'usf-studio',
        label: catalog.app.workflows.usfStudio.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['usf-studio'],
      },
    ],
    [
      catalog.app.ovb.navSwitchMode,
      catalog.app.ovb.navVerifier,
      catalog.app.workflows.gguf.navLabel,
      catalog.app.workflows.trustRoots.navLabel,
      catalog.app.workflows.updates.navLabel,
      catalog.app.workflows.usfStudio.navLabel,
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
      case 'usf-studio':
        return {
          title: catalog.app.workflows.usfStudio.title,
          subtitle: catalog.app.workflows.usfStudio.lede,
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
    catalog.app.workflows.usfStudio.lede,
    catalog.app.workflows.usfStudio.title,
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
      </div>
      <PreregSummaryCard
        preregDigest={preregSummary?.preregDigest ?? null}
        protocolVersion={preregSummary?.protocolVersion ?? null}
        refutationCriteria={preregSummary?.refutationCriteria ?? []}
        signedBy={preregSummary?.signedBy ?? null}
      />
    </section>
  );

  const tabLoadingFallback = (
    <div className="ovb-card" role="status" aria-live="polite">
      {catalog.app.attestationForm.loadingHint}
    </div>
  );

  return (
    <>
      <VerifierShell
        tabs={tabs}
        activeTab={activeTab}
        onTabChange={handleTabChange}
        idPrefix="desktop-shell"
        navAriaLabel={catalog.app.ovb.navAriaLabel}
        skipToMainLabel={catalog.app.ovb.skipToMain}
        header={pageHeader}
        wasm={wasm}
        onRetryWasm={onRetryWasm}
        trustRootDrawerOpen={drawerOpen}
        onOpenTrustRoots={openTrustRoots}
        trustRootTriggerRef={topbarTriggerRef}
        epistemicState={epistemicState}
        commandActions={commandActions}
        onExecuteCommand={handleExecuteCommand}
        onSelectWorkspace={handleSelectWorkspace}
        dataTestId="desktop-app"
      >
        <TabPanel value="ovb" mountOnFirstVisit>
          <OvbVerifierPanel
            wasm={wasm}
            onOpenTrustRoots={openTrustRoots}
            onRestartVerifier={onRestartVerifier}
            onAnnounceResult={announce}
          />
        </TabPanel>

        <TabPanel value="legacy-json" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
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
            <OfflineReplicationVerifier
              wasm={wasm}
              trustRootJson={activeProfile.trustRootJson}
              onAnnounceResult={(message) => {
                if (message) {
                  announce(message, 'polite');
                }
              }}
            />
          </Suspense>
        </TabPanel>

        <TabPanel value="gguf" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <GgufWorkbenchView
              models={ggufSession.models}
              selectedModelId={ggufSession.selectedModelId}
              onAddOrUpdateModel={ggufSession.addOrUpdateModel}
              onSelectModel={ggufSession.selectModel}
              onRemoveModel={ggufSession.removeModel}
              onClearModels={ggufSession.clearModels}
              defaultTrustRootJson={activeProfile.trustRootJson}
              verifyApi={wasm.kind === 'ready' ? wasm.api : null}
              wasmLoading={wasm.kind === 'loading'}
              onOpenTrustRoots={openTrustRoots}
            />
          </Suspense>
        </TabPanel>

        <TabPanel value="trust-roots" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <TrustRootsView verifyApi={wasm.kind === 'ready' ? wasm.api : null} />
          </Suspense>
        </TabPanel>

        <TabPanel value="updates" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <UpdatesView />
          </Suspense>
        </TabPanel>

        <TabPanel value="usf-studio" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <UsfStudioView
              initialView={usfView}
              onViewChange={handleUsfViewChange}
              onNavigateMode={handleTabChange}
              requestedAgiModal={requestedAgiModal}
            />
          </Suspense>
        </TabPanel>
      </VerifierShell>

      {drawerMounted && (
        <Suspense fallback={null}>
          <TrustRootDrawer
            open={drawerOpen}
            onClose={closeTrustRoots}
            verifyApi={wasm.kind === 'ready' ? wasm.api : null}
            fallbackFocusRef={topbarTriggerRef}
          />
        </Suspense>
      )}
    </>
  );
}

export function DesktopApp({ preregSummary }: DesktopAppProps = {}) {
  const existingTrustRoots = useOptionalTrustRoots();
  const existingVerificationSession = useOptionalVerificationSession();
  const existingUpdatesSession = useOptionalUpdatesSession();
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  let content = (
    <DesktopAppShell
      wasm={wasm}
      onRetryWasm={onRetryWasm}
      onRestartVerifier={onRestartVerifier}
      preregSummary={preregSummary}
    />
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
