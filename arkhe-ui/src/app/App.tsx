import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import {
  AGI_NODE_MODES,
  AGI_WORKSPACES,
  type AgiCommandItem,
  type AgiNodeMode,
  type AgiShellEpistemicState,
  type AgiShellTauState,
  type AgiWorkspaceId,
  type AgiWorkspaceStateMap,
  buildAgiCommandCatalog,
  buildAgiNativeNotificationPayload,
  createInitialAgiShellState,
  createIsolatedWorkspaceStateMap,
  deriveOperationalProfile,
  dispatchAgiNativeNotification,
  resolveAgiShellTauSummaryPtBr,
} from './agi-shell-contract';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID } from './trust-root-store';
import { useGgufSessionState } from './useGgufSessionState';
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
  type VerifierMode,
} from './verifier-mode';

const LegacyAttestationPanel = lazy(() =>
  import('./verification/LegacyAttestationPanel').then((mod) => ({
    default: mod.LegacyAttestationPanel,
  })),
);

const GgufWorkbenchView = lazy(() =>
  import('./GgufWorkbenchView').then((mod) => ({
    default: mod.GgufWorkbenchView,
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

const UsfStudioView = lazy(() =>
  import('./UsfStudioView').then((mod) => ({
    default: mod.UsfStudioView,
  })),
);

interface AppShellProps {
  wasm: WasmState;
  onRetryWasm: () => void;
  onRestartVerifier: () => void;
}

function AppShell({ wasm, onRetryWasm, onRestartVerifier }: AppShellProps) {
  const { catalog } = useLocale();
  const { activeProfile, createSessionProfile, previousProfileId, selectProfile } = useTrustRoots();
  const { announce } = useLiveAnnouncer();
  const [mode, setMode] = useState<VerifierMode>(() =>
    typeof window === 'undefined' ? 'ovb' : parseVerifierMode(window.location.search),
  );
  const [usfView, setUsfView] = useState<UsfViewId>(() =>
    typeof window !== 'undefined' && parseVerifierMode(window.location.search) === 'usf-studio'
      ? parseUsfViewSearch(window.location.search)
      : 'workspace',
  );
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerMounted, setDrawerMounted] = useState(false);
  const ggufSession = useGgufSessionState();
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);

  const [agiShellState, setAgiShellState] = useState<AgiShellEpistemicState>(() =>
    createInitialAgiShellState({
      tau: 'HOLD',
      nodeMode: 'browser-outbound',
    }),
  );
  const [workspaceStates, setWorkspaceStates] = useState<AgiWorkspaceStateMap>(() =>
    createIsolatedWorkspaceStateMap(),
  );
  const agiCommands = useMemo(() => buildAgiCommandCatalog({ includeUpdatesTab: false }), []);

  const handleNodeModeChange = useCallback(
    (nextMode: AgiNodeMode) => {
      setAgiShellState((prev) => ({ ...prev, nodeMode: nextMode }));
      announce(`Modo de nó alterado para ${AGI_NODE_MODES[nextMode].labelPtBr}.`, 'polite');
    },
    [announce],
  );

  const handleWorkspaceChange = useCallback(
    (nextWorkspaceId: AgiWorkspaceId) => {
      const profile = AGI_WORKSPACES.find((ws) => ws.id === nextWorkspaceId);
      setAgiShellState((prev) => ({ ...prev, workspaceId: nextWorkspaceId }));
      if (profile) {
        announce(`Workspace isolado ativo: ${profile.labelPtBr}.`, 'polite');
      }
    },
    [announce],
  );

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

  const handleModeChange = useCallback((nextMode: VerifierMode) => {
    setMode(nextMode);
    if (nextMode !== 'usf-studio') {
      setUsfView('workspace');
    }
    if (typeof window === 'undefined') return;
    const nextSearch = buildVerifierModeSearch(window.location.search, nextMode);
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

  const handleExecuteAgiCommand = useCallback(
    (command: AgiCommandItem) => {
      const targetWorkspaceId = command.targetWorkspaceId ?? agiShellState.workspaceId;
      const nextTau: AgiShellTauState =
        command.notificationEvent === 'tau_expired' ? 'EXPIRED' : agiShellState.tau;

      if (command.targetWorkspaceId || command.notificationEvent === 'tau_expired') {
        setAgiShellState((prev) => {
          const bitllmHealth = prev.endpoints.find((ep) => ep.id === 'bitllm')?.status ?? 'OFFLINE';
          return {
            ...prev,
            workspaceId: command.targetWorkspaceId ?? prev.workspaceId,
            tau: nextTau,
            operationalProfile: deriveOperationalProfile({
              bitllmHealth,
              p2pConnected: prev.p2pConnected,
              tau: nextTau,
              freezeGate: prev.freezeGate,
              recoveryMode: prev.recoveryMode,
            }),
            reasonPtBr: resolveAgiShellTauSummaryPtBr(nextTau),
          };
        });
      }

      if (command.targetTab && command.targetTab !== 'updates') {
        handleModeChange(command.targetTab);
      }
      if (command.targetUsfView) {
        handleUsfViewChange(command.targetUsfView);
      }

      const feedback = `Comando executado (${targetWorkspaceId}): ${command.title}.`;
      setWorkspaceStates((prev) => {
        const current = prev[targetWorkspaceId];
        return {
          ...prev,
          [targetWorkspaceId]: {
            ...current,
            recentCommandIds: [command.id, ...current.recentCommandIds].slice(0, 12),
            lastFeedbackPtBr: feedback,
          },
        };
      });
      announce(feedback, 'polite');

      if (command.notificationEvent) {
        const payload = buildAgiNativeNotificationPayload({
          kind: command.notificationEvent,
          workspaceId: targetWorkspaceId,
          tau: nextTau,
        });
        void dispatchAgiNativeNotification(payload, agiShellState.nodeMode).then((result) => {
          setWorkspaceStates((prev) => {
            const current = prev[targetWorkspaceId];
            return {
              ...prev,
              [targetWorkspaceId]: {
                ...current,
                notifications: [result, ...current.notifications].slice(0, 20),
                lastFeedbackPtBr: `${result.payload.title} (${result.deliveredVia}).`,
              },
            };
          });
          announce(`${result.payload.title}: ${result.payload.body}`, 'assertive');
        });
      }
    },
    [
      agiShellState.nodeMode,
      agiShellState.tau,
      agiShellState.workspaceId,
      announce,
      handleModeChange,
      handleUsfViewChange,
    ],
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handlePopState = () => {
      const nextMode = parseVerifierMode(window.location.search);
      setMode(nextMode);
      setUsfView(
        nextMode === 'usf-studio' ? parseUsfViewSearch(window.location.search) : 'workspace',
      );
    };
    window.addEventListener('popstate', handlePopState);
    return () => {
      window.removeEventListener('popstate', handlePopState);
    };
  }, []);

  useEffect(() => {
    document.title =
      mode === 'gguf'
        ? catalog.app.documentTitles.gguf
        : mode === 'legacy-json'
          ? catalog.app.documentTitles.legacy
          : mode === 'trust-roots'
            ? catalog.app.documentTitles.trustRoots
            : mode === 'usf-studio'
              ? catalog.app.documentTitles.usfStudio
              : catalog.app.documentTitles.ovb;
  }, [mode, catalog]);

  const tabs = useMemo<readonly VerifierShellTab<VerifierMode>[]>(
    () => [
      { id: 'ovb', label: catalog.app.ovb.navVerifier, testId: VERIFIER_SHELL_TAB_TEST_IDS.ovb },
      {
        id: 'gguf',
        label: catalog.app.workflows.gguf.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS.gguf,
      },
      {
        id: 'legacy-json',
        label: catalog.app.ovb.navSwitchMode,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['legacy-json'],
      },
      {
        id: 'trust-roots',
        label: catalog.app.workflows.trustRoots.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['trust-roots'],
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
      catalog.app.workflows.usfStudio.navLabel,
    ],
  );

  const headerCopy = useMemo(() => {
    switch (mode) {
      case 'gguf':
        return {
          title: catalog.app.workflows.gguf.title,
          subtitle: catalog.app.workflows.gguf.lede,
        };
      case 'legacy-json':
        return {
          title: catalog.app.workflows.verify.title,
          subtitle: catalog.app.workflows.verify.lede,
        };
      case 'trust-roots':
        return {
          title: catalog.app.workflows.trustRoots.title,
          subtitle: catalog.app.workflows.trustRoots.lede,
        };
      case 'usf-studio':
        return {
          title: catalog.app.workflows.usfStudio.title,
          subtitle: catalog.app.workflows.usfStudio.lede,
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
    catalog.app.workflows.gguf.lede,
    catalog.app.workflows.gguf.title,
    catalog.app.workflows.trustRoots.lede,
    catalog.app.workflows.trustRoots.title,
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

  const tabLoadingFallback = (
    <div className="ovb-card" role="status" aria-live="polite">
      {catalog.app.attestationForm.loadingHint}
    </div>
  );

  const activeWorkspaceState = workspaceStates[agiShellState.workspaceId];
  const agiShell = useMemo(
    () => ({
      state: agiShellState,
      workspaceState: activeWorkspaceState,
      commands: agiCommands,
      onNodeModeChange: handleNodeModeChange,
      onWorkspaceChange: handleWorkspaceChange,
      onExecuteCommand: handleExecuteAgiCommand,
    }),
    [
      activeWorkspaceState,
      agiCommands,
      agiShellState,
      handleExecuteAgiCommand,
      handleNodeModeChange,
      handleWorkspaceChange,
    ],
  );

  return (
    <>
      <VerifierShell
        tabs={tabs}
        activeTab={mode}
        onTabChange={handleModeChange}
        idPrefix="web-shell"
        navAriaLabel={catalog.app.ovb.navAriaLabel}
        skipToMainLabel={catalog.app.ovb.skipToMain}
        header={pageHeader}
        wasm={wasm}
        onRetryWasm={onRetryWasm}
        trustRootDrawerOpen={drawerOpen}
        onOpenTrustRoots={openTrustRoots}
        trustRootTriggerRef={topbarTriggerRef}
        agiShell={agiShell}
      >
        <TabPanel value="ovb" mountOnFirstVisit>
          <OvbVerifierPanel
            wasm={wasm}
            onOpenTrustRoots={openTrustRoots}
            onRestartVerifier={onRestartVerifier}
            onAnnounceResult={announce}
          />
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
              onAnnounceResult={(message) => {
                if (message) {
                  announce(message, 'polite');
                }
              }}
            />
          </Suspense>
        </TabPanel>
        <TabPanel value="trust-roots" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <TrustRootsView verifyApi={wasm.kind === 'ready' ? wasm.api : null} />
          </Suspense>
        </TabPanel>
        <TabPanel value="usf-studio" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <UsfStudioView
              initialView={usfView}
              onViewChange={handleUsfViewChange}
              onNavigateMode={handleModeChange}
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

export function App() {
  const existingTrustRoots = useOptionalTrustRoots();
  const existingVerificationSession = useOptionalVerificationSession();
  const { wasm, onRetryWasm, onRestartVerifier } = useWasmVerifier();

  let content = (
    <AppShell wasm={wasm} onRetryWasm={onRetryWasm} onRestartVerifier={onRestartVerifier} />
  );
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
