import { TabPanel, useLiveAnnouncer, useLocale } from '@arkhe/ui';
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import {
  AGI_NODE_MODES,
  AGI_WORKSPACES,
  type AgiCommandItem,
  type AgiNativeNotificationDependencies,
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
  probeBitllmLocalSafe,
  resolveAgiShellTauSummaryPtBr,
} from './agi-shell-contract';
import { PreregSummaryCard, type PreregSummaryCardProps } from './PreregSummaryCard';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID } from './trust-root-store';
import { UpdatesSessionProvider, useOptionalUpdatesSession } from './UpdatesSessionProvider';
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

const CognitiveComposerView = lazy(() =>
  import('./CognitiveComposerView').then((mod) => ({
    default: mod.CognitiveComposerView,
  })),
);

export type DesktopTab =
  'ovb' | 'legacy-json' | 'gguf' | 'trust-roots' | 'updates' | 'usf-studio' | 'cognitive-composer';

export interface DesktopAppProps {
  /** Metadados do manifesto pré-registrado exibidos no resumo do cabeçalho. */
  preregSummary?: PreregSummaryCardProps | null;
  /** Estado epistêmico criptográfico inicial `tau` do shell desktop (padrão fail-closed: `HOLD`). */
  initialTauState?: AgiShellTauState;
  /** Modo inicial de nó (`browser-outbound` vs `native-daemon`). */
  initialNodeMode?: AgiNodeMode;
  /** Indica se a malha P2P está conectada inicialmente (derivação do perfil operacional). */
  initialP2pConnected?: boolean;
  /** Indica se o shell inicia em modo de quarentena/recuperação `RECOVERY`. */
  initialRecoveryMode?: boolean;
  /** Dependências injetáveis opcionais da ponte de notificações nativas OS (testes determinísticos). */
  notificationDeps?: AgiNativeNotificationDependencies;
}

interface DesktopAppShellProps {
  wasm: WasmState;
  onRetryWasm: () => void;
  onRestartVerifier: () => void;
  preregSummary?: PreregSummaryCardProps | null;
  initialTauState?: AgiShellTauState;
  initialNodeMode?: AgiNodeMode;
  initialP2pConnected?: boolean;
  initialRecoveryMode?: boolean;
  notificationDeps?: AgiNativeNotificationDependencies;
}

function detectInitialDesktopNodeMode(override?: AgiNodeMode): AgiNodeMode {
  if (override) return override;
  if (
    typeof globalThis !== 'undefined' &&
    (globalThis as Record<string, unknown>).__TAURI_INTERNALS__
  ) {
    return 'native-daemon';
  }
  return 'browser-outbound';
}

function DesktopAppShell({
  wasm,
  onRetryWasm,
  onRestartVerifier,
  preregSummary,
  initialTauState,
  initialNodeMode,
  initialP2pConnected,
  initialRecoveryMode,
  notificationDeps,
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
  const topbarTriggerRef = useRef<HTMLButtonElement | null>(null);
  const ggufSession = useGgufSessionState();

  const [agiShellState, setAgiShellState] = useState<AgiShellEpistemicState>(() =>
    createInitialAgiShellState({
      tau: initialTauState ?? 'HOLD',
      nodeMode: detectInitialDesktopNodeMode(initialNodeMode),
      p2pConnected: initialP2pConnected ?? false,
      recoveryMode: initialRecoveryMode ?? false,
    }),
  );
  const [workspaceStates, setWorkspaceStates] = useState<AgiWorkspaceStateMap>(() =>
    createIsolatedWorkspaceStateMap(),
  );
  const agiCommands = useMemo(() => buildAgiCommandCatalog({ includeUpdatesTab: true }), []);

  useEffect(() => {
    let active = true;
    void probeBitllmLocalSafe().then((probe) => {
      if (!active) return;
      setAgiShellState((prev) => ({
        ...prev,
        endpoints: prev.endpoints.map((ep) =>
          ep.id === 'bitllm' ? { ...ep, status: probe.status } : ep,
        ),
        operationalProfile: deriveOperationalProfile({
          bitllmHealth: probe.status,
          p2pConnected: prev.p2pConnected,
          tau: prev.tau,
          freezeGate: prev.freezeGate,
          recoveryMode: prev.recoveryMode,
        }),
      }));
    });
    return () => {
      active = false;
    };
  }, []);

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

  const handleTabChange = useCallback((nextTab: DesktopTab) => {
    setActiveTab(nextTab);
    if (nextTab !== 'usf-studio') {
      setUsfView('workspace');
    }
    if (typeof window === 'undefined') return;
    const nextSearch = buildVerifierModeSearch(
      window.location.search,
      nextTab === 'updates' || nextTab === 'cognitive-composer' ? 'ovb' : nextTab,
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

      if (command.targetTab) {
        handleTabChange(command.targetTab);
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
        void dispatchAgiNativeNotification(payload, agiShellState.nodeMode, notificationDeps).then(
          (result) => {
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
          },
        );
      }
    },
    [
      agiShellState.nodeMode,
      agiShellState.tau,
      agiShellState.workspaceId,
      announce,
      handleTabChange,
      handleUsfViewChange,
      notificationDeps,
    ],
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
      {
        id: 'cognitive-composer',
        label: catalog.app.workflows.cognitiveComposer.navLabel,
        testId: VERIFIER_SHELL_TAB_TEST_IDS['cognitive-composer'],
      },
    ],
    [
      catalog.app.ovb.navSwitchMode,
      catalog.app.ovb.navVerifier,
      catalog.app.workflows.cognitiveComposer.navLabel,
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
      case 'cognitive-composer':
        return {
          title: catalog.app.workflows.cognitiveComposer.title,
          subtitle: catalog.app.workflows.cognitiveComposer.lede,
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
    catalog.app.workflows.cognitiveComposer.lede,
    catalog.app.workflows.cognitiveComposer.title,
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
        agiShell={agiShell}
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
            />
          </Suspense>
        </TabPanel>

        <TabPanel value="cognitive-composer" mountOnFirstVisit>
          <Suspense fallback={tabLoadingFallback}>
            <CognitiveComposerView />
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

export function DesktopApp({
  preregSummary,
  initialTauState,
  initialNodeMode,
  initialP2pConnected,
  initialRecoveryMode,
  notificationDeps,
}: DesktopAppProps = {}) {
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
      initialTauState={initialTauState}
      initialNodeMode={initialNodeMode}
      initialP2pConnected={initialP2pConnected}
      initialRecoveryMode={initialRecoveryMode}
      notificationDeps={notificationDeps}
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
