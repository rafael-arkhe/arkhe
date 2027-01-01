import { Button, DigestField, useLiveAnnouncer } from '@arkhe/ui';
import {
  Columns2,
  Copy,
  Download,
  Eye,
  Lock,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import { downloadTextFile } from './browser-io';
import {
  buildAgiEvidenceJcsPayload,
  buildSplitArtifactsFromSnapshot,
  deriveContainmentControlTau,
  deriveHoldQueueEntries,
  evaluateUsfAgiSnapshot,
  exportUsfAgiSnapshotRfc8785Jcs,
  filterAgiCollection,
  mapUsfAgiTauToCanonical,
  type SplitArtifactKind,
  USF_AGI_ACTION_GATE_STAGES,
  type UsfAgiContainmentTarget,
  type UsfAgiEvidenceInspectorTarget,
  type UsfAgiExpressivityClass,
  type UsfAgiModalId,
  type UsfAgiModelOperation,
  type UsfAgiTauLabel,
  type UsfAgiViewId,
  validateAgiContainmentControl,
  validateAgiDispatchAction,
  validateAgiModelPromotion,
} from './usf-agi-model';
import {
  UsfActionBanner,
  type UsfActionFeedback,
  UsfBusyFieldset,
  useClipboardFeedback,
} from './usf-studio-feedback';
import {
  resolveUsfConnectivityTauState,
  USF_AUTHORITY_BANNER,
  type UsfConnectivityEvaluatedStatus,
  type UsfConnectivityTauState,
} from './usf-studio-model';
import { useModalFocusTrap } from './verification/shared-ui';

export interface UsfAgiStudioPanelProps {
  readonly activeView: UsfAgiViewId;
  readonly agiSnapshotOverride?: unknown;
  readonly agiNowUtcOverride?: string;
  readonly agiBusyModalOverride?: UsfAgiModalId | null;
  readonly isOnline?: boolean;
}

export interface AgiModalProps {
  readonly open: boolean;
  readonly title: string;
  readonly tag?: string;
  readonly tagDataTauRaw?: UsfAgiTauLabel;
  readonly testId: string;
  readonly busy?: boolean;
  readonly onClose: () => void;
  readonly children: ReactNode;
}

export function AgiModal({
  open,
  title,
  tag,
  tagDataTauRaw,
  testId,
  busy = false,
  onClose,
  children,
}: AgiModalProps) {
  const modalRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const titleId = useId();

  const handleClose = useCallback(() => {
    if (!busy) {
      onClose();
    }
  }, [busy, onClose]);

  useModalFocusTrap({
    open,
    containerRef: modalRef,
    initialFocusRef: closeBtnRef,
    onClose: handleClose,
  });

  if (!open) return null;

  return (
    <div
      className="ovb-recovery-backdrop ovb-recovery-backdrop--top"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      data-testid={`${testId}-backdrop`}
    >
      <div ref={modalRef} className="ovb-recovery-modal usf-modal" data-testid={testId}>
        <div className="ovb-recovery-modal__header">
          <div className="ovb-recovery-modal__heading">
            <div className="ovb-recovery-modal__titles">
              <h2 id={titleId} className="ovb-recovery-modal__title">
                {title}
              </h2>
              {tag && (
                <span className="ovb-recovery-modal__tag" data-tau-raw={tagDataTauRaw}>
                  {tag}
                </span>
              )}
            </div>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="ovb-recovery-modal__close"
            aria-label="Fechar"
            disabled={busy}
            data-testid={`${testId}-close`}
            onClick={handleClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>
        <div className="ovb-recovery-modal__body usf-modal__body">{children}</div>
      </div>
    </div>
  );
}

function getTauBadgeClass(tau: UsfAgiTauLabel): string {
  if (tau === 'VERIFIED') return 'usf-badge usf-badge--ok';
  if (tau === 'HOLD') return 'usf-badge usf-badge--warn';
  return 'usf-badge usf-badge--err';
}

function useUsfConnectivityState(
  evaluatedStatus: UsfConnectivityEvaluatedStatus,
  isOnlineOverride?: boolean,
): UsfConnectivityTauState {
  const [browserIsOnline, setBrowserIsOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine,
  );

  useEffect(() => {
    if (isOnlineOverride !== undefined || typeof window === 'undefined') return;
    const handleOnline = () => {
      setBrowserIsOnline(true);
    };
    const handleOffline = () => {
      setBrowserIsOnline(false);
    };
    setBrowserIsOnline(window.navigator.onLine);
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, [isOnlineOverride]);

  const effectiveIsOnline = isOnlineOverride ?? browserIsOnline;

  return useMemo(
    () => resolveUsfConnectivityTauState(effectiveIsOnline, evaluatedStatus),
    [effectiveIsOnline, evaluatedStatus],
  );
}

export function UsfAgiStudioPanel({
  activeView,
  agiSnapshotOverride,
  agiNowUtcOverride,
  agiBusyModalOverride,
  isOnline,
}: UsfAgiStudioPanelProps) {
  const { announce } = useLiveAnnouncer();

  const [searchQuery, setSearchQuery] = useState('');
  const [activeModal, setActiveModal] = useState<UsfAgiModalId | null>(null);
  const [exportFeedback, setExportFeedback] = useState<UsfActionFeedback | null>(null);
  const [splitViewOpen, setSplitViewOpen] = useState(false);
  const [splitViewWidth, setSplitViewWidth] = useState<'compact' | 'normal' | 'wide'>('normal');
  const [selectedSplitKind, setSelectedSplitKind] = useState<SplitArtifactKind>('lean4-wasm');

  // Modal 1: agi-dispatch-action
  const [dispatchScope, setDispatchScope] = useState('');
  const [dispatchBudget, setDispatchBudget] = useState('');
  const [dispatchConsent, setDispatchConsent] = useState('');
  const [dispatchGatesConfirmed, setDispatchGatesConfirmed] = useState(false);
  const [dispatchBusy, setDispatchBusy] = useState(false);
  const [dispatchResult, setDispatchResult] = useState<{
    readonly ok: boolean;
    readonly summary: string;
    readonly fieldErrors: Readonly<Record<string, string | undefined>>;
  } | null>(null);

  // Modal 2: agi-containment-control
  const [containTarget, setContainTarget] = useState<UsfAgiContainmentTarget>('InterruptAuthority');
  const [containReason, setContainReason] = useState('');
  const [containConfirm, setContainConfirm] = useState('');
  const [containBusy, setContainBusy] = useState(false);
  const [containResult, setContainResult] = useState<{
    readonly ok: boolean;
    readonly summary: string;
    readonly fieldErrors: Readonly<Record<string, string | undefined>>;
  } | null>(null);

  // Modal 3: agi-evidence-inspector
  const [evidenceTarget, setEvidenceTarget] = useState<UsfAgiEvidenceInspectorTarget | null>(null);
  const [evidenceCopyBusy, setEvidenceCopyBusy] = useState(false);

  // Modal 4: agi-model-promotion
  const [promoOp, setPromoOp] = useState<UsfAgiModelOperation>('promote');
  const [promoModelId, setPromoModelId] = useState('');
  const [promoExpressivity, setPromoExpressivity] = useState<UsfAgiExpressivityClass>('Hybrid');
  const [promoJustification, setPromoJustification] = useState('');
  const [promoBusy, setPromoBusy] = useState(false);
  const [promoResult, setPromoResult] = useState<{
    readonly ok: boolean;
    readonly summary: string;
    readonly fieldErrors: Readonly<Record<string, string | undefined>>;
  } | null>(null);

  const searchInputId = useId();
  const dispatchScopeErrId = useId();
  const dispatchBudgetErrId = useId();
  const dispatchConsentErrId = useId();
  const dispatchGatesErrId = useId();
  const containReasonErrId = useId();
  const containConfirmErrId = useId();
  const promoModelErrId = useId();
  const promoJustErrId = useId();

  const evaluation = useMemo(
    () => evaluateUsfAgiSnapshot(agiSnapshotOverride, agiNowUtcOverride),
    [agiSnapshotOverride, agiNowUtcOverride],
  );

  const snapshot = evaluation.status === 'VERIFIED' ? evaluation.snapshot : null;

  const evaluatedConnectivityStatus: UsfConnectivityEvaluatedStatus =
    evaluation.status === 'MISSING' ? 'FAIL_CLOSED_MISSING' : evaluation.status;
  const connectivityTauState = useUsfConnectivityState(evaluatedConnectivityStatus, isOnline);

  const jcsExport = useMemo(
    () => exportUsfAgiSnapshotRfc8785Jcs(agiSnapshotOverride, agiNowUtcOverride),
    [agiSnapshotOverride, agiNowUtcOverride],
  );

  const evidenceJcs = useMemo(
    () => (evidenceTarget ? buildAgiEvidenceJcsPayload(evidenceTarget) : null),
    [evidenceTarget],
  );

  const evidenceCopyCopiedMessage = evidenceJcs
    ? `Recibo RFC 8785 JCS copiado (SHA-256 ${evidenceJcs.sha256Hex.slice(0, 12)}…).`
    : 'Recibo RFC 8785 JCS copiado.';

  const {
    feedback: evidenceCopyFeedback,
    copyText: copyEvidenceText,
    clearFeedback: clearEvidenceCopyFeedback,
  } = useClipboardFeedback({
    copiedMessage: evidenceCopyCopiedMessage,
    failedMessage: 'Falha ao copiar recibo para a área de transferência.',
  });

  const isDispatchBusy = dispatchBusy || agiBusyModalOverride === 'agi-dispatch-action';
  const isContainBusy = containBusy || agiBusyModalOverride === 'agi-containment-control';
  const isEvidenceCopyBusy = evidenceCopyBusy || agiBusyModalOverride === 'agi-evidence-inspector';
  const isPromoBusy = promoBusy || agiBusyModalOverride === 'agi-model-promotion';

  // Coleções filtradas com busca uniforme
  const filteredAsm = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.cognition.asm_invariants, searchQuery, (item) => [
            item.id,
            item.name,
            item.status,
            item.evidence_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredDream = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.cognition.dream_rsi_cycles, searchQuery, (item) => [
            item.cycle_id,
            item.tau,
            mapUsfAgiTauToCanonical(item.tau),
            item.receipt_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredCausal = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.cognition.causal_models, searchQuery, (item) => [
            item.model_id,
            item.counterfactual_query,
            item.tau,
            mapUsfAgiTauToCanonical(item.tau),
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredAcal = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.cognition.acal_evidence, searchQuery, (item) => [
            item.evidence_id,
            item.ablation_contract,
            item.tau,
            mapUsfAgiTauToCanonical(item.tau),
            item.jcs_receipt_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredGates = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.execution.action_gates, searchQuery, (item) => [
            item.gate_id,
            USF_AGI_ACTION_GATE_STAGES[item.gate_id],
            item.name,
            item.decision,
            item.policy_ref,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const holdQueue = useMemo(
    () => (snapshot ? deriveHoldQueueEntries(snapshot) : []),
    [snapshot],
  );

  const splitArtifacts = useMemo(
    () => (snapshot ? buildSplitArtifactsFromSnapshot(snapshot) : []),
    [snapshot],
  );

  const activeSplitArtifact = useMemo(
    () =>
      splitArtifacts.find((item) => item.kind === selectedSplitKind) ?? splitArtifacts[0] ?? null,
    [selectedSplitKind, splitArtifacts],
  );

  const virtaxTelemetry = useMemo(
    () =>
      snapshot
        ? (snapshot.execution.virtax_telemetry ?? {
            microvm_id: 'virtax-fc-failclosed-00',
            isolation_mode: 'Firecracker + Landlock + Seccomp (fail-closed)',
            memory_mb: 128,
            memory_limit_mb: 512,
            network_blocked: true as const,
            snapshot_digest: snapshot.jcs_sha256,
          })
        : null,
    [snapshot],
  );

  const filteredContainment = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.execution.containment_controls, searchQuery, (item) => [
            item.control_id,
            item.target,
            item.state,
            item.evidence_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredDimensions = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.evaluation.dimensions, searchQuery, (item) => [
            item.code,
            item.title,
            item.tau,
            mapUsfAgiTauToCanonical(item.tau),
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredInvariants = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.evaluation.formal_invariants, searchQuery, (item) => [
            item.inv_id,
            item.lean_module,
            item.wasm_parity,
            item.proof_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredModels = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.governance.model_registry, searchQuery, (item) => [
            item.model_id,
            item.operation,
            item.expressivity,
            item.status,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredGuardians = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.governance.guardians, searchQuery, (item) => [
            item.guardian_id,
            item.tier,
            item.authority_token_id,
            item.seam,
            item.quarantine_status,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredReplays = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.governance.agievm_replays, searchQuery, (item) => [
            item.replay_id,
            item.ichatmodel_ref,
            item.wormgraph_root,
            item.receipt_digest,
          ])
        : [],
    [searchQuery, snapshot],
  );

  const filteredJuno = useMemo(
    () =>
      snapshot
        ? filterAgiCollection(snapshot.governance.juno_anchors, searchQuery, (item) => [
            item.anchor_id,
            item.receipt_anchor_tx,
            item.tee_workload_id,
            item.tau,
            mapUsfAgiTauToCanonical(item.tau),
          ])
        : [],
    [searchQuery, snapshot],
  );

  const primaryCounts = useMemo(() => {
    if (!snapshot) return { shown: 0, total: 0, unit: 'registros' };
    switch (activeView) {
      case 'agi-cognition':
        return {
          shown: filteredAsm.length,
          total: snapshot.cognition.asm_invariants.length,
          unit: 'invariantes ASM',
        };
      case 'agi-execution':
        return {
          shown: filteredGates.length,
          total: snapshot.execution.action_gates.length,
          unit: 'portões G0–G5',
        };
      case 'agi-evaluation':
        return {
          shown: filteredDimensions.length,
          total: snapshot.evaluation.dimensions.length,
          unit: 'dimensões F1–F6',
        };
      case 'agi-governance':
        return {
          shown: filteredModels.length,
          total: snapshot.governance.model_registry.length,
          unit: 'modelos no ModelRegistry',
        };
    }
  }, [
    activeView,
    filteredAsm.length,
    filteredDimensions.length,
    filteredGates.length,
    filteredModels.length,
    snapshot,
  ]);

  const handleExportAgiJcs = useCallback(() => {
    if (!jcsExport.ok) {
      setExportFeedback({ kind: 'error', message: jcsExport.reason });
      announce(jcsExport.reason, 'assertive');
      return;
    }
    try {
      downloadTextFile(
        jcsExport.filename,
        jcsExport.canonicalJson,
        'application/json;charset=utf-8',
      );
      const msg = `Snapshot AGI exportado em RFC 8785 JCS (SHA-256 ${jcsExport.sha256Hex.slice(0, 12)}…).`;
      setExportFeedback({ kind: 'ok', message: msg });
      announce(msg, 'polite');
    } catch {
      const errMsg = 'Falha ao exportar snapshot AGI em RFC 8785 JCS.';
      setExportFeedback({ kind: 'error', message: errMsg });
      announce(errMsg, 'assertive');
    }
  }, [announce, jcsExport]);

  const handleOpenEvidenceInspector = useCallback(
    (target: UsfAgiEvidenceInspectorTarget) => {
      setEvidenceTarget(target);
      clearEvidenceCopyFeedback();
      setActiveModal('agi-evidence-inspector');
      announce(`Inspecionando evidência ${target.id} (${target.kind}).`, 'polite');
    },
    [announce, clearEvidenceCopyFeedback],
  );

  const handleCopyEvidenceJcs = useCallback(async () => {
    if (!evidenceJcs) return;
    setEvidenceCopyBusy(true);
    try {
      await copyEvidenceText(evidenceJcs.canonicalJson);
    } finally {
      setEvidenceCopyBusy(false);
    }
  }, [copyEvidenceText, evidenceJcs]);

  const handleDispatchSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      setDispatchBusy(true);
      try {
        const validation = validateAgiDispatchAction(
          {
            actionScope: dispatchScope,
            budgetCentsRaw: dispatchBudget,
            consentScope: dispatchConsent,
            gatesConfirmed: dispatchGatesConfirmed,
          },
          {
            safetyPlane: snapshot?.execution.safety_plane ?? null,
            freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
          },
        );
        setDispatchResult({
          ok: validation.ok,
          summary: validation.summaryPtBr,
          fieldErrors: validation.fieldErrors,
        });
        announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
      } finally {
        setDispatchBusy(false);
      }
    },
    [
      announce,
      dispatchBudget,
      dispatchConsent,
      dispatchGatesConfirmed,
      dispatchScope,
      snapshot?.execution.safety_plane,
    ],
  );

  const handleContainmentSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      setContainBusy(true);
      try {
        const validation = validateAgiContainmentControl({
          target: containTarget,
          reason: containReason,
          confirmationPhrase: containConfirm,
        });
        setContainResult({
          ok: validation.ok,
          summary: validation.summaryPtBr,
          fieldErrors: validation.fieldErrors,
        });
        announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
      } finally {
        setContainBusy(false);
      }
    },
    [announce, containConfirm, containReason, containTarget],
  );

  const handleModelPromotionSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      setPromoBusy(true);
      try {
        const pendingGatesCount = snapshot
          ? snapshot.governance.model_registry.filter((m) => m.status !== 'PINNED').length
          : 1;
        const validation = validateAgiModelPromotion(
          {
            operation: promoOp,
            modelId: promoModelId,
            expressivity: promoExpressivity,
            justification: promoJustification,
          },
          {
            freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
            pendingGatesCount,
          },
        );
        setPromoResult({
          ok: validation.ok,
          summary: validation.summaryPtBr,
          fieldErrors: validation.fieldErrors,
        });
        announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
      } finally {
        setPromoBusy(false);
      }
    },
    [announce, promoExpressivity, promoJustification, promoModelId, promoOp, snapshot],
  );

  const handleClearSearch = useCallback(() => {
    setSearchQuery('');
    announce('Filtro de busca AGI limpo.', 'polite');
  }, [announce]);

  return (
    <div className="usf-stack">
      {/* Cabeçalho de integridade do snapshot AGI e exportação RFC 8785 JCS fail-closed */}
      <section
        className="usf-panel"
        aria-label="Integridade do snapshot operacional AGI"
        data-testid="usf-agi-integrity-bar"
      >
        <div className="usf-panel__header">
          <div>
            <h2 className="ovb-card__title">
              Snapshot Operacional AGI · Contrato{' '}
              <span className="usf-mono">usf.telemetry.agi-studio.v1</span>
            </h2>
            <p className="ovb-text-muted">
              Validação estrita (JSON + RFC 8785 JCS SHA-256 + TTL em nanossegundos) · Preserva{' '}
              <span className="usf-mono">Freeze Gate: NOT_AUTHORIZED</span>,{' '}
              <span className="usf-mono">USF-FND-003</span> e{' '}
              <span className="usf-mono">ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED</span>.
            </p>
          </div>
          <div className="usf-actions">
            <span
              className={
                connectivityTauState.degradedToHold
                  ? 'usf-badge usf-badge--warn'
                  : evaluation.status === 'VERIFIED'
                    ? 'usf-badge usf-badge--ok'
                    : 'usf-badge usf-badge--err'
              }
              data-testid="usf-agi-freshness-badge"
            >
              {connectivityTauState.degradedToHold
                ? `HOLD (${connectivityTauState.reasonCode})`
                : evaluation.status}
            </span>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!snapshot}
              aria-expanded={splitViewOpen}
              aria-controls="usf-agi-split-view-panel"
              data-testid="btn-toggle-split-view"
              onClick={() => {
                const next = !splitViewOpen;
                setSplitViewOpen(next);
                announce(
                  next
                    ? 'Painel Split-View Artifacts aberto lado a lado.'
                    : 'Painel Split-View Artifacts recolhido.',
                  'polite',
                );
              }}
            >
              <Columns2 size={14} aria-hidden="true" />
              {splitViewOpen ? 'Recolher Split-View' : 'Split-View Artifacts'}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!jcsExport.ok}
              data-testid="btn-usf-agi-export-jcs"
              onClick={handleExportAgiJcs}
            >
              <Download size={14} aria-hidden="true" />
              Exportar Snapshot AGI (JCS)
            </Button>
          </div>
        </div>

        <UsfActionBanner feedback={exportFeedback} testId="usf-agi-export-feedback" />

        {!connectivityTauState.isOnline && (
          <div
            className="usf-banner usf-banner--warn"
            role="status"
            aria-live="polite"
            data-testid="usf-agi-connectivity-status-banner"
          >
            <div>
              <strong>
                {connectivityTauState.degradedToHold
                  ? `HOLD (${connectivityTauState.reasonCode})`
                  : `Modo offline (${connectivityTauState.status})`}
              </strong>
              <p>
                {connectivityTauState.degradedToHold
                  ? 'Conexão offline detectada: telemetria AGI degradada em modo fail-closed de VERIFIED para HOLD enquanto os dados permanecerem em cache.'
                  : 'Conexão offline detectada: estado não verificado da telemetria AGI preservado em modo fail-closed sem promoção para VERIFIED.'}
              </p>
            </div>
          </div>
        )}

        {!snapshot ? (
          <div
            className="usf-banner usf-banner--err"
            role="alert"
            data-testid="usf-agi-snapshot-alert"
          >
            <div>
              <strong>INDISPONIVEL_FAIL_CLOSED ({evaluation.status})</strong>
              <p>{evaluation.reasonPtBr}</p>
            </div>
          </div>
        ) : (
          <div className="usf-toolbar">
            <label htmlFor={searchInputId} className="app-form__field">
              <span className="app-form__label">
                <Search size={13} aria-hidden="true" /> Filtrar registros da visão AGI
              </span>
              <input
                id={searchInputId}
                type="search"
                className="usf-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                data-testid="usf-agi-search-input"
              />
            </label>
            <div className="usf-actions">
              <span className="usf-mono-caption" data-testid="usf-agi-filter-count">
                Exibindo {primaryCounts.shown} de {primaryCounts.total} {primaryCounts.unit}
              </span>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-usf-agi-clear-filter"
                onClick={handleClearSearch}
              >
                Limpar filtros
              </Button>
            </div>
          </div>
        )}
      </section>

      {/* ================================================================
          10. COGNIÇÃO & MEMÓRIA (ASM / Dream-RSI / AACA / ACAL)
         ================================================================ */}
      <div
        className={
          splitViewOpen && snapshot
            ? `usf-agi-split-shell usf-agi-split-shell--${splitViewWidth}`
            : 'usf-agi-split-shell usf-agi-split-shell--collapsed'
        }
      >
        <div className="usf-agi-split-main">
      {activeView === 'agi-cognition' && snapshot && (
        <section className="usf-panel" data-testid="usf-view-agi-cognition">
          <div className="usf-panel__header">
            <div>
              <h2 className="ovb-card__title">
                10. Cognição &amp; Memória (ASM B1–B7 · Dream-RSI · Modelo Causal · ACAL)
              </h2>
              <p className="ovb-text-muted">
                Invariantes de memória de trabalho ASM, consolidação Dream-RSI com rastreabilidade
                RAG, inferência contrafactual e ablação multi-seed sob disciplina epistêmica τ.
              </p>
            </div>
          </div>

          <div className="usf-stack">
            <h3 className="usf-inspector__subtitle">Invariantes ASM (B1–B7)</h3>
            {filteredAsm.length === 0 ? (
              <div className="usf-inspector" data-testid="usf-agi-empty-state">
                <p className="ovb-text-muted">
                  Nenhum invariante ASM encontrado para o filtro aplicado.
                </p>
              </div>
            ) : (
              <div className="usf-table-wrap">
                <table className="usf-table" data-testid="usf-agi-asm-table">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">Invariante Comportamental</th>
                      <th scope="col">Slots WM</th>
                      <th scope="col">Status</th>
                      <th scope="col">Digest</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAsm.map((item) => (
                      <tr key={item.id}>
                        <td className="usf-mono">{item.id}</td>
                        <td>{item.name}</td>
                        <td className="usf-mono">{item.working_memory_slots}</td>
                        <td>
                          <span
                            className={
                              item.status === 'PASS'
                                ? 'usf-badge usf-badge--ok'
                                : item.status === 'HOLD'
                                  ? 'usf-badge usf-badge--warn'
                                  : 'usf-badge usf-badge--err'
                            }
                          >
                            {item.status}
                          </span>
                        </td>
                        <td>
                          <DigestField
                            value={item.evidence_digest}
                            label={`Digest de evidência ${item.id}`}
                            layout="compact"
                            valueTestId={`usf-agi-asm-digest-${item.id}`}
                            revealButtonTestId={`btn-reveal-agi-asm-digest-${item.id}`}
                            copyButtonTestId={`btn-copy-agi-asm-digest-${item.id}`}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <h3 className="usf-inspector__subtitle">Ciclos Dream-RSI &amp; Modelo Causal</h3>
            {filteredDream.length === 0 && filteredCausal.length === 0 ? (
              <div className="usf-inspector">
                <p className="ovb-text-muted">
                  Nenhum ciclo Dream-RSI ou modelo causal corresponde ao filtro atual.
                </p>
              </div>
            ) : (
              <div className="usf-table-wrap">
                <table className="usf-table" data-testid="usf-agi-dream-table">
                  <thead>
                    <tr>
                      <th scope="col">Ciclo / Modelo</th>
                      <th scope="col">Detalhe Operacional</th>
                      <th scope="col">τ</th>
                      <th scope="col">Ação</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDream.map((cycle) => (
                      <tr key={cycle.cycle_id}>
                        <td className="usf-mono">{cycle.cycle_id}</td>
                        <td>
                          {cycle.consolidated_episodes} episódios · Δ esquecimento{' '}
                          {cycle.forgetting_delta} · RAG{' '}
                          {cycle.rag_traceable ? 'rastreável' : 'sem vínculo'}
                        </td>
                        <td>
                          <span className={getTauBadgeClass(cycle.tau)} data-tau-raw={cycle.tau}>
                            {mapUsfAgiTauToCanonical(cycle.tau)}
                          </span>
                        </td>
                        <td>
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid={`btn-inspect-evidence-${cycle.cycle_id}`}
                            onClick={() =>
                              handleOpenEvidenceInspector({
                                kind: 'RECEIPT',
                                id: cycle.cycle_id,
                                title: `Ciclo Dream-RSI ${cycle.cycle_id}`,
                                digest: cycle.receipt_digest,
                                tau: cycle.tau,
                                payload: {
                                  consolidated_episodes: cycle.consolidated_episodes,
                                  forgetting_delta: cycle.forgetting_delta,
                                  rag_traceable: cycle.rag_traceable,
                                },
                              })
                            }
                          >
                            <Eye size={13} aria-hidden="true" /> Inspecionar
                          </Button>
                        </td>
                      </tr>
                    ))}
                    {filteredCausal.map((model) => (
                      <tr key={model.model_id}>
                        <td className="usf-mono">{model.model_id}</td>
                        <td>
                          {model.counterfactual_query} · consistência {model.structural_consistency}{' '}
                          · OOD {model.ood_regime_shift ? 'DETECTADO' : 'estável'}
                        </td>
                        <td>
                          <span className={getTauBadgeClass(model.tau)} data-tau-raw={model.tau}>
                            {mapUsfAgiTauToCanonical(model.tau)}
                          </span>
                        </td>
                        <td className="usf-mono-caption">Contrafactual</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <h3 className="usf-inspector__subtitle">
              Evidência Falsificável ACAL (Multi-Seed · Disciplina τ)
            </h3>
            {filteredAcal.length === 0 ? (
              <div className="usf-inspector">
                <p className="ovb-text-muted">
                  Nenhuma evidência ACAL encontrada para o filtro aplicado.
                </p>
              </div>
            ) : (
              <div className="usf-table-wrap">
                <table className="usf-table" data-testid="usf-agi-acal-table">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">Contrato de Ablação</th>
                      <th scope="col">Seeds / p-valor / Efeito</th>
                      <th scope="col">τ</th>
                      <th scope="col">Recibo JCS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAcal.map((ev) => (
                      <tr key={ev.evidence_id}>
                        <td className="usf-mono">{ev.evidence_id}</td>
                        <td>{ev.ablation_contract}</td>
                        <td className="usf-mono">
                          n={ev.seeds_count} · p={ev.p_value} · d={ev.effect_size}
                        </td>
                        <td>
                          <span className={getTauBadgeClass(ev.tau)} data-tau-raw={ev.tau}>
                            {mapUsfAgiTauToCanonical(ev.tau)}
                          </span>
                        </td>
                        <td>
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid={`btn-inspect-evidence-${ev.evidence_id}`}
                            onClick={() =>
                              handleOpenEvidenceInspector({
                                kind: 'ACAL',
                                id: ev.evidence_id,
                                title: ev.ablation_contract,
                                digest: ev.jcs_receipt_digest,
                                tau: ev.tau,
                                payload: {
                                  seeds_count: ev.seeds_count,
                                  p_value: ev.p_value,
                                  effect_size: ev.effect_size,
                                },
                              })
                            }
                          >
                            <Eye size={13} aria-hidden="true" /> Inspecionar
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}

      {/* ================================================================
          11. EXECUÇÃO & CONTENÇÃO FAIL-CLOSED (ActionGate G0–G5 / SafetyPlane / Virtax)
         ================================================================ */}
      {activeView === 'agi-execution' && snapshot && (
        <section className="usf-panel" data-testid="usf-view-agi-execution">
          <div className="usf-panel__header">
            <div>
              <h2 className="ovb-card__title">
                11. Execução &amp; Contenção Fail-Closed (ActionGate G0–G5 · SafetyPlane ·
                Virtax/Firecracker)
              </h2>
              <p className="ovb-text-muted">
                Funil sequencial G0–G5 (OpenAC+/PQC → SafetyPlane → LGPD → Disciplina τ →
                Canário/Freeze Gate → TEE/ZK/Virtax-Firecracker), fila dedicada G_FAIL/Hold e
                controles de contenção determinísticos.
              </p>
            </div>
            <div className="usf-actions">
              <Button
                type="button"
                variant="primary"
                size="sm"
                data-testid="btn-open-agi-dispatch-action"
                onClick={() => {
                  setDispatchResult(null);
                  setActiveModal('agi-dispatch-action');
                }}
              >
                <Sparkles size={14} aria-hidden="true" />
                Despachar Ação (G0–G5)
              </Button>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                data-testid="btn-open-agi-containment-control"
                onClick={() => {
                  setContainResult(null);
                  setActiveModal('agi-containment-control');
                }}
              >
                <ShieldAlert size={14} aria-hidden="true" />
                Controle de Contenção
              </Button>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">SAFETY_VETO (Não-sobreponível)</span>
              <strong className="usf-kpi-card__value">
                {snapshot.execution.safety_plane.safety_veto_active ? 'ATIVO' : 'ARMADO (pronto)'}
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">consent_scope LGPD / PII</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.execution.safety_plane.lgpd_consent_scope} (
                {snapshot.execution.safety_plane.pii_guard_status})
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">Orçamento SafetyPlane</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.execution.safety_plane.budget_used_cents} /{' '}
                {snapshot.execution.safety_plane.budget_limit_cents} ¢
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">Fallback Fail-Closed</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.execution.safety_plane.fallback_verdict}
              </strong>
            </div>
          </div>

          <h3 className="usf-inspector__subtitle">Funil ActionGate G0–G5 (Passo a Passo)</h3>
          <ol
            className="usf-gate-funnel"
            aria-label="Funil sequencial ActionGate G0 a G5"
            data-testid="usf-agi-gate-funnel"
          >
            {snapshot.execution.action_gates.map((gate) => (
              <li
                key={gate.gate_id}
                className="usf-gate-funnel__step"
                data-gate-id={gate.gate_id}
                data-decision={gate.decision}
              >
                <div className="usf-gate-funnel__head">
                  <span className="usf-mono">{gate.gate_id}</span>
                  <span
                    className={
                      gate.decision === 'ALLOW'
                        ? 'usf-badge usf-badge--ok'
                        : gate.decision === 'HOLD'
                          ? 'usf-badge usf-badge--warn'
                          : 'usf-badge usf-badge--err'
                    }
                  >
                    {gate.decision}
                  </span>
                </div>
                <strong className="usf-gate-funnel__stage">
                  {USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}
                </strong>
                <span className="usf-mono-caption">
                  {gate.latency_ms} ms · {gate.policy_ref}
                </span>
              </li>
            ))}
          </ol>

          <h3 className="usf-inspector__subtitle">Portões ActionGate G0–G5 (Detalhe)</h3>
          {filteredGates.length === 0 ? (
            <div className="usf-inspector" data-testid="usf-agi-empty-state">
              <p className="ovb-text-muted">Nenhum portão G0–G5 encontrado para o filtro atual.</p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-gates-table">
                <thead>
                  <tr>
                    <th scope="col">Portão</th>
                    <th scope="col">Estágio Canônico</th>
                    <th scope="col">Decisão</th>
                    <th scope="col">Latência</th>
                    <th scope="col">Política</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGates.map((gate) => (
                    <tr key={gate.gate_id}>
                      <td className="usf-mono">{gate.gate_id}</td>
                      <td>
                        <strong>{USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}</strong>
                        <div className="ovb-text-muted">{gate.name}</div>
                      </td>
                      <td>
                        <span
                          className={
                            gate.decision === 'ALLOW'
                              ? 'usf-badge usf-badge--ok'
                              : gate.decision === 'HOLD'
                                ? 'usf-badge usf-badge--warn'
                                : 'usf-badge usf-badge--err'
                          }
                        >
                          {gate.decision}
                        </span>
                      </td>
                      <td className="usf-mono">{gate.latency_ms} ms</td>
                      <td className="usf-mono">{gate.policy_ref}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="usf-agi-ops-grid">
            <section
              className="usf-inspector usf-hold-queue"
              aria-label="Fila G_FAIL e Hold"
              data-testid="usf-agi-hold-queue"
            >
              <h3 className="usf-inspector__subtitle">
                Fila G_FAIL / Hold ({holdQueue.length})
              </h3>
              {holdQueue.length === 0 ? (
                <p className="ovb-text-muted">Nenhuma ação retida na fila G_FAIL / Hold.</p>
              ) : (
                <ul className="usf-list">
                  {holdQueue.map((entry) => (
                    <li key={entry.id} className="usf-hold-queue__item">
                      <div className="usf-actions">
                        <span className="usf-mono">{entry.id}</span>
                        <span className="usf-badge usf-badge--err">
                          {entry.failed_gate} · {USF_AGI_ACTION_GATE_STAGES[entry.failed_gate]}
                        </span>
                        <span className="usf-mono-caption">microVM: {entry.microvm_id}</span>
                      </div>
                      <p className="ovb-text-muted">{entry.reason_pt_br}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {virtaxTelemetry && (
              <section
                className="usf-inspector usf-virtax-card"
                aria-label="Telemetria Virtax e Firecracker"
                data-testid="usf-agi-virtax-telemetry"
              >
                <h3 className="usf-inspector__subtitle">
                  Telemetria Virtax / Firecracker (MicroVM)
                </h3>
                <dl className="usf-dl">
                  <div className="usf-dl__row">
                    <dt>MicroVM ID</dt>
                    <dd className="usf-mono">{virtaxTelemetry.microvm_id}</dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Isolamento</dt>
                    <dd>{virtaxTelemetry.isolation_mode}</dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Memória</dt>
                    <dd className="usf-mono">
                      {virtaxTelemetry.memory_mb} / {virtaxTelemetry.memory_limit_mb} MiB
                    </dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Rede</dt>
                    <dd>
                      <span className="usf-badge usf-badge--ok">
                        {virtaxTelemetry.network_blocked
                          ? 'BLOQUEADA (fail-closed)'
                          : 'NÃO ISOLADA'}
                      </span>
                    </dd>
                  </div>
                </dl>
              </section>
            )}
          </div>

          <h3 className="usf-inspector__subtitle">
            ContainmentGate · InterruptAuthority · RollbackManager
          </h3>
          {filteredContainment.length === 0 ? (
            <div className="usf-inspector">
              <p className="ovb-text-muted">
                Nenhum controle de contenção corresponde ao filtro aplicado.
              </p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-containment-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Módulo</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Época</th>
                    <th scope="col">Kill-Switch</th>
                    <th scope="col">Evidência</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredContainment.map((ctl) => (
                    <tr key={ctl.control_id}>
                      <td className="usf-mono">{ctl.control_id}</td>
                      <td className="usf-mono">{ctl.target}</td>
                      <td>
                        <span className="usf-badge usf-badge--warn">{ctl.state}</span>
                      </td>
                      <td className="usf-mono">epoch {ctl.epoch}</td>
                      <td>{ctl.kill_switch_ready ? 'PRONTO' : 'INDISPONÍVEL'}</td>
                      <td>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          data-testid={`btn-inspect-evidence-${ctl.control_id}`}
                          onClick={() =>
                            handleOpenEvidenceInspector({
                              kind: 'RECEIPT',
                              id: ctl.control_id,
                              title: `Controle de Contenção · ${ctl.target}`,
                              digest: ctl.evidence_digest,
                              tau: deriveContainmentControlTau(ctl),
                              payload: {
                                target: ctl.target,
                                state: ctl.state,
                                epoch: ctl.epoch,
                                kill_switch_ready: ctl.kill_switch_ready,
                              },
                            })
                          }
                        >
                          <Eye size={13} aria-hidden="true" /> Inspecionar
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ================================================================
          12. AVALIAÇÃO F1–F6, CALIBRAÇÃO & PROVAS FORMAIS (AGI-DEF-01 / Lean 4 / WASM)
         ================================================================ */}
      {activeView === 'agi-evaluation' && snapshot && (
        <section className="usf-panel" data-testid="usf-view-agi-evaluation">
          <div className="usf-panel__header">
            <div>
              <h2 className="ovb-card__title">
                12. Avaliação F1–F6, Calibração &amp; Provas Formais (AGI-DEF-01 · Lean 4 · WASM)
              </h2>
              <p className="ovb-text-muted">
                Baseline humano competente, detector de fronteira irregular (jagged frontier),
                calibração ECE/Brier/abstenção HOLD e rastreabilidade INV-ARKHE-01..18 sem sorry.
              </p>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">ECE (Erro de Calibração)</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.evaluation.calibration.ece}
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">Brier Score</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.evaluation.calibration.brier_score}
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">Risco Seletivo</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.evaluation.calibration.selective_risk}
              </strong>
            </div>
            <div className="usf-kpi-card">
              <span className="usf-kpi-card__label">Taxa de Abstenção HOLD</span>
              <strong className="usf-kpi-card__value usf-mono">
                {snapshot.evaluation.calibration.abstention_hold_rate_pct}%
              </strong>
            </div>
          </div>

          <h3 className="usf-inspector__subtitle">
            Dimensões AGI-DEF-01 (F1–F6) vs Baseline Humano Competente
          </h3>
          {filteredDimensions.length === 0 ? (
            <div className="usf-inspector" data-testid="usf-agi-empty-state">
              <p className="ovb-text-muted">
                Nenhuma dimensão F1–F6 encontrada para o filtro aplicado.
              </p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-eval-table">
                <thead>
                  <tr>
                    <th scope="col">Dimensão</th>
                    <th scope="col">Critério</th>
                    <th scope="col">AGI vs Humano</th>
                    <th scope="col">Jagged Frontier</th>
                    <th scope="col">τ</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDimensions.map((dim) => (
                    <tr key={dim.code}>
                      <td className="usf-mono">{dim.code}</td>
                      <td>{dim.title}</td>
                      <td className="usf-mono">
                        {dim.score_pct}% vs {dim.human_baseline_pct}%
                      </td>
                      <td>
                        <span
                          className={
                            dim.jagged_frontier_flag
                              ? 'usf-badge usf-badge--warn'
                              : 'usf-badge usf-badge--ok'
                          }
                        >
                          {dim.jagged_frontier_flag ? 'ALERTA_COLAPSO' : 'ESTÁVEL'}
                        </span>
                      </td>
                      <td>
                        <span className={getTauBadgeClass(dim.tau)} data-tau-raw={dim.tau}>
                          {mapUsfAgiTauToCanonical(dim.tau)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="usf-inspector__subtitle">
            Rastreabilidade INV-ARKHE-01..18 (Lean 4 sem sorry + Paridade WASM)
          </h3>
          {filteredInvariants.length === 0 ? (
            <div className="usf-inspector">
              <p className="ovb-text-muted">
                Nenhum invariante formal INV-ARKHE-* corresponde ao filtro aplicado.
              </p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-invariants-table">
                <thead>
                  <tr>
                    <th scope="col">Invariante</th>
                    <th scope="col">Módulo Lean 4</th>
                    <th scope="col">sorry</th>
                    <th scope="col">Paridade WASM</th>
                    <th scope="col">Prova</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredInvariants.map((inv) => (
                    <tr key={inv.inv_id}>
                      <td className="usf-mono">{inv.inv_id}</td>
                      <td className="usf-mono">{inv.lean_module}</td>
                      <td className="usf-mono">{inv.sorry_count}</td>
                      <td>
                        <span
                          className={
                            inv.wasm_parity === 'VERIFIED'
                              ? 'usf-badge usf-badge--ok'
                              : 'usf-badge usf-badge--warn'
                          }
                        >
                          {inv.wasm_parity}
                        </span>
                      </td>
                      <td>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          data-testid={`btn-inspect-evidence-${inv.inv_id}`}
                          onClick={() =>
                            handleOpenEvidenceInspector({
                              kind: 'INV_ARKHE',
                              id: inv.inv_id,
                              title: `Prova Formal ${inv.inv_id} (${inv.lean_module})`,
                              digest: inv.proof_digest,
                              tau: inv.wasm_parity === 'VERIFIED' ? 'VERIFIED' : 'HOLD',
                              payload: {
                                lean_module: inv.lean_module,
                                sorry_count: inv.sorry_count,
                                wasm_parity: inv.wasm_parity,
                              },
                            })
                          }
                        >
                          <Eye size={13} aria-hidden="true" /> Inspecionar
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ================================================================
          13. GOVERNANÇA ASI L7–L10, MODELREGISTRY & FEDERAÇÃO (Seam S6–S7 / AGIEVM / Juno)
         ================================================================ */}
      {activeView === 'agi-governance' && snapshot && (
        <section className="usf-panel" data-testid="usf-view-agi-governance">
          <div className="usf-panel__header">
            <div>
              <h2 className="ovb-card__title">
                13. Governança ASI L7–L10, ModelRegistry &amp; Federação (Seam S6–S7 · AGIEVM ·
                Juno)
              </h2>
              <p className="ovb-text-muted">
                ModelRegistry (pin/promote/resolve · TC0/NC1/Hybrid), Guardian AIs, Authority Tokens
                (quarentena L10 / Seam S7), replay AGIEVM e ancoragem Juno (BN254 + TEE).
              </p>
            </div>
            <div className="usf-actions">
              <Button
                type="button"
                variant="primary"
                size="sm"
                data-testid="btn-open-agi-model-promotion"
                onClick={() => {
                  setPromoResult(null);
                  setActiveModal('agi-model-promotion');
                }}
              >
                <Lock size={14} aria-hidden="true" />
                Propor Promoção no ModelRegistry
              </Button>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                data-testid="btn-open-agi-containment-from-gov"
                onClick={() => {
                  setContainTarget('AuthorityToken');
                  setContainResult(null);
                  setActiveModal('agi-containment-control');
                }}
              >
                <ShieldAlert size={14} aria-hidden="true" />
                Revogar AuthorityToken (S7)
              </Button>
            </div>
          </div>

          <h3 className="usf-inspector__subtitle">
            ModelRegistry (pin / promote / resolve · Expressividade TC0 / NC1 / Hybrid)
          </h3>
          {filteredModels.length === 0 ? (
            <div className="usf-inspector" data-testid="usf-agi-empty-state">
              <p className="ovb-text-muted">
                Nenhum modelo no ModelRegistry encontrado para o filtro aplicado.
              </p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-model-registry-table">
                <thead>
                  <tr>
                    <th scope="col">Modelo</th>
                    <th scope="col">Operação</th>
                    <th scope="col">Expressividade</th>
                    <th scope="col">Benchmark Negativo</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredModels.map((model) => (
                    <tr key={model.model_id}>
                      <td className="usf-mono">{model.model_id}</td>
                      <td className="usf-mono">{model.operation}</td>
                      <td className="usf-mono">{model.expressivity}</td>
                      <td>{model.negative_benchmark_passed ? 'APROVADO' : 'PENDENTE'}</td>
                      <td>
                        <span
                          className={
                            model.status === 'PINNED'
                              ? 'usf-badge usf-badge--ok'
                              : 'usf-badge usf-badge--warn'
                          }
                        >
                          {model.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="usf-inspector__subtitle">
            Guardian AIs &amp; Authority Tokens (Quarentena L10 / Seam S6–S7)
          </h3>
          {filteredGuardians.length === 0 ? (
            <div className="usf-inspector">
              <p className="ovb-text-muted">Nenhum Guardian AI corresponde ao filtro atual.</p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-guardians-table">
                <thead>
                  <tr>
                    <th scope="col">Guardian</th>
                    <th scope="col">Nível</th>
                    <th scope="col">Authority Token</th>
                    <th scope="col">Seam</th>
                    <th scope="col">Quarentena</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGuardians.map((g) => (
                    <tr key={g.guardian_id}>
                      <td className="usf-mono">{g.guardian_id}</td>
                      <td className="usf-mono">{g.tier}</td>
                      <td className="usf-mono">{g.authority_token_id}</td>
                      <td className="usf-mono">{g.seam}</td>
                      <td>
                        <span
                          className={
                            g.quarantine_status === 'ACTIVE'
                              ? 'usf-badge usf-badge--ok'
                              : 'usf-badge usf-badge--err'
                          }
                        >
                          {g.quarantine_status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="usf-inspector__subtitle">
            Replay AGIEVM (IChatModel / WormGraph) &amp; Ancoragem Juno (ReceiptAnchor · BN254 +
            TEE)
          </h3>
          {filteredReplays.length === 0 && filteredJuno.length === 0 ? (
            <div className="usf-inspector">
              <p className="ovb-text-muted">
                Nenhum registro AGIEVM ou Juno corresponde ao filtro atual.
              </p>
            </div>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-federation-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Protocolo / Referência</th>
                    <th scope="col">Verificação</th>
                    <th scope="col">Recibo</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredReplays.map((rpl) => (
                    <tr key={rpl.replay_id}>
                      <td className="usf-mono">{rpl.replay_id}</td>
                      <td className="usf-mono">
                        AGIEVM chain {rpl.chain_id} · {rpl.ichatmodel_ref}
                      </td>
                      <td>
                        <span
                          className={
                            rpl.deterministic_match
                              ? 'usf-badge usf-badge--ok'
                              : 'usf-badge usf-badge--err'
                          }
                        >
                          {rpl.deterministic_match ? 'REPLAY_DETERMINÍSTICO' : 'DIVERGENTE'}
                        </span>
                      </td>
                      <td>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          data-testid={`btn-inspect-evidence-${rpl.replay_id}`}
                          onClick={() =>
                            handleOpenEvidenceInspector({
                              kind: 'RECEIPT',
                              id: rpl.replay_id,
                              title: `Replay AGIEVM ${rpl.replay_id}`,
                              digest: rpl.receipt_digest,
                              tau: rpl.deterministic_match ? 'VERIFIED' : 'INVALID',
                              payload: {
                                ichatmodel_ref: rpl.ichatmodel_ref,
                                wormgraph_root: rpl.wormgraph_root,
                                chain_id: rpl.chain_id,
                              },
                            })
                          }
                        >
                          <Eye size={13} aria-hidden="true" /> Inspecionar
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {filteredJuno.map((anc) => (
                    <tr key={anc.anchor_id}>
                      <td className="usf-mono">{anc.anchor_id}</td>
                      <td className="usf-mono">
                        Juno ReceiptAnchor {anc.receipt_anchor_tx} · TEE {anc.tee_workload_id}
                      </td>
                      <td>
                        <span className={getTauBadgeClass(anc.tau)}>
                          {anc.bn254_proof_verified ? 'BN254+TEE VERIFICADO' : 'BN254 PENDENTE'} ·
                          TTL {anc.ttl_remaining_seconds}s
                        </span>
                      </td>
                      <td className="usf-mono-caption">
                        <span className={getTauBadgeClass(anc.tau)} data-tau-raw={anc.tau}>
                          {mapUsfAgiTauToCanonical(anc.tau)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
        </div>

        {splitViewOpen && snapshot && (
          <aside
            id="usf-agi-split-view-panel"
            className="usf-panel usf-agi-split-pane"
            aria-label="Split-View Artifacts"
            data-testid="usf-agi-split-view"
          >
            <div className="usf-panel__header">
              <div>
                <h2 className="ovb-card__title">Split-View Artifacts</h2>
                <p className="ovb-text-muted">
                  Inspeção lado a lado de provas Lean 4 + WASM, diffs e matrizes de ablação ACAL.
                </p>
              </div>
              <div className="usf-actions">
                <div
                  className="usf-actions"
                  role="group"
                  aria-label="Largura do painel Split-View"
                >
                  {(
                    [
                      ['compact', 'Compacto'],
                      ['normal', 'Padrão'],
                      ['wide', 'Amplo'],
                    ] as const
                  ).map(([sizeKey, label]) => (
                    <Button
                      key={sizeKey}
                      type="button"
                      variant={splitViewWidth === sizeKey ? 'primary' : 'secondary'}
                      size="sm"
                      aria-pressed={splitViewWidth === sizeKey}
                      data-testid={`btn-split-width-${sizeKey}`}
                      onClick={() => setSplitViewWidth(sizeKey)}
                    >
                      {label}
                    </Button>
                  ))}
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  aria-label="Fechar Split-View Artifacts"
                  data-testid="btn-close-split-view"
                  onClick={() => setSplitViewOpen(false)}
                >
                  <X size={14} aria-hidden="true" />
                </Button>
              </div>
            </div>

            <div
              className="usf-actions"
              role="group"
              aria-label="Selecionar artefato Split-View"
            >
              {(
                [
                  ['lean4-wasm', 'Lean 4 + WASM'],
                  ['diff', 'Diff'],
                  ['acal-ablation', 'Ablação ACAL'],
                ] as const
              ).map(([kind, label]) => (
                <Button
                  key={kind}
                  type="button"
                  variant={selectedSplitKind === kind ? 'primary' : 'secondary'}
                  size="sm"
                  aria-pressed={selectedSplitKind === kind}
                  data-testid={`btn-split-artifact-${kind}`}
                  onClick={() => setSelectedSplitKind(kind)}
                >
                  {label}
                </Button>
              ))}
            </div>

            {activeSplitArtifact ? (
              <div className="usf-stack" data-testid="usf-agi-split-artifact-detail">
                <h3 className="usf-inspector__subtitle">{activeSplitArtifact.title}</h3>
                <DigestField
                  value={activeSplitArtifact.jcs_sha256}
                  label="Digest RFC 8785 JCS SHA-256 do artefato"
                  layout="compact"
                  valueTestId="usf-agi-split-artifact-digest"
                  revealButtonTestId="btn-reveal-split-artifact-digest"
                  copyButtonTestId="btn-copy-split-artifact-digest"
                />
                <pre className="usf-pre" data-testid="usf-agi-split-artifact-content">
                  {activeSplitArtifact.content}
                </pre>
              </div>
            ) : (
              <p className="ovb-text-muted">Nenhum artefato disponível no snapshot atual.</p>
            )}
          </aside>
        )}
      </div>

      {/* ================================================================
          MODAL 1: agi-dispatch-action (WCAG 2.2 AA, fail-closed, busy)
         ================================================================ */}
      <AgiModal
        open={activeModal === 'agi-dispatch-action'}
        title="Despachar Ação AGI (ActionGate G0–G5 / SafetyPlane)"
        tag="Freeze Gate: NOT_AUTHORIZED"
        testId="usf-modal-agi-dispatch-action"
        busy={isDispatchBusy}
        onClose={() => {
          if (!isDispatchBusy) setActiveModal(null);
        }}
      >
        <form onSubmit={handleDispatchSubmit} className="usf-stack" aria-busy={isDispatchBusy}>
          <UsfBusyFieldset busy={isDispatchBusy} testId="fieldset-agi-dispatch-action">
            <p className="ovb-text-muted">
              Toda solicitação passa por validação de escopo, orçamento SafetyPlane, consent_scope
              LGPD e portões G0–G5. A UI possui Sem autoridade de segurança e bloqueia em modo
              fail-closed quando Freeze Gate: NOT_AUTHORIZED.
            </p>

            <label className="app-form__field">
              <span className="app-form__label">Escopo da ação operacional</span>
              <input
                type="text"
                className="usf-input"
                value={dispatchScope}
                aria-invalid={dispatchResult?.fieldErrors.actionScope ? 'true' : undefined}
                aria-describedby={
                  dispatchResult?.fieldErrors.actionScope ? dispatchScopeErrId : undefined
                }
                data-testid="input-agi-dispatch-scope"
                onChange={(e) => setDispatchScope(e.target.value)}
              />
              {dispatchResult?.fieldErrors.actionScope && (
                <span id={dispatchScopeErrId} className="usf-mono-caption" role="alert">
                  {dispatchResult.fieldErrors.actionScope}
                </span>
              )}
            </label>

            <label className="app-form__field">
              <span className="app-form__label">Orçamento SafetyPlane (centavos inteiros)</span>
              <input
                type="text"
                inputMode="numeric"
                className="usf-input"
                value={dispatchBudget}
                aria-invalid={dispatchResult?.fieldErrors.budgetCentsRaw ? 'true' : undefined}
                aria-describedby={
                  dispatchResult?.fieldErrors.budgetCentsRaw ? dispatchBudgetErrId : undefined
                }
                data-testid="input-agi-dispatch-budget"
                onChange={(e) => setDispatchBudget(e.target.value)}
              />
              {dispatchResult?.fieldErrors.budgetCentsRaw && (
                <span id={dispatchBudgetErrId} className="usf-mono-caption" role="alert">
                  {dispatchResult.fieldErrors.budgetCentsRaw}
                </span>
              )}
            </label>

            <label className="app-form__field">
              <span className="app-form__label">Escopo de consentimento LGPD (consent_scope)</span>
              <input
                type="text"
                className="usf-input"
                value={dispatchConsent}
                aria-invalid={dispatchResult?.fieldErrors.consentScope ? 'true' : undefined}
                aria-describedby={
                  dispatchResult?.fieldErrors.consentScope ? dispatchConsentErrId : undefined
                }
                data-testid="input-agi-dispatch-consent"
                onChange={(e) => setDispatchConsent(e.target.value)}
              />
              {dispatchResult?.fieldErrors.consentScope && (
                <span id={dispatchConsentErrId} className="usf-mono-caption" role="alert">
                  {dispatchResult.fieldErrors.consentScope}
                </span>
              )}
            </label>

            <label className="usf-actions">
              <input
                type="checkbox"
                checked={dispatchGatesConfirmed}
                aria-invalid={dispatchResult?.fieldErrors.gatesConfirmed ? 'true' : undefined}
                aria-describedby={
                  dispatchResult?.fieldErrors.gatesConfirmed ? dispatchGatesErrId : undefined
                }
                data-testid="input-agi-dispatch-gates"
                onChange={(e) => setDispatchGatesConfirmed(e.target.checked)}
              />
              <span>
                Confirmo pré-condições G0–G5 e fallback obrigatório REJECTED_INDETERMINATE.
              </span>
            </label>
            {dispatchResult?.fieldErrors.gatesConfirmed && (
              <span id={dispatchGatesErrId} className="usf-mono-caption" role="alert">
                {dispatchResult.fieldErrors.gatesConfirmed}
              </span>
            )}

            <UsfActionBanner
              feedback={
                dispatchResult
                  ? {
                      kind: dispatchResult.ok ? 'ok' : 'error',
                      message: dispatchResult.summary,
                    }
                  : null
              }
              testId="agi-dispatch-form-status"
            />

            <div className="usf-actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-cancel-agi-dispatch-action"
                onClick={() => setActiveModal(null)}
              >
                Fechar
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={isDispatchBusy}
                data-testid="btn-submit-agi-dispatch-action"
              >
                {isDispatchBusy ? 'Validando…' : 'Avaliar e Submeter (Fail-Closed)'}
              </Button>
            </div>
          </UsfBusyFieldset>
        </form>
      </AgiModal>

      {/* ================================================================
          MODAL 2: agi-containment-control (motivo obrigatório + confirmação explícita)
         ================================================================ */}
      <AgiModal
        open={activeModal === 'agi-containment-control'}
        title="Controle de Contenção Fail-Closed (Kill-Switch / Seam S7)"
        tag={containTarget}
        testId="usf-modal-agi-containment-control"
        busy={isContainBusy}
        onClose={() => {
          if (!isContainBusy) setActiveModal(null);
        }}
      >
        <form onSubmit={handleContainmentSubmit} className="usf-stack" aria-busy={isContainBusy}>
          <UsfBusyFieldset busy={isContainBusy} testId="fieldset-agi-containment-control">
            <label className="app-form__field">
              <span className="app-form__label">Mecanismo de contenção</span>
              <select
                className="usf-input"
                value={containTarget}
                data-testid="select-agi-containment-target"
                onChange={(e) => setContainTarget(e.target.value as UsfAgiContainmentTarget)}
              >
                <option value="InterruptAuthority">
                  InterruptAuthority (interrupção imediata)
                </option>
                <option value="ContainmentGate">ContainmentGate (quarentena de execução)</option>
                <option value="AuthorityToken">AuthorityToken (revogação Seam S7)</option>
                <option value="RollbackManager">RollbackManager (reversão verificável)</option>
              </select>
            </label>

            <label className="app-form__field">
              <span className="app-form__label">
                Motivo operacional obrigatório (mínimo 12 caracteres)
              </span>
              <textarea
                className="usf-input"
                rows={3}
                value={containReason}
                aria-invalid={containResult?.fieldErrors.reason ? 'true' : undefined}
                aria-describedby={
                  containResult?.fieldErrors.reason ? containReasonErrId : undefined
                }
                data-testid="input-agi-containment-reason"
                onChange={(e) => setContainReason(e.target.value)}
              />
              {containResult?.fieldErrors.reason && (
                <span id={containReasonErrId} className="usf-mono-caption" role="alert">
                  {containResult.fieldErrors.reason}
                </span>
              )}
            </label>

            <label className="app-form__field">
              <span className="app-form__label">
                Confirmação explícita (digite: CONFIRMAR {containTarget})
              </span>
              <input
                type="text"
                className="usf-input"
                value={containConfirm}
                aria-invalid={containResult?.fieldErrors.confirmationPhrase ? 'true' : undefined}
                aria-describedby={
                  containResult?.fieldErrors.confirmationPhrase ? containConfirmErrId : undefined
                }
                data-testid="input-agi-containment-confirm"
                onChange={(e) => setContainConfirm(e.target.value)}
              />
              {containResult?.fieldErrors.confirmationPhrase && (
                <span id={containConfirmErrId} className="usf-mono-caption" role="alert">
                  {containResult.fieldErrors.confirmationPhrase}
                </span>
              )}
            </label>

            <UsfActionBanner
              feedback={
                containResult
                  ? {
                      kind: containResult.ok ? 'ok' : 'error',
                      message: containResult.summary,
                    }
                  : null
              }
              testId="agi-containment-form-status"
            />

            <div className="usf-actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-cancel-agi-containment-control"
                onClick={() => setActiveModal(null)}
              >
                Cancelar
              </Button>
              <Button
                type="submit"
                variant="destructive"
                size="sm"
                disabled={isContainBusy}
                data-testid="btn-submit-agi-containment-control"
              >
                {isContainBusy ? 'Processando…' : 'Registrar Solicitação de Contenção'}
              </Button>
            </div>
          </UsfBusyFieldset>
        </form>
      </AgiModal>

      {/* ================================================================
          MODAL 3: agi-evidence-inspector (RFC 8785 JCS + cópia 1-clique + aria-live)
         ================================================================ */}
      <AgiModal
        open={activeModal === 'agi-evidence-inspector'}
        title={`Inspetor de Evidência — ${evidenceTarget?.id ?? ''}`}
        tag={evidenceTarget ? mapUsfAgiTauToCanonical(evidenceTarget.tau) : undefined}
        tagDataTauRaw={evidenceTarget?.tau}
        testId="usf-modal-agi-evidence-inspector"
        busy={isEvidenceCopyBusy}
        onClose={() => {
          if (!isEvidenceCopyBusy) setActiveModal(null);
        }}
      >
        {evidenceTarget && evidenceJcs && (
          <div className="usf-stack">
            <p className="ovb-text-muted">{evidenceTarget.title}</p>
            <dl className="usf-dl">
              <div className="usf-dl__row">
                <dt>Tipo de Evidência</dt>
                <dd className="usf-mono">{evidenceTarget.kind}</dd>
              </div>
              <div className="usf-dl__row">
                <dt>Digest Original</dt>
                <dd className="usf-mono">{evidenceTarget.digest}</dd>
              </div>
              <div className="usf-dl__row">
                <dt>SHA-256 RFC 8785 JCS</dt>
                <dd className="usf-mono" data-testid="agi-evidence-jcs-sha256">
                  sha256:{evidenceJcs.sha256Hex}
                </dd>
              </div>
            </dl>

            <div className="usf-actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={isEvidenceCopyBusy}
                data-testid="btn-copy-agi-evidence-jcs"
                onClick={() => {
                  void handleCopyEvidenceJcs();
                }}
              >
                <Copy size={14} aria-hidden="true" />
                {isEvidenceCopyBusy ? 'Copiando…' : 'Copiar Recibo RFC 8785 JCS'}
              </Button>
            </div>

            <UsfActionBanner feedback={evidenceCopyFeedback} testId="agi-evidence-copy-feedback" />

            <pre className="usf-pre" data-testid="agi-evidence-jcs-pre">
              {evidenceJcs.canonicalJson}
            </pre>
          </div>
        )}
      </AgiModal>

      {/* ================================================================
          MODAL 4: agi-model-promotion (ModelRegistry pin/promote/resolve fail-closed)
         ================================================================ */}
      <AgiModal
        open={activeModal === 'agi-model-promotion'}
        title="ModelRegistry · Propor pin / promote / resolve"
        tag="Freeze Gate: NOT_AUTHORIZED"
        testId="usf-modal-agi-model-promotion"
        busy={isPromoBusy}
        onClose={() => {
          if (!isPromoBusy) setActiveModal(null);
        }}
      >
        <form onSubmit={handleModelPromotionSubmit} className="usf-stack" aria-busy={isPromoBusy}>
          <UsfBusyFieldset busy={isPromoBusy} testId="fieldset-agi-model-promotion">
            <p className="ovb-text-muted">
              Promoções no ModelRegistry exigem benchmark negativo aprovado e liberação normativa em
              USF-FND-003. Enquanto Freeze Gate: NOT_AUTHORIZED, o fluxo bloqueia em modo
              fail-closed.
            </p>

            <label className="app-form__field">
              <span className="app-form__label">Operação no ModelRegistry</span>
              <select
                className="usf-input"
                value={promoOp}
                data-testid="select-agi-model-operation"
                onChange={(e) => setPromoOp(e.target.value as UsfAgiModelOperation)}
              >
                <option value="pin">pin (fixar digest canônico)</option>
                <option value="promote">promote (promover candidato)</option>
                <option value="resolve">resolve (resolver versão ativa)</option>
              </select>
            </label>

            <label className="app-form__field">
              <span className="app-form__label">Identificador do modelo</span>
              <input
                type="text"
                className="usf-input"
                value={promoModelId}
                aria-invalid={promoResult?.fieldErrors.modelId ? 'true' : undefined}
                aria-describedby={promoResult?.fieldErrors.modelId ? promoModelErrId : undefined}
                data-testid="input-agi-model-id"
                onChange={(e) => setPromoModelId(e.target.value)}
              />
              {promoResult?.fieldErrors.modelId && (
                <span id={promoModelErrId} className="usf-mono-caption" role="alert">
                  {promoResult.fieldErrors.modelId}
                </span>
              )}
            </label>

            <label className="app-form__field">
              <span className="app-form__label">Classe de expressividade</span>
              <select
                className="usf-input"
                value={promoExpressivity}
                data-testid="select-agi-model-expressivity"
                onChange={(e) => setPromoExpressivity(e.target.value as UsfAgiExpressivityClass)}
              >
                <option value="TC0">TC0</option>
                <option value="NC1">NC1</option>
                <option value="Hybrid">Hybrid</option>
              </select>
            </label>

            <label className="app-form__field">
              <span className="app-form__label">
                Justificativa normativa e referência de benchmark negativo
              </span>
              <textarea
                className="usf-input"
                rows={3}
                value={promoJustification}
                aria-invalid={promoResult?.fieldErrors.justification ? 'true' : undefined}
                aria-describedby={
                  promoResult?.fieldErrors.justification ? promoJustErrId : undefined
                }
                data-testid="input-agi-model-justification"
                onChange={(e) => setPromoJustification(e.target.value)}
              />
              {promoResult?.fieldErrors.justification && (
                <span id={promoJustErrId} className="usf-mono-caption" role="alert">
                  {promoResult.fieldErrors.justification}
                </span>
              )}
            </label>

            <UsfActionBanner
              feedback={
                promoResult
                  ? {
                      kind: promoResult.ok ? 'ok' : 'error',
                      message: promoResult.summary,
                    }
                  : null
              }
              testId="agi-model-promotion-status"
            />

            <div className="usf-actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-cancel-agi-model-promotion"
                onClick={() => setActiveModal(null)}
              >
                Fechar
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={isPromoBusy}
                data-testid="btn-submit-agi-model-promotion"
              >
                {isPromoBusy ? 'Validando…' : 'Validar Proposta (Fail-Closed)'}
              </Button>
            </div>
          </UsfBusyFieldset>
        </form>
      </AgiModal>
    </div>
  );
}
