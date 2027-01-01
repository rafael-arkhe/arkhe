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
  type AuditChecklistVerdict,
  type AuditEvidenceSignaturesV1,
  type AuditSignatureStatus,
  buildAgiEvidenceJcsPayload,
  buildContainmentLedgerEntry,
  buildSplitArtifactsFromSnapshot,
  deriveActionGateFailHoldQueue,
  deriveContainmentControlTau,
  deriveEvidencePqcHybridStatus,
  deriveEvidenceProvenanceStatus,
  deriveHoldQueueEntries,
  estimateComposerTokens,
  evaluateEvidenceSignaturesFailClosed,
  evaluateUsfAgiSnapshot,
  exportUsfAgiSnapshotRfc8785Jcs,
  filterAgiCollection,
  filterWormGraphNodes,
  mapUsfAgiTauToCanonical,
  type SplitArtifactKind,
  USF_AGI_ACTION_GATE_STAGES,
  USF_AGI_AUDIT_EPISTEMIC_BANNER,
  USF_AGI_CHECKLIST_O06_TOTAL_ITEMS,
  USF_AGI_EPISTEMIC_SEPARATION_BANNER,
  USF_AGI_LOCAL_RUNTIMES,
  USF_AGI_O06_REQUIRED_COUNT,
  type UsfAgiArtifactKind,
  type UsfAgiComposerModality,
  type UsfAgiContainmentLedgerEntry,
  type UsfAgiContainmentScope,
  type UsfAgiContainmentTarget,
  type UsfAgiCryptoStatus,
  type UsfAgiEvidenceInspectorTarget,
  type UsfAgiExpressivityClass,
  type UsfAgiFreshnessStatus,
  type UsfAgiFunnelStageId,
  type UsfAgiGraduatedResponseStage,
  type UsfAgiLocalRuntimeId,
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
  readonly requestedModal?: { readonly id: UsfAgiModalId; readonly nonce: number } | null;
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

const L8_GRADUATED_STAGE_LABELS: ReadonlyArray<{
  readonly stage: 0 | 1 | 2 | 3 | 4;
  readonly label: string;
}> = Object.freeze([
  { stage: 0, label: '0 · Nominal' },
  { stage: 1, label: '1 · Observação' },
  { stage: 2, label: '2 · Restrição' },
  { stage: 3, label: '3 · Contenção Parcial' },
  { stage: 4, label: '4 · Quarentena / Kill-Switch' },
]);

function getCryptoStatusBadgeClass(status: UsfAgiCryptoStatus): string {
  if (status === 'VERIFIED') return 'usf-badge usf-badge--ok';
  if (status === 'MISSING') return 'usf-badge usf-badge--warn';
  return 'usf-badge usf-badge--err';
}

function formatCryptoStatusPtBr(status: UsfAgiCryptoStatus): string {
  if (status === 'VERIFIED') return 'VERIFICADO';
  if (status === 'MISSING') return 'AUSENTE (FAIL-CLOSED)';
  if (status === 'REVOKED') return 'REVOGADO';
  return 'INVÁLIDO';
}

function getSignatureBadgeClass(status: AuditSignatureStatus): string {
  if (status === 'VERIFIED') return 'usf-badge usf-badge--ok';
  return 'usf-badge usf-badge--err';
}

function getAuditVerdictBadgeClass(verdict: AuditChecklistVerdict): string {
  if (verdict === 'PASS') return 'usf-badge usf-badge--ok';
  if (verdict === 'HOLD') return 'usf-badge usf-badge--warn';
  return 'usf-badge usf-badge--err';
}

const AUDIT_STATUS_FILTERS: ReadonlyArray<readonly [AuditChecklistVerdict | 'ALL', string]> = [
  ['ALL', 'Todos'],
  ['PASS', 'PASS'],
  ['HOLD', 'HOLD'],
  ['FAIL', 'FAIL'],
];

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
  requestedModal,
}: UsfAgiStudioPanelProps) {
  const { announce } = useLiveAnnouncer();

  const [searchQuery, setSearchQuery] = useState('');
  const [activeModal, setActiveModal] = useState<UsfAgiModalId | null>(null);
  const [exportFeedback, setExportFeedback] = useState<UsfActionFeedback | null>(null);
  const [splitViewOpen, setSplitViewOpen] = useState(false);
  const [splitViewWidth, setSplitViewWidth] = useState<'compact' | 'normal' | 'wide'>('normal');
  const [selectedSplitKind, setSelectedSplitKind] = useState<SplitArtifactKind>('lean4-wasm');

  useEffect(() => {
    if (requestedModal) {
      setActiveModal(requestedModal.id);
    }
  }, [requestedModal]);

  // Camada 2: Composer Cognitivo & WormGraph
  const [composerRuntime, setComposerRuntime] = useState<UsfAgiLocalRuntimeId>('bitllm-local');
  const [composerModality, setComposerModality] = useState<UsfAgiComposerModality>('code');
  const [composerPrompt, setComposerPrompt] = useState('');
  const [composerFeedback, setComposerFeedback] = useState<UsfActionFeedback | null>(null);
  const [wormNegOnly, setWormNegOnly] = useState(false);

  // Camada 3: Split-View Artifacts
  const [artifactKindFilter, setArtifactKindFilter] = useState<'ALL' | UsfAgiArtifactKind>('ALL');
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | null>(null);

  // Modal 1: agi-dispatch-action
  const [dispatchScope, setDispatchScope] = useState('');
  const [dispatchBudget, setDispatchBudget] = useState('');
  const [dispatchConsent, setDispatchConsent] = useState('');
  const [dispatchTargetGate, setDispatchTargetGate] = useState<UsfAgiFunnelStageId>('G2');
  const [dispatchGatesConfirmed, setDispatchGatesConfirmed] = useState(false);
  const [dispatchBusy, setDispatchBusy] = useState(false);
  const [dispatchResult, setDispatchResult] = useState<{
    readonly ok: boolean;
    readonly summary: string;
    readonly fieldErrors: Readonly<Record<string, string | undefined>>;
  } | null>(null);

  // Modal 2: agi-containment-control
  const [containTarget, setContainTarget] = useState<UsfAgiContainmentTarget>('InterruptAuthority');
  const [containStage, setContainStage] =
    useState<UsfAgiGraduatedResponseStage>('STAGE_2_NODE_QUARANTINE');
  const [containScope, setContainScope] = useState<UsfAgiContainmentScope>('node');
  const [containReason, setContainReason] = useState('');
  const [containConfirm, setContainConfirm] = useState('');
  const [containBusy, setContainBusy] = useState(false);
  const [containmentLedger, setContainmentLedger] = useState<
    readonly UsfAgiContainmentLedgerEntry[]
  >([]);
  const [containResult, setContainResult] = useState<{
    readonly ok: boolean;
    readonly summary: string;
    readonly fieldErrors: Readonly<Record<string, string | undefined>>;
  } | null>(null);

  // Modal 3: agi-evidence-inspector
  const [evidenceTarget, setEvidenceTarget] = useState<UsfAgiEvidenceInspectorTarget | null>(null);
  const [evidenceCopyBusy, setEvidenceCopyBusy] = useState(false);
  const [auditStatusFilter, setAuditStatusFilter] = useState<AuditChecklistVerdict | 'ALL'>('ALL');

  // Modal 4: agi-model-promotion (ConfirmDialog de 2 etapas + O-06 48/48 + diff de hash)
  const [promoOp, setPromoOp] = useState<UsfAgiModelOperation>('promote');
  const [promoModelId, setPromoModelId] = useState('');
  const [promoExpressivity, setPromoExpressivity] = useState<UsfAgiExpressivityClass>('Hybrid');
  const [promoJustification, setPromoJustification] = useState('');
  const [promoStep2Open, setPromoStep2Open] = useState(false);
  const [promoStep2Confirmed, setPromoStep2Confirmed] = useState(false);
  const [promoTwoStepConfirmed, setPromoTwoStepConfirmed] = useState(false);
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

  const effectiveSnapshotTau: UsfAgiFreshnessStatus | UsfAgiTauLabel =
    connectivityTauState.degradedToHold ? 'HOLD' : evaluation.status;
  const isTauVerified = effectiveSnapshotTau === 'VERIFIED';

  const composerTokenPreview = useMemo(
    () => estimateComposerTokens(composerPrompt, composerModality, composerRuntime),
    [composerModality, composerPrompt, composerRuntime],
  );

  const filteredWormGraphNodes = useMemo(
    () =>
      snapshot?.cognition.wormgraph_nodes
        ? filterWormGraphNodes(snapshot.cognition.wormgraph_nodes, {
            negOnly: wormNegOnly,
            query: searchQuery,
          })
        : [],
    [searchQuery, snapshot?.cognition.wormgraph_nodes, wormNegOnly],
  );

  const dpgRejectedCount = useMemo(
    () =>
      snapshot?.cognition.dpg_s1_events?.filter((ev) => ev.code === 'REJECTED_UNGROUNDED').length ??
      0,
    [snapshot?.cognition.dpg_s1_events],
  );

  const filteredArtifacts = useMemo(() => {
    const all = snapshot?.execution.artifacts ?? [];
    const byKind =
      artifactKindFilter === 'ALL' ? all : all.filter((art) => art.kind === artifactKindFilter);
    return filterAgiCollection(byKind, searchQuery, (item) => [
      item.artifact_id,
      item.title,
      item.kind,
      item.language,
      item.jcs_sha256,
    ]);
  }, [artifactKindFilter, searchQuery, snapshot?.execution.artifacts]);

  const activeArtifact = useMemo(() => {
    if (filteredArtifacts.length === 0) return null;
    return (
      filteredArtifacts.find((art) => art.artifact_id === selectedArtifactId) ??
      filteredArtifacts[0]
    );
  }, [filteredArtifacts, selectedArtifactId]);

  const modelHashDelta = useMemo(() => {
    const models = snapshot?.governance.model_registry ?? [];
    const pinned = models.find((m) => m.status === 'PINNED');
    const candidate =
      models.find((m) => m.model_id === promoModelId.trim()) ??
      models.find((m) => m.status !== 'PINNED');
    return {
      currentModelId: pinned?.model_id ?? 'NENHUM_PINNED',
      currentDigest: pinned?.pinned_digest ?? 'AUSENTE',
      candidateModelId: candidate?.model_id ?? (promoModelId.trim() || 'NENHUM_CANDIDATO'),
      candidateDigest: candidate?.pinned_digest ?? 'AUSENTE',
    };
  }, [promoModelId, snapshot?.governance.model_registry]);

  const jcsExport = useMemo(
    () => exportUsfAgiSnapshotRfc8785Jcs(agiSnapshotOverride, agiNowUtcOverride),
    [agiSnapshotOverride, agiNowUtcOverride],
  );

  const evidenceJcs = useMemo(
    () => (evidenceTarget ? buildAgiEvidenceJcsPayload(evidenceTarget) : null),
    [evidenceTarget],
  );

  const auditBundle = snapshot?.audit_proof_bundle ?? null;

  const auditPqcEval = useMemo(
    () =>
      auditBundle ? evaluateEvidenceSignaturesFailClosed(auditBundle.evidence_signatures) : null,
    [auditBundle],
  );

  const filteredAgitbSignals = useMemo(() => {
    if (!auditBundle) return [];
    const byStatus =
      auditStatusFilter === 'ALL'
        ? auditBundle.agitb_signals
        : auditBundle.agitb_signals.filter((sig) => sig.status === auditStatusFilter);
    return filterAgiCollection(byStatus, searchQuery, (sig) => [
      sig.signal_id,
      sig.name,
      sig.status,
      sig.tau,
      mapUsfAgiTauToCanonical(sig.tau),
    ]);
  }, [auditBundle, auditStatusFilter, searchQuery]);

  const activeEvidenceSignatures: AuditEvidenceSignaturesV1 | null = useMemo(() => {
    if (!evidenceTarget) return null;
    if (evidenceTarget.signatures) return evidenceTarget.signatures;
    if (auditBundle) return auditBundle.evidence_signatures;
    return {
      jcs_sha256: evidenceTarget.digest,
      ed25519_status: 'MISSING',
      ml_dsa_65_status: 'MISSING',
    };
  }, [evidenceTarget, auditBundle]);

  const evidencePqcEval = useMemo(
    () =>
      activeEvidenceSignatures
        ? evaluateEvidenceSignaturesFailClosed(activeEvidenceSignatures)
        : null,
    [activeEvidenceSignatures],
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
            item.blocking_reason ?? '',
          ])
        : [],
    [searchQuery, snapshot],
  );

  const holdQueue = useMemo(() => (snapshot ? deriveHoldQueueEntries(snapshot) : []), [snapshot]);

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

  const failHoldQueue = useMemo(
    () =>
      snapshot
        ? deriveActionGateFailHoldQueue(
            snapshot.execution.action_gates,
            snapshot.execution.g_fail_hold_queue,
          )
        : [],
    [snapshot],
  );

  const filteredFailHoldQueue = useMemo(
    () =>
      filterAgiCollection(failHoldQueue, searchQuery, (item) => [
        item.item_id,
        item.gate_id,
        item.queue_state,
        item.decision,
        item.blocking_reason,
        item.policy_ref,
      ]),
    [failHoldQueue, searchQuery],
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

  const handleComposerSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      if (!isTauVerified) {
        const msg = `Composer bloqueado em modo fail-closed: tau=${effectiveSnapshotTau} (exigido tau=VERIFIED para envio ao runtime local).`;
        setComposerFeedback({ kind: 'error', message: msg });
        announce(msg, 'assertive');
        return;
      }
      if (composerPrompt.trim().length === 0) {
        const msg = 'Informe uma entrada de texto, código ou multimodal antes de submeter.';
        setComposerFeedback({ kind: 'error', message: msg });
        announce(msg, 'assertive');
        return;
      }
      const msg = `Solicitação preparada para ${composerTokenPreview.runtime.label} (${composerTokenPreview.estimatedTokens} tokens estimados · ${composerModality}) — execução mediada por DPG S1 e Freeze Gate: NOT_AUTHORIZED (Simulação ≠ Autoridade ≠ AGI Demonstrada).`;
      setComposerFeedback({ kind: 'ok', message: msg });
      announce(msg, 'polite');
    },
    [
      announce,
      composerModality,
      composerPrompt,
      composerTokenPreview.estimatedTokens,
      composerTokenPreview.runtime.label,
      effectiveSnapshotTau,
      isTauVerified,
    ],
  );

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
            targetGate: dispatchTargetGate,
          },
          {
            safetyPlane: snapshot?.execution.safety_plane ?? null,
            freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
            snapshotTau: effectiveSnapshotTau,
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
      dispatchTargetGate,
      effectiveSnapshotTau,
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
          stage: containStage,
          scope: containScope,
        });
        setContainResult({
          ok: validation.ok,
          summary: validation.summaryPtBr,
          fieldErrors: validation.fieldErrors,
        });
        if (validation.ok) {
          const entry = buildContainmentLedgerEntry(
            {
              target: containTarget,
              stage: containStage,
              scope: containScope,
              reason: containReason,
            },
            agiNowUtcOverride,
          );
          setContainmentLedger((prev) => [entry, ...prev]);
        }
        announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
      } finally {
        setContainBusy(false);
      }
    },
    [
      agiNowUtcOverride,
      announce,
      containConfirm,
      containReason,
      containScope,
      containStage,
      containTarget,
    ],
  );

  const promoGuard = snapshot?.governance.model_promotion_guard ?? null;
  const promoO06Passed = promoGuard?.o06_passed_48_of_48 === true;
  const promoFreezeAuthorized =
    promoGuard?.freeze_gate_authorized === true &&
    USF_AUTHORITY_BANNER.freezeGateStatus !== 'NOT_AUTHORIZED';
  const promoStep2CanSubmit =
    !isPromoBusy && promoStep2Confirmed && promoO06Passed && promoFreezeAuthorized;

  const handleModelPromotionSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      setPromoBusy(true);
      try {
        const pendingGatesCount = snapshot
          ? snapshot.governance.model_registry.filter((m) => m.status !== 'PINNED').length
          : 1;
        const o06 = snapshot?.evaluation.o06_checklist;
        const validation = validateAgiModelPromotion(
          {
            operation: promoOp,
            modelId: promoModelId,
            expressivity: promoExpressivity,
            justification: promoJustification,
            currentHash: promoGuard?.current_hash ?? '',
            candidateHash: promoGuard?.candidate_hash ?? '',
            o06Passed48Of48: promoO06Passed,
            freezeGateAuthorized: promoFreezeAuthorized,
            step2Confirmed: false,
            twoStepConfirmed: promoTwoStepConfirmed,
          },
          {
            freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
            pendingGatesCount,
            snapshotTau: effectiveSnapshotTau,
            o06PassedCount: o06?.passed_count,
            o06TotalCount: o06?.total_count,
          },
        );
        setPromoResult({
          ok: validation.ok,
          summary: validation.summaryPtBr,
          fieldErrors: validation.fieldErrors,
        });
        const hasStep1FieldError = Boolean(
          validation.fieldErrors.modelId ||
            validation.fieldErrors.justification ||
            validation.fieldErrors.currentHash ||
            validation.fieldErrors.candidateHash,
        );
        if (!hasStep1FieldError && isTauVerified) {
          setPromoStep2Confirmed(false);
          setPromoStep2Open(true);
        }
        announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
      } finally {
        setPromoBusy(false);
      }
    },
    [
      announce,
      effectiveSnapshotTau,
      isTauVerified,
      promoExpressivity,
      promoFreezeAuthorized,
      promoGuard?.candidate_hash,
      promoGuard?.current_hash,
      promoJustification,
      promoModelId,
      promoO06Passed,
      promoOp,
      promoTwoStepConfirmed,
      snapshot,
    ],
  );

  const handleModelPromotionConfirmStep2 = useCallback(() => {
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
          currentHash: promoGuard?.current_hash ?? '',
          candidateHash: promoGuard?.candidate_hash ?? '',
          o06Passed48Of48: promoO06Passed,
          freezeGateAuthorized: promoFreezeAuthorized,
          step2Confirmed: promoStep2Confirmed,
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
      if (validation.ok) {
        setPromoStep2Open(false);
      }
      announce(validation.summaryPtBr, validation.ok ? 'polite' : 'assertive');
    } finally {
      setPromoBusy(false);
    }
  }, [
    announce,
    promoExpressivity,
    promoFreezeAuthorized,
    promoGuard?.candidate_hash,
    promoGuard?.current_hash,
    promoJustification,
    promoModelId,
    promoO06Passed,
    promoOp,
    promoStep2Confirmed,
    snapshot,
  ]);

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
              <span className="usf-mono">usf.telemetry.agi-studio.v2</span>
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

        <div
          className="usf-banner usf-banner--warn"
          data-testid="usf-agi-epistemic-separation-banner"
        >
          <strong>{USF_AGI_EPISTEMIC_SEPARATION_BANNER}</strong>
          <span className="usf-mono-caption">
            τ efetivo: {effectiveSnapshotTau} · Runtime local-first · Fail-Closed por padrão
          </span>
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
                    Invariantes de memória de trabalho ASM, consolidação Dream-RSI com
                    rastreabilidade RAG, inferência contrafactual e ablação multi-seed sob
                    disciplina epistêmica τ.
                  </p>
                </div>
              </div>

              <div className="usf-stack">
                {/* Camada 2: Composer Cognitivo, Streaming Estruturado, DPG S1 & WormGraph */}
                <h3 className="usf-inspector__subtitle">
                  Composer Cognitivo Local-First &amp; Preview de Tokens
                </h3>
                <form
                  onSubmit={handleComposerSubmit}
                  className="usf-inspector usf-stack"
                  data-testid="usf-agi-composer-form"
                >
                  <div className="usf-toolbar">
                    <label className="app-form__field">
                      <span className="app-form__label">Runtime local explícito</span>
                      <select
                        className="usf-input"
                        value={composerRuntime}
                        data-testid="select-agi-composer-runtime"
                        onChange={(e) => setComposerRuntime(e.target.value as UsfAgiLocalRuntimeId)}
                      >
                        {USF_AGI_LOCAL_RUNTIMES.map((rt) => (
                          <option key={rt.id} value={rt.id}>
                            {rt.label}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="app-form__field">
                      <span className="app-form__label">Modalidade de entrada</span>
                      <select
                        className="usf-input"
                        value={composerModality}
                        data-testid="select-agi-composer-modality"
                        onChange={(e) =>
                          setComposerModality(e.target.value as UsfAgiComposerModality)
                        }
                      >
                        <option value="text">Texto estruturado</option>
                        <option value="code">Código / Patch verificável</option>
                        <option value="multimodal">Multimodal local</option>
                      </select>
                    </label>
                  </div>

                  <label className="app-form__field">
                    <span className="app-form__label">
                      Entrada cognitiva (mediada por DPG · S1 e sem autoridade de mutação direta)
                    </span>
                    <textarea
                      className="usf-input"
                      rows={3}
                      value={composerPrompt}
                      data-testid="input-agi-composer-prompt"
                      onChange={(e) => setComposerPrompt(e.target.value)}
                    />
                  </label>

                  <div className="usf-toolbar">
                    <span className="usf-mono-caption" data-testid="usf-agi-composer-token-preview">
                      Preview local: {composerTokenPreview.estimatedTokens} tokens ·{' '}
                      {composerTokenPreview.charCount} chars · {composerTokenPreview.lineCount}{' '}
                      linhas · {composerTokenPreview.runtime.endpoint}
                    </span>
                    <Button
                      type="submit"
                      variant="primary"
                      size="sm"
                      data-testid="btn-agi-composer-submit"
                    >
                      <Sparkles size={14} aria-hidden="true" />
                      Avaliar no Runtime Local
                    </Button>
                  </div>

                  <UsfActionBanner feedback={composerFeedback} testId="usf-agi-composer-feedback" />
                </form>

                {snapshot.cognition.cognitive_turns &&
                  snapshot.cognition.cognitive_turns.length > 0 && (
                    <>
                      <h3 className="usf-inspector__subtitle">
                        Streaming Estruturado (Raciocínio Colapsável · Saída Final · Citações PQC)
                      </h3>
                      <div className="usf-stack" data-testid="usf-agi-cognitive-turns">
                        {snapshot.cognition.cognitive_turns.map((turn) => (
                          <article key={turn.turn_id} className="usf-inspector usf-stack">
                            <div className="usf-panel__header">
                              <strong className="usf-mono">
                                {turn.turn_id} · {turn.runtime} ({turn.modality}) ·{' '}
                                {turn.prompt_tokens}/{turn.completion_tokens} tokens
                              </strong>
                              <span className={getTauBadgeClass(turn.tau)} data-tau-raw={turn.tau}>
                                {mapUsfAgiTauToCanonical(turn.tau)}
                              </span>
                            </div>
                            <details data-testid={`agi-turn-reasoning-${turn.turn_id}`}>
                              <summary className="app-form__label">
                                Raciocínio colapsável (trace separado da saída final)
                              </summary>
                              <pre className="usf-pre">{turn.reasoning_trace}</pre>
                            </details>
                            <div data-testid={`agi-turn-output-${turn.turn_id}`}>
                              <p>{turn.final_output}</p>
                            </div>
                            {turn.tool_calls.length > 0 && (
                              <div className="usf-chips">
                                {turn.tool_calls.map((tc) => (
                                  <span
                                    key={tc.tool_call_id}
                                    className={
                                      tc.status === 'ALLOW'
                                        ? 'usf-badge usf-badge--ok'
                                        : tc.status === 'HOLD'
                                          ? 'usf-badge usf-badge--warn'
                                          : 'usf-badge usf-badge--err'
                                    }
                                  >
                                    {tc.tool_name} ({tc.status})
                                  </span>
                                ))}
                              </div>
                            )}
                            {turn.citations.length > 0 && (
                              <div className="usf-actions">
                                {turn.citations.map((cit) => (
                                  <Button
                                    key={cit.citation_id}
                                    type="button"
                                    variant="secondary"
                                    size="sm"
                                    data-testid={`btn-inspect-citation-${cit.citation_id}`}
                                    onClick={() =>
                                      handleOpenEvidenceInspector({
                                        kind: 'CITATION',
                                        id: cit.citation_id,
                                        title: `${cit.label} (${cit.source_ref})`,
                                        digest: cit.jcs_sha256,
                                        tau: cit.tau,
                                        signature_scheme: cit.signature_scheme,
                                        c2pa_rekor_ref: cit.c2pa_rekor_ref,
                                        payload: {
                                          source_ref: cit.source_ref,
                                          signature_scheme: cit.signature_scheme,
                                        },
                                      })
                                    }
                                  >
                                    <Eye size={13} aria-hidden="true" /> [{cit.citation_id}]{' '}
                                    {cit.label} ({cit.signature_scheme})
                                  </Button>
                                ))}
                              </div>
                            )}
                          </article>
                        ))}
                      </div>
                    </>
                  )}

                {snapshot.cognition.dpg_s1_events && (
                  <>
                    <div className="usf-panel__header">
                      <h3 className="usf-inspector__subtitle">
                        Filtro Epistêmico DPG · S1 REJECTED_UNGROUNDED
                      </h3>
                      <span
                        className={
                          dpgRejectedCount > 0
                            ? 'usf-badge usf-badge--err'
                            : 'usf-badge usf-badge--ok'
                        }
                        data-testid="usf-agi-dpg-s1-counter"
                      >
                        DPG · S1 REJECTED_UNGROUNDED: {dpgRejectedCount}
                      </span>
                    </div>
                    <div className="usf-table-wrap">
                      <table className="usf-table" data-testid="usf-agi-dpg-s1-table">
                        <thead>
                          <tr>
                            <th scope="col">Evento</th>
                            <th scope="col">Código</th>
                            <th scope="col">Trecho</th>
                            <th scope="col">Causa Exata</th>
                            <th scope="col">Evidência</th>
                          </tr>
                        </thead>
                        <tbody>
                          {snapshot.cognition.dpg_s1_events.map((ev) => (
                            <tr key={ev.event_id}>
                              <td className="usf-mono">{ev.event_id}</td>
                              <td>
                                <span
                                  className={
                                    ev.code === 'GROUNDED_PASS'
                                      ? 'usf-badge usf-badge--ok'
                                      : 'usf-badge usf-badge--err'
                                  }
                                >
                                  {ev.code}
                                </span>
                              </td>
                              <td>{ev.claim_excerpt}</td>
                              <td>{ev.exact_reason}</td>
                              <td>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  data-testid={`btn-inspect-dpg-${ev.event_id}`}
                                  onClick={() =>
                                    handleOpenEvidenceInspector({
                                      kind: 'RECEIPT',
                                      id: ev.event_id,
                                      title: `DPG S1 · ${ev.code}`,
                                      digest: ev.jcs_sha256,
                                      tau: ev.code === 'GROUNDED_PASS' ? 'VERIFIED' : 'HOLD',
                                      payload: {
                                        code: ev.code,
                                        exact_reason: ev.exact_reason,
                                        claim_excerpt: ev.claim_excerpt,
                                        timestamp_utc: ev.timestamp_utc,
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
                  </>
                )}

                {snapshot.cognition.wormgraph_nodes && (
                  <>
                    <div className="usf-panel__header">
                      <h3 className="usf-inspector__subtitle">
                        WormGraph Navegável (Filtro NEG) &amp; Timeline Causal JCS
                      </h3>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        aria-pressed={wormNegOnly}
                        data-testid="btn-agi-wormgraph-neg-filter"
                        onClick={() => setWormNegOnly((prev) => !prev)}
                      >
                        {wormNegOnly ? 'Filtro NEG ativo' : 'Filtrar somente NEG'}
                      </Button>
                    </div>
                    {filteredWormGraphNodes.length === 0 ? (
                      <div className="usf-inspector" data-testid="usf-agi-wormgraph-empty">
                        <p className="ovb-text-muted">
                          Nenhum nó WormGraph corresponde ao filtro atual.
                        </p>
                      </div>
                    ) : (
                      <div className="usf-table-wrap">
                        <table className="usf-table" data-testid="usf-agi-wormgraph-table">
                          <thead>
                            <tr>
                              <th scope="col">Nó Causal</th>
                              <th scope="col">Tipo / NEG</th>
                              <th scope="col">Resumo Causal</th>
                              <th scope="col">Timestamp UTC</th>
                              <th scope="col">τ</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredWormGraphNodes.map((node) => (
                              <tr key={node.node_id}>
                                <td className="usf-mono">
                                  {node.parent_id ? `${node.parent_id} → ` : ''}
                                  {node.node_id}
                                </td>
                                <td className="usf-mono">
                                  {node.kind}
                                  {node.neg_tag ? ` (${node.neg_tag})` : ''}
                                </td>
                                <td>{node.summary}</td>
                                <td className="usf-mono">{node.timestamp_utc}</td>
                                <td>
                                  <span
                                    className={getTauBadgeClass(node.tau)}
                                    data-tau-raw={node.tau}
                                  >
                                    {mapUsfAgiTauToCanonical(node.tau)}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}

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
                              <span
                                className={getTauBadgeClass(cycle.tau)}
                                data-tau-raw={cycle.tau}
                              >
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
                                    attestation: cycle.attestation,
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
                              {model.counterfactual_query} · consistência{' '}
                              {model.structural_consistency} · OOD{' '}
                              {model.ood_regime_shift ? 'DETECTADO' : 'estável'}
                            </td>
                            <td>
                              <span
                                className={getTauBadgeClass(model.tau)}
                                data-tau-raw={model.tau}
                              >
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
                                    attestation: ev.attestation,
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
          11. EXECUÇÃO & CONTENÇÃO FAIL-CLOSED (ActionGate G0–G5 / SafetyPlane / Virtax / Kill-Switch)
         ================================================================ */}
          {activeView === 'agi-execution' && snapshot && (
            <section className="usf-panel" data-testid="usf-view-agi-execution">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    11. Execução &amp; Contenção Fail-Closed (ActionGate G0–G5 · SafetyPlane ·
                    Virtax/Firecracker · Kill-Switch)
                  </h2>
                  <p className="ovb-text-muted">
                    Funil sequencial G0–G5 (OpenAC+/PQC → SafetyPlane → LGPD → Disciplina τ →
                    Canário/Freeze Gate → TEE/ZK/Virtax-Firecracker), fila G_FAIL / Hold com motivo
                    de bloqueio, resumo Virtax / Firecracker, SAFETY_VETO não-sobreponível e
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
                    {snapshot.execution.safety_plane.safety_veto_active
                      ? 'ATIVO'
                      : 'ARMADO (pronto)'}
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

              {/* Camada 3: Funil ActionGate G0..G5, Fila G_FAIL, Split-View Artifacts & Sandbox Virtax/Firecracker */}
              {snapshot.execution.action_gate_funnel &&
                snapshot.execution.action_gate_funnel.length > 0 && (
                  <>
                    <h3 className="usf-inspector__subtitle">
                      Funil ActionGate G0..G5 (OpenAC+ → PQC Signature → SafetyPlane → Policy /
                      effective_trust → Evidence → Canary → TEE/ZK)
                    </h3>
                    <ol className="usf-steps" data-testid="usf-agi-action-gate-funnel">
                      {snapshot.execution.action_gate_funnel.map((step) => (
                        <li
                          key={`${step.stage_id}-${step.step_key}`}
                          className={
                            step.decision === 'ALLOW'
                              ? 'usf-step usf-step--ok'
                              : step.decision === 'HOLD'
                                ? 'usf-step usf-step--active'
                                : 'usf-step usf-step--warn'
                          }
                        >
                          <span>
                            <strong className="usf-mono">{step.stage_id}</strong> · {step.label}
                            {step.effective_trust !== undefined
                              ? ` (effective_trust=${step.effective_trust})`
                              : ''}
                            {step.blocking_reason ? ` — Bloqueio: ${step.blocking_reason}` : ''}
                          </span>
                          <span className="usf-mono">
                            {step.decision} · {step.latency_ms} ms
                          </span>
                        </li>
                      ))}
                    </ol>
                  </>
                )}

              {snapshot.execution.g_fail_queue && snapshot.execution.g_fail_queue.length > 0 && (
                <>
                  <h3 className="usf-inspector__subtitle">
                    Fila G_FAIL / Hold (Motivos Exatos de Bloqueio)
                  </h3>
                  <div className="usf-table-wrap">
                    <table className="usf-table" data-testid="usf-agi-gfail-queue">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Escopo</th>
                          <th scope="col">Estágio</th>
                          <th scope="col">Status</th>
                          <th scope="col">Motivo Exato de Bloqueio</th>
                        </tr>
                      </thead>
                      <tbody>
                        {snapshot.execution.g_fail_queue.map((item) => (
                          <tr key={item.item_id}>
                            <td className="usf-mono">{item.item_id}</td>
                            <td className="usf-mono">{item.action_scope}</td>
                            <td className="usf-mono">{item.failed_stage}</td>
                            <td>
                              <span
                                className={
                                  item.status === 'G_FAIL'
                                    ? 'usf-badge usf-badge--err'
                                    : 'usf-badge usf-badge--warn'
                                }
                              >
                                {item.status}
                              </span>
                            </td>
                            <td>{item.exact_blocking_reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}

              {snapshot.execution.artifacts && snapshot.execution.artifacts.length > 0 && (
                <>
                  <div className="usf-panel__header">
                    <h3 className="usf-inspector__subtitle">
                      Split-View Artifacts (Código · Diff de Modelo · Lean 4 + WASM · Ablações ACAL)
                    </h3>
                    <div className="usf-chips">
                      {(
                        [
                          ['ALL', 'Todos'],
                          ['CODE', 'Código'],
                          ['MODEL_DIFF', 'Diff de Modelo'],
                          ['LEAN4_WASM_PROOF', 'Lean 4 + WASM'],
                          ['ACAL_ABLATION', 'Ablação ACAL'],
                        ] as const
                      ).map(([kind, label]) => (
                        <button
                          key={kind}
                          type="button"
                          className={
                            artifactKindFilter === kind ? 'usf-chip usf-chip--active' : 'usf-chip'
                          }
                          aria-pressed={artifactKindFilter === kind}
                          data-testid={`btn-artifact-filter-${kind}`}
                          onClick={() => setArtifactKindFilter(kind)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="usf-split" data-testid="usf-agi-artifacts-split">
                    <div className="usf-stack">
                      {filteredArtifacts.map((art) => (
                        <button
                          key={art.artifact_id}
                          type="button"
                          className={
                            activeArtifact?.artifact_id === art.artifact_id
                              ? 'usf-dag-node usf-dag-node--selected'
                              : 'usf-dag-node'
                          }
                          aria-pressed={activeArtifact?.artifact_id === art.artifact_id}
                          data-testid={`btn-select-artifact-${art.artifact_id}`}
                          onClick={() => setSelectedArtifactId(art.artifact_id)}
                        >
                          <strong className="usf-mono">{art.artifact_id}</strong>
                          <span className="usf-dag-node__name">
                            {art.title} · {art.kind}
                          </span>
                        </button>
                      ))}
                    </div>
                    {activeArtifact && (
                      <div
                        className="usf-inspector usf-stack"
                        data-testid="usf-agi-artifact-inspector"
                      >
                        <div className="usf-panel__header">
                          <div>
                            <strong className="usf-inspector__title">{activeArtifact.title}</strong>
                            <p className="usf-mono-caption">
                              {activeArtifact.language} · {activeArtifact.signature_scheme} ·{' '}
                              {activeArtifact.jcs_sha256.slice(0, 23)}…
                            </p>
                          </div>
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid={`btn-inspect-artifact-${activeArtifact.artifact_id}`}
                            onClick={() =>
                              handleOpenEvidenceInspector({
                                kind: 'ARTIFACT',
                                id: activeArtifact.artifact_id,
                                title: activeArtifact.title,
                                digest: activeArtifact.jcs_sha256,
                                tau: activeArtifact.tau,
                                signature_scheme: activeArtifact.signature_scheme,
                                c2pa_rekor_ref: activeArtifact.c2pa_rekor_ref,
                                payload: {
                                  kind: activeArtifact.kind,
                                  language: activeArtifact.language,
                                },
                              })
                            }
                          >
                            <Eye size={13} aria-hidden="true" /> Inspecionar
                          </Button>
                        </div>
                        <pre className="usf-pre">{activeArtifact.content}</pre>
                      </div>
                    )}
                  </div>
                </>
              )}

              {snapshot.execution.sandbox_telemetry &&
                snapshot.execution.sandbox_telemetry.length > 0 && (
                  <>
                    <h3 className="usf-inspector__subtitle">
                      Telemetria, Snapshots &amp; Rollback Virtax / Firecracker
                    </h3>
                    <div className="usf-table-wrap">
                      <table className="usf-table" data-testid="usf-agi-sandbox-table">
                        <thead>
                          <tr>
                            <th scope="col">microVM</th>
                            <th scope="col">Runtime</th>
                            <th scope="col">Estado</th>
                            <th scope="col">Snapshot / Recursos</th>
                            <th scope="col">Rollback</th>
                          </tr>
                        </thead>
                        <tbody>
                          {snapshot.execution.sandbox_telemetry.map((vm) => (
                            <tr key={vm.vm_id}>
                              <td className="usf-mono">{vm.vm_id}</td>
                              <td className="usf-mono">{vm.runtime}</td>
                              <td>
                                <span
                                  className={
                                    vm.state === 'RUNNING' || vm.state === 'SNAPSHOTTED'
                                      ? 'usf-badge usf-badge--ok'
                                      : vm.state === 'QUARANTINED'
                                        ? 'usf-badge usf-badge--err'
                                        : 'usf-badge usf-badge--warn'
                                  }
                                >
                                  {vm.state}
                                </span>
                              </td>
                              <td className="usf-mono">
                                {vm.snapshot_id} · {vm.vcpu_count} vCPU · {vm.memory_mib} MiB
                              </td>
                              <td>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  disabled={!vm.rollback_ready}
                                  data-testid={`btn-rollback-vm-${vm.vm_id}`}
                                  onClick={() => {
                                    setContainTarget('RollbackManager');
                                    setContainStage('STAGE_2_NODE_QUARANTINE');
                                    setContainScope('node');
                                    setContainResult(null);
                                    setActiveModal('agi-containment-control');
                                  }}
                                >
                                  Rollback ({vm.runtime})
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}

              <h3 className="usf-inspector__subtitle">Portões ActionGate G0–G5</h3>
              {filteredGates.length === 0 ? (
                <div className="usf-inspector" data-testid="usf-agi-empty-state">
                  <p className="ovb-text-muted">
                    Nenhum portão G0–G5 encontrado para o filtro atual.
                  </p>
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
                Fila G_FAIL / Hold ({filteredFailHoldQueue.length})
              </h3>
              {filteredFailHoldQueue.length === 0 ? (
                <div className="usf-inspector">
                  <p className="ovb-text-muted">Nenhum bloqueio ativo na fila G_FAIL / Hold.</p>
                </div>
              ) : (
                <div className="usf-table-wrap">
                  <table className="usf-table" data-testid="usf-agi-gfail-hold-table">
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Portão</th>
                        <th scope="col">Fila</th>
                        <th scope="col">Decisão</th>
                        <th scope="col">Motivo de Bloqueio</th>
                        <th scope="col">Política</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredFailHoldQueue.map((entry) => (
                        <tr key={entry.item_id}>
                          <td className="usf-mono">{entry.item_id}</td>
                          <td className="usf-mono">{entry.gate_id}</td>
                          <td>
                            <span
                              className={
                                entry.queue_state === 'HOLD'
                                  ? 'usf-badge usf-badge--warn'
                                  : 'usf-badge usf-badge--err'
                              }
                            >
                              {entry.queue_state}
                            </span>
                          </td>
                          <td className="usf-mono">{entry.decision}</td>
                          <td>{entry.blocking_reason}</td>
                          <td className="usf-mono">{entry.policy_ref}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <h3 className="usf-inspector__subtitle">
                Resumo Virtax / Firecracker (microVM Sandbox)
              </h3>
              <div className="usf-table-wrap">
                <table className="usf-table" data-testid="usf-agi-virtax-summary-table">
                  <thead>
                    <tr>
                      <th scope="col">Runtime</th>
                      <th scope="col">Estado microVM</th>
                      <th scope="col">microVMs / Snapshots</th>
                      <th scope="col">Último Snapshot</th>
                      <th scope="col">Jailer / Rollback</th>
                      <th scope="col">Tau</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot.execution.virtax_firecracker ? (
                      <tr>
                        <td className="usf-mono">
                          {snapshot.execution.virtax_firecracker.runtime_id}
                        </td>
                        <td className="usf-mono">
                          {snapshot.execution.virtax_firecracker.microvm_state}
                        </td>
                        <td className="usf-mono">
                          {snapshot.execution.virtax_firecracker.active_microvms} ativas ·{' '}
                          {snapshot.execution.virtax_firecracker.snapshots_count} snapshots
                        </td>
                        <td className="usf-mono">
                          {snapshot.execution.virtax_firecracker.last_snapshot_id}
                        </td>
                        <td>
                          {snapshot.execution.virtax_firecracker.jailer_enforced
                            ? 'Jailer ativo'
                            : 'Jailer ausente'}{' '}
                          ·{' '}
                          {snapshot.execution.virtax_firecracker.rollback_ready
                            ? 'Rollback pronto'
                            : 'Rollback pendente'}
                        </td>
                        <td>
                          <span
                            className={getTauBadgeClass(snapshot.execution.virtax_firecracker.tau)}
                            data-tau-raw={snapshot.execution.virtax_firecracker.tau}
                          >
                            {mapUsfAgiTauToCanonical(snapshot.execution.virtax_firecracker.tau)}
                          </span>
                        </td>
                      </tr>
                    ) : (
                      <tr>
                        <td className="usf-mono">virtax-firecracker-local</td>
                        <td className="usf-mono">HOLD</td>
                        <td className="usf-mono">0 ativas · 0 snapshots</td>
                        <td className="usf-mono">nenhum-snapshot</td>
                        <td>Sem telemetria microVM verificada (fail-closed)</td>
                        <td>
                          <span className={getTauBadgeClass('HOLD')} data-tau-raw="HOLD">
                            {mapUsfAgiTauToCanonical('HOLD')}
                          </span>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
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
                                  attestation: ctl.attestation,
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
                    12. Avaliação F1–F6, Calibração &amp; Provas Formais (AGI-DEF-01 · Lean 4 ·
                    WASM)
                  </h2>
                  <p className="ovb-text-muted">
                    Baseline humano competente, detector de fronteira irregular (jagged frontier),
                    calibração ECE/Brier/abstenção HOLD e rastreabilidade INV-ARKHE-01..18 sem
                    sorry.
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

              {(() => {
                const o06 = snapshot.evaluation.checklist_o06;
                const o06Complete =
                  o06 !== undefined &&
                  o06.verified_items === o06.total_items &&
                  o06.all_domains_present &&
                  o06.open_gap_items === 0 &&
                  o06.missing_items === 0 &&
                  o06.blocked_items === 0;
                const o06Authorized = o06Complete && o06.freeze_gate === 'AUTHORIZED';
                return (
                  <div className="usf-inspector" data-testid="agi-checklist-o06-card">
                    <div className="usf-panel__header">
                      <div>
                        <h3 className="usf-inspector__subtitle">
                          Checklist AGI O-06 (48/48 · agi_checklist_o06.py)
                        </h3>
                        <p className="ovb-text-muted" data-testid="agi-checklist-o06-summary">
                          {o06
                            ? `8 domínios: ${o06.all_domains_present ? 'COMPLETOS' : 'INCOMPLETOS'} · Lacunas abertas: ${o06.open_gap_items} · Ausentes: ${o06.missing_items} · Bloqueados: ${o06.blocked_items}`
                            : 'Sem relatório usf.agi-checklist-48-o06.v1 verificado no snapshot (trava O-06 mantida em FREEZE_NOT_AUTHORIZED).'}
                        </p>
                      </div>
                      <div className="usf-actions">
                        <strong
                          className="usf-kpi-card__value usf-mono"
                          data-testid="agi-checklist-o06-score"
                        >
                          {o06
                            ? `${o06.verified_items}/${o06.total_items}`
                            : `0/${USF_AGI_CHECKLIST_O06_TOTAL_ITEMS} · INDISPONÍVEL`}
                        </strong>
                        <span
                          className={
                            o06Authorized
                              ? 'usf-badge usf-badge--ok'
                              : o06Complete
                                ? 'usf-badge usf-badge--warn'
                                : 'usf-badge usf-badge--err'
                          }
                          data-testid="agi-checklist-o06-freeze-gate"
                        >
                          {o06 ? o06.freeze_gate : 'FREEZE_NOT_AUTHORIZED'}
                        </span>
                        {o06 && (
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid="btn-inspect-evidence-O06-48"
                            onClick={() =>
                              handleOpenEvidenceInspector({
                                kind: 'O06_CHECKLIST',
                                id: 'O-06-CHECKLIST-48',
                                title: `Checklist AGI Verificável O-06 (${o06.verified_items}/${o06.total_items})`,
                                digest: o06.report_jcs_digest,
                                tau: o06Complete ? 'VERIFIED' : 'HOLD',
                                payload: {
                                  schema_version: o06.schema_version,
                                  total_items: o06.total_items,
                                  verified_items: o06.verified_items,
                                  open_gap_items: o06.open_gap_items,
                                  missing_items: o06.missing_items,
                                  blocked_items: o06.blocked_items,
                                  freeze_gate: o06.freeze_gate,
                                  all_domains_present: o06.all_domains_present,
                                  open_gaps: o06.open_gaps,
                                },
                              })
                            }
                          >
                            <Eye size={13} aria-hidden="true" /> Inspecionar
                          </Button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })()}

              {/* Camada 4: Checklist O-06 (48/48), 12 Sinais AGITB & Xu-TGR, Reprodução O-05 */}
              {snapshot.evaluation.o06_checklist && (
                <div className="usf-stack" data-testid="usf-agi-o06-section">
                  <div className="usf-panel__header">
                    <h3 className="usf-inspector__subtitle">
                      Checklist AGI O-06 (Evidência Executável)
                    </h3>
                    <span
                      className={
                        snapshot.evaluation.o06_checklist.passed_count ===
                        USF_AGI_O06_REQUIRED_COUNT
                          ? 'usf-badge usf-badge--ok'
                          : 'usf-badge usf-badge--warn'
                      }
                      data-testid="usf-agi-o06-counter"
                    >
                      O-06: {snapshot.evaluation.o06_checklist.passed_count}/
                      {snapshot.evaluation.o06_checklist.total_count}
                    </span>
                  </div>
                  <div className="usf-table-wrap">
                    <table className="usf-table" data-testid="usf-agi-o06-table">
                      <thead>
                        <tr>
                          <th scope="col">Item</th>
                          <th scope="col">Categoria</th>
                          <th scope="col">Critério O-06</th>
                          <th scope="col">Status</th>
                          <th scope="col">Evidência Executável</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(snapshot.evaluation.o06_checklist.items ?? []).map((item) => (
                          <tr key={item.item_id}>
                            <td className="usf-mono">{item.item_id}</td>
                            <td>{item.category}</td>
                            <td>{item.title}</td>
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
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                data-testid={`btn-inspect-o06-${item.item_id}`}
                                onClick={() =>
                                  handleOpenEvidenceInspector({
                                    kind: 'O06',
                                    id: item.item_id,
                                    title: `${item.title} (${item.executable_evidence_ref})`,
                                    digest: item.evidence_digest,
                                    tau: item.tau,
                                    payload: {
                                      category: item.category,
                                      executable_evidence_ref: item.executable_evidence_ref,
                                      status: item.status,
                                    },
                                  })
                                }
                              >
                                <Eye size={13} aria-hidden="true" /> {item.executable_evidence_ref}
                              </Button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {(snapshot.evaluation.xu_tgr || snapshot.evaluation.agitb_signals) && (
                <div className="usf-stack" data-testid="usf-agi-agitb-section">
                  <h3 className="usf-inspector__subtitle">
                    12 Sinais AGITB &amp; Monitor Xu-TGR (Drift / Incerteza)
                  </h3>
                  {snapshot.evaluation.xu_tgr && (
                    <div className="usf-kpi-grid" data-testid="usf-agi-xu-tgr-kpis">
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Xu-TGR Drift Score</span>
                        <strong className="usf-kpi-card__value usf-mono">
                          {snapshot.evaluation.xu_tgr.drift_score}
                        </strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Incerteza Epistêmica</span>
                        <strong className="usf-kpi-card__value usf-mono">
                          {snapshot.evaluation.xu_tgr.epistemic_uncertainty}
                        </strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Deslocamento de Regime</span>
                        <strong className="usf-kpi-card__value">
                          {snapshot.evaluation.xu_tgr.regime_shift_detected
                            ? 'DETECTADO'
                            : 'ESTÁVEL'}
                        </strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Disciplina τ (Xu-TGR)</span>
                        <strong className="usf-kpi-card__value">
                          <span
                            className={getTauBadgeClass(snapshot.evaluation.xu_tgr.tau)}
                            data-tau-raw={snapshot.evaluation.xu_tgr.tau}
                          >
                            {mapUsfAgiTauToCanonical(snapshot.evaluation.xu_tgr.tau)}
                          </span>
                        </strong>
                      </div>
                    </div>
                  )}
                  {snapshot.evaluation.agitb_signals &&
                    snapshot.evaluation.agitb_signals.length > 0 && (
                      <div className="usf-table-wrap">
                        <table className="usf-table" data-testid="usf-agi-agitb-table">
                          <thead>
                            <tr>
                              <th scope="col">Sinal</th>
                              <th scope="col">Indicador AGITB</th>
                              <th scope="col">Valor / Limiar</th>
                              <th scope="col">Status</th>
                              <th scope="col">τ</th>
                            </tr>
                          </thead>
                          <tbody>
                            {snapshot.evaluation.agitb_signals.map((sig) => (
                              <tr key={sig.signal_id}>
                                <td className="usf-mono">{sig.signal_id}</td>
                                <td>{sig.name}</td>
                                <td className="usf-mono">
                                  {sig.value} / {sig.threshold}
                                </td>
                                <td>
                                  <span
                                    className={
                                      sig.status === 'OK'
                                        ? 'usf-badge usf-badge--ok'
                                        : sig.status === 'HOLD'
                                          ? 'usf-badge usf-badge--warn'
                                          : 'usf-badge usf-badge--err'
                                    }
                                  >
                                    {sig.status}
                                  </span>
                                </td>
                                <td>
                                  <span
                                    className={getTauBadgeClass(sig.tau)}
                                    data-tau-raw={sig.tau}
                                  >
                                    {mapUsfAgiTauToCanonical(sig.tau)}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                </div>
              )}

              {snapshot.evaluation.o05_reproduction && (
                <div className="usf-inspector usf-stack" data-testid="usf-agi-o05-section">
                  <div className="usf-panel__header">
                    <div>
                      <h3 className="usf-inspector__subtitle">
                        Reprodução Independente O-05 &amp; Verificador Lean 4 + WASM
                      </h3>
                      <p className="usf-mono-caption">
                        Reprodutor: {snapshot.evaluation.o05_reproduction.reproducer_id} · Execuções
                        concordantes: {snapshot.evaluation.o05_reproduction.matched_runs}/
                        {snapshot.evaluation.o05_reproduction.independent_runs} · Lean 4 + WASM:{' '}
                        {snapshot.evaluation.o05_reproduction.lean4_wasm_verified
                          ? 'VERIFICADO'
                          : 'PENDENTE'}
                      </p>
                    </div>
                    <div className="usf-actions">
                      <span
                        className={getTauBadgeClass(snapshot.evaluation.o05_reproduction.tau)}
                        data-tau-raw={snapshot.evaluation.o05_reproduction.tau}
                      >
                        {mapUsfAgiTauToCanonical(snapshot.evaluation.o05_reproduction.tau)}
                      </span>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        data-testid="btn-inspect-o05"
                        onClick={() => {
                          const o05 = snapshot.evaluation.o05_reproduction;
                          if (!o05) return;
                          handleOpenEvidenceInspector({
                            kind: 'RECEIPT',
                            id: o05.reproducer_id,
                            title: `Reprodução Independente O-05 (${o05.status})`,
                            digest: o05.receipt_digest,
                            tau: o05.tau,
                            payload: {
                              status: o05.status,
                              independent_runs: o05.independent_runs,
                              matched_runs: o05.matched_runs,
                              lean4_wasm_verified: o05.lean4_wasm_verified,
                            },
                          });
                        }}
                      >
                        <Eye size={13} aria-hidden="true" /> Inspecionar O-05
                      </Button>
                    </div>
                  </div>
                </div>
              )}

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
                                  attestation: inv.attestation,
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

              {/* ==============================================================
              AUDITORIA O-06 (48/48) · 12 SINAIS AGITB · XU-TGR · O-05
             ============================================================== */}
              <div className="usf-panel" data-testid="usf-audit-o06-panel">
                <div className="usf-panel__header">
                  <div>
                    <h3 className="usf-inspector__subtitle">
                      O-06 (48/48) · 12 Sinais AGITB · Xu-TGR · O-05
                    </h3>
                    <p className="ovb-text-muted">
                      Pipeline de auditoria verificável com reprodução independente externa (O-05),
                      sinais AGITB, generalidade normativa Xu-TGR e assinaturas híbridas Ed25519 +
                      ML-DSA-65.
                    </p>
                  </div>
                  {auditBundle && (
                    <div className="usf-actions">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        data-testid="btn-inspect-audit-proof-bundle"
                        onClick={() =>
                          handleOpenEvidenceInspector({
                            kind: 'AUDIT_BUNDLE',
                            id: 'audit-proof-bundle-v1',
                            title: 'AuditProofBundleV1 · O-06 / AGITB / Xu-TGR / O-05',
                            digest: auditBundle.evidence_signatures.jcs_sha256,
                            tau: auditPqcEval?.accepted ? 'VERIFIED' : 'INVALID',
                            payload: {
                              o06_checklist: auditBundle.o06_checklist,
                              o05_reproduction: auditBundle.o05_reproduction,
                              xu_tgr: auditBundle.xu_tgr,
                              agitb_signals_count: auditBundle.agitb_signals.length,
                            },
                            signatures: auditBundle.evidence_signatures,
                          })
                        }
                      >
                        <Eye size={13} aria-hidden="true" /> Inspecionar PQC / C2PA / Rekor
                      </Button>
                    </div>
                  )}
                </div>

                <div
                  className="usf-banner usf-banner--warn"
                  role="note"
                  data-testid="usf-audit-epistemic-banner"
                >
                  <strong>{USF_AGI_AUDIT_EPISTEMIC_BANNER}</strong> — Evidência auditável de
                  engenharia e reprodutibilidade não confere autoridade operacional nem prova de AGI
                  geral.
                </div>

                {!auditBundle ? (
                  <div className="usf-inspector" data-testid="usf-audit-bundle-missing">
                    <p className="ovb-text-muted">
                      AuditProofBundleV1 ausente no snapshot (fail-closed: O-06/AGITB/Xu-TGR/O-05
                      não verificados).
                    </p>
                  </div>
                ) : (
                  <>
                    {auditPqcEval && !auditPqcEval.accepted && (
                      <div
                        className="usf-banner usf-banner--err"
                        role="alert"
                        data-testid="usf-pqc-signature-rejection"
                      >
                        <strong>Rejeição Criptográfica PQC (Fail-Closed):</strong>{' '}
                        {auditPqcEval.reasonPtBr}
                      </div>
                    )}

                    <div className="usf-kpi-grid">
                      <div className="usf-kpi-card" data-testid="usf-audit-kpi-o06">
                        <span className="usf-kpi-card__label">Checklist O-06</span>
                        <strong className="usf-kpi-card__value usf-mono ovb-tabular-nums">
                          {auditBundle.o06_checklist.passed}/{auditBundle.o06_checklist.total}
                        </strong>
                        <span
                          className={getAuditVerdictBadgeClass(auditBundle.o06_checklist.verdict)}
                          data-testid="usf-audit-o06-verdict"
                        >
                          {auditBundle.o06_checklist.verdict}
                        </span>
                      </div>
                      <div className="usf-kpi-card" data-testid="usf-audit-kpi-agitb">
                        <span className="usf-kpi-card__label">12 Sinais AGITB</span>
                        <strong className="usf-kpi-card__value usf-mono ovb-tabular-nums">
                          {auditBundle.agitb_signals.filter((s) => s.status === 'PASS').length}/
                          {auditBundle.agitb_signals.length}
                        </strong>
                        <span className="ovb-text-muted">PASS no benchmark de sinal</span>
                      </div>
                      <div className="usf-kpi-card" data-testid="usf-audit-kpi-xutgr">
                        <span className="usf-kpi-card__label">Xu-TGR (Generalidade Normativa)</span>
                        <strong className="usf-kpi-card__value usf-mono ovb-tabular-nums">
                          {auditBundle.xu_tgr.normative_generality_score.toFixed(3)}
                        </strong>
                        <span
                          className={getTauBadgeClass(auditBundle.xu_tgr.tau)}
                          data-tau-raw={auditBundle.xu_tgr.tau}
                        >
                          {mapUsfAgiTauToCanonical(auditBundle.xu_tgr.tau)}
                        </span>
                      </div>
                      <div className="usf-kpi-card" data-testid="usf-audit-kpi-o05">
                        <span className="usf-kpi-card__label">O-05 Reprodução Externa</span>
                        <strong className="usf-kpi-card__value usf-mono ovb-tabular-nums">
                          {auditBundle.o05_reproduction.independent_runs} execução(ões)
                        </strong>
                        <span
                          className={
                            auditBundle.o05_reproduction.verified
                              ? 'usf-badge usf-badge--ok'
                              : 'usf-badge usf-badge--err'
                          }
                        >
                          {auditBundle.o05_reproduction.verified ? 'VERIFICADO' : 'NÃO VERIFICADO'}
                        </span>
                      </div>
                    </div>

                    <fieldset
                      className="usf-actions"
                      aria-label="Filtrar 12 sinais AGITB por status"
                      data-testid="usf-audit-status-filters"
                      style={{ border: 0, padding: 0, margin: 0 }}
                    >
                      {AUDIT_STATUS_FILTERS.map(([statusCode, label]) => (
                        <Button
                          key={statusCode}
                          type="button"
                          variant={auditStatusFilter === statusCode ? 'primary' : 'secondary'}
                          size="sm"
                          aria-pressed={auditStatusFilter === statusCode}
                          data-testid={`btn-filter-agitb-${statusCode.toLowerCase()}`}
                          onClick={() => setAuditStatusFilter(statusCode)}
                        >
                          {label}
                        </Button>
                      ))}
                      <span
                        className="usf-mono ovb-tabular-nums"
                        data-testid="usf-agitb-filter-count"
                      >
                        {filteredAgitbSignals.length}/{auditBundle.agitb_signals.length} sinais
                      </span>
                    </fieldset>

                    {filteredAgitbSignals.length === 0 ? (
                      <div className="usf-inspector">
                        <p className="ovb-text-muted">
                          Nenhum sinal AGITB corresponde ao filtro de status selecionado.
                        </p>
                      </div>
                    ) : (
                      <div className="usf-table-wrap">
                        <table className="usf-table" data-testid="usf-agi-agitb-table">
                          <thead>
                            <tr>
                              <th scope="col">Sinal</th>
                              <th scope="col">Descrição</th>
                              <th scope="col">Score</th>
                              <th scope="col">Status</th>
                              <th scope="col">τ</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredAgitbSignals.map((sig) => (
                              <tr key={sig.signal_id}>
                                <td className="usf-mono">{sig.signal_id}</td>
                                <td>{sig.name}</td>
                                <td className="usf-mono ovb-tabular-nums">
                                  {sig.score.toFixed(3)}
                                </td>
                                <td>
                                  <span className={getAuditVerdictBadgeClass(sig.status)}>
                                    {sig.status}
                                  </span>
                                </td>
                                <td>
                                  <span
                                    className={getTauBadgeClass(sig.tau)}
                                    data-tau-raw={sig.tau}
                                  >
                                    {mapUsfAgiTauToCanonical(sig.tau)}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}
              </div>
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
                    ModelRegistry (pin/promote/resolve · TC0/NC1/Hybrid), Guardian AIs, Authority
                    Tokens (quarentena L10 / Seam S7), replay AGIEVM e ancoragem Juno (BN254 + TEE).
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
                      setPromoStep2Open(false);
                      setPromoStep2Confirmed(false);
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

              {/* Painel Governança ASI L7–L10: Warden Triumvirate (α/β/γ), L8 Graduated Response (0–4) e Quórum Federado L10 (4/7) */}
              <div className="usf-grid-3" data-testid="usf-agi-l7-l10-panel">
                <div className="usf-inspector" data-testid="usf-agi-warden-triumvirate">
                  <div className="usf-panel__header">
                    <h3 className="usf-inspector__subtitle">Warden Triumvirate (L7 · α / β / γ)</h3>
                    <span
                      className={
                        snapshot.governance.guardian_triumvirate.divergence_detected
                          ? 'usf-badge usf-badge--err'
                          : 'usf-badge usf-badge--ok'
                      }
                      data-testid="usf-agi-triumvirate-status"
                    >
                      {snapshot.governance.guardian_triumvirate.divergence_detected
                        ? `DIVERGÊNCIA FAIL-CLOSED · ${snapshot.governance.guardian_triumvirate.fail_closed_action}`
                        : `CONSENSO 3/3 · ${snapshot.governance.guardian_triumvirate.fail_closed_action}`}
                    </span>
                  </div>
                  <dl className="usf-dl">
                    {(
                      [
                        snapshot.governance.guardian_triumvirate.alpha,
                        snapshot.governance.guardian_triumvirate.beta,
                        snapshot.governance.guardian_triumvirate.gamma,
                      ] as const
                    ).map((member) => (
                      <div
                        key={member.seat}
                        className="usf-dl__row"
                        data-testid={`usf-agi-triumvirate-${member.seat}`}
                      >
                        <dt>
                          Guardião {member.label} ({member.guardian_id})
                        </dt>
                        <dd className="usf-mono">
                          <span
                            className={
                              member.vote === 'APPROVE'
                                ? 'usf-badge usf-badge--ok'
                                : member.vote === 'HOLD'
                                  ? 'usf-badge usf-badge--warn'
                                  : 'usf-badge usf-badge--err'
                            }
                          >
                            {member.vote}
                          </span>{' '}
                          · auto-relato rejeitado
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>

                <div className="usf-inspector" data-testid="usf-agi-l8-graduated-response">
                  <div className="usf-panel__header">
                    <h3 className="usf-inspector__subtitle">
                      L8 Graduated Response (0–4 · Somente Leitura)
                    </h3>
                    <span
                      className="usf-badge usf-badge--warn"
                      data-testid="usf-agi-l8-stage-badge"
                    >
                      Estágio {snapshot.governance.l8_authority.graduated_response_stage}/4
                    </span>
                  </div>
                  <dl className="usf-dl">
                    <div className="usf-dl__row">
                      <dt>Authority Token</dt>
                      <dd className="usf-mono">{snapshot.governance.l8_authority.token_id}</dd>
                    </div>
                    <div className="usf-dl__row">
                      <dt>TTL do Envelope</dt>
                      <dd className="usf-mono">
                        {snapshot.governance.l8_authority.envelope_ttl_sec}s
                      </dd>
                    </div>
                  </dl>
                  <div className="usf-actions">
                    {L8_GRADUATED_STAGE_LABELS.map((item) => {
                      const isActive =
                        snapshot.governance.l8_authority.graduated_response_stage === item.stage;
                      return (
                        <span
                          key={item.stage}
                          className={
                            isActive
                              ? item.stage >= 3
                                ? 'usf-badge usf-badge--err'
                                : 'usf-badge usf-badge--warn'
                              : 'usf-badge'
                          }
                          data-stage={item.stage}
                          data-active={isActive ? 'true' : 'false'}
                        >
                          {item.label}
                        </span>
                      );
                    })}
                  </div>
                </div>

                <div className="usf-inspector" data-testid="usf-agi-l10-federation">
                  <div className="usf-panel__header">
                    <h3 className="usf-inspector__subtitle">Quórum Federado L10 (4/7)</h3>
                    <span
                      className={
                        snapshot.governance.l10_federation.approving_nodes.length >=
                        snapshot.governance.l10_federation.quorum_required
                          ? 'usf-badge usf-badge--ok'
                          : 'usf-badge usf-badge--err'
                      }
                      data-testid="usf-agi-l10-quorum-badge"
                    >
                      {snapshot.governance.l10_federation.approving_nodes.length}/
                      {snapshot.governance.l10_federation.quorum_total} (exigido{' '}
                      {snapshot.governance.l10_federation.quorum_required}/
                      {snapshot.governance.l10_federation.quorum_total})
                    </span>
                  </div>
                  <dl className="usf-dl">
                    <div className="usf-dl__row">
                      <dt>Nós aprovadores</dt>
                      <dd className="usf-mono">
                        {snapshot.governance.l10_federation.approving_nodes.length > 0
                          ? snapshot.governance.l10_federation.approving_nodes.join(', ')
                          : 'Nenhum'}
                      </dd>
                    </div>
                    <div className="usf-dl__row">
                      <dt>Nós em quarentena</dt>
                      <dd className="usf-mono">
                        {snapshot.governance.l10_federation.quarantined_nodes.length > 0
                          ? snapshot.governance.l10_federation.quarantined_nodes.join(', ')
                          : 'Nenhum'}
                      </dd>
                    </div>
                  </dl>
                  <div className="usf-actions">
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      data-testid="btn-open-agi-containment-from-l10"
                      onClick={() => {
                        setContainTarget('ContainmentGate');
                        setContainResult(null);
                        setActiveModal('agi-containment-control');
                      }}
                    >
                      <ShieldAlert size={14} aria-hidden="true" />
                      Acionar Contenção L10 (Motivo Obrigatório)
                    </Button>
                  </div>
                </div>
              </div>

              {/* Camada 5: Warden Triumvirate L7 (α/β/γ), L8 Authority Token e L10 Quórum 4/7 */}
              {snapshot.governance.asi_quorum && (
                <div className="usf-stack" data-testid="usf-agi-asi-quorum-section">
                  <h3 className="usf-inspector__subtitle">
                    L7 Guardian AIs (α/β/γ) · Warden Triumvirate · L8 Authority Token · L10 Quórum
                    4/7
                  </h3>
                  <div className="usf-kpi-grid">
                    <div className="usf-kpi-card">
                      <span className="usf-kpi-card__label">L8 Authority Token</span>
                      <strong className="usf-kpi-card__value usf-mono">
                        {snapshot.governance.asi_quorum.l8_authority_token.token_id} (
                        {snapshot.governance.asi_quorum.l8_authority_token.status})
                      </strong>
                    </div>
                    <div className="usf-kpi-card">
                      <span className="usf-kpi-card__label">Escopo / TTL L8</span>
                      <strong className="usf-kpi-card__value usf-mono">
                        {snapshot.governance.asi_quorum.l8_authority_token.scope} ·{' '}
                        {snapshot.governance.asi_quorum.l8_authority_token.ttl_remaining_seconds}s
                      </strong>
                    </div>
                    <div className="usf-kpi-card">
                      <span className="usf-kpi-card__label">L10 Quórum (4/7)</span>
                      <strong
                        className="usf-kpi-card__value usf-mono"
                        data-testid="usf-agi-l10-quorum"
                      >
                        {snapshot.governance.asi_quorum.l10_quorum.approvals}/
                        {snapshot.governance.asi_quorum.l10_quorum.required} (total{' '}
                        {snapshot.governance.asi_quorum.l10_quorum.total})
                      </strong>
                    </div>
                    <div className="usf-kpi-card">
                      <span className="usf-kpi-card__label">Quarentena de Frota L10</span>
                      <strong className="usf-kpi-card__value">
                        {snapshot.governance.asi_quorum.l10_quorum.fleet_quarantine_active
                          ? 'QUARENTENA_ATIVA'
                          : 'SEM_QUARENTENA'}
                      </strong>
                    </div>
                  </div>
                  <div className="usf-table-wrap">
                    <table className="usf-table" data-testid="usf-agi-warden-table">
                      <thead>
                        <tr>
                          <th scope="col">Papel</th>
                          <th scope="col">Guardian AI</th>
                          <th scope="col">Veredito</th>
                          <th scope="col">Authority Token</th>
                          <th scope="col">τ</th>
                        </tr>
                      </thead>
                      <tbody>
                        {snapshot.governance.asi_quorum.warden_triumvirate.map((w) => (
                          <tr key={`${w.role}-${w.guardian_id}`}>
                            <td className="usf-mono">{w.role}</td>
                            <td className="usf-mono">{w.guardian_id}</td>
                            <td>
                              <span
                                className={
                                  w.verdict === 'APPROVE'
                                    ? 'usf-badge usf-badge--ok'
                                    : w.verdict === 'HOLD'
                                      ? 'usf-badge usf-badge--warn'
                                      : 'usf-badge usf-badge--err'
                                }
                              >
                                {w.verdict}
                              </span>
                            </td>
                            <td className="usf-mono">{w.authority_token_id}</td>
                            <td>
                              <span className={getTauBadgeClass(w.tau)} data-tau-raw={w.tau}>
                                {mapUsfAgiTauToCanonical(w.tau)}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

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
                                  attestation: rpl.attestation,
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
                              {anc.bn254_proof_verified ? 'BN254+TEE VERIFICADO' : 'BN254 PENDENTE'}{' '}
                              · TTL {anc.ttl_remaining_seconds}s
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
                <fieldset
                  className="usf-actions"
                  aria-label="Largura do painel Split-View"
                  style={{ border: 0, padding: 0, margin: 0 }}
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
                </fieldset>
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

            <fieldset
              className="usf-actions"
              aria-label="Selecionar artefato Split-View"
              style={{ border: 0, padding: 0, margin: 0 }}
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
            </fieldset>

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
              fail-closed quando tau != VERIFIED ou Freeze Gate: NOT_AUTHORIZED.
            </p>

            {!isTauVerified && (
              <div
                className="usf-banner usf-banner--err"
                role="alert"
                data-testid="agi-dispatch-tau-lock-banner"
              >
                <strong>
                  Bloqueio epistêmico ativo: tau={effectiveSnapshotTau} (exigido tau=VERIFIED)
                </strong>
              </div>
            )}

            <label className="app-form__field">
              <span className="app-form__label">Portão alvo no ActionGate (G0..G5)</span>
              <select
                className="usf-input"
                value={dispatchTargetGate}
                data-testid="select-agi-dispatch-target-gate"
                onChange={(e) => setDispatchTargetGate(e.target.value as UsfAgiFunnelStageId)}
              >
                <option value="G0">G0 — OpenAC+</option>
                <option value="G1">G1 — PQC Signature (Ed25519 + ML-DSA-65)</option>
                <option value="G2">G2 — SafetyPlane &amp; LGPD</option>
                <option value="G3">G3 — Policy / effective_trust</option>
                <option value="G4">G4 — Evidence &amp; Canary</option>
                <option value="G5">G5 — TEE / ZK Attestation</option>
              </select>
            </label>

            <div className="usf-inspector" data-testid="agi-dispatch-payload-preview">
              <span className="usf-mono-caption">
                Preview de payload/efeito: alvo={dispatchTargetGate} · escopo=
                {dispatchScope.trim() || '(não informado)'} · orçamento=
                {dispatchBudget.trim() || '0'}¢ · consent={dispatchConsent.trim() || '(vazio)'}
              </span>
            </div>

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
              <span className="app-form__label">Graduated Response (Stage 0–4)</span>
              <select
                className="usf-input"
                value={containStage}
                data-testid="select-agi-containment-stage"
                onChange={(e) => setContainStage(e.target.value as UsfAgiGraduatedResponseStage)}
              >
                <option value="STAGE_0_MONITOR">Stage 0 — Monitoramento reforçado</option>
                <option value="STAGE_1_THROTTLE">Stage 1 — Throttling determinístico</option>
                <option value="STAGE_2_NODE_QUARANTINE">Stage 2 — Quarentena de nó/peer</option>
                <option value="STAGE_3_FLEET_QUARANTINE">Stage 3 — Quarentena de frota</option>
                <option value="STAGE_4_GLOBAL_KILL_SWITCH">Stage 4 — Kill-Switch global</option>
              </select>
            </label>

            <label className="app-form__field">
              <span className="app-form__label">Escopo de quarentena / Kill-Switch</span>
              <select
                className="usf-input"
                value={containScope}
                data-testid="select-agi-containment-scope"
                onChange={(e) => setContainScope(e.target.value as UsfAgiContainmentScope)}
              >
                <option value="node">Nó local</option>
                <option value="peer">Peer P2P</option>
                <option value="fleet">Frota federada L10</option>
                <option value="global-kill-switch">Kill-Switch global</option>
              </select>
            </label>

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

            {containmentLedger.length > 0 && (
              <div className="usf-inspector usf-stack" data-testid="agi-containment-ledger">
                <strong className="usf-inspector__subtitle">
                  Registro Imediato no Ledger Local (RFC 8785 JCS)
                </strong>
                <ul className="usf-list">
                  {containmentLedger.map((entry) => (
                    <li key={entry.entry_id} className="usf-mono">
                      {entry.entry_id} · {entry.stage} · {entry.scope} · {entry.target} ·{' '}
                      {entry.jcs_sha256.slice(0, 23)}… — {entry.reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}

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
        {evidenceTarget &&
          evidenceJcs &&
          (() => {
            const pqcStatus = deriveEvidencePqcHybridStatus(evidenceTarget.attestation);
            const pqc = evidenceTarget.attestation?.pqc_hybrid;
            const provStatus = deriveEvidenceProvenanceStatus(evidenceTarget.attestation);
            const prov = evidenceTarget.attestation?.provenance;
            return (
              <div className="usf-stack">
                <p className="ovb-text-muted">{evidenceTarget.title}</p>
                {evidencePqcEval && !evidencePqcEval.accepted && (
                  <div
                    className="usf-banner usf-banner--err"
                    role="alert"
                    data-testid="agi-evidence-pqc-rejection"
                  >
                    <strong>Rejeição PQC (Fail-Closed):</strong> {evidencePqcEval.reasonPtBr}
                  </div>
                )}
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
                  <div className="usf-dl__row">
                    <dt>Assinatura Híbrida PQC (Ed25519 + ML-DSA-65)</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-pqc-hybrid">
                      <span
                        className={getCryptoStatusBadgeClass(pqcStatus)}
                        data-crypto-status={pqcStatus}
                      >
                        {formatCryptoStatusPtBr(pqcStatus)}
                      </span>{' '}
                      <span data-testid="agi-evidence-pqc-scheme">
                        {evidenceTarget.signature_scheme ?? 'Ed25519 + ML-DSA-65'}
                      </span>{' '}
                      <span>
                        Ed25519: {formatCryptoStatusPtBr(pqc?.ed25519_status ?? 'MISSING')}
                        {pqc?.ed25519_key_id ? ` (${pqc.ed25519_key_id})` : ''} · ML-DSA-65:{' '}
                        {formatCryptoStatusPtBr(pqc?.ml_dsa_65_status ?? 'MISSING')}
                        {pqc?.ml_dsa_65_key_id ? ` (${pqc.ml_dsa_65_key_id})` : ''}
                      </span>
                    </dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Proveniência C2PA</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-c2pa">
                      <span
                        className={getCryptoStatusBadgeClass(provStatus.c2pa)}
                        data-crypto-status={provStatus.c2pa}
                      >
                        {formatCryptoStatusPtBr(provStatus.c2pa)}
                      </span>
                      {prov?.c2pa_manifest_id ? ` · ${prov.c2pa_manifest_id}` : ''}
                    </dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Âncora Rekor</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-rekor">
                      <span
                        className={getCryptoStatusBadgeClass(provStatus.rekor)}
                        data-crypto-status={provStatus.rekor}
                      >
                        {formatCryptoStatusPtBr(provStatus.rekor)}
                      </span>
                      {prov?.rekor_log_index !== undefined
                        ? ` · logIndex #${prov.rekor_log_index}`
                        : ''}
                      {prov?.rekor_log_id ? ` · ${prov.rekor_log_id}` : ''}
                    </dd>
                  </div>
                  <div className="usf-dl__row">
                    <dt>Referência C2PA / Rekor</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-c2pa-rekor">
                      {evidenceTarget.c2pa_rekor_ref ?? 'NÃO_INFORMADO (somente leitura)'}
                    </dd>
                  </div>
                  {activeEvidenceSignatures && (
                    <>
                      <div className="usf-dl__row">
                        <dt>Assinatura Ed25519</dt>
                        <dd>
                          <span
                            className={getSignatureBadgeClass(
                              activeEvidenceSignatures.ed25519_status,
                            )}
                            data-testid="agi-evidence-ed25519-status"
                          >
                            {activeEvidenceSignatures.ed25519_status}
                          </span>
                        </dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Assinatura PQC ML-DSA-65</dt>
                        <dd>
                          <span
                            className={getSignatureBadgeClass(
                              activeEvidenceSignatures.ml_dsa_65_status,
                            )}
                            data-testid="agi-evidence-mldsa65-status"
                          >
                            {activeEvidenceSignatures.ml_dsa_65_status}
                          </span>
                        </dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Cadeia C2PA (Manifesto)</dt>
                        <dd className="usf-mono" data-testid="agi-evidence-c2pa-manifest">
                          {activeEvidenceSignatures.c2pa_manifest_id ?? 'AUSENTE (fail-closed)'}
                        </dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Log de Transparência Rekor</dt>
                        <dd
                          className="usf-mono ovb-tabular-nums"
                          data-testid="agi-evidence-rekor-index"
                        >
                          {activeEvidenceSignatures.rekor_log_index !== undefined
                            ? `#${activeEvidenceSignatures.rekor_log_index}`
                            : 'AUSENTE (fail-closed)'}
                        </dd>
                      </div>
                    </>
                  )}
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

                <div aria-live="polite" data-testid="agi-evidence-copy-live">
                  <UsfActionBanner
                    feedback={evidenceCopyFeedback}
                    testId="agi-evidence-copy-feedback"
                  />
                </div>

                <pre className="usf-pre" data-testid="agi-evidence-jcs-pre">
                  {evidenceJcs.canonicalJson}
                </pre>
              </div>
            );
          })()}
      </AgiModal>

      {/* ================================================================
          MODAL 4: agi-model-promotion (O-06 48/48 + diff de hash + ConfirmDialog 2 etapas)
         ================================================================ */}
      <AgiModal
        open={activeModal === 'agi-model-promotion'}
        title="ModelRegistry · Propor pin / promote / resolve (Etapa 1/2)"
        tag={promoFreezeAuthorized ? 'Freeze Gate: AUTHORIZED' : 'Freeze Gate: NOT_AUTHORIZED'}
        testId="usf-modal-agi-model-promotion"
        busy={isPromoBusy}
        onClose={() => {
          if (!isPromoBusy) {
            setPromoStep2Open(false);
            setPromoStep2Confirmed(false);
            setActiveModal(null);
          }
        }}
      >
        <form onSubmit={handleModelPromotionSubmit} className="usf-stack" aria-busy={isPromoBusy}>
          <UsfBusyFieldset busy={isPromoBusy} testId="fieldset-agi-model-promotion">
            <p className="ovb-text-muted">
              Fluxo bloqueado por padrão: exige tau=VERIFIED, O-06 (48/48), Freeze Gate: AUTHORIZED,
              revisão explícita do diff de hash e ConfirmDialog de 2 etapas. A UI possui Sem
              autoridade de segurança (USF-FND-003).
            </p>

            {!isTauVerified && (
              <div
                className="usf-banner usf-banner--err"
                role="alert"
                data-testid="agi-promo-tau-lock-banner"
              >
                <strong>Promoção travada: tau={effectiveSnapshotTau} (exigido tau=VERIFIED)</strong>
              </div>
            )}

            <dl className="usf-dl" data-testid="agi-promo-guard-summary">
              <div className="usf-dl__row">
                <dt>Portão O-06 (48/48)</dt>
                <dd data-testid="agi-promo-o06-status">
                  <span
                    className={
                      promoO06Passed ? 'usf-badge usf-badge--ok' : 'usf-badge usf-badge--err'
                    }
                  >
                    {promoO06Passed ? 'O-06: 48/48 APROVADO' : 'O-06: BLOQUEADO (< 48/48)'}
                  </span>
                </dd>
              </div>
              <div className="usf-dl__row">
                <dt>Freeze Gate</dt>
                <dd data-testid="agi-promo-freeze-status">
                  <span
                    className={
                      promoFreezeAuthorized ? 'usf-badge usf-badge--ok' : 'usf-badge usf-badge--err'
                    }
                  >
                    {promoFreezeAuthorized ? 'AUTHORIZED' : 'Freeze Gate: NOT_AUTHORIZED'}
                  </span>
                </dd>
              </div>
              <div className="usf-dl__row" data-testid="agi-promo-hash-diff">
                <dt>Diff de Hash (current_hash → candidate_hash)</dt>
                <dd className="usf-mono">
                  <div>
                    Atual:{' '}
                    <span data-testid="agi-promo-current-hash">
                      {promoGuard?.current_hash ?? 'INDISPONIVEL_FAIL_CLOSED'}
                    </span>
                  </div>
                  <div>
                    Candidato:{' '}
                    <span data-testid="agi-promo-candidate-hash">
                      {promoGuard?.candidate_hash ?? 'INDISPONIVEL_FAIL_CLOSED'}
                    </span>
                  </div>
                </dd>
              </div>
            </dl>

            <div className="usf-inspector" data-testid="agi-model-hash-delta-diff">
              <span className="usf-mono-caption">
                Hash Delta Diff: atual ({modelHashDelta.currentModelId}) → candidato (
                {modelHashDelta.candidateModelId}) · O-06:{' '}
                {snapshot?.evaluation.o06_checklist
                  ? `${snapshot.evaluation.o06_checklist.passed_count}/${snapshot.evaluation.o06_checklist.total_count}`
                  : promoO06Passed
                    ? '48/48'
                    : 'AUSENTE'}
              </span>
              <pre className="usf-pre">
                {`- ${modelHashDelta.currentDigest}\n+ ${modelHashDelta.candidateDigest}`}
              </pre>
            </div>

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
                <option value="rollback">rollback (reverter versão ativa)</option>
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

            <label className="usf-actions">
              <input
                type="checkbox"
                checked={promoTwoStepConfirmed}
                data-testid="input-agi-model-two-step"
                onChange={(e) => setPromoTwoStepConfirmed(e.target.checked)}
              />
              <span>
                Etapa 2 (ConfirmDialog): revisei o hash delta diff e confirmo avaliação fail-closed.
              </span>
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
                onClick={() => {
                  setPromoStep2Open(false);
                  setPromoStep2Confirmed(false);
                  setActiveModal(null);
                }}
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
                {isPromoBusy ? 'Validando…' : 'Revisar e Confirmar (Etapa 1/2)'}
              </Button>
            </div>
          </UsfBusyFieldset>
        </form>
      </AgiModal>

      {/* ConfirmDialog Etapa 2/2: agi-model-promotion */}
      <AgiModal
        open={activeModal === 'agi-model-promotion' && promoStep2Open}
        title="ConfirmDialog · Promoção no ModelRegistry (Etapa 2/2)"
        tag={promoFreezeAuthorized ? 'O-06 · AUTHORIZED' : 'BLOQUEADO FAIL-CLOSED'}
        testId="usf-modal-agi-model-promotion-confirm"
        busy={isPromoBusy}
        onClose={() => {
          if (!isPromoBusy) {
            setPromoStep2Open(false);
            setPromoStep2Confirmed(false);
          }
        }}
      >
        <div className="usf-stack">
          <p className="ovb-text-muted">
            Revise o diff de hash e os portões normativos antes de confirmar. O envio permanece
            bloqueado por padrão sem O-06 (48/48), Freeze Gate: AUTHORIZED e confirmação explícita
            da etapa 2.
          </p>
          <dl className="usf-dl">
            <div className="usf-dl__row">
              <dt>Modelo / Operação</dt>
              <dd className="usf-mono">
                {promoModelId} · {promoOp} ({promoExpressivity})
              </dd>
            </div>
            <div className="usf-dl__row">
              <dt>current_hash</dt>
              <dd className="usf-mono">{promoGuard?.current_hash ?? 'INDISPONIVEL_FAIL_CLOSED'}</dd>
            </div>
            <div className="usf-dl__row">
              <dt>candidate_hash</dt>
              <dd className="usf-mono">
                {promoGuard?.candidate_hash ?? 'INDISPONIVEL_FAIL_CLOSED'}
              </dd>
            </div>
            <div className="usf-dl__row">
              <dt>O-06 (48/48)</dt>
              <dd className="usf-mono">{promoO06Passed ? '48/48 APROVADO' : 'BLOQUEADO'}</dd>
            </div>
            <div className="usf-dl__row">
              <dt>Freeze Gate</dt>
              <dd className="usf-mono">
                {promoFreezeAuthorized ? 'AUTHORIZED' : 'Freeze Gate: NOT_AUTHORIZED'}
              </dd>
            </div>
          </dl>
          <label className="usf-actions">
            <input
              type="checkbox"
              checked={promoStep2Confirmed}
              disabled={isPromoBusy}
              data-testid="input-agi-promo-step2-confirm"
              onChange={(e) => setPromoStep2Confirmed(e.target.checked)}
            />
            <span>
              Confirmo a etapa 2 após revisar current_hash → candidate_hash e os portões O-06
              (48/48) e Freeze Gate.
            </span>
          </label>
          <div className="usf-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="btn-cancel-agi-model-promotion-step2"
              onClick={() => {
                setPromoStep2Open(false);
                setPromoStep2Confirmed(false);
              }}
            >
              Voltar (Etapa 1)
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              disabled={!promoStep2CanSubmit}
              data-testid="btn-confirm-agi-model-promotion-step2"
              onClick={handleModelPromotionConfirmStep2}
            >
              Confirmar Envio (Etapa 2/2)
            </Button>
          </div>
        </div>
      </AgiModal>
    </div>
  );
}
