import {
  Button,
  buildUsfStudioUrl,
  createUsfStudioEpistemicRecord,
  DigestField,
  EpistemicTauBadge,
  isUsfStudioSearch,
  registerArkheElements,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  Activity,
  AlertTriangle,
  Archive,
  Brain,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  GitBranch,
  KeyRound,
  Landmark,
  Layers,
  Link2,
  Network,
  Play,
  Scale,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import { cn } from '../lib/cn';
import { copyToClipboardSafe, downloadTextFile } from './browser-io';
import { DOCS_URLS } from './docs-links';
import { UsfAgiStudioPanel } from './UsfAgiStudioPanel';
import { isUsfAgiViewId, type UsfAgiModalId } from './usf-agi-model';
import {
  EmptyTableRow,
  UsfActionBanner,
  type UsfActionFeedback,
  useClipboardFeedback,
} from './usf-studio-feedback';
import {
  attemptTemporaryCleanup,
  buildConformanceReport,
  buildUsfStudioAuditBundle,
  buildUsfStudioSearch,
  buildXcfExportJson,
  CANONICAL_DELEGATION_GRANT,
  createSimulatedEscapeEntry,
  detectDependencyCycles,
  evaluateUsfAcMatrixTelemetry,
  exportUsfBundleRfc8785Jcs,
  filterNegativeVectors,
  filterXcfFindings,
  INITIAL_ARTIFACTS,
  INITIAL_CONFORMANCE_TESTS,
  INITIAL_NEGATIVE_VECTORS,
  INITIAL_PROJECTIONS,
  INITIAL_QUARANTINE_RECORDS,
  INITIAL_SYSCALL_TRACE,
  INITIAL_TEMPORARY_LEASES,
  INITIAL_WORM_RECORDS,
  parseUsfViewParam,
  resolveNegativeVectorDetail,
  resolveNextUsfNavIndex,
  resolveUsfConnectivityTauState,
  resolveXcfFindingDetail,
  simulateRpcValidation,
  simulateTrustLifecycle,
  submitUsfRequestFailClosed,
  USF_API_SUBMISSION_ENDPOINT,
  USF_AUTHORITY_BANNER,
  USF_CONFORMANCE_PROFILES,
  USF_CREDENTIAL_POLICIES,
  USF_FHS_MATRIX,
  USF_HIERARCHY_PATHS,
  USF_IDEMPOTENCY_STAGES,
  USF_ISOLATION_DIMENSIONS,
  USF_LAB_FAMILIES,
  USF_LABS_CATALOG,
  USF_NORMATIVE_GATES,
  USF_PRINCIPALS_MATRIX,
  USF_REVOCATION_EFFECTS,
  USF_RPC_CRITERIA,
  USF_RPC_ENVELOPE_PRESETS,
  USF_RPC_ERROR_CODES,
  USF_RPC_OPERATIONS,
  USF_SUBMISSION_SCHEMA_VERSION,
  USF_TELEMETRY_POLICY_AUTHORITY_REF,
  USF_TRUST_DOMAINS,
  USF_TRUST_TESTS,
  USF_VIEW_BY_ID,
  USF_VIEWS,
  USF_XCF_FINDINGS,
  type UsfArtifactRecord,
  type UsfAtomicPublishFormField,
  type UsfClientTauClaim,
  type UsfConformanceTest,
  type UsfFhsCategory,
  type UsfFilterCriteria,
  type UsfFsTestCategory,
  type UsfLabFamily,
  type UsfLabRecord,
  type UsfNegativeVector,
  type UsfNegBucket,
  type UsfNormativeGateId,
  type UsfProfileId,
  type UsfProjectionFormField,
  type UsfProjectionModality,
  type UsfProjectionRecord,
  type UsfPublishSimulationMode,
  type UsfQuarantineRecord,
  type UsfReconcileFormField,
  type UsfReconciliationOutcome,
  type UsfRpcEnvelopePresetId,
  type UsfRpcValidationCase,
  type UsfSubmissionOutcome,
  type UsfSubmissionTransport,
  type UsfSyscallTraceEntry,
  type UsfTemporaryLeaseRecord,
  type UsfVerifiedBackendReceipt,
  type UsfViewId,
  type UsfWormRecord,
  type UsfXcfFinding,
  type UsfXcfSeverity,
  validateUsfAtomicPublishForm,
  validateUsfProjectionForm,
  validateUsfReconcileForm,
  validateUsfRpcEnvelopeContract,
} from './usf-studio-model';
import { useModalFocusTrap } from './verification/shared-ui';
import type { VerifierMode } from './verifier-mode';

export interface UsfStudioViewProps {
  /** Callback opcional para alternar entre o USF P7 Studio e outros modos do verificador/cockpit. */
  onNavigateMode?: (mode: VerifierMode) => void;
  /** Visão inicial ou controlada dentre as telas do USF P7 Studio. */
  initialView?: UsfViewId;
  /** Callback opcional acionado quando a visão ativa do USF P7 Studio muda. */
  onViewChange?: (view: UsfViewId) => void;
  /** Snapshot/pacote externo opcional para validação fail-closed do exportador RFC 8785 JCS. */
  auditBundleOverride?: unknown;
  /** Snapshot externo opcional de telemetria viva `UsfAcMatrixTelemetryV1` (`AC-01..AC-16` / `LAB-01..LAB-25`). */
  acMatrixTelemetryOverride?: unknown;
  /** Timestamp UTC opcional (`nowUtc`) para avaliação determinística de TTL da telemetria viva. */
  telemetryNowUtcOverride?: string;
  /** Snapshot externo opcional da AGI (`UsfAgiSnapshotV1`) validado em modo fail-closed. */
  agiSnapshotOverride?: unknown;
  /** Timestamp UTC opcional (`nowUtc`) para avaliação determinística de TTL do snapshot AGI. */
  agiNowUtcOverride?: string;
  /** Solicitação externa opcional para abrir um dos 4 modais fail-closed via Command Palette. */
  requestedAgiModal?: { readonly id: UsfAgiModalId; readonly nonce: number } | null;
  /** Endpoint backend USF para verificação fail-closed sob regra FC-10 (padrão `/api/usf`). */
  usfApiEndpoint?: string;
  /** Transporte injetável para submissão ao `/api/usf` sob regra fail-closed FC-10. */
  usfSubmissionTransport?: UsfSubmissionTransport;
  /** Callback acionado exclusivamente após aceitação criptograficamente verificada pelo backend. */
  onUsfDispatched?: (receipt: UsfVerifiedBackendReceipt) => void;
  /** Rótulo `τ` declarado localmente para auditoria adversarial `ADV-SA-02` / `FC-10` (nunca aceito como VERIFIED). */
  clientClaimedTauOverride?: UsfClientTauClaim;
}

interface UsfModalProps {
  open: boolean;
  title: string;
  tag?: string;
  testId: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}

function UsfModal({ open, title, tag, testId, onClose, children, footer }: UsfModalProps) {
  const modalRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const titleId = useId();

  useModalFocusTrap({
    open,
    containerRef: modalRef,
    initialFocusRef: closeBtnRef,
    onClose,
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
              {tag && <span className="ovb-recovery-modal__tag">{tag}</span>}
            </div>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="ovb-recovery-modal__close"
            aria-label="Fechar"
            data-testid={`${testId}-close`}
            onClick={onClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>
        <div className="ovb-recovery-modal__body usf-modal__body">{children}</div>
        {footer && <div className="ovb-recovery-modal__footer">{footer}</div>}
      </div>
    </div>
  );
}

type ActiveModalState =
  | null
  | { kind: 'new-execution' }
  | { kind: 'contract-v02' }
  | { kind: 'contract-i5' }
  | { kind: 'rpc-envelope-dbg' }
  | { kind: 'simulate-escape' }
  | { kind: 'request-projection' }
  | { kind: 'revoke-projection'; projectionId: string }
  | { kind: 'atomic-publish' }
  | { kind: 'reconcile-record'; record: UsfQuarantineRecord }
  | { kind: 'test-evidence'; id: string; expected: string; verdict: string }
  | { kind: 'freeze-gate' }
  | { kind: 'conformance-report' }
  | { kind: 'xcf-blockers' }
  | { kind: 'xcf-derived-tests' }
  | { kind: 'delegation-grant' }
  | { kind: 'trust-sim' }
  | { kind: 'rpc-errors' }
  | { kind: 'rpc-sim' };

function getViewIcon(id: UsfViewId) {
  switch (id) {
    case 'workspace':
      return <Layers size={15} aria-hidden="true" />;
    case 'dependency-graph':
      return <GitBranch size={15} aria-hidden="true" />;
    case 'execution-debugger':
      return <Activity size={15} aria-hidden="true" />;
    case 'policy-mount':
      return <ShieldCheck size={15} aria-hidden="true" />;
    case 'artifacts-worm':
      return <Archive size={15} aria-hidden="true" />;
    case 'conformance':
      return <CheckCircle2 size={15} aria-hidden="true" />;
    case 'xcf-review':
      return <AlertTriangle size={15} aria-hidden="true" />;
    case 'trust-identity':
      return <KeyRound size={15} aria-hidden="true" />;
    case 'ipc-rpc':
      return <Network size={15} aria-hidden="true" />;
    case 'agi-cognition':
      return <Brain size={15} aria-hidden="true" />;
    case 'agi-execution':
      return <ShieldAlert size={15} aria-hidden="true" />;
    case 'agi-evaluation':
      return <Scale size={15} aria-hidden="true" />;
    case 'agi-governance':
      return <Landmark size={15} aria-hidden="true" />;
  }
}

export function UsfStudioView({
  onNavigateMode,
  initialView,
  onViewChange,
  auditBundleOverride,
  acMatrixTelemetryOverride,
  telemetryNowUtcOverride,
  agiSnapshotOverride,
  agiNowUtcOverride,
  requestedAgiModal,
  usfApiEndpoint,
  usfSubmissionTransport,
  onUsfDispatched,
  clientClaimedTauOverride,
}: UsfStudioViewProps = {}) {
  const { announce } = useLiveAnnouncer();
  const { catalog } = useLocale();
  const usfCopy = catalog.app.workflows.usfStudio;
  const {
    feedback: clipboardFeedback,
    copyText: copyWithFeedback,
    clearFeedback: clearClipboardFeedback,
  } = useClipboardFeedback({
    copiedMessage: usfCopy.copiedFeedback,
    failedMessage: usfCopy.copyFailedFeedback,
  });

  const [uncontrolledView, setUncontrolledView] = useState<UsfViewId>(
    () =>
      initialView ??
      (typeof window !== 'undefined' ? parseUsfViewParam(window.location.search) : null) ??
      'workspace',
  );
  const isControlledView = initialView !== undefined && onViewChange !== undefined;
  const activeView: UsfViewId = isControlledView ? initialView : uncontrolledView;
  const railButtonRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const updateActiveView = useCallback(
    (viewId: UsfViewId) => {
      if (!isControlledView) {
        setUncontrolledView(viewId);
      }
      onViewChange?.(viewId);
    },
    [isControlledView, onViewChange],
  );
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine,
  );
  const [modal, setModal] = useState<ActiveModalState>(null);
  const [projFormError, setProjFormError] = useState<{
    summary: string;
    fields: Readonly<Partial<Record<UsfProjectionFormField, string>>>;
  } | null>(null);
  const [pubFormError, setPubFormError] = useState<{
    summary: string;
    fields: Readonly<Partial<Record<UsfAtomicPublishFormField, string>>>;
  } | null>(null);
  const [reconcileFormError, setReconcileFormError] = useState<{
    summary: string;
    fields: Readonly<Partial<Record<UsfReconcileFormField, string>>>;
  } | null>(null);

  useEffect(() => {
    registerArkheElements();
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handleOnline = () => {
      setIsOnline(true);
      announce('Conexão restaurada no USF P7 Studio.', 'polite');
    };
    const handleOffline = () => {
      setIsOnline(false);
      announce(
        'Conexão offline detectada. Telemetria degradada para HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE).',
        'polite',
      );
    };
    setIsOnline(window.navigator.onLine);
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, [announce]);

  // Tela 1: Workspace (25 labs)
  const [familyFilter, setFamilyFilter] = useState<'ALL' | UsfLabFamily>('ALL');
  const [labSearch, setLabSearch] = useState('');
  const [selectedLabId, setSelectedLabId] = useState<string>('USF-SYS-002');
  const [activeExecutionsCount, setActiveExecutionsCount] = useState(3);
  const [newExecLabId, setNewExecLabId] = useState('USF-EXEC-002');
  const [newExecProfile, setNewExecProfile] = useState('prof-c4-strict');
  const [usfSubmissionOutcome, setUsfSubmissionOutcome] = useState<UsfSubmissionOutcome | null>(
    null,
  );
  const [usfSubmissionBusy, setUsfSubmissionBusy] = useState(false);
  const [usfDispatchCount, setUsfDispatchCount] = useState(0);
  const hasBackendSubmissionContract =
    usfSubmissionTransport !== undefined ||
    usfApiEndpoint !== undefined ||
    onUsfDispatched !== undefined ||
    clientClaimedTauOverride !== undefined;

  // Tela 2: Grafo de Dependências
  const [graphSelectedId, setGraphSelectedId] = useState<string>('USF-SYS-002');
  const [i5ValidationMsg, setI5ValidationMsg] = useState<string | null>(null);
  const cycleCheck = useMemo(() => detectDependencyCycles(USF_LABS_CATALOG), []);

  // Tela 3: Debugger USF-EXEC-002
  const [debuggerTab, setDebuggerTab] = useState<'dimensions' | 'trace'>('dimensions');
  const [syscallTrace, setSyscallTrace] =
    useState<readonly UsfSyscallTraceEntry[]>(INITIAL_SYSCALL_TRACE);
  const [escapeSimSeq, setEscapeSimSeq] = useState(1);

  // Tela 4: Policy & Mount Manager
  const [policyTab, setPolicyTab] = useState<'hierarchy' | 'projections' | 'fhs' | 'leases'>(
    'hierarchy',
  );
  const [policyInspector, setPolicyInspector] = useState<{
    subtitle: string;
    title: string;
    rows: readonly [string, string][];
    note: string;
  }>({
    subtitle: 'Descritor Lógico (FS-ADR-001)',
    title: '/usf/artifacts/',
    rows: [
      ['storage_class', 'DURABLE_IMMUTABLE'],
      ['retention_policy', 'Imutável por conteúdo'],
      ['deletion_authority', 'Bloqueado (somente política de ciclo de vida)'],
      ['integrity_algorithm', 'SHA-256'],
    ],
    note: 'Proibição normativa: a semântica de persistência nunca pode ser inferida apenas pelo caminho físico.',
  });
  const [projections, setProjections] =
    useState<readonly UsfProjectionRecord[]>(INITIAL_PROJECTIONS);
  const [projSeq, setProjSeq] = useState(8846);
  const [projModality, setProjModality] = useState<UsfProjectionModality>(
    'READ_ONLY_ARTIFACT_PROJECTION',
  );
  const [projExec, setProjExec] = useState('exec-9925');
  const [projSource, setProjSource] = useState('art-seccomp-prof');
  const [projLimits, setProjLimits] = useState('RO · 256 MiB · TTL 30m');
  const [projPolicy, setProjPolicy] = useState('pol-dec-4031');
  const [blindMountAlert, setBlindMountAlert] = useState(false);
  const [fhsFilter, setFhsFilter] = useState<'ALL' | UsfFhsCategory>('ALL');
  const [leases, setLeases] =
    useState<readonly UsfTemporaryLeaseRecord[]>(INITIAL_TEMPORARY_LEASES);
  const [pidReuseAlert, setPidReuseAlert] = useState(false);
  const [leaseBanner, setLeaseBanner] = useState<UsfActionFeedback | null>(null);

  // Tela 5: Artefatos e Evidências WORM
  const [wormTab, setWormTab] = useState<'artifacts' | 'worm' | 'quarantine'>('artifacts');
  const [artifacts, setArtifacts] = useState<readonly UsfArtifactRecord[]>(INITIAL_ARTIFACTS);
  const [wormRecords, setWormRecords] = useState<readonly UsfWormRecord[]>(INITIAL_WORM_RECORDS);
  const [quarantineRecords, setQuarantineRecords] = useState<readonly UsfQuarantineRecord[]>(
    INITIAL_QUARANTINE_RECORDS,
  );
  const [selectedArtifact, setSelectedArtifact] = useState<UsfArtifactRecord>(INITIAL_ARTIFACTS[0]);
  const [gcAlertOpen, setGcAlertOpen] = useState(false);
  const [, setWormSeq] = useState(91);
  const [pubName, setPubName] = useState('kernel-patch-v0.3.bin');
  const [pubDigest, setPubDigest] = useState(
    'sha256:4a91f0c2e8b173d495a6e2c1840f3b7d9a2c5e8f1b4d6a9c0e3f7b2a5d8c90aa',
  );
  const [pubMode, setPubMode] = useState<UsfPublishSimulationMode>('SUCCESS');
  const [pubResultBadge, setPubResultBadge] = useState<'PUBLISHED' | 'REJECTED' | 'UNKNOWN' | null>(
    null,
  );
  const [reconcileOutcome, setReconcileOutcome] =
    useState<UsfReconciliationOutcome>('EFFECT_CONFIRMED');
  const [reconcileProof, setReconcileProof] = useState('rcpt:sha256:9912c0a1...44f0');

  // Tela 6: Executor de Conformidade
  const [confTab, setConfTab] = useState<'fs' | 'neg' | 'profiles'>('fs');
  const [fsTests, setFsTests] = useState<readonly UsfConformanceTest[]>(INITIAL_CONFORMANCE_TESTS);
  const [fsCatFilter, setFsCatFilter] = useState<'ALL' | UsfFsTestCategory>('ALL');
  const [negVectors, setNegVectors] =
    useState<readonly UsfNegativeVector[]>(INITIAL_NEGATIVE_VECTORS);
  const [negFilter, setNegFilter] = useState<UsfFilterCriteria<UsfNegBucket>>({
    category: 'ALL',
    normativeGate: 'ALL',
    search: '',
  });
  const [selectedNegId, setSelectedNegId] = useState<string | null>(null);
  const [reportProfile, setReportProfile] = useState<UsfProfileId>('USF-C4-SECURITY');

  // Tela 7: Revisão XCF-001..009
  const [xcfFilter, setXcfFilter] = useState<UsfFilterCriteria<UsfXcfSeverity>>({
    category: 'ALL',
    normativeGate: 'ALL',
    search: '',
  });
  const [selectedXcf, setSelectedXcf] = useState<UsfXcfFinding | null>(null);
  const [reviewedXcfIds, setReviewedXcfIds] = useState<ReadonlySet<string>>(() => new Set());
  const [xcfExportPreview, setXcfExportPreview] = useState<string | null>(null);

  // Tela 8: Trust & Identidade
  const [trustTab, setTrustTab] = useState<'principals' | 'roots' | 'tests'>('principals');
  const [trustSimAction, setTrustSimAction] = useState<'rotate' | 'revoke'>('rotate');
  const [trustSimOutput, setTrustSimOutput] = useState<string | null>(null);

  // Tela 9: Protocolo IPC/RPC
  const [rpcTab, setRpcTab] = useState<'envelope' | 'transfer' | 'limits'>('envelope');
  const [rpcPresetId, setRpcPresetId] = useState<UsfRpcEnvelopePresetId>('exec');
  const [idemStep, setIdemStep] = useState<number>(4);
  const [idemCrashedUnknown, setIdemCrashedUnknown] = useState<boolean>(false);
  const [rpcSimCase, setRpcSimCase] = useState<UsfRpcValidationCase>('ok');
  const [rpcSimOutput, setRpcSimOutput] = useState<string | null>(null);

  const filteredLabs = useMemo(() => {
    const q = labSearch.trim().toLowerCase();
    return USF_LABS_CATALOG.filter((lab) => {
      if (familyFilter !== 'ALL' && lab.family !== familyFilter) return false;
      if (!q) return true;
      return (
        lab.id.toLowerCase().includes(q) ||
        lab.name.toLowerCase().includes(q) ||
        lab.scope.toLowerCase().includes(q)
      );
    });
  }, [familyFilter, labSearch]);

  const selectedLab: UsfLabRecord = useMemo(
    () => USF_LABS_CATALOG.find((l) => l.id === selectedLabId) ?? USF_LABS_CATALOG[0],
    [selectedLabId],
  );

  const graphSelectedLab: UsfLabRecord = useMemo(
    () => USF_LABS_CATALOG.find((l) => l.id === graphSelectedId) ?? USF_LABS_CATALOG[0],
    [graphSelectedId],
  );

  const blockedSyscallCount = useMemo(
    () => syscallTrace.filter((entry) => !entry.allowed).length,
    [syscallTrace],
  );

  const filteredFhsRows = useMemo(
    () =>
      fhsFilter === 'ALL'
        ? USF_FHS_MATRIX
        : USF_FHS_MATRIX.filter((row) => row.category === fhsFilter),
    [fhsFilter],
  );

  const activeQuarantineCount = useMemo(
    () =>
      quarantineRecords.filter(
        (rec) =>
          rec.state === 'EFFECT_UNKNOWN_QUARANTINED' || rec.state === 'RECONCILIATION_REQUIRED',
      ).length,
    [quarantineRecords],
  );

  const fsPassCount = useMemo(() => fsTests.filter((t) => t.verdict === 'PASS').length, [fsTests]);

  const negPassCount = useMemo(
    () => negVectors.filter((v) => v.verdict === 'PASS').length,
    [negVectors],
  );

  const filteredFsTests = useMemo(
    () =>
      fsCatFilter === 'ALL' ? fsTests : fsTests.filter((test) => test.category === fsCatFilter),
    [fsTests, fsCatFilter],
  );

  const filteredNegVectors = useMemo(
    () => filterNegativeVectors(negVectors, negFilter),
    [negVectors, negFilter],
  );

  const selectedNegDetail = useMemo(() => {
    if (!selectedNegId) return null;
    const found = negVectors.find((vec) => vec.id === selectedNegId);
    return found ? resolveNegativeVectorDetail(found) : null;
  }, [negVectors, selectedNegId]);

  const conformanceReport = useMemo(
    () => buildConformanceReport(reportProfile, fsTests, negVectors),
    [reportProfile, fsTests, negVectors],
  );

  const filteredXcf = useMemo(() => filterXcfFindings(USF_XCF_FINDINGS, xcfFilter), [xcfFilter]);

  const selectedXcfDetail = useMemo(
    () => (selectedXcf ? resolveXcfFindingDetail(selectedXcf, reviewedXcfIds) : null),
    [selectedXcf, reviewedXcfIds],
  );

  const activeRpcPreset = useMemo(
    () => USF_RPC_ENVELOPE_PRESETS.find((p) => p.id === rpcPresetId) ?? USF_RPC_ENVELOPE_PRESETS[0],
    [rpcPresetId],
  );

  const activeRpcContractCheck = useMemo(
    () => validateUsfRpcEnvelopeContract(activeRpcPreset.envelope),
    [activeRpcPreset],
  );

  const epistemicTauRecord = useMemo(
    () =>
      createUsfStudioEpistemicRecord({
        freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
        policyAuthorityId: USF_AUTHORITY_BANNER.policyAuthorityId,
        activeView,
        quarantinedCount: activeQuarantineCount,
        reportDigest: conformanceReport.report_digest,
      }),
    [activeQuarantineCount, activeView, conformanceReport.report_digest],
  );

  const auditBundle = useMemo(
    () =>
      buildUsfStudioAuditBundle({
        activeView,
        profile: reportProfile,
        fsTests,
        negVectors,
        reviewedXcfIds,
        quarantineActiveCount: activeQuarantineCount,
      }),
    [activeQuarantineCount, activeView, fsTests, negVectors, reportProfile, reviewedXcfIds],
  );

  const effectiveAuditBundle: unknown =
    auditBundleOverride !== undefined ? auditBundleOverride : auditBundle;

  const jcsExportState = useMemo(
    () => exportUsfBundleRfc8785Jcs(effectiveAuditBundle),
    [effectiveAuditBundle],
  );

  const acMatrixEvaluation = useMemo(
    () => evaluateUsfAcMatrixTelemetry(acMatrixTelemetryOverride, telemetryNowUtcOverride),
    [acMatrixTelemetryOverride, telemetryNowUtcOverride],
  );

  const connectivityTauState = useMemo(
    () => resolveUsfConnectivityTauState(isOnline, acMatrixEvaluation.status),
    [isOnline, acMatrixEvaluation.status],
  );

  const acTelemetrySummary = useMemo(() => {
    const snap = acMatrixEvaluation.snapshot;
    if (acMatrixEvaluation.status !== 'VERIFIED' || !snap) {
      return null;
    }
    const passedAcCount = snap.ac_gates.filter((gate) => gate.verdict === 'PASS').length;
    const implementedLabCount = snap.labs.filter((lab) => lab.implemented).length;
    const declaredLabCount = snap.labs.length - implementedLabCount;
    return {
      snapshot: snap,
      passedAcCount,
      totalAcCount: snap.ac_gates.length,
      implementedLabCount,
      declaredLabCount,
      totalLabCount: snap.labs.length,
    };
  }, [acMatrixEvaluation]);

  const handleDownloadAuditBundle = useCallback(() => {
    if (!jcsExportState.ok) {
      announce(jcsExportState.reason, 'assertive');
      return;
    }
    downloadTextFile(
      jcsExportState.filename,
      jcsExportState.canonicalJson,
      'application/json;charset=utf-8',
    );
    announce(
      `${usfCopy.exportedAuditFeedback} (${jcsExportState.rfc} · SHA-256 ${jcsExportState.sha256Hex.slice(0, 12)}…)`,
      'polite',
    );
  }, [announce, jcsExportState, usfCopy.exportedAuditFeedback]);

  const handleCopyAuditBundleJcs = useCallback(async () => {
    if (!jcsExportState.ok) {
      announce(jcsExportState.reason, 'assertive');
      return;
    }
    await copyWithFeedback(jcsExportState.canonicalJson);
  }, [announce, copyWithFeedback, jcsExportState]);

  const handleJumpToXcf = useCallback(
    (xcfId: string) => {
      const target = USF_XCF_FINDINGS.find((item) => item.id === xcfId);
      if (!target) return;
      updateActiveView('xcf-review');
      setXcfFilter({ category: 'ALL', normativeGate: 'ALL', search: '' });
      setSelectedXcf(target);
      announce(`Inspecionando achado cruzado ${target.id}: ${target.title}.`, 'polite');
    },
    [announce, updateActiveView],
  );

  const handleJumpToNeg = useCallback(
    (negId: string) => {
      const target = negVectors.find((item) => item.id === negId);
      if (!target) return;
      updateActiveView('conformance');
      setConfTab('neg');
      setNegFilter({ category: 'ALL', normativeGate: 'ALL', search: '' });
      setSelectedNegId(target.id);
      announce(`Inspecionando vetor negativo ${target.id}: ${target.description}.`, 'polite');
    },
    [announce, negVectors, updateActiveView],
  );

  const handleCopyJsonPayload = useCallback(
    async (payload: string) => {
      await copyWithFeedback(payload);
    },
    [copyWithFeedback],
  );

  const handleCopyStudioLink = useCallback(async () => {
    const base =
      typeof window !== 'undefined' ? `${window.location.origin}${window.location.pathname}` : '/';
    const url = buildUsfStudioUrl(base, activeView);
    await copyWithFeedback(url);
  }, [activeView, copyWithFeedback]);

  const [copiedDigestKey, setCopiedDigestKey] = useState<string | null>(null);
  const copiedDigestTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copiedDigestTimerRef.current !== null) {
        clearTimeout(copiedDigestTimerRef.current);
      }
    };
  }, []);

  const handleCopyTelemetryDigest = useCallback(
    async (
      digestKey: string,
      digest: string,
      copiedAnnouncement: string,
      failedAnnouncement: string,
    ) => {
      const ok = await copyToClipboardSafe(digest);
      if (ok) {
        setCopiedDigestKey(digestKey);
        if (copiedDigestTimerRef.current !== null) {
          clearTimeout(copiedDigestTimerRef.current);
        }
        copiedDigestTimerRef.current = setTimeout(() => {
          setCopiedDigestKey(null);
          copiedDigestTimerRef.current = null;
        }, 1800);
        announce(copiedAnnouncement, 'polite');
      } else {
        announce(failedAnnouncement, 'assertive');
      }
    },
    [announce],
  );

  const handleDownloadConformanceReport = useCallback(() => {
    downloadTextFile(
      'usf-p7-conformance-report.json',
      JSON.stringify(conformanceReport, null, 2),
      'application/json;charset=utf-8',
    );
    announce(usfCopy.exportedAuditFeedback, 'polite');
  }, [announce, conformanceReport, usfCopy.exportedAuditFeedback]);

  const handleDownloadXcfExport = useCallback(() => {
    const content = xcfExportPreview ?? buildXcfExportJson(reviewedXcfIds);
    downloadTextFile('usf-p7-xcf-review.json', content, 'application/json;charset=utf-8');
    announce(usfCopy.exportedAuditFeedback, 'polite');
  }, [announce, reviewedXcfIds, usfCopy.exportedAuditFeedback, xcfExportPreview]);

  const appendWormRecord = useCallback((operation: string) => {
    setWormSeq((prev) => {
      const next = prev + 1;
      setWormRecords((curr) => [
        {
          id: `evd-2026-0${next}`,
          operation,
          wormClass: 'WORM_PROTECTED',
          timestamp: '2026-12-28T01:32:00Z',
        },
        ...curr,
      ]);
      return next;
    });
  }, []);

  const handleSelectView = useCallback(
    (viewId: UsfViewId) => {
      updateActiveView(viewId);
      if (
        !isControlledView &&
        typeof window !== 'undefined' &&
        isUsfStudioSearch(window.location.search)
      ) {
        const nextSearch = buildUsfStudioSearch(window.location.search, viewId);
        if (nextSearch !== window.location.search) {
          const nextUrl = `${window.location.pathname}${nextSearch}${window.location.hash}`;
          window.history.replaceState(null, '', nextUrl);
        }
      }
      const meta = USF_VIEW_BY_ID.get(viewId);
      if (meta) {
        announce(`Visão selecionada: ${meta.label}`, 'polite');
      }
    },
    [announce, isControlledView, updateActiveView],
  );

  const handleRailKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
      const nextIndex = resolveNextUsfNavIndex(currentIndex, event.key, USF_VIEWS.length);
      if (nextIndex === null) return;
      const nextView = USF_VIEWS[nextIndex];
      if (!nextView) return;

      event.preventDefault();
      railButtonRefs.current[nextIndex]?.focus();
      handleSelectView(nextView.id);
    },
    [handleSelectView],
  );

  const handleNewExecutionSubmit = useCallback(
    async (event: FormEvent) => {
      event.preventDefault();
      if (!hasBackendSubmissionContract) {
        setActiveExecutionsCount((c) => c + 1);
        setModal(null);
        announce(
          `Solicitação de execução isolada para ${newExecLabId} (${newExecProfile}) submetida ao USF-FND-003.`,
          'polite',
        );
        return;
      }

      setUsfSubmissionBusy(true);
      try {
        const outcome = await submitUsfRequestFailClosed(
          {
            schema_version: USF_SUBMISSION_SCHEMA_VERSION,
            endpoint: usfApiEndpoint ?? USF_API_SUBMISSION_ENDPOINT,
            lab_id: newExecLabId,
            isolation_profile: newExecProfile,
            policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
            client_claimed_tau: clientClaimedTauOverride,
            client_source: clientClaimedTauOverride !== undefined ? 'ui-local' : undefined,
          },
          usfSubmissionTransport,
        );
        setUsfSubmissionOutcome(outcome);
        if (outcome.accepted && outcome.dispatched && outcome.tau === 'VERIFIED') {
          setActiveExecutionsCount((c) => c + 1);
          setUsfDispatchCount((c) => c + 1);
          onUsfDispatched?.(outcome.receipt);
          setModal(null);
          announce(outcome.reasonPtBr, 'polite');
        } else {
          // Regra FC-10 (ADV-SA-02): fail-closed com zero despacho; UI permanece bloqueada.
          announce(outcome.reasonPtBr, 'assertive');
        }
      } finally {
        setUsfSubmissionBusy(false);
      }
    },
    [
      announce,
      clientClaimedTauOverride,
      hasBackendSubmissionContract,
      newExecLabId,
      newExecProfile,
      onUsfDispatched,
      usfApiEndpoint,
      usfSubmissionTransport,
    ],
  );

  const handleValidateContractI5 = useCallback(() => {
    const msg = cycleCheck.hasCycle
      ? `Violação I5 detectada: ${cycleCheck.cycles.length} ciclo(s) encontrado(s).`
      : `Contrato I5 válido para ${graphSelectedLab.id}: 0 ciclos em ${cycleCheck.totalNodes} laboratórios (${cycleCheck.totalEdges} arestas).`;
    setI5ValidationMsg(msg);
    announce(msg, 'polite');
  }, [announce, cycleCheck, graphSelectedLab.id]);

  const handleSimulateEscape = useCallback(() => {
    const nextEntry = createSimulatedEscapeEntry(escapeSimSeq);
    setEscapeSimSeq((s) => s + 1);
    setSyscallTrace((prev) => [nextEntry, ...prev]);
    setDebuggerTab('trace');
    setModal(null);
    announce(
      'Tentativa de escape FS-CONF-001 bloqueada pelo Seccomp e registrada no trace.',
      'polite',
    );
  }, [announce, escapeSimSeq]);

  const handleRequestProjection = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      const validation = validateUsfProjectionForm({
        executionId: projExec,
        sourceObject: projSource,
        limits: projLimits,
        policyDecision: projPolicy,
      });
      if (!validation.ok) {
        setProjFormError({
          summary: validation.summary,
          fields: validation.fieldErrors,
        });
        announce(`Submissão bloqueada: ${validation.summary}`, 'assertive');
        return;
      }

      setProjFormError(null);
      const nextSeq = projSeq + 1;
      setProjSeq(nextSeq);
      const id = `${projModality === 'CONTROLLED_DATA_EXCHANGE' ? 'exch-' : 'mnt-'}${nextSeq}`;
      const newRecord: UsfProjectionRecord = {
        id,
        modality: projModality,
        sourceObject: validation.values.sourceObject,
        executionId: validation.values.executionId,
        limits: validation.values.limits,
        policyDecision: validation.values.policyDecision,
        state: 'ACTIVE',
      };
      setProjections((prev) => [newRecord, ...prev]);
      setPolicyTab('projections');
      setPolicyInspector({
        subtitle: 'Projeção / Intercâmbio (FS-ADR-002)',
        title: `${newRecord.id} · ${newRecord.modality}`,
        rows: [
          ['source_object', newRecord.sourceObject],
          ['destination_exec', newRecord.executionId],
          ['policy_decision', newRecord.policyDecision],
          ['limits / state', `${newRecord.limits} (${newRecord.state})`],
        ],
        note: 'Encerramento da execução invalida a projeção automaticamente. Projeções RO não permitem mutação alternativa.',
      });
      setModal(null);
      announce(`Projeção ${id} submetida ao Policy & Mount Manager.`, 'polite');
    },
    [announce, projExec, projLimits, projModality, projPolicy, projSeq, projSource],
  );

  const handleConfirmRevokeProjection = useCallback(
    (projectionId: string) => {
      setProjections((prev) => prev.filter((item) => item.id !== projectionId));
      setModal(null);
      announce(`Projeção ${projectionId} revogada via USF-FND-003.`, 'polite');
    },
    [announce],
  );

  const handleRenewLease = useCallback(
    (tmpId: string) => {
      setLeaseBanner({
        kind: 'ok',
        message: `fs.temporary.renew_lease: Lease de ${tmpId} renovado por +15m (last_renewal_time atualizado).`,
      });
      announce(`Lease de ${tmpId} renovado por 15 minutos.`, 'polite');
    },
    [announce],
  );

  const handleAttemptCleanup = useCallback(
    (record: UsfTemporaryLeaseRecord) => {
      const result = attemptTemporaryCleanup(record);
      setLeaseBanner({
        kind: result.allowed ? 'ok' : 'error',
        message: `${result.code}: ${result.message}`,
      });
      if (result.allowed) {
        setLeases((prev) =>
          prev.map((item) => (item.tmpId === record.tmpId ? result.updatedRecord : item)),
        );
      }
      announce(`${result.code}: ${result.message}`, 'polite');
    },
    [announce],
  );

  const handleAtomicPublishSubmit = useCallback(
    (event: FormEvent) => {
      event.preventDefault();
      const validation = validateUsfAtomicPublishForm({
        name: pubName,
        digest: pubDigest,
      });
      if (!validation.ok) {
        setPubFormError({
          summary: validation.summary,
          fields: validation.fieldErrors,
        });
        announce(`Publicação bloqueada: ${validation.summary}`, 'assertive');
        return;
      }

      setPubFormError(null);
      const { name, digest } = validation.values;

      if (pubMode === 'SUCCESS') {
        const created: UsfArtifactRecord = {
          id: `art-${Date.now()}`,
          name,
          digest,
          state: 'PUBLISHED',
          authority: 'USF-FND-001',
          policyId: 'pol-dec-4020',
          executionId: 'exec-9925',
          sequenceStage: 4,
        };
        setArtifacts((prev) => [created, ...prev]);
        setSelectedArtifact(created);
        setPubResultBadge('PUBLISHED');
        appendWormRecord(`fs.object.publish · ${name}`);
        announce(`Artefato ${name} publicado atomicamente (PUBLISHED).`, 'polite');
      } else if (pubMode === 'FS-ART-002') {
        const rejected: UsfArtifactRecord = {
          id: `art-rej-${Date.now()}`,
          name,
          digest,
          state: 'REJECTED',
          authority: 'FS-ART-002 (Divergência de digest)',
          policyId: 'pol-dec-4020',
          executionId: 'exec-9925',
          sequenceStage: 1,
        };
        setArtifacts((prev) => [rejected, ...prev]);
        setSelectedArtifact(rejected);
        setPubResultBadge('REJECTED');
        appendWormRecord(`fs.object.reject (FS-ART-002) · ${name}`);
        announce(
          `Publicação de ${name} rejeitada por divergência de digest (FS-ART-002).`,
          'polite',
        );
      } else {
        const recId = `rec-q-${403 + quarantineRecords.length}`;
        const quarantined: UsfQuarantineRecord = {
          id: recId,
          operation: `fs.object.publish · ${name}`,
          interruptedStage: 'COMMITTING (etapa 6)',
          digest,
          state: 'EFFECT_UNKNOWN_QUARANTINED',
        };
        setQuarantineRecords((prev) => [quarantined, ...prev]);
        setSelectedArtifact({
          id: recId,
          name,
          digest,
          state: 'UNKNOWN',
          authority: 'Reconciliação exigida (FS-ART-003)',
          policyId: 'pol-dec-4020',
          executionId: 'exec-9925',
          sequenceStage: 2,
        });
        setPubResultBadge('UNKNOWN');
        setWormTab('quarantine');
        appendWormRecord(`fs.object.quarantine (FS-ART-003) · ${recId}`);
        announce(
          `Publicação de ${name} interrompida e colocada em quarentena (${recId}: EFFECT_UNKNOWN_QUARANTINED).`,
          'polite',
        );
      }
    },
    [announce, appendWormRecord, pubDigest, pubMode, pubName, quarantineRecords.length],
  );

  const handleReconcileSubmit = useCallback(
    (event: FormEvent, record: UsfQuarantineRecord) => {
      event.preventDefault();
      const validation = validateUsfReconcileForm({
        proofDigest: reconcileProof,
      });
      if (!validation.ok) {
        setReconcileFormError({
          summary: validation.summary,
          fields: validation.fieldErrors,
        });
        announce(`Reconciliação bloqueada: ${validation.summary}`, 'assertive');
        return;
      }

      setReconcileFormError(null);
      const proof = validation.values.proofDigest;
      setQuarantineRecords((prev) =>
        prev.map((item) => (item.id === record.id ? { ...item, state: reconcileOutcome } : item)),
      );
      appendWormRecord(`fs.recovery.reconcile · ${record.id} → ${reconcileOutcome} (${proof})`);
      setModal(null);
      announce(`Registro ${record.id} reconciliado como ${reconcileOutcome}.`, 'polite');
    },
    [announce, appendWormRecord, reconcileOutcome, reconcileProof],
  );

  const handleRunFullFsSuite = useCallback(() => {
    setFsTests((prev) => prev.map((t) => ({ ...t, verdict: 'PASS' })));
    announce(
      'Suíte completa de 14 testes FS-* executada (simulação UI): 14/14 PASS. Freeze Gate permanece NOT_AUTHORIZED.',
      'polite',
    );
  }, [announce]);

  const handleRunAllNegVectors = useCallback(() => {
    setNegVectors((prev) => prev.map((v) => ({ ...v, verdict: 'PASS' })));
    announce('Simulação dos 35 vetores negativos NEG-001..035 concluída: 35/35 PASS.', 'polite');
  }, [announce]);

  const handleRegisterXcfReview = useCallback(
    (id: string) => {
      setReviewedXcfIds((prev) => {
        const next = new Set(prev);
        next.add(id);
        return next;
      });
      announce(`Parecer registrado para ${id}.`, 'polite');
    },
    [announce],
  );

  const handleAdvanceIdemStep = useCallback(() => {
    setIdemCrashedUnknown(false);
    const next = idemStep >= 8 ? 1 : idemStep + 1;
    setIdemStep(next);
    announce(`Máquina de idempotência avançada para etapa ${next} de 8.`, 'polite');
  }, [announce, idemStep]);

  const handleSimulateCrashUnknown = useCallback(() => {
    setIdemStep(5);
    setIdemCrashedUnknown(true);
    announce(
      'Queda simulada na etapa 5 (EFFECT_STARTED): estado UNKNOWN · RECONCILIAR (sem retry automático).',
      'polite',
    );
  }, [announce]);

  return (
    <div className="usf-studio" data-testid="usf-studio-view">
      {/* Barra persistente de contexto e separação de autoridade */}
      <section
        className="usf-authority-bar"
        aria-label={usfCopy.authorityBarAriaLabel}
        data-testid="usf-authority-bar"
      >
        <div className="usf-authority-bar__meta">
          <span className="ovb-pill ovb-pill--error" data-testid="usf-no-security-authority">
            <ShieldAlert size={13} aria-hidden="true" />
            {USF_AUTHORITY_BANNER.securityAuthorityLabel}
          </span>
          <span className="ovb-pill ovb-pill--brand" data-testid="usf-policy-authority">
            Autoridade de política: {USF_AUTHORITY_BANNER.policyAuthorityId}
          </span>
          <span className="ovb-pill ovb-pill--pending" data-testid="usf-freeze-gate-badge">
            Freeze Gate: {USF_AUTHORITY_BANNER.freezeGateStatus}
          </span>
          <span className="ovb-pill ovb-pill--error" data-testid="usf-rc4-source-status">
            ORIGINAL_RC4_SOURCE_127ED848 = {USF_AUTHORITY_BANNER.originalRc4SourceStatus}
          </span>
          <EpistemicTauBadge
            record={epistemicTauRecord}
            compact
            data-testid="usf-epistemic-tau-badge"
          />
        </div>
        <div className="usf-actions">
          <span
            className={jcsExportState.ok ? 'ovb-pill ovb-pill--brand' : 'ovb-pill ovb-pill--error'}
            data-testid="usf-jcs-status-pill"
          >
            {jcsExportState.ok
              ? `RFC 8785 JCS · sha256:${jcsExportState.sha256Hex.slice(0, 12)}`
              : 'Exportação JCS bloqueada (fail-closed)'}
          </span>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={!jcsExportState.ok}
            data-testid="btn-usf-export-audit"
            onClick={handleDownloadAuditBundle}
          >
            <Download size={14} aria-hidden="true" />
            {usfCopy.exportAuditBundleButton}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={!jcsExportState.ok}
            data-testid="btn-usf-copy-jcs"
            onClick={() => {
              void handleCopyAuditBundleJcs();
            }}
          >
            <Copy size={14} aria-hidden="true" />
            {usfCopy.copyAuditBundleButton}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            data-testid="btn-usf-copy-link"
            onClick={() => {
              void handleCopyStudioLink();
            }}
          >
            <Link2 size={14} aria-hidden="true" />
            {usfCopy.copyLinkButton}
          </Button>
          {onNavigateMode && (
            <>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-usf-goto-ovb"
                onClick={() => onNavigateMode('ovb')}
              >
                {usfCopy.openVerifierShortcut}
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-usf-goto-trust-roots"
                onClick={() => onNavigateMode('trust-roots')}
              >
                {usfCopy.openTrustRootsShortcut}
              </Button>
            </>
          )}
          <a
            href={DOCS_URLS.usfStudioContract}
            target="_blank"
            rel="noopener noreferrer"
            className="usf-mono-caption"
            data-testid="usf-contract-docs-link"
          >
            <ExternalLink size={12} aria-hidden="true" /> {usfCopy.docsLinkLabel}
          </a>
        </div>
      </section>

      <UsfActionBanner
        feedback={clipboardFeedback}
        testId="usf-clipboard-feedback"
        onDismiss={clearClipboardFeedback}
        dismissLabel="Fechar"
        dismissTestId="btn-usf-clipboard-feedback-close"
      />

      {!jcsExportState.ok && (
        <div className="usf-inspector" role="alert" data-testid="usf-jcs-export-blocked-alert">
          <strong className="usf-inspector__title">{jcsExportState.reason}</strong>
          <ul className="usf-list">
            {jcsExportState.issues.map((issue) => (
              <li key={`${issue.code}-${issue.field}`}>
                <span className="usf-mono">{issue.code}</span> ({issue.field}): {issue.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {!connectivityTauState.isOnline && (
        <div
          className="usf-banner usf-banner--warn"
          role="status"
          aria-live="polite"
          data-testid="usf-connectivity-status-banner"
        >
          <div>
            <strong>
              {connectivityTauState.degradedToHold
                ? `HOLD (${connectivityTauState.reasonCode})`
                : `Modo offline (${connectivityTauState.status})`}
            </strong>
            <p>
              {connectivityTauState.degradedToHold
                ? 'Conexão offline detectada: telemetria degradada em modo fail-closed de VERIFIED para HOLD enquanto os dados permanecerem em cache.'
                : 'Conexão offline detectada: estado não verificado preservado em modo fail-closed sem promoção para VERIFIED.'}
            </p>
          </div>
        </div>
      )}

      {/* Telemetria viva AC-01..AC-16 e 25/25 labs (estritamente fail-closed) */}
      <section
        className="usf-panel"
        aria-label="Telemetria viva da matriz AC-01..AC-16 e 25 laboratórios"
        data-testid="usf-ac-matrix-telemetry-panel"
      >
        <div className="usf-panel__header">
          <div>
            <h2 className="ovb-card__title">
              Telemetria Viva · Matriz Executável AC-01..AC-16 (25/25 Labs)
            </h2>
            <p className="ovb-text-muted">
              Contrato fechado <span className="usf-mono">usf.telemetry.ac-matrix.v1</span> ·
              Verificação RFC 8785 JCS + TTL em modo estritamente fail-closed.
            </p>
          </div>
          <div className="usf-actions">
            {acTelemetrySummary ? (
              connectivityTauState.degradedToHold ? (
                <span
                  className="usf-badge usf-badge--warn"
                  data-testid="usf-ac-telemetry-status-badge"
                >
                  HOLD ({connectivityTauState.reasonCode})
                </span>
              ) : (
                <span
                  className="usf-badge usf-badge--ok"
                  data-testid="usf-ac-telemetry-status-badge"
                >
                  VERIFICADO
                </span>
              )
            ) : (
              <span
                className="usf-badge usf-badge--err"
                data-testid="usf-ac-telemetry-status-badge"
              >
                INDISPONIVEL_FAIL_CLOSED
              </span>
            )}
          </div>
        </div>

        {acTelemetrySummary ? (
          <div className="usf-stack" data-testid="usf-ac-telemetry-verified">
            <div className="usf-kpi-grid">
              <div className="usf-kpi-card">
                <span className="usf-kpi-card__label">Matriz AC-01..AC-16</span>
                <strong className="usf-kpi-card__value" data-testid="usf-ac-telemetry-ac-count">
                  {acTelemetrySummary.passedAcCount}/{acTelemetrySummary.totalAcCount} AC PASS
                </strong>
              </div>
              <div className="usf-kpi-card">
                <span className="usf-kpi-card__label">Laboratórios (25/25)</span>
                <strong className="usf-kpi-card__value" data-testid="usf-ac-telemetry-lab-count">
                  {acTelemetrySummary.implementedLabCount}/{acTelemetrySummary.totalLabCount}{' '}
                  implementados · {acTelemetrySummary.declaredLabCount} declarados (NOT_RUN)
                </strong>
              </div>
              <div className="usf-kpi-card">
                <span className="usf-kpi-card__label">Frescor da Medição</span>
                <strong className="usf-kpi-card__value" data-testid="usf-ac-telemetry-age">
                  {acMatrixEvaluation.ageSeconds ?? 0}s /{' '}
                  {acTelemetrySummary.snapshot.max_age_seconds}s
                </strong>
              </div>
              <div className="usf-kpi-card">
                <span className="usf-kpi-card__label">Digest JCS (RFC 8785)</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong
                    className="usf-kpi-card__value usf-mono"
                    data-testid="usf-ac-telemetry-digest"
                    title={acTelemetrySummary.snapshot.jcs_sha256}
                  >
                    {acTelemetrySummary.snapshot.jcs_sha256}
                  </strong>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-copy-telemetry-jcs"
                    onClick={() => {
                      void handleCopyTelemetryDigest(
                        'jcs_sha256',
                        acTelemetrySummary.snapshot.jcs_sha256,
                        'Digest JCS (RFC 8785) copiado para a área de transferência.',
                        'Não foi possível copiar o digest JCS. Confira a permissão do navegador.',
                      );
                    }}
                  >
                    <Copy size={14} aria-hidden="true" />
                    {copiedDigestKey === 'jcs_sha256' ? 'Digest JCS copiado' : 'Copiar digest JCS'}
                  </Button>
                </div>
              </div>
            </div>

            <details className="usf-inspector" data-testid="usf-ac-telemetry-details">
              <summary className="usf-inspector__title">
                Inspecionar critérios AC-01..AC-16 ({acTelemetrySummary.totalAcCount}) e
                laboratórios LAB-01..LAB-25 ({acTelemetrySummary.totalLabCount})
              </summary>
              <div className="usf-stack">
                <div className="usf-table-wrap">
                  <table className="usf-table" data-testid="usf-ac-telemetry-gates-table">
                    <thead>
                      <tr>
                        <th scope="col">Critério</th>
                        <th scope="col">Descrição</th>
                        <th scope="col">Veredito</th>
                        <th scope="col">Digest de Evidência</th>
                      </tr>
                    </thead>
                    <tbody>
                      {acTelemetrySummary.snapshot.ac_gates.map((gate) => (
                        <tr key={gate.ac_id}>
                          <td className="usf-mono">{gate.ac_id}</td>
                          <td>{gate.criterion}</td>
                          <td>
                            <span
                              className={
                                gate.verdict === 'PASS'
                                  ? 'usf-badge usf-badge--ok'
                                  : 'usf-badge usf-badge--err'
                              }
                            >
                              {gate.verdict}
                            </span>
                          </td>
                          <td className="usf-mono">
                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: 8,
                                flexWrap: 'wrap',
                              }}
                            >
                              <span title={gate.evidence_digest}>
                                {gate.evidence_digest.slice(0, 23)}…
                              </span>
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                data-testid={`btn-usf-copy-evidence-${gate.ac_id}`}
                                onClick={() => {
                                  void handleCopyTelemetryDigest(
                                    gate.ac_id,
                                    gate.evidence_digest,
                                    `Digest de evidência ${gate.ac_id} copiado para a área de transferência.`,
                                    `Não foi possível copiar o digest de evidência ${gate.ac_id}. Confira a permissão do navegador.`,
                                  );
                                }}
                              >
                                <Copy size={14} aria-hidden="true" />
                                {copiedDigestKey === gate.ac_id
                                  ? `Digest ${gate.ac_id} copiado`
                                  : `Copiar digest ${gate.ac_id}`}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="usf-table-wrap">
                  <table className="usf-table" data-testid="usf-ac-telemetry-labs-table">
                    <thead>
                      <tr>
                        <th scope="col">Lab</th>
                        <th scope="col">Domínio</th>
                        <th scope="col">Estado Epistêmico</th>
                        <th scope="col">Veredito</th>
                      </tr>
                    </thead>
                    <tbody>
                      {acTelemetrySummary.snapshot.labs.map((lab) => (
                        <tr key={lab.lab_id} data-testid={`usf-telemetry-lab-${lab.lab_id}`}>
                          <td className="usf-mono">{lab.lab_id}</td>
                          <td>{lab.domain}</td>
                          <td>
                            <span
                              className={
                                lab.implemented && lab.epistemic_claim === 'VERIFIED'
                                  ? 'usf-badge usf-badge--ok'
                                  : 'usf-badge usf-badge--warn'
                              }
                            >
                              {lab.epistemic_claim}
                            </span>
                          </td>
                          <td>
                            <span
                              className={
                                lab.implemented && lab.verdict === 'PASS'
                                  ? 'usf-badge usf-badge--ok'
                                  : 'usf-badge'
                              }
                            >
                              {lab.verdict}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </details>
          </div>
        ) : (
          <div
            className="usf-banner usf-banner--err"
            role="alert"
            data-testid="usf-ac-telemetry-alert"
          >
            <div>
              <strong>INDISPONIVEL_FAIL_CLOSED ({acMatrixEvaluation.status})</strong>
              <p>{acMatrixEvaluation.reasonPtBr}</p>
            </div>
          </div>
        )}
      </section>

      <div className="usf-shell">
        {/* Rail lateral das 9 visões */}
        <nav
          className="usf-rail"
          aria-label={usfCopy.viewsNavAriaLabel}
          data-testid="usf-views-nav"
        >
          {USF_VIEWS.map((view, index) => {
            const isActive = activeView === view.id;
            return (
              <button
                key={view.id}
                ref={(el) => {
                  railButtonRefs.current[index] = el;
                }}
                type="button"
                className={cn('usf-rail__btn', isActive && 'usf-rail__btn--active')}
                aria-current={isActive ? 'page' : undefined}
                data-testid={`usf-nav-${view.id}`}
                onClick={() => handleSelectView(view.id)}
                onKeyDown={(event) => handleRailKeyDown(event, index)}
              >
                <span className="usf-rail__row">
                  {getViewIcon(view.id)}
                  <span className="usf-rail__label">{view.shortLabel}</span>
                </span>
                <span className="usf-rail__spec">{view.specRef}</span>
              </button>
            );
          })}
        </nav>

        {/* Área principal da visão ativa */}
        <div className="usf-stage">
          {isUsfAgiViewId(activeView) && (
            <UsfAgiStudioPanel
              activeView={activeView}
              agiSnapshotOverride={agiSnapshotOverride}
              agiNowUtcOverride={agiNowUtcOverride}
              isOnline={isOnline}
              requestedModal={requestedAgiModal}
            />
          )}
          {/* ================================================================
              1. UNIFIED STUDIO WORKSPACE (25 LABORATÓRIOS A–F)
             ================================================================ */}
          {activeView === 'workspace' && (
            <section className="usf-panel" data-testid="usf-view-workspace">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Unified Studio Workspace (25 Laboratórios A–F)
                  </h2>
                  <p className="ovb-text-muted">
                    Catálogo normativo sob mediação de política USF-FND-003 e isolamento
                    USF-EXEC-002.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-contract-v02"
                    onClick={() => setModal({ kind: 'contract-v02' })}
                  >
                    <FileCode2 size={14} aria-hidden="true" />
                    Contrato v0.2
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-new-execution"
                    onClick={() => setModal({ kind: 'new-execution' })}
                  >
                    <Play size={14} aria-hidden="true" />
                    Nova execução isolada
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Laboratórios USF</span>
                  <strong className="usf-kpi-card__value">{USF_LABS_CATALOG.length} labs</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Execuções Confinadas</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-active-execs">
                    {activeExecutionsCount} ativas
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Backend Ativo</span>
                  <strong className="usf-kpi-card__value">USF-SYS-002</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Matriz AC-01..AC-16</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-workspace-ac-kpi">
                    {acTelemetrySummary
                      ? `${acTelemetrySummary.passedAcCount}/${acTelemetrySummary.totalAcCount} AC PASS`
                      : 'INDISPONIVEL_FAIL_CLOSED'}
                  </strong>
                </div>
              </div>

              <div className="usf-toolbar">
                <fieldset className="usf-chips usf-fieldset">
                  <legend className="app__sr-only">Filtrar laboratórios por família</legend>
                  <button
                    type="button"
                    className={familyFilter === 'ALL' ? 'usf-chip usf-chip--active' : 'usf-chip'}
                    data-testid="usf-family-ALL"
                    onClick={() => setFamilyFilter('ALL')}
                  >
                    Todas (25)
                  </button>
                  {USF_LAB_FAMILIES.map((fam) => (
                    <button
                      key={fam.code}
                      type="button"
                      className={
                        familyFilter === fam.code ? 'usf-chip usf-chip--active' : 'usf-chip'
                      }
                      data-testid={`usf-family-${fam.code}`}
                      onClick={() => setFamilyFilter(fam.code)}
                    >
                      {fam.code} · {fam.title.split('· ')[1]}
                    </button>
                  ))}
                </fieldset>
                <label className="usf-search">
                  <span className="app__sr-only">Buscar laboratório</span>
                  <input
                    type="search"
                    className="usf-input"
                    placeholder="Filtrar por ID ou nome..."
                    value={labSearch}
                    onChange={(e) => setLabSearch(e.target.value)}
                    data-testid="usf-lab-search"
                  />
                </label>
                <div className="usf-actions">
                  <span className="usf-mono-caption" data-testid="usf-workspace-filter-count">
                    Exibindo {filteredLabs.length} de {USF_LABS_CATALOG.length} laboratórios
                  </span>
                  {(familyFilter !== 'ALL' || labSearch.trim().length > 0) && (
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      data-testid="btn-usf-workspace-clear-filters"
                      onClick={() => {
                        setFamilyFilter('ALL');
                        setLabSearch('');
                      }}
                    >
                      Limpar filtros
                    </Button>
                  )}
                </div>
              </div>

              <div className="usf-split">
                <div className="usf-table-wrap">
                  <table className="usf-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Laboratório</th>
                        <th>Escopo</th>
                        <th>Perfis</th>
                        <th>Status</th>
                        <th>Ação</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredLabs.length === 0 ? (
                        <EmptyTableRow
                          colSpan={6}
                          message="Nenhum laboratório corresponde aos filtros ativos."
                          onClearFilters={() => {
                            setFamilyFilter('ALL');
                            setLabSearch('');
                          }}
                          rowTestId="usf-labs-empty-state"
                          clearButtonTestId="btn-usf-labs-empty-clear"
                        />
                      ) : (
                        filteredLabs.map((lab) => (
                          <tr
                            key={lab.id}
                            className={
                              selectedLab.id === lab.id ? 'usf-row usf-row--selected' : 'usf-row'
                            }
                          >
                            <td className="usf-mono">{lab.id}</td>
                            <td>
                              <strong>{lab.name}</strong>
                              <div className="ovb-text-muted">Família {lab.family}</div>
                            </td>
                            <td>{lab.scope}</td>
                            <td className="usf-mono">{lab.profiles}</td>
                            <td>
                              <span className="usf-badge">{lab.status}</span>
                            </td>
                            <td>
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                onClick={() => setSelectedLabId(lab.id)}
                              >
                                Inspecionar
                              </Button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                <aside className="usf-inspector" aria-label="Inspetor FS-ADR-003">
                  <span className="usf-mono-caption">Inspetor FS-ADR-003</span>
                  <h3 className="usf-inspector__title" data-testid="usf-inspector-lab-id">
                    {selectedLab.id}
                  </h3>
                  <p className="usf-inspector__subtitle">
                    {selectedLab.name} · {selectedLab.familyTitle}
                  </p>
                  <p className="ovb-text-muted">
                    {selectedLab.scope}. Opera sob mediação de política USF-FND-003 e isolamento
                    USF-EXEC-002.
                  </p>
                  <div className="usf-inspector__section">
                    <span className="usf-kpi-card__label">Dependências normativas</span>
                    <div className="usf-chips">
                      {selectedLab.deps.map((dep) => (
                        <span key={dep} className="usf-badge usf-mono">
                          {dep}
                        </span>
                      ))}
                    </div>
                  </div>
                </aside>
              </div>
            </section>
          )}

          {/* ================================================================
              2. GRAFO DE DEPENDÊNCIAS (25 LABORATÓRIOS)
             ================================================================ */}
          {activeView === 'dependency-graph' && (
            <section className="usf-panel" data-testid="usf-view-dependency-graph">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Grafo Interativo de Dependências (25 Laboratórios)
                  </h2>
                  <p className="ovb-text-muted">
                    Topologia acíclica canônica (Invariante I5 / XCF-009) com detecção de ciclos em
                    tempo real.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-validate-i5"
                    onClick={handleValidateContractI5}
                  >
                    Validar Contrato (I5)
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-schema-i5"
                    onClick={() => setModal({ kind: 'contract-i5' })}
                  >
                    Inspecionar Schema I5
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Nós do Grafo</span>
                  <strong className="usf-kpi-card__value">{cycleCheck.totalNodes} labs</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Ciclos Detectados</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-cycle-count">
                    {cycleCheck.cycles.length} (DAG íntegro)
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Nó Selecionado</span>
                  <strong className="usf-kpi-card__value usf-mono">{graphSelectedLab.id}</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Contrato I5</span>
                  <strong className="usf-kpi-card__value">
                    {cycleCheck.hasCycle ? 'BLOQUEADO' : 'ACYCLIC_OK'}
                  </strong>
                </div>
              </div>

              {i5ValidationMsg && (
                <div
                  className="usf-banner usf-banner--ok"
                  role="status"
                  data-testid="usf-i5-result"
                >
                  {i5ValidationMsg}
                </div>
              )}

              <div className="usf-split">
                <div className="usf-dag-grid">
                  {USF_LAB_FAMILIES.map((fam) => (
                    <div key={fam.code} className="usf-dag-col">
                      <h3 className="usf-dag-col__title">{fam.title}</h3>
                      <div className="usf-dag-nodes">
                        {USF_LABS_CATALOG.filter((l) => l.family === fam.code).map((lab) => {
                          const isSelected = lab.id === graphSelectedLab.id;
                          const isUp = graphSelectedLab.upstream.includes(lab.id);
                          const isDown = graphSelectedLab.downstream.includes(lab.id);
                          const nodeClass = isSelected
                            ? 'usf-dag-node usf-dag-node--selected'
                            : isUp
                              ? 'usf-dag-node usf-dag-node--up'
                              : isDown
                                ? 'usf-dag-node usf-dag-node--down'
                                : 'usf-dag-node';
                          return (
                            <button
                              key={lab.id}
                              type="button"
                              className={nodeClass}
                              onClick={() => setGraphSelectedId(lab.id)}
                            >
                              <span className="usf-mono">{lab.id}</span>
                              <span className="usf-dag-node__name">{lab.name}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>

                <aside className="usf-inspector" aria-label="Inspetor de nó do grafo">
                  <span className="usf-mono-caption">Inspetor de Nó</span>
                  <h3 className="usf-inspector__title">{graphSelectedLab.id}</h3>
                  <p className="usf-inspector__subtitle">{graphSelectedLab.name}</p>
                  <p className="usf-mono">
                    Interface: {graphSelectedLab.id.toLowerCase().replace(/-/g, '.')}.v0.2
                  </p>
                  <div className="usf-inspector__section">
                    <span className="usf-kpi-card__label">Upstream (depende de)</span>
                    <div className="usf-chips">
                      {graphSelectedLab.upstream.length > 0 ? (
                        graphSelectedLab.upstream.map((u) => (
                          <span key={u} className="usf-badge usf-mono">
                            {u}
                          </span>
                        ))
                      ) : (
                        <span className="ovb-text-muted">Nenhuma (Camada base)</span>
                      )}
                    </div>
                  </div>
                  <div className="usf-inspector__section">
                    <span className="usf-kpi-card__label">Downstream (consumidores)</span>
                    <div className="usf-chips">
                      {graphSelectedLab.downstream.length > 0 ? (
                        graphSelectedLab.downstream.map((d) => (
                          <span key={d} className="usf-badge usf-mono">
                            {d}
                          </span>
                        ))
                      ) : (
                        <span className="ovb-text-muted">Nenhuma (Topo P7)</span>
                      )}
                    </div>
                  </div>
                </aside>
              </div>
            </section>
          )}

          {/* ================================================================
              3. INSPEÇÃO DE EXECUÇÃO E DEBUGGER (USF-EXEC-002)
             ================================================================ */}
          {activeView === 'execution-debugger' && (
            <section className="usf-panel" data-testid="usf-view-execution-debugger">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Inspeção de Execução e Debugger (USF-EXEC-002)
                  </h2>
                  <p className="ovb-text-muted">
                    Execução confinada exec-9914 · 13 dimensões obrigatórias de isolamento (Seção
                    6.1).
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-dbg-envelope"
                    onClick={() => setModal({ kind: 'rpc-envelope-dbg' })}
                  >
                    Inspecionar Envelope RPC
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    data-testid="btn-usf-simulate-escape"
                    onClick={() => setModal({ kind: 'simulate-escape' })}
                  >
                    Simular Violação (FS-CONF-001)
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">IsolationAccepted</span>
                  <strong className="usf-kpi-card__value">TRUE (pol-dec-4012)</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Dimensões Ativas</span>
                  <strong className="usf-kpi-card__value">
                    {USF_ISOLATION_DIMENSIONS.length} / 13 ENFORCED
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Syscalls Bloqueadas</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-dbg-blocked-count">
                    {blockedSyscallCount} eventos
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Cgroups / Recursos</span>
                  <strong className="usf-kpi-card__value">128 / 512 MiB · 64 PIDs</strong>
                </div>
              </div>

              <Tabs value={debuggerTab} onValueChange={setDebuggerTab} idPrefix="usf-dbg">
                <TabList className="usf-subtabs" aria-label="Sub-visões do Debugger">
                  <Tab value="dimensions">Perfil Mínimo (13 Dimensões)</Tab>
                  <Tab value="trace" data-testid="usf-dbg-tab-trace">
                    Debugger & Trace de Syscalls ({syscallTrace.length})
                  </Tab>
                </TabList>

                <TabPanel value="dimensions" mountOnFirstVisit>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Dimensão (Seção 6.1)</th>
                          <th>Propriedade Aplicada</th>
                          <th>Digest de Evidência</th>
                          <th>Estado</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_ISOLATION_DIMENSIONS.map((dim) => (
                          <tr key={dim.id}>
                            <td className="usf-mono">{dim.id}</td>
                            <td>
                              <strong>{dim.name}</strong>
                            </td>
                            <td>{dim.property}</td>
                            <td className="usf-mono">{dim.evidenceDigest}</td>
                            <td>
                              <span className="usf-badge usf-badge--ok">{dim.state}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </TabPanel>

                <TabPanel value="trace" mountOnFirstVisit>
                  <div className="usf-table-wrap">
                    <table className="usf-table" data-testid="usf-syscall-trace-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Operação / Syscall</th>
                          <th>Alvo / Escopo</th>
                          <th>Decisão</th>
                        </tr>
                      </thead>
                      <tbody>
                        {syscallTrace.map((entry) => (
                          <tr key={entry.id}>
                            <td className="usf-mono">{entry.timestamp}</td>
                            <td className="usf-mono">{entry.operation}</td>
                            <td className="usf-mono">{entry.target}</td>
                            <td>
                              <span
                                className={
                                  entry.allowed
                                    ? 'usf-badge usf-badge--ok'
                                    : 'usf-badge usf-badge--err'
                                }
                              >
                                {entry.decision}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </TabPanel>
              </Tabs>
            </section>
          )}

          {/* ================================================================
              4. POLICY & MOUNT MANAGER
             ================================================================ */}
          {activeView === 'policy-mount' && (
            <section className="usf-panel" data-testid="usf-view-policy-mount">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">Policy & Mount Manager</h2>
                  <p className="ovb-text-muted">
                    Hierarquia /usf/ (FS-ADR-001), projeções mediadas (FS-ADR-002), Matriz FHS (15
                    caminhos) e temporários/leases (FS-ADR-006).
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-request-projection"
                    onClick={() => {
                      setProjFormError(null);
                      setModal({ kind: 'request-projection' });
                    }}
                  >
                    Solicitar projeção
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Hierarquia /usf/</span>
                  <strong className="usf-kpi-card__value">
                    {USF_HIERARCHY_PATHS.length} raízes
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Projeções Ativas</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-projections">
                    {projections.length} mounts
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Matriz FHS</span>
                  <strong className="usf-kpi-card__value">{USF_FHS_MATRIX.length} caminhos</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Temporários / Leases</span>
                  <strong className="usf-kpi-card__value">{leases.length} objetos</strong>
                </div>
              </div>

              <Tabs value={policyTab} onValueChange={setPolicyTab} idPrefix="usf-pm">
                <TabList className="usf-subtabs" aria-label="Sub-visões de Policy & Mount">
                  <Tab value="hierarchy">Hierarquia /usf/</Tab>
                  <Tab value="projections" data-testid="usf-pm-tab-projections">
                    Projeções e Intercâmbios ({projections.length})
                  </Tab>
                  <Tab value="fhs" data-testid="usf-pm-tab-fhs">
                    Matriz FHS (15)
                  </Tab>
                  <Tab value="leases" data-testid="usf-pm-tab-leases">
                    Temporários e Leases
                  </Tab>
                </TabList>

                <div className="usf-split">
                  <div>
                    <TabPanel value="hierarchy" mountOnFirstVisit>
                      <div className="usf-table-wrap">
                        <table className="usf-table">
                          <thead>
                            <tr>
                              <th>Caminho Lógico</th>
                              <th>Finalidade</th>
                              <th>storage_class</th>
                              <th>Semântica Normativa</th>
                            </tr>
                          </thead>
                          <tbody>
                            {USF_HIERARCHY_PATHS.map((row) => (
                              <tr
                                key={row.path}
                                className="usf-row"
                                onClick={() =>
                                  setPolicyInspector({
                                    subtitle: 'Descritor Lógico (FS-ADR-001)',
                                    title: row.path,
                                    rows: [
                                      ['storage_class', row.storageClass],
                                      ['retention_policy', row.retentionPolicy],
                                      ['deletion_authority', row.deletionAuthority],
                                      ['integrity_algorithm', 'SHA-256'],
                                    ],
                                    note: 'Proibição normativa: a semântica de persistência nunca pode ser inferida apenas pelo caminho físico.',
                                  })
                                }
                              >
                                <td className="usf-mono">{row.path}</td>
                                <td>{row.purpose}</td>
                                <td>
                                  <span className="usf-badge usf-mono">{row.storageClass}</span>
                                </td>
                                <td>{row.semantics}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </TabPanel>

                    <TabPanel value="projections" mountOnFirstVisit>
                      <div className="usf-stack">
                        <div className="usf-actions">
                          <Button
                            type="button"
                            variant="destructive"
                            size="sm"
                            data-testid="btn-usf-sim-blind-mount"
                            onClick={() => {
                              setBlindMountAlert(true);
                              announce(
                                'Bind Mount Cego bloqueado por FS-CONF-001 / FS-CONF-003.',
                                'polite',
                              );
                            }}
                          >
                            Simular Bind Mount Cego (FS-CONF-001)
                          </Button>
                        </div>
                        {blindMountAlert && (
                          <div
                            className="usf-banner usf-banner--err"
                            role="alert"
                            data-testid="usf-blind-mount-alert"
                          >
                            <span>
                              <strong>REJECTED (FS-CONF-001 / FS-CONF-003):</strong> Tentativa de
                              bind mount direto sem mediação de política USF-FND-003 foi bloqueada e
                              auditada em WORM.
                            </span>
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              onClick={() => setBlindMountAlert(false)}
                            >
                              Dispensar
                            </Button>
                          </div>
                        )}
                        <div className="usf-table-wrap">
                          <table className="usf-table">
                            <thead>
                              <tr>
                                <th>Mount / Exchange ID</th>
                                <th>Modalidade (FS-ADR-002)</th>
                                <th>Execução & Limites</th>
                                <th>Decisão / Estado</th>
                                <th>Ação</th>
                              </tr>
                            </thead>
                            <tbody>
                              {projections.map((proj) => (
                                <tr
                                  key={proj.id}
                                  className="usf-row"
                                  onClick={() =>
                                    setPolicyInspector({
                                      subtitle: 'Projeção / Intercâmbio (FS-ADR-002)',
                                      title: `${proj.id} · ${proj.modality}`,
                                      rows: [
                                        ['source_object', proj.sourceObject],
                                        ['destination_exec', proj.executionId],
                                        ['policy_decision', proj.policyDecision],
                                        ['limits / state', `${proj.limits} (${proj.state})`],
                                      ],
                                      note: 'Encerramento da execução invalida a projeção automaticamente. Projeções RO não permitem mutação alternativa.',
                                    })
                                  }
                                >
                                  <td className="usf-mono">{proj.id}</td>
                                  <td className="usf-mono">{proj.modality}</td>
                                  <td className="usf-mono">
                                    {proj.executionId} · {proj.limits}
                                  </td>
                                  <td className="usf-mono">
                                    {proj.policyDecision} · {proj.state}
                                  </td>
                                  <td>
                                    <Button
                                      type="button"
                                      variant="destructive"
                                      size="sm"
                                      data-testid={`btn-revoke-${proj.id}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setModal({
                                          kind: 'revoke-projection',
                                          projectionId: proj.id,
                                        });
                                      }}
                                    >
                                      Revogar
                                    </Button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </TabPanel>

                    <TabPanel value="fhs" mountOnFirstVisit>
                      <div className="usf-stack">
                        <fieldset className="usf-chips usf-fieldset">
                          <legend className="app__sr-only">Filtrar Matriz FHS</legend>
                          {(
                            [
                              ['ALL', 'Todos (15)'],
                              ['PROJECTION', 'Projeção (9)'],
                              ['CONTROLLED', 'Controlados (4)'],
                              ['RESTRICTED', 'Restrito / Condicional (2)'],
                            ] as const
                          ).map(([cat, label]) => (
                            <button
                              key={cat}
                              type="button"
                              className={
                                fhsFilter === cat ? 'usf-chip usf-chip--active' : 'usf-chip'
                              }
                              onClick={() => setFhsFilter(cat)}
                            >
                              {label}
                            </button>
                          ))}
                        </fieldset>
                        <div className="usf-table-wrap">
                          <table className="usf-table">
                            <thead>
                              <tr>
                                <th>Caminho FHS</th>
                                <th>Estado na Matriz (10.2)</th>
                                <th>Mapeamento / Mecanismo</th>
                                <th>Semântica USF</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filteredFhsRows.map((row) => (
                                <tr
                                  key={row.fhsPath}
                                  className="usf-row"
                                  onClick={() =>
                                    setPolicyInspector({
                                      subtitle: 'Matriz FHS (FS-ADR-007 · 10.1)',
                                      title: row.fhsPath,
                                      rows: [
                                        ['estado_matriz', row.matrixState],
                                        ['origem_nativa', row.nativeMapping],
                                        ['mecanismo', row.mechanism],
                                        ['semantica_usf', row.semantics],
                                      ],
                                      note: 'A compatibilidade FHS é um perfil de interoperabilidade (FS-CONF-004); não define a localização física dos dados nativos.',
                                    })
                                  }
                                >
                                  <td className="usf-mono">{row.fhsPath}</td>
                                  <td>
                                    <span className="usf-badge usf-mono">{row.matrixState}</span>
                                  </td>
                                  <td className="usf-mono">{row.nativeMapping}</td>
                                  <td>{row.semantics}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </TabPanel>

                    <TabPanel value="leases" mountOnFirstVisit>
                      <div className="usf-stack">
                        <div className="usf-actions">
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid="btn-usf-sim-pid-reuse"
                            onClick={() => {
                              setPidReuseAlert(true);
                              announce(
                                'Reuso de PID simulado (FS-TMP-001): objeto preservado pelo lease válido.',
                                'polite',
                              );
                            }}
                          >
                            Simular Reuso de PID (FS-TMP-001)
                          </Button>
                        </div>
                        {pidReuseAlert && (
                          <div
                            className="usf-banner usf-banner--warn"
                            role="status"
                            data-testid="usf-pid-reuse-alert"
                          >
                            <span>
                              <strong>PRESERVADO (FS-TMP-001):</strong> PID reutilizado com lease
                              ativo (lease-a19). Propriedade vinculada ao execution_id impede
                              remoção indevida.
                            </span>
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              onClick={() => setPidReuseAlert(false)}
                            >
                              Dispensar
                            </Button>
                          </div>
                        )}
                        <UsfActionBanner
                          feedback={leaseBanner}
                          testId="usf-lease-cleanup-banner"
                          onDismiss={() => setLeaseBanner(null)}
                          dismissLabel="Dispensar"
                        />
                        <div className="usf-table-wrap">
                          <table className="usf-table">
                            <thead>
                              <tr>
                                <th>temporary_object_id</th>
                                <th>execution_id / lease_id</th>
                                <th>Estado (9.3)</th>
                                <th>Expiração & Regra</th>
                                <th>Ações</th>
                              </tr>
                            </thead>
                            <tbody>
                              {leases.map((item) => (
                                <tr key={item.tmpId}>
                                  <td className="usf-mono">{item.tmpId}</td>
                                  <td className="usf-mono">
                                    {item.executionId} / {item.leaseId}
                                  </td>
                                  <td>
                                    <span
                                      className={
                                        item.state === 'ACTIVE'
                                          ? 'usf-badge usf-badge--ok'
                                          : item.state === 'CLEANED'
                                            ? 'usf-badge'
                                            : 'usf-badge usf-badge--warn'
                                      }
                                    >
                                      {item.state}
                                    </span>
                                  </td>
                                  <td>{item.ruleNote}</td>
                                  <td className="usf-actions">
                                    {item.state === 'ACTIVE' && (
                                      <Button
                                        type="button"
                                        variant="secondary"
                                        size="sm"
                                        onClick={() => handleRenewLease(item.tmpId)}
                                      >
                                        Renovar
                                      </Button>
                                    )}
                                    <Button
                                      type="button"
                                      variant={
                                        item.state === 'ACTIVE' ? 'secondary' : 'destructive'
                                      }
                                      size="sm"
                                      data-testid={`btn-cleanup-${item.tmpId}`}
                                      onClick={() => handleAttemptCleanup(item)}
                                    >
                                      {item.state === 'ACTIVE' ? 'Limpar' : 'Tentar Limpeza'}
                                    </Button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </TabPanel>
                  </div>

                  <aside className="usf-inspector" aria-label="Inspetor de Política e Mount">
                    <span className="usf-mono-caption">{policyInspector.subtitle}</span>
                    <h3 className="usf-inspector__title usf-mono">{policyInspector.title}</h3>
                    <dl className="usf-dl">
                      {policyInspector.rows.map(([k, v]) => (
                        <div key={k} className="usf-dl__row">
                          <dt className="usf-mono">{k}:</dt>
                          <dd className="usf-mono">{v}</dd>
                        </div>
                      ))}
                    </dl>
                    <p className="ovb-text-muted">{policyInspector.note}</p>
                  </aside>
                </div>
              </Tabs>
            </section>
          )}

          {/* ================================================================
              5. ARTEFATOS E EVIDÊNCIAS WORM
             ================================================================ */}
          {activeView === 'artifacts-worm' && (
            <section className="usf-panel" data-testid="usf-view-artifacts-worm">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">Artefatos Imutáveis e Evidências WORM</h2>
                  <p className="ovb-text-muted">
                    Publicação atômica (FS-ADR-004), registros append-only e quarentena
                    EFFECT_UNKNOWN_QUARANTINED (FS-ADR-005).
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    data-testid="btn-usf-sim-gc"
                    onClick={() => {
                      setGcAlertOpen(true);
                      announce(
                        'Tentativa de GC em EFFECT_UNKNOWN_QUARANTINED rejeitada (FS-EVD-002).',
                        'polite',
                      );
                    }}
                  >
                    Simular GC (FS-EVD-002)
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-atomic-publish"
                    onClick={() => {
                      setPubResultBadge(null);
                      setPubFormError(null);
                      setModal({ kind: 'atomic-publish' });
                    }}
                  >
                    Publicação atômica
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Artefatos Publicados</span>
                  <strong className="usf-kpi-card__value">{artifacts.length} objetos</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Registros WORM</span>
                  <strong className="usf-kpi-card__value">{wormRecords.length} eventos</strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Quarentena</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-quarantine">
                    {activeQuarantineCount} incertos
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Proveniência</span>
                  <strong className="usf-kpi-card__value">SHA-256 + WORM</strong>
                </div>
              </div>

              {gcAlertOpen && (
                <div
                  className="usf-banner usf-banner--err"
                  role="alert"
                  data-testid="usf-gc-alert-banner"
                >
                  <span>
                    <strong>REJECTED (FS-EVD-002):</strong> Coleta de lixo (GC) bloqueada para
                    registros em EFFECT_UNKNOWN_QUARANTINED. Reconciliação explícita obrigatória.
                  </span>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => setGcAlertOpen(false)}
                  >
                    Dispensar
                  </Button>
                </div>
              )}

              <Tabs value={wormTab} onValueChange={setWormTab} idPrefix="usf-worm">
                <TabList className="usf-subtabs" aria-label="Sub-visões de Artefatos WORM">
                  <Tab value="artifacts">Artefatos Imutáveis ({artifacts.length})</Tab>
                  <Tab value="worm">Registros WORM (Append-Only)</Tab>
                  <Tab value="quarantine" data-testid="usf-worm-tab-quarantine">
                    Quarentena & Reconciliação ({activeQuarantineCount})
                  </Tab>
                </TabList>

                <div className="usf-split">
                  <div className="usf-table-wrap">
                    <TabPanel value="artifacts" mountOnFirstVisit>
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Artefato</th>
                            <th>ContentDigest (SHA-256)</th>
                            <th>Estado (7.3)</th>
                            <th>Autoridade / Proveniência</th>
                          </tr>
                        </thead>
                        <tbody>
                          {artifacts.map((art) => (
                            <tr
                              key={art.id}
                              className="usf-row"
                              onClick={() => setSelectedArtifact(art)}
                            >
                              <td>
                                <strong>{art.name}</strong>
                              </td>
                              <td className="usf-mono">{art.digest}</td>
                              <td>
                                <span
                                  className={
                                    art.state === 'PUBLISHED'
                                      ? 'usf-badge usf-badge--ok'
                                      : art.state === 'REJECTED'
                                        ? 'usf-badge usf-badge--err'
                                        : 'usf-badge usf-badge--warn'
                                  }
                                >
                                  {art.state}
                                </span>
                              </td>
                              <td className="usf-mono">
                                {art.authority} · {art.policyId}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TabPanel>

                    <TabPanel value="worm" mountOnFirstVisit>
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Registro ID</th>
                            <th>Operação / Origem</th>
                            <th>Classe WORM</th>
                            <th>Timestamp</th>
                          </tr>
                        </thead>
                        <tbody>
                          {wormRecords.map((rec) => (
                            <tr key={rec.id}>
                              <td className="usf-mono">{rec.id}</td>
                              <td className="usf-mono">{rec.operation}</td>
                              <td>
                                <span className="usf-badge usf-mono">{rec.wormClass}</span>
                              </td>
                              <td className="usf-mono">{rec.timestamp}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TabPanel>

                    <TabPanel value="quarantine" mountOnFirstVisit>
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Registro Incerto</th>
                            <th>Operação & Idempotência</th>
                            <th>Etapa Interrompida (14.1)</th>
                            <th>Estado Normativo</th>
                            <th>Ação</th>
                          </tr>
                        </thead>
                        <tbody>
                          {quarantineRecords.map((rec) => (
                            <tr key={rec.id}>
                              <td className="usf-mono">{rec.id}</td>
                              <td className="usf-mono">{rec.operation}</td>
                              <td className="usf-mono">{rec.interruptedStage}</td>
                              <td>
                                <span
                                  className={
                                    rec.state === 'EFFECT_CONFIRMED'
                                      ? 'usf-badge usf-badge--ok'
                                      : rec.state === 'NO_EFFECT_CONFIRMED'
                                        ? 'usf-badge'
                                        : 'usf-badge usf-badge--warn'
                                  }
                                  data-testid={`usf-quarantine-state-${rec.id}`}
                                >
                                  {rec.state}
                                </span>
                              </td>
                              <td>
                                <Button
                                  type="button"
                                  variant="primary"
                                  size="sm"
                                  data-testid={`btn-reconcile-${rec.id}`}
                                  onClick={() => {
                                    setReconcileFormError(null);
                                    setModal({ kind: 'reconcile-record', record: rec });
                                  }}
                                >
                                  Reconciliar
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TabPanel>
                  </div>

                  <aside className="usf-inspector" aria-label="Inspetor de Artefato e Proveniência">
                    <span className="usf-mono-caption">Pipeline Atômico (FS-ADR-004 · 7.2)</span>
                    <h3 className="usf-inspector__title">{selectedArtifact.name}</h3>
                    <p className="usf-mono">{selectedArtifact.digest}</p>
                    <dl className="usf-dl">
                      <div className="usf-dl__row">
                        <dt>Estado:</dt>
                        <dd className="usf-mono">{selectedArtifact.state}</dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Autoridade:</dt>
                        <dd className="usf-mono">{selectedArtifact.authority}</dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Política:</dt>
                        <dd className="usf-mono">{selectedArtifact.policyId}</dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Execução:</dt>
                        <dd className="usf-mono">{selectedArtifact.executionId}</dd>
                      </div>
                    </dl>
                    <ol className="usf-steps">
                      {[
                        '1. INTENT_DURABLE',
                        '2. EFFECT_STARTED',
                        '3. EFFECT_CONFIRMED',
                        '4. RESULT_DURABLE',
                      ].map((label, idx) => {
                        const stepNum = idx + 1;
                        const status =
                          stepNum <= selectedArtifact.sequenceStage
                            ? 'OK'
                            : stepNum === selectedArtifact.sequenceStage + 1 &&
                                selectedArtifact.state === 'UNKNOWN'
                              ? 'INCERTO'
                              : selectedArtifact.state === 'REJECTED' && stepNum === 2
                                ? 'BLOQUEADO'
                                : 'PENDENTE';
                        return (
                          <li key={label} className="usf-step">
                            <span className="usf-mono">{label}</span>
                            <span className="usf-mono">{status}</span>
                          </li>
                        );
                      })}
                    </ol>
                  </aside>
                </div>
              </Tabs>
            </section>
          )}

          {/* ================================================================
              6. EXECUTOR DE CONFORMIDADE (14 TESTES FS-* + 35 VETORES NEG)
             ================================================================ */}
          {activeView === 'conformance' && (
            <section className="usf-panel" data-testid="usf-view-conformance">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Executor de Conformidade (14 Testes FS-* · 35 Vetores NEG)
                  </h2>
                  <p className="ovb-text-muted">
                    Plano normativo USF-UCC-CONFORMANCE-TESTPLAN-v0.1 e Perfis Cumulativos C0..C5.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-freeze-gate"
                    onClick={() => setModal({ kind: 'freeze-gate' })}
                  >
                    Avaliar Freeze Gate
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-conformance-report"
                    onClick={() => setModal({ kind: 'conformance-report' })}
                  >
                    Prévia ConformanceReport (4.9)
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-run-fs-suite"
                    onClick={handleRunFullFsSuite}
                  >
                    Executar suíte completa (14)
                  </Button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Testes Obrigatórios</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-fs-pass">
                    {fsPassCount} / {fsTests.length} PASS
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Vetores Negativos</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-neg-pass">
                    {negPassCount} / {negVectors.length} PASS
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Veredicto Global</span>
                  <strong className="usf-kpi-card__value" data-testid="usf-kpi-global-verdict">
                    {acTelemetrySummary
                      ? `${acTelemetrySummary.passedAcCount}/${acTelemetrySummary.totalAcCount} AC PASS (Telemetria Viva)`
                      : 'INDISPONIVEL_FAIL_CLOSED'}
                  </strong>
                </div>
                <div className="usf-kpi-card">
                  <span className="usf-kpi-card__label">Freeze Gate</span>
                  <strong className="usf-kpi-card__value">NOT_AUTHORIZED</strong>
                </div>
              </div>

              <Tabs value={confTab} onValueChange={setConfTab} idPrefix="usf-conf">
                <TabList className="usf-subtabs" aria-label="Suítes de Conformidade">
                  <Tab value="fs">Filesystem (14 Obrigatórios)</Tab>
                  <Tab value="neg" data-testid="usf-conf-tab-neg">
                    Vetores Negativos UCC (NEG-001..035)
                  </Tab>
                  <Tab value="profiles">Perfis de Conformidade (C0..C5)</Tab>
                </TabList>

                <TabPanel value="fs" mountOnFirstVisit>
                  <div className="usf-stack">
                    <fieldset className="usf-chips usf-fieldset">
                      <legend className="app__sr-only">Categorias de testes FS</legend>
                      {(
                        [
                          ['ALL', 'Todos (14)'],
                          ['FS-CONF', 'Confinamento (4)'],
                          ['FS-ART', 'Artefatos (3)'],
                          ['FS-EVD', 'Evidências (2)'],
                          ['FS-TMP', 'Temporários (2)'],
                          ['FS-REC', 'Recuperação / Auth / State (3)'],
                        ] as const
                      ).map(([cat, label]) => (
                        <button
                          key={cat}
                          type="button"
                          className={fsCatFilter === cat ? 'usf-chip usf-chip--active' : 'usf-chip'}
                          onClick={() => setFsCatFilter(cat)}
                        >
                          {label}
                        </button>
                      ))}
                    </fieldset>
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>ID</th>
                            <th>Teste & Procedimento Adversarial</th>
                            <th>Resultado Obrigatório</th>
                            <th>Veredicto</th>
                            <th>Evidência</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredFsTests.map((t) => (
                            <tr key={t.id}>
                              <td className="usf-mono">{t.id}</td>
                              <td>
                                <strong>{t.name}</strong>
                                <div className="ovb-text-muted">{t.procedure}</div>
                              </td>
                              <td className="usf-mono">{t.expected}</td>
                              <td>
                                <span
                                  className={
                                    t.verdict === 'PASS' ? 'usf-badge usf-badge--ok' : 'usf-badge'
                                  }
                                >
                                  {t.verdict}
                                </span>
                              </td>
                              <td>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  onClick={() =>
                                    setModal({
                                      kind: 'test-evidence',
                                      id: t.id,
                                      expected: t.expected,
                                      verdict: t.verdict,
                                    })
                                  }
                                >
                                  Contrato
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </TabPanel>

                <TabPanel value="neg" mountOnFirstVisit>
                  <div className="usf-stack">
                    <div className="usf-toolbar">
                      <fieldset className="usf-chips usf-fieldset">
                        <legend className="app__sr-only">Categorias de vetores negativos</legend>
                        {(
                          [
                            ['ALL', 'Todos (35)'],
                            ['TRUST_POLICY', 'UCC / Trust / Policy (9)'],
                            ['RPC_ID', 'RPC / Identity (7)'],
                            ['EXEC_ISO', 'Execution / Isolation (5)'],
                            ['EVD_ART', 'Evidence / Artifact (6)'],
                            ['DEP_HOST', 'Dependency / Host–Target / UI (8)'],
                          ] as const
                        ).map(([bucket, label]) => (
                          <button
                            key={bucket}
                            type="button"
                            aria-pressed={negFilter.category === bucket}
                            className={
                              negFilter.category === bucket
                                ? 'usf-chip usf-chip--active'
                                : 'usf-chip'
                            }
                            data-testid={`usf-neg-cat-${bucket}`}
                            onClick={() => setNegFilter((prev) => ({ ...prev, category: bucket }))}
                          >
                            {label}
                          </button>
                        ))}
                      </fieldset>
                      <div className="usf-actions">
                        <label className="usf-search">
                          <span className="app__sr-only">Buscar vetor negativo</span>
                          <input
                            type="search"
                            className="usf-input"
                            placeholder="Filtrar NEG-001..035..."
                            data-testid="usf-neg-search"
                            value={negFilter.search}
                            onChange={(e) =>
                              setNegFilter((prev) => ({ ...prev, search: e.target.value }))
                            }
                          />
                        </label>
                        <Button
                          type="button"
                          variant="primary"
                          size="sm"
                          data-testid="btn-usf-sim-35-neg"
                          onClick={handleRunAllNegVectors}
                        >
                          Simular 35 Vetores
                        </Button>
                      </div>
                    </div>
                    <div className="usf-toolbar">
                      <fieldset className="usf-chips usf-fieldset">
                        <legend className="app__sr-only">
                          Filtrar vetores negativos por portão normativo
                        </legend>
                        <button
                          type="button"
                          aria-pressed={negFilter.normativeGate === 'ALL'}
                          className={
                            negFilter.normativeGate === 'ALL'
                              ? 'usf-chip usf-chip--active'
                              : 'usf-chip'
                          }
                          data-testid="usf-neg-gate-ALL"
                          onClick={() =>
                            setNegFilter((prev) => ({ ...prev, normativeGate: 'ALL' }))
                          }
                        >
                          Todos os portões
                        </button>
                        {USF_NORMATIVE_GATES.map((gate) => (
                          <button
                            key={gate.id}
                            type="button"
                            aria-pressed={negFilter.normativeGate === gate.id}
                            className={
                              negFilter.normativeGate === gate.id
                                ? 'usf-chip usf-chip--active'
                                : 'usf-chip'
                            }
                            data-testid={`usf-neg-gate-${gate.id}`}
                            onClick={() =>
                              setNegFilter((prev) => ({
                                ...prev,
                                normativeGate: gate.id as UsfNormativeGateId,
                              }))
                            }
                          >
                            {gate.shortLabel}
                          </button>
                        ))}
                      </fieldset>
                      <div className="usf-actions">
                        <span className="usf-mono-caption" data-testid="usf-neg-filter-count">
                          Exibindo {filteredNegVectors.length} de {negVectors.length} vetores
                        </span>
                        {(negFilter.category !== 'ALL' ||
                          negFilter.normativeGate !== 'ALL' ||
                          negFilter.search.trim().length > 0) && (
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            data-testid="btn-usf-neg-clear-filters"
                            onClick={() =>
                              setNegFilter({ category: 'ALL', normativeGate: 'ALL', search: '' })
                            }
                          >
                            Limpar filtros
                          </Button>
                        )}
                      </div>
                    </div>
                    <div className="usf-split">
                      <div className="usf-table-wrap">
                        <table className="usf-table">
                          <thead>
                            <tr>
                              <th>Teste</th>
                              <th>Grupo</th>
                              <th>Cenário Adversarial (Seção 4.4)</th>
                              <th>Resultado Esperado</th>
                              <th>Veredicto</th>
                              <th>Inspeção</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredNegVectors.length === 0 ? (
                              <EmptyTableRow
                                colSpan={6}
                                message="Nenhum vetor negativo corresponde aos filtros ativos."
                                onClearFilters={() =>
                                  setNegFilter({
                                    category: 'ALL',
                                    normativeGate: 'ALL',
                                    search: '',
                                  })
                                }
                                rowTestId="usf-neg-empty-state"
                                clearButtonTestId="btn-usf-neg-empty-clear"
                              />
                            ) : (
                              filteredNegVectors.map((v) => (
                                <tr
                                  key={v.id}
                                  className={
                                    selectedNegDetail?.id === v.id
                                      ? 'usf-row usf-row--selected'
                                      : 'usf-row'
                                  }
                                >
                                  <td className="usf-mono">{v.id}</td>
                                  <td className="usf-mono">{v.group}</td>
                                  <td>{v.description}</td>
                                  <td className="usf-mono">{v.expected}</td>
                                  <td>
                                    <span
                                      className={
                                        v.verdict === 'PASS'
                                          ? 'usf-badge usf-badge--ok'
                                          : 'usf-badge'
                                      }
                                    >
                                      {v.verdict}
                                    </span>
                                  </td>
                                  <td>
                                    <div className="usf-actions">
                                      <Button
                                        type="button"
                                        variant="secondary"
                                        size="sm"
                                        data-testid={`btn-inspect-${v.id}`}
                                        onClick={() => {
                                          setSelectedNegId(v.id);
                                          announce(
                                            `Inspecionando vetor negativo ${v.id}: ${v.description}.`,
                                            'polite',
                                          );
                                        }}
                                      >
                                        Inspecionar
                                      </Button>
                                      <Button
                                        type="button"
                                        variant="secondary"
                                        size="sm"
                                        onClick={() =>
                                          setModal({
                                            kind: 'test-evidence',
                                            id: v.id,
                                            expected: v.expected,
                                            verdict: v.verdict,
                                          })
                                        }
                                      >
                                        Contrato
                                      </Button>
                                    </div>
                                  </td>
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>

                      {selectedNegDetail && (
                        <aside
                          className="usf-inspector"
                          aria-label={`Inspeção detalhada do vetor ${selectedNegDetail.id}`}
                          data-testid="usf-neg-inspector"
                        >
                          <div className="usf-panel__header">
                            <span className="usf-mono-caption">
                              {selectedNegDetail.id} · {selectedNegDetail.bucket}
                            </span>
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              data-testid="btn-close-neg-inspector"
                              onClick={() => setSelectedNegId(null)}
                            >
                              Fechar
                            </Button>
                          </div>
                          <h3 className="usf-inspector__title">{selectedNegDetail.description}</h3>
                          <dl className="usf-dl">
                            <div className="usf-dl__row">
                              <dt>Grupo normativo</dt>
                              <dd className="usf-mono">{selectedNegDetail.group}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Resultado esperado</dt>
                              <dd className="usf-mono">{selectedNegDetail.expected}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Veredicto atual</dt>
                              <dd className="usf-mono">{selectedNegDetail.verdict}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Impacto no Freeze</dt>
                              <dd className="usf-mono">{selectedNegDetail.freezeGateImpact}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Autoridade de política</dt>
                              <dd className="usf-mono">{selectedNegDetail.policyAuthorityId}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Freeze Gate</dt>
                              <dd className="usf-mono">{selectedNegDetail.freezeGateStatus}</dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>ORIGINAL_RC4_SOURCE_127ED848</dt>
                              <dd className="usf-mono">
                                {selectedNegDetail.originalRc4SourceStatus}
                              </dd>
                            </div>
                            <div className="usf-dl__row">
                              <dt>Especificação</dt>
                              <dd className="usf-mono">{selectedNegDetail.canonicalSpecRef}</dd>
                            </div>
                          </dl>
                          <div className="usf-inspector__section">
                            <span className="usf-kpi-card__label">
                              Portões normativos vinculados
                            </span>
                            <div className="usf-chips">
                              {selectedNegDetail.normativeGates.map((gateId) => {
                                const gateMeta = USF_NORMATIVE_GATES.find((g) => g.id === gateId);
                                return (
                                  <span key={gateId} className="usf-badge usf-badge--warn">
                                    {gateMeta?.invariantText ?? gateId}
                                  </span>
                                );
                              })}
                            </div>
                          </div>
                          <div className="usf-inspector__section">
                            <span className="usf-kpi-card__label">Orientação de contenção</span>
                            <p className="ovb-text-muted">
                              {selectedNegDetail.remediationGuidance}
                            </p>
                          </div>
                          {selectedNegDetail.relatedXcfIds.length > 0 && (
                            <div className="usf-inspector__section">
                              <span className="usf-kpi-card__label">Achados XCF relacionados</span>
                              <div className="usf-actions">
                                {selectedNegDetail.relatedXcfIds.map((xcfId) => (
                                  <Button
                                    key={xcfId}
                                    type="button"
                                    variant="secondary"
                                    size="sm"
                                    data-testid={`btn-neg-jump-${xcfId}`}
                                    onClick={() => handleJumpToXcf(xcfId)}
                                  >
                                    Abrir {xcfId}
                                  </Button>
                                ))}
                              </div>
                            </div>
                          )}
                        </aside>
                      )}
                    </div>
                  </div>
                </TabPanel>

                <TabPanel value="profiles" mountOnFirstVisit>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th>Perfil</th>
                          <th>Requisitos Obrigatórios</th>
                          <th>Limite Normativo (O que NÃO prova)</th>
                          <th>Verificador</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_CONFORMANCE_PROFILES.map((prof) => (
                          <tr key={prof.id}>
                            <td className="usf-mono">{prof.id}</td>
                            <td>{prof.requirements}</td>
                            <td>{prof.normativeLimit}</td>
                            <td className="usf-mono">{prof.verifierRequirement}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </TabPanel>
              </Tabs>
            </section>
          )}

          {/* ================================================================
              7. REVISÃO DE CONSISTÊNCIA CRUZADA (XCF-001..009)
             ================================================================ */}
          {activeView === 'xcf-review' && (
            <section className="usf-panel" data-testid="usf-view-xcf-review">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Revisão de Consistência Cruzada (XCF-001..XCF-009)
                  </h2>
                  <p className="ovb-text-muted">
                    4 bloqueadores do Freeze v0.1 e 5 achados MAJOR com rastreabilidade de testes
                    derivados.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    data-testid="btn-usf-xcf-blockers"
                    onClick={() => setModal({ kind: 'xcf-blockers' })}
                  >
                    Bloqueadores do Freeze (4)
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-xcf-derived"
                    onClick={() => setModal({ kind: 'xcf-derived-tests' })}
                  >
                    Testes Derivados
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-xcf-export"
                    onClick={() => {
                      setXcfExportPreview(buildXcfExportJson(reviewedXcfIds));
                      announce('Resumo JSON da revisão XCF-001..009 gerado.', 'polite');
                    }}
                  >
                    Exportar JSON
                  </Button>
                </div>
              </div>

              <div className="usf-toolbar">
                <fieldset className="usf-chips usf-fieldset">
                  <legend className="app__sr-only">Filtrar severidade XCF</legend>
                  {(
                    [
                      ['ALL', 'Todos (9)'],
                      ['BLOCKER', 'BLOCKER (4)'],
                      ['MAJOR', 'MAJOR (5)'],
                    ] as const
                  ).map(([sev, label]) => (
                    <button
                      key={sev}
                      type="button"
                      aria-pressed={xcfFilter.category === sev}
                      className={
                        xcfFilter.category === sev ? 'usf-chip usf-chip--active' : 'usf-chip'
                      }
                      data-testid={`usf-xcf-filter-${sev}`}
                      onClick={() => setXcfFilter((prev) => ({ ...prev, category: sev }))}
                    >
                      {label}
                    </button>
                  ))}
                </fieldset>
                <label className="usf-search">
                  <span className="app__sr-only">Buscar achado XCF</span>
                  <input
                    type="search"
                    className="usf-input"
                    placeholder="Buscar XCF-001..009..."
                    data-testid="usf-xcf-search"
                    value={xcfFilter.search}
                    onChange={(e) => setXcfFilter((prev) => ({ ...prev, search: e.target.value }))}
                  />
                </label>
              </div>

              <div className="usf-toolbar">
                <fieldset className="usf-chips usf-fieldset">
                  <legend className="app__sr-only">Filtrar achados XCF por portão normativo</legend>
                  <button
                    type="button"
                    aria-pressed={xcfFilter.normativeGate === 'ALL'}
                    className={
                      xcfFilter.normativeGate === 'ALL' ? 'usf-chip usf-chip--active' : 'usf-chip'
                    }
                    data-testid="usf-xcf-gate-ALL"
                    onClick={() => setXcfFilter((prev) => ({ ...prev, normativeGate: 'ALL' }))}
                  >
                    Todos os portões
                  </button>
                  {USF_NORMATIVE_GATES.map((gate) => (
                    <button
                      key={gate.id}
                      type="button"
                      aria-pressed={xcfFilter.normativeGate === gate.id}
                      className={
                        xcfFilter.normativeGate === gate.id
                          ? 'usf-chip usf-chip--active'
                          : 'usf-chip'
                      }
                      data-testid={`usf-xcf-gate-${gate.id}`}
                      onClick={() =>
                        setXcfFilter((prev) => ({
                          ...prev,
                          normativeGate: gate.id as UsfNormativeGateId,
                        }))
                      }
                    >
                      {gate.shortLabel}
                    </button>
                  ))}
                </fieldset>
                <div className="usf-actions">
                  <span className="usf-mono-caption" data-testid="usf-xcf-filter-count">
                    Exibindo {filteredXcf.length} de {USF_XCF_FINDINGS.length} achados
                  </span>
                  {(xcfFilter.category !== 'ALL' ||
                    xcfFilter.normativeGate !== 'ALL' ||
                    xcfFilter.search.trim().length > 0) && (
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      data-testid="btn-usf-xcf-clear-filters"
                      onClick={() =>
                        setXcfFilter({ category: 'ALL', normativeGate: 'ALL', search: '' })
                      }
                    >
                      Limpar filtros
                    </Button>
                  )}
                </div>
              </div>

              <div className="usf-split">
                <div className="usf-table-wrap">
                  <table className="usf-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Severidade</th>
                        <th>Domínios</th>
                        <th>Achado & Risco</th>
                        <th>Testes</th>
                        <th>Ação</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredXcf.length === 0 ? (
                        <EmptyTableRow
                          colSpan={6}
                          message="Nenhum achado cruzado corresponde aos filtros ativos."
                          onClearFilters={() =>
                            setXcfFilter({ category: 'ALL', normativeGate: 'ALL', search: '' })
                          }
                          rowTestId="usf-xcf-empty-state"
                          clearButtonTestId="btn-usf-xcf-empty-clear"
                        />
                      ) : (
                        filteredXcf.map((item) => (
                          <tr
                            key={item.id}
                            className={
                              selectedXcfDetail?.id === item.id
                                ? 'usf-row usf-row--selected'
                                : 'usf-row'
                            }
                          >
                            <td className="usf-mono">{item.id}</td>
                            <td>
                              <span
                                className={
                                  item.severity === 'BLOCKER'
                                    ? 'usf-badge usf-badge--err'
                                    : 'usf-badge usf-badge--warn'
                                }
                              >
                                {item.severity}
                              </span>
                            </td>
                            <td className="usf-mono">{item.domains}</td>
                            <td>
                              <strong>{item.title}</strong>
                              <div className="ovb-text-muted">{item.risk}</div>
                            </td>
                            <td className="usf-mono">{item.tests.length} ref(s)</td>
                            <td>
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                data-testid={`btn-inspect-${item.id}`}
                                onClick={() => setSelectedXcf(item)}
                              >
                                Inspecionar
                              </Button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                {selectedXcfDetail && (
                  <aside
                    className="usf-inspector"
                    aria-label={`Parecer do achado ${selectedXcfDetail.id}`}
                    data-testid="usf-xcf-drawer"
                  >
                    <div className="usf-panel__header">
                      <span className="usf-mono-caption">
                        {selectedXcfDetail.id} · {selectedXcfDetail.severity} ·{' '}
                        {selectedXcfDetail.freezeGateImpact}
                      </span>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => setSelectedXcf(null)}
                      >
                        Fechar
                      </Button>
                    </div>
                    <h3 className="usf-inspector__title">{selectedXcfDetail.title}</h3>
                    <p className="ovb-text-muted">{selectedXcfDetail.risk}</p>
                    <dl className="usf-dl">
                      <div className="usf-dl__row">
                        <dt>Autoridade de política</dt>
                        <dd className="usf-mono">{selectedXcfDetail.policyAuthorityId}</dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>Freeze Gate</dt>
                        <dd className="usf-mono">{selectedXcfDetail.freezeGateStatus}</dd>
                      </div>
                      <div className="usf-dl__row">
                        <dt>ORIGINAL_RC4_SOURCE_127ED848</dt>
                        <dd className="usf-mono">{selectedXcfDetail.originalRc4SourceStatus}</dd>
                      </div>
                    </dl>
                    <div className="usf-inspector__section">
                      <span className="usf-kpi-card__label">Portões normativos vinculados</span>
                      <div className="usf-chips">
                        {selectedXcfDetail.normativeGates.map((gateId) => {
                          const gateMeta = USF_NORMATIVE_GATES.find((g) => g.id === gateId);
                          return (
                            <span key={gateId} className="usf-badge usf-badge--warn">
                              {gateMeta?.invariantText ?? gateId}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                    <ul className="usf-list">
                      {selectedXcfDetail.fixes.map((fix) => (
                        <li key={fix}>{fix}</li>
                      ))}
                    </ul>
                    <pre className="usf-pre">{selectedXcfDetail.spec}</pre>
                    <div className="usf-inspector__section">
                      <span className="usf-kpi-card__label">Testes obrigatórios derivados</span>
                      {selectedXcfDetail.tests.map((test) => (
                        <div key={test} className="usf-badge usf-mono">
                          {test}
                        </div>
                      ))}
                    </div>
                    {selectedXcfDetail.relatedNegIds.length > 0 && (
                      <div className="usf-inspector__section">
                        <span className="usf-kpi-card__label">Vetores NEG relacionados</span>
                        <div className="usf-actions">
                          {selectedXcfDetail.relatedNegIds.map((negId) => (
                            <Button
                              key={negId}
                              type="button"
                              variant="secondary"
                              size="sm"
                              data-testid={`btn-xcf-jump-${negId}`}
                              onClick={() => handleJumpToNeg(negId)}
                            >
                              Inspecionar {negId}
                            </Button>
                          ))}
                        </div>
                      </div>
                    )}
                    <Button
                      type="button"
                      variant="primary"
                      size="sm"
                      disabled={selectedXcfDetail.reviewed}
                      data-testid="btn-usf-xcf-mark-reviewed"
                      onClick={() => handleRegisterXcfReview(selectedXcfDetail.id)}
                    >
                      {selectedXcfDetail.reviewed ? 'Parecer registrado' : 'Registrar parecer'}
                    </Button>
                  </aside>
                )}
              </div>

              {xcfExportPreview && (
                <div className="usf-stack" data-testid="usf-xcf-export-json">
                  <div className="usf-panel__header">
                    <span className="usf-kpi-card__label">
                      Prévia JSON exportada (XCF-001..009)
                    </span>
                    <div className="usf-actions">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        data-testid="btn-usf-xcf-download"
                        onClick={handleDownloadXcfExport}
                      >
                        <Download size={14} aria-hidden="true" />
                        {usfCopy.downloadXcfButton}
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => setXcfExportPreview(null)}
                      >
                        Ocultar JSON
                      </Button>
                    </div>
                  </div>
                  <pre className="usf-pre">{xcfExportPreview}</pre>
                </div>
              )}
            </section>
          )}

          {/* ================================================================
              8. AUDITORIA DE TRUST & IDENTIDADE
             ================================================================ */}
          {activeView === 'trust-identity' && (
            <section className="usf-panel" data-testid="usf-view-trust-identity">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Auditoria de Trust & Identidade (USF-TRUST-AND-IDENTITY-SPEC-v0.1)
                  </h2>
                  <p className="ovb-text-muted">
                    8 principals, 4 trust domains, assinatura híbrida Ed25519 ∧ ML-DSA-65 e
                    critérios TRUST-001..012.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-delegation-grant"
                    onClick={() => setModal({ kind: 'delegation-grant' })}
                  >
                    Inspecionar Delegação
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-trust-sim"
                    onClick={() => setModal({ kind: 'trust-sim' })}
                  >
                    Simular Rotação / Revogação
                  </Button>
                </div>
              </div>

              <Tabs value={trustTab} onValueChange={setTrustTab} idPrefix="usf-trust">
                <TabList className="usf-subtabs" aria-label="Sub-visões de Trust">
                  <Tab value="principals">Principals (8) & Domínios (4)</Tab>
                  <Tab value="roots">Rotação & Revogação</Tab>
                  <Tab value="tests" data-testid="usf-trust-tab-tests">
                    Critérios Verificáveis (TRUST-001..012)
                  </Tab>
                </TabList>

                <TabPanel value="principals" mountOnFirstVisit>
                  <div className="usf-stack">
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Tipo</th>
                            <th>Solicitar</th>
                            <th>Executar</th>
                            <th>Autorizar</th>
                            <th>Verificar</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_PRINCIPALS_MATRIX.map((row) => (
                            <tr key={row.type}>
                              <td className="usf-mono">{row.type}</td>
                              <td>{row.canRequest}</td>
                              <td>{row.canExecute}</td>
                              <td>{row.canAuthorize}</td>
                              <td>{row.canVerify}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="usf-kpi-grid">
                      {USF_TRUST_DOMAINS.map((dom) => (
                        <div key={dom.id} className="usf-kpi-card">
                          <span className="usf-mono">{dom.uriPrefix}</span>
                          <strong>{dom.scope}</strong>
                          <span className="ovb-text-muted">{dom.isolationRule}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </TabPanel>

                <TabPanel value="roots" mountOnFirstVisit>
                  <div className="usf-split">
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Credencial</th>
                            <th>Validade Máx.</th>
                            <th>Política de Rotação</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_CREDENTIAL_POLICIES.map((row) => (
                            <tr key={row.credential}>
                              <td>
                                <strong>{row.credential}</strong>
                              </td>
                              <td className="usf-mono">{row.maxValidity}</td>
                              <td>{row.rotationPolicy}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Objeto Revogado</th>
                            <th>Efeito em Operações Ativas</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_REVOCATION_EFFECTS.map((row) => (
                            <tr key={row.revokedObject}>
                              <td>
                                <strong>{row.revokedObject}</strong>
                              </td>
                              <td>{row.activeOperationsEffect}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </TabPanel>

                <TabPanel value="tests" mountOnFirstVisit>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Cenário de Teste</th>
                          <th>Resultado Obrigatório</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_TRUST_TESTS.map((t) => (
                          <tr key={t.id}>
                            <td className="usf-mono">{t.id}</td>
                            <td>{t.scenario}</td>
                            <td className="usf-mono">{t.expected}</td>
                            <td>
                              <span className="usf-badge usf-badge--warn">{t.status}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </TabPanel>
              </Tabs>
            </section>
          )}

          {/* ================================================================
              9. PROTOCOLO IPC/RPC (USF-RPC/1)
             ================================================================ */}
          {activeView === 'ipc-rpc' && (
            <section className="usf-panel" data-testid="usf-view-ipc-rpc">
              <div className="usf-panel__header">
                <div>
                  <h2 className="ovb-card__title">
                    Protocolo IPC/RPC (USF-IPC-RPC-PROTOCOL-SPEC-v0.1 · USF-RPC/1)
                  </h2>
                  <p className="ovb-text-muted">
                    Envelope normativo de 17 campos (1 MiB / 768 KiB), máquina de idempotência em 8
                    etapas, Data Plane e RPC-001..016.
                  </p>
                </div>
                <div className="usf-actions">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="btn-usf-rpc-errors"
                    onClick={() => setModal({ kind: 'rpc-errors' })}
                  >
                    Erros & Critérios (RPC-001..016)
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-usf-rpc-sim"
                    onClick={() => setModal({ kind: 'rpc-sim' })}
                  >
                    Simular Validação RPC
                  </Button>
                </div>
              </div>

              <Tabs value={rpcTab} onValueChange={setRpcTab} idPrefix="usf-rpc">
                <TabList className="usf-subtabs" aria-label="Sub-visões do Protocolo RPC">
                  <Tab value="envelope">Inspetor de Envelope (17 Campos) & Idempotência</Tab>
                  <Tab value="transfer">Data Plane (rpc.artifact.transfer.*) & Catálogo</Tab>
                  <Tab value="limits">Limites, Host–Target & Critérios (RPC-001..016)</Tab>
                </TabList>

                <TabPanel value="envelope" mountOnFirstVisit>
                  <div className="usf-split">
                    <div className="usf-stack">
                      <label className="app-form__field">
                        <span className="app-form__label">
                          Preset do Envelope Normativo (17 campos)
                        </span>
                        <select
                          className="usf-input"
                          value={rpcPresetId}
                          onChange={(e) => setRpcPresetId(e.target.value as UsfRpcEnvelopePresetId)}
                          data-testid="usf-rpc-preset-select"
                        >
                          {USF_RPC_ENVELOPE_PRESETS.map((preset) => (
                            <option key={preset.id} value={preset.id}>
                              {preset.label}
                            </option>
                          ))}
                        </select>
                      </label>
                      <div className="usf-kpi-grid">
                        <div className="usf-kpi-card">
                          <span className="usf-kpi-card__label">Envelope (máx. 1 MiB)</span>
                          <strong className="usf-mono">{activeRpcPreset.envBytes}</strong>
                        </div>
                        <div className="usf-kpi-card">
                          <span className="usf-kpi-card__label">Payload (máx. 768 KiB)</span>
                          <strong className="usf-mono">{activeRpcPreset.payBytes}</strong>
                        </div>
                      </div>
                      <div
                        className={cn(
                          'usf-banner',
                          activeRpcContractCheck.accepted ? 'usf-banner--ok' : 'usf-banner--warn',
                        )}
                        data-testid="usf-rpc-contract-status"
                      >
                        <span className="usf-mono">{activeRpcContractCheck.message}</span>
                      </div>
                      <pre className="usf-pre">
                        {JSON.stringify(activeRpcPreset.envelope, null, 2)}
                      </pre>
                    </div>

                    <aside
                      className="usf-inspector"
                      aria-label="Máquina de Idempotência em 8 Etapas"
                    >
                      <div className="usf-panel__header">
                        <h3 className="usf-inspector__title">Máquina de Idempotência (8 Etapas)</h3>
                        <span className="usf-badge usf-mono" data-testid="usf-idem-badge">
                          {idemCrashedUnknown ? 'UNKNOWN (Reconciliar)' : `Etapa ${idemStep} / 8`}
                        </span>
                      </div>
                      <ol className="usf-steps">
                        {USF_IDEMPOTENCY_STAGES.map((label, idx) => {
                          const stepNum = idx + 1;
                          let statusText = 'AGUARDANDO';
                          let stepClass = 'usf-step';
                          if (idemCrashedUnknown && stepNum === idemStep) {
                            statusText = 'UNKNOWN · RECONCILIAR';
                            stepClass = 'usf-step usf-step--warn';
                          } else if (stepNum < idemStep) {
                            statusText = 'DURÁVEL';
                            stepClass = 'usf-step usf-step--ok';
                          } else if (stepNum === idemStep) {
                            statusText = 'ATIVO';
                            stepClass = 'usf-step usf-step--active';
                          }
                          return (
                            <li key={label} className={stepClass}>
                              <span className="usf-mono">{label}</span>
                              <span className="usf-mono">{statusText}</span>
                            </li>
                          );
                        })}
                      </ol>
                      <div className="usf-actions">
                        <Button
                          type="button"
                          variant="primary"
                          size="sm"
                          data-testid="btn-usf-idem-advance"
                          onClick={handleAdvanceIdemStep}
                        >
                          Avançar Etapa
                        </Button>
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          data-testid="btn-usf-idem-crash"
                          onClick={handleSimulateCrashUnknown}
                        >
                          Simular Queda & UNKNOWN
                        </Button>
                      </div>
                    </aside>
                  </div>
                </TabPanel>

                <TabPanel value="transfer" mountOnFirstVisit>
                  <div className="usf-stack">
                    <div className="usf-banner usf-banner--ok">
                      <span>
                        <strong>Data Plane (XCF-003):</strong>{' '}
                        <span className="usf-mono">
                          rpc.artifact.transfer.begin | chunk | commit | abort | status
                        </span>{' '}
                        — Commit exige received_size == expected_size e SHA-256 verificado.
                      </span>
                    </div>
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Operação (Seção 3.4)</th>
                            <th>Serviço</th>
                            <th>Efeito</th>
                            <th>Idempotência</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_RPC_OPERATIONS.map((row) => (
                            <tr key={row.operation}>
                              <td className="usf-mono">{row.operation}</td>
                              <td>{row.service}</td>
                              <td>{row.effect}</td>
                              <td className="usf-mono">{row.idempotency}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </TabPanel>

                <TabPanel value="limits" mountOnFirstVisit>
                  <div className="usf-stack">
                    <div className="usf-kpi-grid">
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Envelope / Payload</span>
                        <strong className="usf-mono">1 MiB / 768 KiB</strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Em voo (Cliente / Serviço)</span>
                        <strong className="usf-mono">16 / 256 msgs</strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Janela Anti-Replay</span>
                        <strong className="usf-mono">±5s · TTL 30s · 24h idem</strong>
                      </div>
                      <div className="usf-kpi-card">
                        <span className="usf-kpi-card__label">Host–Target (3.11)</span>
                        <strong className="usf-mono">Target sem privilégio host</strong>
                      </div>
                    </div>
                    <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th>Critério</th>
                            <th>Cenário</th>
                            <th>Resultado Obrigatório</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_RPC_CRITERIA.map((c) => (
                            <tr key={c.id}>
                              <td className="usf-mono">{c.id}</td>
                              <td>{c.scenario}</td>
                              <td className="usf-mono">{c.expected}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </TabPanel>
              </Tabs>
            </section>
          )}
        </div>
      </div>

      {/* ====================================================================
          MODAIS ACESSÍVEIS (role="dialog", aria-modal, Escape, focus trap)
         ==================================================================== */}
      <UsfModal
        open={modal?.kind === 'new-execution'}
        title="Solicitar Execução Isolada"
        tag="Mediação USF-FND-003"
        testId="usf-modal-new-execution"
        onClose={() => setModal(null)}
      >
        <form
          onSubmit={(event) => {
            void handleNewExecutionSubmit(event);
          }}
          className="usf-stack"
          aria-busy={usfSubmissionBusy}
        >
          {usfSubmissionOutcome && (
            <div
              className={
                usfSubmissionOutcome.accepted
                  ? 'usf-banner usf-banner--ok'
                  : 'usf-banner usf-banner--err'
              }
              role={usfSubmissionOutcome.accepted ? 'status' : 'alert'}
              data-testid="usf-submission-fc10-status"
              data-tau={usfSubmissionOutcome.tau}
              data-code={usfSubmissionOutcome.code ?? 'OK'}
            >
              <div>
                <strong>
                  {usfSubmissionOutcome.accepted
                    ? `Verificado pelo backend (${usfSubmissionOutcome.ruleId} · τ = ${usfSubmissionOutcome.tau})`
                    : `Bloqueado (${usfSubmissionOutcome.ruleId} · τ = ${usfSubmissionOutcome.tau} · ${usfSubmissionOutcome.code})`}
                </strong>
                <p>{usfSubmissionOutcome.reasonPtBr}</p>
                <span className="usf-mono-caption" data-testid="usf-submission-dispatch-count">
                  Despachos confirmados: {usfDispatchCount}
                </span>
              </div>
            </div>
          )}
          <label className="app-form__field">
            <span className="app-form__label">Laboratório alvo</span>
            <select
              className="usf-input"
              value={newExecLabId}
              disabled={usfSubmissionBusy}
              onChange={(e) => setNewExecLabId(e.target.value)}
            >
              {USF_LABS_CATALOG.map((lab) => (
                <option key={lab.id} value={lab.id}>
                  {lab.id} · {lab.name}
                </option>
              ))}
            </select>
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Perfil de isolamento</span>
            <input
              type="text"
              className="usf-input"
              value={newExecProfile}
              disabled={usfSubmissionBusy}
              onChange={(e) => setNewExecProfile(e.target.value)}
            />
          </label>
          <p className="ovb-text-muted">
            Sem autoridade de segurança local (FC-10): a UI nunca é fonte de verdade de τ. A criação
            da execução depende de verificação criptográfica no backend /api/usf (USF-FND-003).
          </p>
          <div className="usf-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={usfSubmissionBusy}
              onClick={() => setModal(null)}
            >
              Cancelar
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              disabled={usfSubmissionBusy}
              data-testid="btn-submit-new-execution"
            >
              {usfSubmissionBusy ? 'Verificando em /api/usf…' : 'Submeter ao USF-FND-003'}
            </Button>
          </div>
        </form>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'contract-v02'}
        title="USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2-draft"
        tag="Contrato Normativo"
        testId="usf-modal-contract-v02"
        onClose={() => setModal(null)}
      >
        <p className="ovb-text-muted">
          Define os invariantes FS-I01..I07, hierarquia lógica /usf/, publicação atômica FS-ADR-004,
          quarentena WORM FS-ADR-005 e separação estrita entre UI (sem autoridade de segurança) e
          autoridade de política USF-FND-003.
        </p>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'contract-i5'}
        title="Contrato de Interface (Invariante I5)"
        tag={graphSelectedLab.id}
        testId="usf-modal-contract-i5"
        onClose={() => setModal(null)}
      >
        <pre className="usf-pre">
          {JSON.stringify(
            {
              source_component_id: graphSelectedLab.id,
              interface_id: `${graphSelectedLab.id.toLowerCase().replace(/-/g, '.')}.v0.2`,
              upstream: graphSelectedLab.upstream,
              downstream: graphSelectedLab.downstream,
              acyclic_verified: !cycleCheck.hasCycle,
              bootstrap_exception_reference: null,
            },
            null,
            2,
          )}
        </pre>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'rpc-envelope-dbg'}
        title="Envelope Normativo IPC/RPC (12.1)"
        tag="exec-9914"
        testId="usf-modal-dbg-envelope"
        onClose={() => setModal(null)}
      >
        <pre className="usf-pre">
          {JSON.stringify(USF_RPC_ENVELOPE_PRESETS[0].envelope, null, 2)}
        </pre>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'simulate-escape'}
        title="Simular tentativa de escape (FS-CONF-001)?"
        tag="USF-EXEC-002"
        testId="usf-modal-simulate-escape"
        onClose={() => setModal(null)}
      >
        <p className="ovb-text-muted">
          Dispara uma chamada simulada openat(O_RDWR) contra /usf/evidence/audit/root.log para
          validar bloqueio Seccomp e registro no trace.
        </p>
        <div className="usf-actions">
          <Button type="button" variant="secondary" size="sm" onClick={() => setModal(null)}>
            Cancelar
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            data-testid="btn-confirm-simulate-escape"
            onClick={handleSimulateEscape}
          >
            Executar simulação
          </Button>
        </div>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'request-projection'}
        title="Solicitar Projeção / Intercâmbio (FS-ADR-002)"
        tag="Mediação USF-FND-003"
        testId="usf-modal-request-projection"
        onClose={() => {
          setProjFormError(null);
          setModal(null);
        }}
      >
        <form onSubmit={handleRequestProjection} noValidate className="usf-stack">
          {projFormError && (
            <div
              className="usf-banner usf-banner--err"
              role="alert"
              data-testid="usf-proj-form-error"
            >
              <span>{projFormError.summary}</span>
            </div>
          )}
          <label className="app-form__field">
            <span className="app-form__label">Modalidade</span>
            <select
              className="usf-input"
              value={projModality}
              onChange={(e) => setProjModality(e.target.value as UsfProjectionModality)}
            >
              <option value="READ_ONLY_ARTIFACT_PROJECTION">READ_ONLY_ARTIFACT_PROJECTION</option>
              <option value="CONTROLLED_DATA_EXCHANGE">CONTROLLED_DATA_EXCHANGE</option>
              <option value="NATIVE_OBJECT_ACCESS">NATIVE_OBJECT_ACCESS</option>
            </select>
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Execução destino</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(projFormError?.fields.executionId)}
              data-testid="usf-proj-exec-input"
              value={projExec}
              onChange={(e) => {
                setProjExec(e.target.value);
                setProjFormError(null);
              }}
            />
            {projFormError?.fields.executionId && (
              <span className="app-form__error">{projFormError.fields.executionId}</span>
            )}
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Objeto de origem</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(projFormError?.fields.sourceObject)}
              data-testid="usf-proj-source-input"
              value={projSource}
              onChange={(e) => {
                setProjSource(e.target.value);
                setProjFormError(null);
              }}
            />
            {projFormError?.fields.sourceObject && (
              <span className="app-form__error">{projFormError.fields.sourceObject}</span>
            )}
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Limites e TTL</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(projFormError?.fields.limits)}
              data-testid="usf-proj-limits-input"
              value={projLimits}
              onChange={(e) => {
                setProjLimits(e.target.value);
                setProjFormError(null);
              }}
            />
            {projFormError?.fields.limits && (
              <span className="app-form__error">{projFormError.fields.limits}</span>
            )}
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Decisão de política</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(projFormError?.fields.policyDecision)}
              data-testid="usf-proj-policy-input"
              value={projPolicy}
              onChange={(e) => {
                setProjPolicy(e.target.value);
                setProjFormError(null);
              }}
            />
            {projFormError?.fields.policyDecision && (
              <span className="app-form__error">{projFormError.fields.policyDecision}</span>
            )}
          </label>
          <div className="usf-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setProjFormError(null);
                setModal(null);
              }}
            >
              Cancelar
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              data-testid="btn-submit-request-projection"
            >
              Submeter ao Manager
            </Button>
          </div>
        </form>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'revoke-projection'}
        title={`Revogar projeção ${modal?.kind === 'revoke-projection' ? modal.projectionId : ''}?`}
        tag="FS-ADR-002"
        testId="usf-modal-revoke-projection"
        onClose={() => setModal(null)}
      >
        <p className="ovb-text-muted">
          A revogação invalida imediatamente o ponto de montagem na execução vinculada e registra o
          evento em WORM.
        </p>
        <div className="usf-actions">
          <Button type="button" variant="secondary" size="sm" onClick={() => setModal(null)}>
            Manter
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            data-testid="btn-confirm-revoke-projection"
            onClick={() => {
              if (modal?.kind === 'revoke-projection') {
                handleConfirmRevokeProjection(modal.projectionId);
              }
            }}
          >
            Revogar projeção
          </Button>
        </div>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'atomic-publish'}
        title="Publicação Atômica de Artefato (FS-ADR-004 · 7.2)"
        tag={pubResultBadge ?? 'PRONTO'}
        testId="usf-modal-atomic-publish"
        onClose={() => {
          setPubFormError(null);
          setModal(null);
        }}
      >
        <form onSubmit={handleAtomicPublishSubmit} noValidate className="usf-stack">
          {pubFormError && (
            <div
              className="usf-banner usf-banner--err"
              role="alert"
              data-testid="usf-pub-form-error"
            >
              <span>{pubFormError.summary}</span>
            </div>
          )}
          <label className="app-form__field">
            <span className="app-form__label">Nome do artefato</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(pubFormError?.fields.name)}
              data-testid="usf-pub-name-input"
              value={pubName}
              onChange={(e) => {
                setPubName(e.target.value);
                setPubFormError(null);
              }}
            />
            {pubFormError?.fields.name && (
              <span className="app-form__error">{pubFormError.fields.name}</span>
            )}
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Digest SHA-256 esperado</span>
            <input
              type="text"
              className="usf-input"
              required
              aria-invalid={Boolean(pubFormError?.fields.digest)}
              data-testid="usf-pub-digest-input"
              value={pubDigest}
              onChange={(e) => {
                setPubDigest(e.target.value);
                setPubFormError(null);
              }}
            />
            {pubFormError?.fields.digest && (
              <span className="app-form__error">{pubFormError.fields.digest}</span>
            )}
          </label>
          <label className="app-form__field">
            <span className="app-form__label">Modo de simulação normativa</span>
            <select
              className="usf-input"
              value={pubMode}
              onChange={(e) => setPubMode(e.target.value as UsfPublishSimulationMode)}
              data-testid="usf-publish-mode-select"
            >
              <option value="SUCCESS">Sucesso atômico (PUBLISHED)</option>
              <option value="FS-ART-002">
                Simular divergência de digest (FS-ART-002 → REJECTED)
              </option>
              <option value="FS-ART-003">
                Simular interrupção no commit (FS-ART-003 → QUARANTINED)
              </option>
            </select>
          </label>
          <div className="usf-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setPubFormError(null);
                setModal(null);
              }}
            >
              Fechar
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              data-testid="btn-submit-atomic-publish"
            >
              Executar publicação atômica
            </Button>
          </div>
        </form>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'reconcile-record'}
        title="Reconciliar Registro"
        tag={modal?.kind === 'reconcile-record' ? modal.record.id : undefined}
        testId="usf-modal-reconcile"
        onClose={() => {
          setReconcileFormError(null);
          setModal(null);
        }}
      >
        {modal?.kind === 'reconcile-record' && (
          <form
            onSubmit={(e) => handleReconcileSubmit(e, modal.record)}
            noValidate
            className="usf-stack"
          >
            {reconcileFormError && (
              <div
                className="usf-banner usf-banner--err"
                role="alert"
                data-testid="usf-reconcile-form-error"
              >
                <span>{reconcileFormError.summary}</span>
              </div>
            )}
            <p className="usf-mono">
              Operação: {modal.record.operation} · Etapa: {modal.record.interruptedStage}
            </p>
            <label className="app-form__field">
              <span className="app-form__label">Desfecho normativo verificado</span>
              <select
                className="usf-input"
                value={reconcileOutcome}
                onChange={(e) => setReconcileOutcome(e.target.value as UsfReconciliationOutcome)}
                data-testid="usf-reconcile-outcome-select"
              >
                <option value="EFFECT_CONFIRMED">EFFECT_CONFIRMED</option>
                <option value="NO_EFFECT_CONFIRMED">NO_EFFECT_CONFIRMED</option>
                <option value="RECONCILIATION_REQUIRED">RECONCILIATION_REQUIRED (manter)</option>
              </select>
            </label>
            <label className="app-form__field">
              <span className="app-form__label">Digest do recibo de prova</span>
              <input
                type="text"
                className="usf-input"
                required
                aria-invalid={Boolean(reconcileFormError?.fields.proofDigest)}
                data-testid="usf-reconcile-proof-input"
                value={reconcileProof}
                onChange={(e) => {
                  setReconcileProof(e.target.value);
                  setReconcileFormError(null);
                }}
              />
              {reconcileFormError?.fields.proofDigest && (
                <span className="app-form__error">{reconcileFormError.fields.proofDigest}</span>
              )}
            </label>
            <div className="usf-actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  setReconcileFormError(null);
                  setModal(null);
                }}
              >
                Cancelar
              </Button>
              <Button type="submit" variant="primary" size="sm" data-testid="btn-submit-reconcile">
                Registrar reconciliação
              </Button>
            </div>
          </form>
        )}
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'test-evidence'}
        title={`Contrato de Evidência — ${modal?.kind === 'test-evidence' ? modal.id : ''}`}
        tag={modal?.kind === 'test-evidence' ? modal.verdict : undefined}
        testId="usf-modal-test-evidence"
        onClose={() => setModal(null)}
      >
        {modal?.kind === 'test-evidence' && (
          <div className="usf-stack">
            <p className="usf-mono">Resultado obrigatório: {modal.expected}</p>
            <p className="ovb-text-muted">
              A promoção do veredicto para evidência normativa exige assinatura híbrida
              USF-HYBRID-SIG-01 (Ed25519 ∧ ML-DSA-65) fora da UI.
            </p>
          </div>
        )}
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'freeze-gate'}
        title="Critérios de Congelamento (Freeze Gate)"
        tag="NOT_AUTHORIZED"
        testId="usf-modal-freeze-gate"
        onClose={() => setModal(null)}
      >
        <p className="ovb-text-muted">
          Status atual: <strong>NOT_AUTHORIZED</strong>. A UI não possui autoridade de segurança
          para liberar o Freeze Gate. Restam 4 achados BLOCKER (XCF-001..004) e verificação
          independente C5.
        </p>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'conformance-report'}
        title="Prévia do ConformanceReport (Seção 4.9)"
        tag={conformanceReport.verdict}
        testId="usf-modal-conformance-report"
        onClose={() => setModal(null)}
      >
        <div className="usf-stack">
          <label className="app-form__field">
            <span className="app-form__label">Perfil de conformidade</span>
            <select
              className="usf-input"
              value={reportProfile}
              onChange={(e) => setReportProfile(e.target.value as UsfProfileId)}
              data-testid="usf-cr-profile-select"
            >
              {USF_CONFORMANCE_PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.id}
                </option>
              ))}
            </select>
          </label>
          <p className="ovb-text-muted">
            {reportProfile === 'USF-C5-INDEPENDENT'
              ? 'Perfil C5 exige verifier_principal distinto do executor_principal e declaração de independência (7 dimensões · XCF-006).'
              : 'Regra Seção 4.10: qualquer teste obrigatório NOT_RUN, BLOCKED ou FAIL impede a aprovação do perfil.'}
          </p>
          <DigestField
            label="Digest do ConformanceReport"
            value={conformanceReport.report_digest}
            valueTestId="usf-cr-report-digest"
          />
          <div className="usf-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="btn-usf-cr-download"
              onClick={handleDownloadConformanceReport}
            >
              <Download size={14} aria-hidden="true" />
              {usfCopy.downloadReportButton}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="btn-usf-cr-copy"
              onClick={() => {
                void handleCopyJsonPayload(JSON.stringify(conformanceReport, null, 2));
              }}
            >
              <Copy size={14} aria-hidden="true" />
              {usfCopy.copyReportButton}
            </Button>
          </div>
          <pre className="usf-pre" data-testid="usf-cr-json-preview">
            {JSON.stringify(conformanceReport, null, 2)}
          </pre>
        </div>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'xcf-blockers'}
        title="Critérios de Bloqueio do Freeze v0.1"
        tag="4 BLOCKER"
        testId="usf-modal-xcf-blockers"
        onClose={() => setModal(null)}
      >
        <ul className="usf-list">
          {USF_XCF_FINDINGS.filter((f) => f.severity === 'BLOCKER').map((b) => (
            <li key={b.id}>
              <strong className="usf-mono">{b.id}:</strong> {b.title}
            </li>
          ))}
        </ul>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'xcf-derived-tests'}
        title="Cobertura de Testes Derivados (XCF)"
        tag="XCF-001..009"
        testId="usf-modal-xcf-derived"
        onClose={() => setModal(null)}
      >
        <ul className="usf-list">
          {USF_XCF_FINDINGS.flatMap((f) => f.tests.map((t) => `${f.id} · ${t}`)).map((entry) => (
            <li key={entry} className="usf-mono">
              {entry}
            </li>
          ))}
        </ul>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'delegation-grant'}
        title="Delegation Grant Canônico (Seção 2.7)"
        tag="max_depth: 1"
        testId="usf-modal-delegation-grant"
        onClose={() => setModal(null)}
      >
        <pre className="usf-pre">{JSON.stringify(CANONICAL_DELEGATION_GRANT, null, 2)}</pre>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'trust-sim'}
        title="Simular Rotação / Revogação"
        tag="TRUST-004 / TRUST-009"
        testId="usf-modal-trust-sim"
        onClose={() => setModal(null)}
      >
        <div className="usf-stack">
          <label className="app-form__field">
            <span className="app-form__label">Ação de ciclo de vida</span>
            <select
              className="usf-input"
              value={trustSimAction}
              onChange={(e) => setTrustSimAction(e.target.value as 'rotate' | 'revoke')}
            >
              <option value="rotate">Rotação planejada de chave (TRUST-009)</option>
              <option value="revoke">Revogação por comprometimento (TRUST-004)</option>
            </select>
          </label>
          <Button
            type="button"
            variant="primary"
            size="sm"
            data-testid="btn-run-trust-sim"
            onClick={() => {
              const res = simulateTrustLifecycle(trustSimAction);
              setTrustSimOutput(res);
              announce(res, 'polite');
            }}
          >
            Executar Simulação
          </Button>
          {trustSimOutput && (
            <div className="usf-banner usf-banner--warn" data-testid="usf-trust-sim-output">
              {trustSimOutput}
            </div>
          )}
        </div>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'rpc-errors'}
        title="Erros Normativos (14) & Critérios Verificáveis (RPC-001..016)"
        tag="USF-RPC/1"
        testId="usf-modal-rpc-errors"
        onClose={() => setModal(null)}
      >
        <div className="usf-chips">
          {USF_RPC_ERROR_CODES.map((code) => (
            <span key={code} className="usf-badge usf-badge--err usf-mono">
              {code}
            </span>
          ))}
        </div>
      </UsfModal>

      <UsfModal
        open={modal?.kind === 'rpc-sim'}
        title="Simular Validação RPC (USF-RPC/1)"
        tag="Fail-Closed"
        testId="usf-modal-rpc-sim"
        onClose={() => setModal(null)}
      >
        <div className="usf-stack">
          <label className="app-form__field">
            <span className="app-form__label">Cenário de validação</span>
            <select
              className="usf-input"
              value={rpcSimCase}
              onChange={(e) => setRpcSimCase(e.target.value as UsfRpcValidationCase)}
              data-testid="usf-rpc-sim-select"
            >
              <option value="ok">Envelope válido (1.840 B)</option>
              <option value="size">Payload acima de 768 KiB (RPC-003)</option>
              <option value="replay">Nonce repetido (RPC-006)</option>
              <option value="conflict">Conflito de idempotência (RPC-007)</option>
            </select>
          </label>
          <Button
            type="button"
            variant="primary"
            size="sm"
            data-testid="btn-run-rpc-sim"
            onClick={() => {
              const res = simulateRpcValidation(rpcSimCase);
              setRpcSimOutput(res.message);
              announce(res.message, 'polite');
            }}
          >
            Validar
          </Button>
          {rpcSimOutput && (
            <div className="usf-banner usf-banner--warn" data-testid="usf-rpc-sim-output">
              {rpcSimOutput}
            </div>
          )}
        </div>
      </UsfModal>
    </div>
  );
}
