import {
  createContext,
  type Dispatch,
  type MutableRefObject,
  type ReactNode,
  type SetStateAction,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import type { MappedError, OvbErrorCategory } from './error-mapper';
import type { AttachedFileMeta } from './intake-parser';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from './ovb-demo-fixture';
import { VALID_SAMPLE_ATTESTATION_JSON } from './sample-fixtures';
import type { AttestationReport, OvbVerificationReport } from './verify-adapter';
import { defaultWorkerPoolConcurrency, type VerifyWorkerPool } from './verify-worker-pool';

export type SessionBundleStatus =
  | 'queued'
  | 'verifying'
  | 'verified'
  | 'failed'
  | 'error'
  | 'cancelled'
  | 'skipped';

export interface SessionBundleEntry {
  id: string;
  name: string;
  sizeBytes: number;
  status: SessionBundleStatus;
  report: OvbVerificationReport | null;
  error: string | null;
  originalBundle: Blob | null;
  activeBundle: Blob | null;
  tamperedReceiptIndex: number | null;
  verifiedTrustRootJson: string | undefined;
  stale: boolean;
}

export interface OvbRecoveryErrorState {
  error: MappedError<OvbErrorCategory>;
  entryId: string;
  bundleName: string;
  operation: 'verify' | 'tamper';
  receiptIndex?: number;
}

export interface OvbBatchProgress {
  completed: number;
  total: number;
}

export interface LegacyReportInputsSnapshot {
  attestation: string;
  trustRoot: string;
}

export interface OvbSessionController {
  entries: SessionBundleEntry[];
  entriesRef: MutableRefObject<SessionBundleEntry[]>;
  updateEntries: (updater: (prev: SessionBundleEntry[]) => SessionBundleEntry[]) => void;
  selectedId: string | null;
  selectedIdRef: MutableRefObject<string | null>;
  setSelectedId: Dispatch<SetStateAction<string | null>>;
  nextEntryIdRef: MutableRefObject<number>;
  ovbError: MappedError<OvbErrorCategory> | null;
  setOvbError: Dispatch<SetStateAction<MappedError<OvbErrorCategory> | null>>;
  recoveryError: OvbRecoveryErrorState | null;
  setRecoveryError: Dispatch<SetStateAction<OvbRecoveryErrorState | null>>;
  workerCount: number;
  workerCountRef: MutableRefObject<number>;
  setWorkerCount: Dispatch<SetStateAction<number>>;
  failFast: boolean;
  failFastRef: MutableRefObject<boolean>;
  setFailFast: Dispatch<SetStateAction<boolean>>;
  haltedByFailFast: boolean;
  setHaltedByFailFast: Dispatch<SetStateAction<boolean>>;
  intakeNotice: string | null;
  setIntakeNotice: Dispatch<SetStateAction<string | null>>;
  queueTick: number;
  setQueueTick: Dispatch<SetStateAction<number>>;
  batchProgress: OvbBatchProgress | null;
  setBatchProgress: Dispatch<SetStateAction<OvbBatchProgress | null>>;
  tamperRunning: boolean;
  setTamperRunning: Dispatch<SetStateAction<boolean>>;
  mountedRef: MutableRefObject<boolean>;
  queueRunningRef: MutableRefObject<boolean>;
  cancelRequestedRef: MutableRefObject<boolean>;
  batchRunSeqRef: MutableRefObject<number>;
  tamperSeqRef: MutableRefObject<number>;
  activeAbortRef: MutableRefObject<AbortController | null>;
  batchAbortRef: MutableRefObject<AbortController | null>;
  workerPoolRef: MutableRefObject<VerifyWorkerPool | null>;
  prevTrustRootRef: MutableRefObject<{ initialized: boolean; value: string | undefined }>;
}

export interface LegacyAttestationSessionController {
  attestationJson: string;
  setAttestationJson: Dispatch<SetStateAction<string>>;
  attachedFiles: AttachedFileMeta[];
  setAttachedFiles: Dispatch<SetStateAction<AttachedFileMeta[]>>;
  intakeErrors: string[];
  setIntakeErrors: Dispatch<SetStateAction<string[]>>;
  intakeAnnouncement: string;
  setIntakeAnnouncement: Dispatch<SetStateAction<string>>;
  verifying: boolean;
  setVerifying: Dispatch<SetStateAction<boolean>>;
  report: AttestationReport | null;
  setReport: Dispatch<SetStateAction<AttestationReport | null>>;
  reportInputsSnapshot: LegacyReportInputsSnapshot | null;
  setReportInputsSnapshot: Dispatch<SetStateAction<LegacyReportInputsSnapshot | null>>;
  failure: MappedError | null;
  setFailure: Dispatch<SetStateAction<MappedError | null>>;
  mountedRef: MutableRefObject<boolean>;
  seqRef: MutableRefObject<number>;
}

export interface VerificationSessionContextValue {
  ovb: OvbSessionController;
  legacy: LegacyAttestationSessionController;
}

function bytesToBlob(bytes: Uint8Array): Blob {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return new Blob([bytes.buffer]);
  }
  return new Blob([bytes.slice()]);
}

function createInitialDemoEntry(id: string): SessionBundleEntry {
  const bundle = bytesToBlob(getDemoOvbBytes());
  return {
    id,
    name: DEMO_OVB_FILENAME,
    sizeBytes: bundle.size,
    status: 'queued',
    report: null,
    error: null,
    originalBundle: bundle,
    activeBundle: bundle,
    tamperedReceiptIndex: null,
    verifiedTrustRootJson: undefined,
    stale: false,
  };
}

/**
 * Controlador de sessão OVB compartilhado entre `VerificationSessionProvider`
 * e o fallback isolado de `OvbVerifierPanel`.
 *
 * Só descarta `VerifyWorkerPool` e aborta verificações ativas quando o dono
 * deste controlador (o provedor na raiz do shell ou o painel isolado) é desmontado.
 */
export function useOvbSessionController(): OvbSessionController {
  const nextEntryIdRef = useRef(2);
  const [entries, setEntries] = useState<SessionBundleEntry[]>(() => [
    createInitialDemoEntry('ovb-1'),
  ]);
  const [selectedId, setSelectedId] = useState<string | null>('ovb-1');
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [recoveryError, setRecoveryError] = useState<OvbRecoveryErrorState | null>(null);
  const [workerCount, setWorkerCount] = useState<number>(() =>
    typeof Worker !== 'undefined' ? defaultWorkerPoolConcurrency() : 1,
  );
  const [failFast, setFailFast] = useState(false);
  const [haltedByFailFast, setHaltedByFailFast] = useState(false);
  const [intakeNotice, setIntakeNotice] = useState<string | null>(null);
  const [queueTick, setQueueTick] = useState(0);
  const [batchProgress, setBatchProgress] = useState<OvbBatchProgress | null>(null);
  const [tamperRunning, setTamperRunning] = useState(false);

  const mountedRef = useRef(true);
  const entriesRef = useRef(entries);
  const updateEntries = useCallback(
    (updater: (prev: SessionBundleEntry[]) => SessionBundleEntry[]) => {
      const next = updater(entriesRef.current);
      entriesRef.current = next;
      setEntries(next);
    },
    [],
  );
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const workerCountRef = useRef(workerCount);
  workerCountRef.current = workerCount;
  const failFastRef = useRef(failFast);
  failFastRef.current = failFast;
  const queueRunningRef = useRef(false);
  const cancelRequestedRef = useRef(false);
  const batchRunSeqRef = useRef(0);
  const tamperSeqRef = useRef(0);
  const activeAbortRef = useRef<AbortController | null>(null);
  const batchAbortRef = useRef<AbortController | null>(null);
  const workerPoolRef = useRef<VerifyWorkerPool | null>(null);
  const prevTrustRootRef = useRef<{ initialized: boolean; value: string | undefined }>({
    initialized: false,
    value: undefined,
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeAbortRef.current?.abort();
      activeAbortRef.current = null;
      batchAbortRef.current?.abort();
      batchAbortRef.current = null;
      workerPoolRef.current?.dispose();
      workerPoolRef.current = null;
    };
  }, []);

  return useMemo<OvbSessionController>(
    () => ({
      entries,
      entriesRef,
      updateEntries,
      selectedId,
      selectedIdRef,
      setSelectedId,
      nextEntryIdRef,
      ovbError,
      setOvbError,
      recoveryError,
      setRecoveryError,
      workerCount,
      workerCountRef,
      setWorkerCount,
      failFast,
      failFastRef,
      setFailFast,
      haltedByFailFast,
      setHaltedByFailFast,
      intakeNotice,
      setIntakeNotice,
      queueTick,
      setQueueTick,
      batchProgress,
      setBatchProgress,
      tamperRunning,
      setTamperRunning,
      mountedRef,
      queueRunningRef,
      cancelRequestedRef,
      batchRunSeqRef,
      tamperSeqRef,
      activeAbortRef,
      batchAbortRef,
      workerPoolRef,
      prevTrustRootRef,
    }),
    [
      entries,
      updateEntries,
      selectedId,
      ovbError,
      recoveryError,
      workerCount,
      failFast,
      haltedByFailFast,
      intakeNotice,
      queueTick,
      batchProgress,
      tamperRunning,
    ],
  );
}

/**
 * Controlador de sessão de atestação legada (JSON) compartilhado entre
 * `VerificationSessionProvider` e o fallback isolado de `LegacyAttestationPanel`.
 */
export function useLegacyAttestationSessionController(
  initialAttestationJson = VALID_SAMPLE_ATTESTATION_JSON,
): LegacyAttestationSessionController {
  const [attestationJson, setAttestationJson] = useState(initialAttestationJson);
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [reportInputsSnapshot, setReportInputsSnapshot] =
    useState<LegacyReportInputsSnapshot | null>(null);
  const [failure, setFailure] = useState<MappedError | null>(null);

  const mountedRef = useRef(true);
  const seqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  return useMemo<LegacyAttestationSessionController>(
    () => ({
      attestationJson,
      setAttestationJson,
      attachedFiles,
      setAttachedFiles,
      intakeErrors,
      setIntakeErrors,
      intakeAnnouncement,
      setIntakeAnnouncement,
      verifying,
      setVerifying,
      report,
      setReport,
      reportInputsSnapshot,
      setReportInputsSnapshot,
      failure,
      setFailure,
      mountedRef,
      seqRef,
    }),
    [
      attestationJson,
      attachedFiles,
      intakeErrors,
      intakeAnnouncement,
      verifying,
      report,
      reportInputsSnapshot,
      failure,
    ],
  );
}

const VerificationSessionContext = createContext<VerificationSessionContextValue | null>(null);

export interface VerificationSessionProviderProps {
  children: ReactNode;
  initialLegacyAttestationJson?: string;
}

export function VerificationSessionProvider({
  children,
  initialLegacyAttestationJson = VALID_SAMPLE_ATTESTATION_JSON,
}: VerificationSessionProviderProps) {
  const ovb = useOvbSessionController();
  const legacy = useLegacyAttestationSessionController(initialLegacyAttestationJson);

  const value = useMemo<VerificationSessionContextValue>(() => ({ ovb, legacy }), [ovb, legacy]);

  return (
    <VerificationSessionContext.Provider value={value}>
      {children}
    </VerificationSessionContext.Provider>
  );
}

export function useOptionalVerificationSession(): VerificationSessionContextValue | null {
  return useContext(VerificationSessionContext);
}
