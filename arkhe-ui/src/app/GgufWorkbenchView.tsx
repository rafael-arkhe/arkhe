import {
  Badge,
  Button,
  DiagnosticText,
  DigestField,
  FileDropzone,
  Input,
  LiveAnnouncerContext,
  ScrollableRegion,
  StatusBadge,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Textarea,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileSearch,
  FileSpreadsheet,
  HardDrive,
  Info,
  Layers,
  Printer,
  Search,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import {
  type ChangeEvent,
  type FormEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { formatLocaleCount } from './formatters';
import {
  type ApprovedModelHandle,
  BROWSER_GGUF_MAX_HASH_BYTES,
  type GgufAttestationReport,
  type GgufMetadataEntry,
  inspectGgufBrowserFile,
  inspectGgufModel,
  type ModelInspection,
  type ModelSelection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyBrowserModelAttestation,
  verifyModelAttestation,
} from './gguf-adapter';
import {
  createSampleGgufFile,
  getSampleGgufBytes,
  SAMPLE_GGUF_ATTESTATION_JSON,
  SAMPLE_GGUF_TRUST_ROOT_JSON,
} from './gguf-demo-fixture';
import { downloadGgufInspectionCsv, downloadGgufInspectionJson } from './gguf-export';
import { parseIntakeFiles } from './intake-parser';
import { useOptionalTrustRoots } from './TrustRootProvider';
import {
  isVerdictSnapshotStale,
  useVerdictStaleness,
  type VerdictInputSnapshot,
} from './verification/useVerdictStaleness';
import type { VerifyApi } from './verify-adapter';

const STREAMING_THRESHOLD_BYTES = 256 * 1024 * 1024;
const DIAG_SLOT_MARKER = '__ARKHE_DIAG_SLOT__';

export interface GgufSessionModel {
  id: string;
  handle?: ApprovedModelHandle;
  inspection: ModelInspection;
  attestationReport: GgufAttestationReport | null;
  attestationError: string | null;
  attestationJson: string;
  verifiedInputsSnapshot?: VerdictInputSnapshot | null;
}

export interface GgufWorkbenchViewProps {
  models: readonly GgufSessionModel[];
  selectedModelId: string | null;
  onAddOrUpdateModel: (model: GgufSessionModel) => void;
  onSelectModel: (id: string) => void;
  onRemoveModel?: (id: string) => void;
  onClearModels?: () => void;
  defaultTrustRootJson: string;
  /** Optional WASM verifier API for validating the active trust root profile in the summary strip. */
  verifyApi?: VerifyApi | null;
  /** Whether the WASM verifier is currently loading. */
  wasmLoading?: boolean;
  /** Callback to open the global TrustRootDrawer. */
  onOpenTrustRoots?: () => void;
  /** Permite sobrescrever a detecção nativa em testes unitários. */
  isNativeAvailable?: boolean;
}

type DetailTab = 'overview' | 'metadata' | 'attestation';

function fileNameFromPath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

export function formatModelBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kib = bytes / 1024;
  if (kib < 1024) return `${kib.toFixed(1)} KiB`;
  const mib = kib / 1024;
  if (mib < 1024) return `${mib.toFixed(1)} MiB`;
  const gib = mib / 1024;
  return `${gib.toFixed(2)} GiB`;
}

function extractArchitecture(entries: readonly GgufMetadataEntry[] | undefined): string | null {
  if (!entries || entries.length === 0) return null;
  const found = entries.find((entry) => entry.key === 'general.architecture');
  return found && found.value.trim() !== '' ? found.value.trim() : null;
}

function modelStatus(
  model: GgufSessionModel,
  isStale = false,
): {
  kind: 'verified' | 'stale' | 'header-valid' | 'attention' | 'failed';
  badgeStatus: 'verified' | 'pending' | 'error';
} {
  if (!model.inspection.header.ok) {
    return { kind: 'failed', badgeStatus: 'error' };
  }
  if (model.attestationReport !== null) {
    if (isStale) {
      return { kind: 'stale', badgeStatus: 'pending' };
    }
    if (model.attestationReport.ok) {
      return { kind: 'verified', badgeStatus: 'verified' };
    }
    return { kind: 'failed', badgeStatus: 'error' };
  }
  if (model.inspection.metadata_error) {
    return { kind: 'attention', badgeStatus: 'pending' };
  }
  return { kind: 'header-valid', badgeStatus: 'pending' };
}

function typeBadgeTone(valueType: string): string {
  if (valueType === 'string') return 'gguf-type-badge--string';
  if (valueType === 'bool') return 'gguf-type-badge--bool';
  if (valueType.startsWith('array')) return 'gguf-type-badge--array';
  if (valueType.startsWith('float')) return 'gguf-type-badge--float';
  return 'gguf-type-badge--int';
}

export function GgufWorkbenchView({
  models,
  selectedModelId,
  onAddOrUpdateModel,
  onSelectModel,
  onRemoveModel,
  onClearModels,
  defaultTrustRootJson,
  verifyApi = null,
  wasmLoading = false,
  onOpenTrustRoots,
  isNativeAvailable,
}: GgufWorkbenchViewProps) {
  const { catalog, locale } = useLocale();
  const { announce } = useLiveAnnouncer();
  const trustRootContext = useOptionalTrustRoots();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const wb = catalog.app.ggufWorkbench;
  const nativeAvailable = isNativeAvailable ?? nativeInspectionAvailable();

  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [metadataQuery, setMetadataQuery] = useState('');
  const [verifyingAttestation, setVerifyingAttestation] = useState(false);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);

  const mountedRef = useRef(true);
  const workbenchRef = useRef<HTMLElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const browserModelBytesRef = useRef<Map<string, Uint8Array>>(new Map());
  const searchInputId = useId();
  const attestationInputId = useId();
  const canInspectBrowser = verifyApi !== null && typeof verifyApi.inspectGgufPrefix === 'function';
  const canInspect = nativeAvailable || canInspectBrowser;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const selectedModel = useMemo(
    () => models.find((m) => m.id === selectedModelId) ?? models[0] ?? null,
    [models, selectedModelId],
  );

  const effectiveTrustRootJson =
    trustRootContext?.activeProfile.trustRootJson ?? defaultTrustRootJson;

  const { isStale: isSelectedVerdictStale } = useVerdictStaleness({
    hasVerdict: selectedModel !== null && selectedModel.attestationReport !== null,
    attestationJson: selectedModel?.attestationJson ?? '',
    trustRootJson: effectiveTrustRootJson,
    verifiedSnapshot: selectedModel?.verifiedInputsSnapshot ?? null,
  });

  // Reset search query when switching between models via event handler
  const handleSelectModel = useCallback(
    (id: string) => {
      setMetadataQuery('');
      setIntakeErrors([]);
      onSelectModel(id);
    },
    [onSelectModel],
  );

  const handleInspectSelection = useCallback(
    async (selection: ModelSelection) => {
      setInspecting(true);
      setInspectError(null);
      const result = await inspectGgufModel(selection.handle, { catalog });
      if (!mountedRef.current) return;
      setInspecting(false);

      if (result.kind === 'inspected') {
        const resolvedHandle = result.inspection.handle ?? selection.handle;
        const existing = models.find(
          (m) => m.handle === resolvedHandle || m.inspection.path === result.inspection.path,
        );
        const nextModel: GgufSessionModel = {
          id: existing?.id ?? resolvedHandle,
          handle: resolvedHandle,
          inspection: result.inspection,
          attestationReport: null,
          attestationError: null,
          attestationJson: existing?.attestationJson ?? '',
          verifiedInputsSnapshot: null,
        };
        onAddOrUpdateModel(nextModel);
        onSelectModel(nextModel.id);
        return;
      }

      if (result.kind === 'failed') {
        setInspectError(result.message);
      }
    },
    [catalog, models, onAddOrUpdateModel, onSelectModel],
  );

  const handleInspectBrowserFile = useCallback(
    async (
      file: File,
      options?: {
        attestationJson?: string;
        trustRootJson?: string;
        autoVerify?: boolean;
        rawBytes?: Uint8Array;
      },
    ) => {
      if (!verifyApi || typeof verifyApi.inspectGgufPrefix !== 'function') return;
      setInspecting(true);
      setInspectError(null);
      const result = await inspectGgufBrowserFile(file, verifyApi, { catalog });
      if (!mountedRef.current) return;

      if (result.kind === 'inspected') {
        const existing = models.find((m) => m.inspection.path === result.inspection.path);
        const modelId = existing?.id ?? result.inspection.path;
        let storedBytes: Uint8Array | null = null;
        if (file.size <= BROWSER_GGUF_MAX_HASH_BYTES) {
          storedBytes = options?.rawBytes ?? new Uint8Array(await file.arrayBuffer());
          if (!mountedRef.current) return;
          browserModelBytesRef.current.set(modelId, storedBytes);
        } else {
          browserModelBytesRef.current.delete(modelId);
        }

        const attestationJson = options?.attestationJson ?? existing?.attestationJson ?? '';
        const trustRootJson = options?.trustRootJson ?? effectiveTrustRootJson;

        if (
          options?.trustRootJson !== undefined &&
          trustRootContext &&
          effectiveTrustRootJson !== options.trustRootJson
        ) {
          const matchingPreset = trustRootContext.presets.find(
            (preset) => preset.trustRootJson === options.trustRootJson,
          );
          if (matchingPreset) {
            trustRootContext.selectProfile(matchingPreset.id);
          } else {
            trustRootContext.createSessionProfile(file.name, options.trustRootJson, true);
          }
        }

        let attestationReport: GgufAttestationReport | null = null;
        let attestationError: string | null = null;
        let verifiedInputsSnapshot: VerdictInputSnapshot | null = null;
        if (options?.autoVerify && attestationJson.trim() !== '' && trustRootJson.trim() !== '') {
          const verified = await verifyBrowserModelAttestation(
            result.inspection,
            storedBytes,
            attestationJson,
            trustRootJson,
            verifyApi,
          );
          if (!mountedRef.current) return;
          if (verified.kind === 'verified') {
            attestationReport = verified.report;
            verifiedInputsSnapshot = {
              attestationJson,
              trustRootJson,
            };
          } else if (verified.kind === 'failed') {
            attestationError = verified.message;
          }
        }

        setInspecting(false);
        const nextModel: GgufSessionModel = {
          id: modelId,
          inspection: result.inspection,
          attestationReport,
          attestationError,
          attestationJson,
          verifiedInputsSnapshot,
        };
        onAddOrUpdateModel(nextModel);
        onSelectModel(nextModel.id);
        return;
      }

      setInspecting(false);
      if (result.kind === 'failed') {
        setInspectError(result.message);
      }
    },
    [
      verifyApi,
      catalog,
      models,
      effectiveTrustRootJson,
      trustRootContext,
      onAddOrUpdateModel,
      onSelectModel,
    ],
  );

  const onLoadSample = useCallback(async () => {
    if (inspecting || !canInspectBrowser) return;
    const sampleFile = createSampleGgufFile();
    const rawBytes = getSampleGgufBytes();
    await handleInspectBrowserFile(sampleFile, {
      attestationJson: SAMPLE_GGUF_ATTESTATION_JSON,
      trustRootJson: SAMPLE_GGUF_TRUST_ROOT_JSON,
      autoVerify: true,
      rawBytes,
    });
    if (mountedRef.current) {
      announce(wb.sampleLoadedAnnouncement(sampleFile.name), 'polite');
    }
  }, [inspecting, canInspectBrowser, handleInspectBrowserFile, announce, wb]);

  const onPickFile = useCallback(async () => {
    if (!canInspect || inspecting) return;
    setInspectError(null);
    if (!nativeAvailable) {
      fileInputRef.current?.click();
      return;
    }
    const picked = await pickGgufModelFile({ catalog });
    if (!mountedRef.current) return;
    if (picked.kind === 'selected') {
      await handleInspectSelection(picked.selection);
    } else if (picked.kind === 'failed') {
      setInspectError(picked.message);
    }
  }, [canInspect, nativeAvailable, inspecting, catalog, handleInspectSelection]);

  const onBrowserFileInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (file) {
        void handleInspectBrowserFile(file);
      }
    },
    [handleInspectBrowserFile],
  );

  // Browser HTML5 drag-and-drop listeners (attached via ref to keep <section> non-interactive)
  useEffect(() => {
    if (nativeAvailable || !canInspectBrowser) return undefined;
    const node = workbenchRef.current;
    if (!node) return undefined;

    const handleDragOver = (event: globalThis.DragEvent) => {
      event.preventDefault();
      setDragActive(true);
    };
    const handleDragLeave = (event: globalThis.DragEvent) => {
      if (node.contains(event.relatedTarget as Node | null)) return;
      setDragActive(false);
    };
    const handleDrop = (event: globalThis.DragEvent) => {
      event.preventDefault();
      setDragActive(false);
      const files = Array.from(event.dataTransfer?.files ?? []);
      const ggufFile =
        files.find((f) => f.name.toLowerCase().endsWith('.gguf')) ?? files[0] ?? null;
      if (ggufFile) {
        void handleInspectBrowserFile(ggufFile);
      }
    };

    node.addEventListener('dragover', handleDragOver);
    node.addEventListener('dragleave', handleDragLeave);
    node.addEventListener('drop', handleDrop);
    return () => {
      node.removeEventListener('dragover', handleDragOver);
      node.removeEventListener('dragleave', handleDragLeave);
      node.removeEventListener('drop', handleDrop);
    };
  }, [nativeAvailable, canInspectBrowser, handleInspectBrowserFile]);

  // Native Tauri drag-and-drop subscription
  useEffect(() => {
    if (!nativeAvailable) return undefined;
    return subscribeGgufFileDrop({
      onEnter: () => setDragActive(true),
      onLeave: () => setDragActive(false),
      onDrop: (selection) => {
        setDragActive(false);
        void handleInspectSelection(selection);
      },
      onError: (msg) => {
        setDragActive(false);
        setInspectError(msg);
      },
    });
  }, [nativeAvailable, handleInspectSelection]);

  const [metadataErrorPrefix, metadataErrorSuffix] = useMemo(
    () => wb.metadataErrorNotice(DIAG_SLOT_MARKER).split(DIAG_SLOT_MARKER),
    [wb],
  );

  const metadataEntries = selectedModel?.inspection.metadata_entries ?? [];
  const filteredMetadata = useMemo(() => {
    const q = metadataQuery.trim().toLowerCase();
    if (q === '') return metadataEntries;
    return metadataEntries.filter(
      (entry) =>
        entry.key.toLowerCase().includes(q) ||
        entry.value_type.toLowerCase().includes(q) ||
        entry.value.toLowerCase().includes(q),
    );
  }, [metadataEntries, metadataQuery]);

  const updateSelectedFields = useCallback(
    (patch: Partial<GgufSessionModel>) => {
      if (!selectedModel) return;
      onAddOrUpdateModel({ ...selectedModel, ...patch });
    },
    [selectedModel, onAddOrUpdateModel],
  );

  const onAttestationFilesSelected = useCallback(
    (files: File[]) => {
      if (!selectedModel) return;
      void parseIntakeFiles(files, catalog).then((parsed) => {
        if (!mountedRef.current) return;
        if (parsed.attestationJson !== undefined) {
          onAddOrUpdateModel({ ...selectedModel, attestationJson: parsed.attestationJson });
        }
        if (parsed.trustRootJson !== undefined) {
          const trustRootFile = parsed.attached.find(
            (item) => item.role === 'trust-root' || item.role === 'bundle',
          );
          const profileName = trustRootFile?.name ?? catalog.trustRoots.defaultImportedName;
          trustRootContext?.createSessionProfile(profileName, parsed.trustRootJson, true);
        }
        setIntakeErrors(parsed.errors);
      });
    },
    [selectedModel, catalog, onAddOrUpdateModel, trustRootContext],
  );

  const runAttestationVerification = useCallback(async () => {
    if (!selectedModel || verifyingAttestation) return;
    const activeVerifyApi = verifyApi;
    if (!nativeAvailable && activeVerifyApi === null) return;
    if (selectedModel.attestationJson.trim() === '' || effectiveTrustRootJson.trim() === '') return;
    const attestationSnapshot = selectedModel.attestationJson;
    const trustRootSnapshot = effectiveTrustRootJson;
    setVerifyingAttestation(true);
    const result = nativeAvailable
      ? await verifyModelAttestation(
          selectedModel.handle ?? selectedModel.inspection.handle ?? '',
          attestationSnapshot,
          trustRootSnapshot,
          catalog,
        )
      : await verifyBrowserModelAttestation(
          selectedModel.inspection,
          browserModelBytesRef.current.get(selectedModel.id) ?? null,
          attestationSnapshot,
          trustRootSnapshot,
          activeVerifyApi as VerifyApi,
        );
    if (!mountedRef.current) return;
    setVerifyingAttestation(false);

    if (result.kind === 'verified') {
      onAddOrUpdateModel({
        ...selectedModel,
        attestationReport: result.report,
        attestationError: null,
        verifiedInputsSnapshot: {
          attestationJson: attestationSnapshot,
          trustRootJson: trustRootSnapshot,
        },
      });
      announce(
        result.report.ok ? wb.attestationVerdictPassed : wb.attestationVerdictFailed,
        'polite',
      );
    } else if (result.kind === 'failed') {
      onAddOrUpdateModel({
        ...selectedModel,
        attestationReport: null,
        attestationError: result.message,
        verifiedInputsSnapshot: null,
      });
    }
  }, [
    selectedModel,
    effectiveTrustRootJson,
    nativeAvailable,
    verifyApi,
    verifyingAttestation,
    catalog,
    wb,
    announce,
    onAddOrUpdateModel,
  ]);

  const onVerifyAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      await runAttestationVerification();
    },
    [runAttestationVerification],
  );

  const handleExportJson = useCallback(() => {
    if (!selectedModel) return;
    const { filename } = downloadGgufInspectionJson(
      selectedModel.inspection,
      selectedModel.attestationReport,
    );
    announce(wb.exportJsonAnnouncement(filename), 'polite');
  }, [selectedModel, announce, wb]);

  const handleExportCsv = useCallback(() => {
    if (!selectedModel) return;
    const { filename } = downloadGgufInspectionCsv(
      selectedModel.inspection,
      selectedModel.attestationReport,
    );
    announce(wb.exportCsvAnnouncement(filename), 'polite');
  }, [selectedModel, announce, wb]);

  const handlePrintSummary = useCallback(() => {
    if (typeof window !== 'undefined' && typeof window.print === 'function') {
      window.print();
    }
  }, []);

  const statusLabel = (kind: ReturnType<typeof modelStatus>['kind']): string => {
    switch (kind) {
      case 'verified':
        return wb.statusVerified;
      case 'stale':
        return wb.statusStale;
      case 'header-valid':
        return wb.statusHeaderValid;
      case 'attention':
        return wb.statusAttention;
      case 'failed':
        return wb.statusFailed;
    }
  };

  const selectedArch = selectedModel
    ? extractArchitecture(selectedModel.inspection.metadata_entries)
    : null;
  const selectedIsStreamingSize = selectedModel
    ? selectedModel.inspection.bytes > STREAMING_THRESHOLD_BYTES
    : false;
  const selectedBindingMode = selectedModel?.attestationReport?.binding_mode;

  const selectedIsPrefixOnly = selectedModel
    ? selectedModel.inspection.digest_hex === null ||
      selectedModel.inspection.inspection_scope === 'prefix_only'
    : false;
  const canVerifySelectedAttestation = selectedModel
    ? nativeAvailable || (verifyApi !== null && !selectedIsPrefixOnly)
    : false;

  const attestationStages = useMemo(
    () =>
      [
        { key: 'sha256', label: catalog.app.reportCard.stages.sha256 },
        { key: 'signature', label: catalog.app.reportCard.stages.signature },
        { key: 'inclusion', label: catalog.app.reportCard.stages.inclusion },
        { key: 'quorum', label: catalog.app.reportCard.stages.quorum },
      ] as const,
    [catalog],
  );

  return (
    <section
      ref={workbenchRef}
      className={`gguf-workbench${dragActive ? ' gguf-workbench--drag-active' : ''}`}
      data-testid="gguf-workbench"
    >
      {!nativeAvailable && (
        <input
          ref={fileInputRef}
          type="file"
          accept=".gguf"
          className="sr-only"
          aria-label={wb.inspectFileButton}
          data-testid="gguf-file-input"
          onChange={onBrowserFileInputChange}
        />
      )}

      {/* Left Session Sidebar (280px) */}
      <aside className="gguf-sidebar" aria-label={wb.sidebarTitle}>
        <div className="gguf-sidebar__header">
          <div className="gguf-sidebar__header-group">
            <h2 className="gguf-sidebar__title">{wb.sidebarTitle}</h2>
            <span className="gguf-sidebar__count" data-testid="gguf-session-count">
              {models.length}
            </span>
          </div>
          {onClearModels && models.length > 0 && (
            <button
              type="button"
              className="gguf-sidebar__clear-btn"
              data-testid="btn-clear-gguf-models"
              aria-label={wb.clearModelsAriaLabel}
              onClick={onClearModels}
            >
              {wb.clearModelsButton}
            </button>
          )}
        </div>

        <div className="gguf-sidebar__actions">
          <Button
            type="button"
            variant="primary"
            className="ovb-btn--full gguf-sidebar__action-btn"
            data-testid="btn-inspect-gguf"
            disabled={!canInspect || inspecting}
            onClick={() => void onPickFile()}
          >
            <FileSearch size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
          </Button>
          {canInspectBrowser && (
            <Button
              type="button"
              variant="secondary"
              className="ovb-btn--full gguf-sidebar__action-btn"
              data-testid="btn-load-sample-gguf"
              disabled={inspecting}
              onClick={() => void onLoadSample()}
            >
              <Sparkles size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{wb.loadSampleButton}</span>
            </Button>
          )}
          {canInspect && (
            <p className="gguf-sidebar__drop-hint">
              {dragActive ? wb.dropzoneActive : wb.dropzoneHint}
            </p>
          )}
        </div>

        {inspectError !== null && (
          <div className="ovb-error-banner gguf-sidebar__error" role="alert">
            <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{inspectError}</span>
          </div>
        )}

        {models.length === 0 ? (
          <p className="gguf-sidebar__empty" data-testid="gguf-session-list">
            {wb.sidebarEmpty}
          </p>
        ) : (
          <ul className="gguf-sidebar__list" data-testid="gguf-session-list">
            {models.map((item) => {
              const isSelected = selectedModel?.id === item.id;
              const name = fileNameFromPath(item.inspection.path);
              const arch = extractArchitecture(item.inspection.metadata_entries);
              const itemStale = isVerdictSnapshotStale(
                item.attestationReport !== null,
                item.verifiedInputsSnapshot,
                {
                  attestationJson: item.attestationJson,
                  trustRootJson: effectiveTrustRootJson,
                },
              );
              const st = modelStatus(item, itemStale);
              return (
                <li key={item.id} className="gguf-model-row">
                  <button
                    type="button"
                    className={`gguf-model-item${isSelected ? ' gguf-model-item--active' : ''}`}
                    aria-current={isSelected ? 'true' : undefined}
                    data-testid={`gguf-session-item-${name}`}
                    onClick={() => handleSelectModel(item.id)}
                  >
                    <div className="gguf-model-item__top">
                      <span className="gguf-model-item__name" title={name}>
                        {name}
                      </span>
                      <StatusBadge
                        status={st.badgeStatus}
                        data-stale={itemStale ? 'true' : undefined}
                      >
                        {statusLabel(st.kind)}
                      </StatusBadge>
                    </div>
                    <div className="gguf-model-item__meta">
                      <span className="gguf-model-item__arch">
                        {arch ?? wb.overviewUnknownArchitecture}
                      </span>
                      <span className="gguf-model-item__size">
                        {formatModelBytes(item.inspection.bytes)}
                      </span>
                    </div>
                  </button>
                  {onRemoveModel && (
                    <button
                      type="button"
                      className="gguf-model-row__remove"
                      aria-label={wb.removeModelAriaLabel(name)}
                      data-testid={`btn-remove-gguf-model-${name}`}
                      onClick={() => onRemoveModel(item.id)}
                    >
                      <X size={14} strokeWidth={1.75} aria-hidden="true" />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </aside>

      {/* Right Detail Pane */}
      <div className="gguf-detail">
        {selectedModel === null ? (
          <div className="gguf-empty-card" data-testid="gguf-empty-state">
            <div className="gguf-empty-card__icon" aria-hidden="true">
              <Cpu size={28} strokeWidth={1.75} />
            </div>
            <h2 className="gguf-empty-card__title">{wb.emptyStateTitle}</h2>
            <p className="gguf-empty-card__desc">
              {nativeAvailable ? wb.emptyStateDescription : wb.browserEmptyDescription}
            </p>
            <div className="gguf-empty-card__actions">
              <Button
                type="button"
                variant="primary"
                disabled={!canInspect || inspecting}
                onClick={() => void onPickFile()}
              >
                <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
              </Button>
              {canInspectBrowser && (
                <Button
                  type="button"
                  variant="secondary"
                  data-testid="btn-load-sample-gguf-empty"
                  disabled={inspecting}
                  onClick={() => void onLoadSample()}
                >
                  <Sparkles size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.loadSampleButton}</span>
                </Button>
              )}
            </div>
          </div>
        ) : (
          <>
            {/* Model Header Bar */}
            <header className="gguf-model-header" data-testid="gguf-model-header">
              <div className="gguf-model-header__top">
                <div className="gguf-model-header__identity">
                  <h2 className="gguf-model-header__name" data-testid="gguf-active-model-name">
                    {fileNameFromPath(selectedModel.inspection.path)}
                  </h2>
                  <p className="gguf-model-header__path">{selectedModel.inspection.path}</p>
                </div>
                <div className="gguf-model-header__right">
                  <div className="gguf-model-header__badges">
                    {selectedModel.inspection.header.ok &&
                    selectedModel.inspection.header.version !== null &&
                    selectedModel.inspection.header.tensor_count !== null ? (
                      <Badge status="verified">
                        {wb.headerVersionBadge(
                          selectedModel.inspection.header.version,
                          selectedModel.inspection.header.tensor_count,
                        )}
                      </Badge>
                    ) : (
                      <Badge status="error">{wb.headerInvalidBadge}</Badge>
                    )}

                    {selectedIsPrefixOnly ? (
                      <Badge status="pending" data-testid="gguf-prefix-only-badge">
                        {wb.browserPrefixOnlyBadge}
                      </Badge>
                    ) : isSelectedVerdictStale ? (
                      <StatusBadge
                        status="pending"
                        data-testid="gguf-binding-badge"
                        data-stale="true"
                      >
                        {wb.statusStale}
                      </StatusBadge>
                    ) : selectedBindingMode === 'streaming_digest' ? (
                      <StatusBadge
                        status={selectedModel.attestationReport?.ok ? 'verified' : 'error'}
                        data-testid="gguf-binding-badge"
                      >
                        {wb.bindingStreamingDigestBadge}
                      </StatusBadge>
                    ) : selectedBindingMode === 'full_payload' ? (
                      <StatusBadge
                        status={selectedModel.attestationReport?.ok ? 'verified' : 'error'}
                        data-testid="gguf-binding-badge"
                      >
                        {wb.bindingFullPayloadBadge}
                      </StatusBadge>
                    ) : (
                      <StatusBadge status="pending" data-testid="gguf-binding-badge">
                        {wb.bindingNotVerifiedBadge}
                      </StatusBadge>
                    )}
                  </div>

                  <div className="gguf-model-header__actions ovb-no-print">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      data-testid="btn-gguf-export-csv"
                      onClick={handleExportCsv}
                    >
                      <FileSpreadsheet size={14} strokeWidth={1.75} aria-hidden="true" />
                      <span>{wb.exportCsvButton}</span>
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      data-testid="btn-gguf-print"
                      onClick={handlePrintSummary}
                    >
                      <Printer size={14} strokeWidth={1.75} aria-hidden="true" />
                      <span>{wb.printSummaryButton}</span>
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      data-testid="btn-gguf-export-json"
                      onClick={handleExportJson}
                    >
                      <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                      <span>{wb.exportJsonButton}</span>
                    </Button>
                  </div>
                </div>
              </div>

              {selectedModel.inspection.digest_hex !== null ? (
                <DigestField
                  key={selectedModel.id}
                  value={selectedModel.inspection.digest_hex}
                  label={catalog.app.inspectionCard.facts.digest}
                  layout="bar"
                  prefix="sha256"
                  revealable={false}
                  copyButtonLabel={wb.copyDigestButton}
                  copiedButtonLabel={wb.copiedDigestButton}
                  announcement={catalog.app.ggufForm.copyDigestAnnouncement}
                  valueTestId="gguf-active-digest"
                  copyButtonTestId="btn-copy-gguf-digest"
                />
              ) : (
                <div
                  className="gguf-notice gguf-notice--info"
                  role="status"
                  data-testid="gguf-prefix-only-notice"
                >
                  <Info
                    size={16}
                    strokeWidth={1.75}
                    className="gguf-notice__icon"
                    aria-hidden="true"
                  />
                  <span>{wb.browserPrefixOnlyNotice}</span>
                </div>
              )}
            </header>

            {/* Detail Tabs */}
            <Tabs value={activeTab} onValueChange={setActiveTab} idPrefix="gguf">
              <TabList className="flex-wrap ovb-no-print" aria-label={wb.tabsAriaLabel}>
                <Tab value="overview" data-testid="gguf-tab-overview" className="gap-2">
                  <Layers size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.tabOverview}</span>
                </Tab>
                <Tab value="metadata" data-testid="gguf-tab-metadata" className="gap-2">
                  <HardDrive size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>
                    {wb.tabMetadataKv} ({metadataEntries.length})
                  </span>
                </Tab>
                <Tab value="attestation" data-testid="gguf-tab-attestation" className="gap-2">
                  <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.tabAttestation}</span>
                </Tab>
              </TabList>

              {/* Tab Panels */}
              <TabPanel value="overview" className="gguf-tab-panel">
                <div className="gguf-overview" data-testid="gguf-panel-overview">
                  {!selectedModel.inspection.header.ok && selectedModel.inspection.header.error && (
                    <div className="ovb-error-banner" role="alert">
                      <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
                      <div className="ovb-error-banner__body">
                        <p className="ovb-error-banner__summary">{wb.overviewHeaderErrorTitle}</p>
                        <p className="ovb-error-banner__hint">
                          <DiagnosticText message={selectedModel.inspection.header.error} />
                        </p>
                      </div>
                    </div>
                  )}

                  <dl className="gguf-overview-grid">
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewArchitecture}</dt>
                      <dd className="gguf-stat-card__value">
                        {selectedArch ?? wb.overviewUnknownArchitecture}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewFileSize}</dt>
                      <dd className="gguf-stat-card__value">
                        {formatModelBytes(selectedModel.inspection.bytes)}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewFormatVersion}</dt>
                      <dd className="gguf-stat-card__value">
                        {selectedModel.inspection.header.version !== null
                          ? `v${selectedModel.inspection.header.version}`
                          : '—'}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewTensors}</dt>
                      <dd className="gguf-stat-card__value">
                        {formatLocaleCount(
                          selectedModel.inspection.header.tensor_count,
                          '—',
                          locale,
                        )}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewKvCount}</dt>
                      <dd className="gguf-stat-card__value">
                        {formatLocaleCount(
                          selectedModel.inspection.header.metadata_kv_count,
                          '—',
                          locale,
                        )}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewBindingMode}</dt>
                      <dd className="gguf-stat-card__value">
                        {selectedIsStreamingSize
                          ? wb.attestationPayloadStreamingValue
                          : wb.attestationPayloadFullValue}
                      </dd>
                    </div>
                  </dl>
                </div>
              </TabPanel>

              <TabPanel value="metadata" className="gguf-tab-panel">
                <div className="gguf-metadata" data-testid="gguf-panel-metadata">
                  <div className="gguf-metadata__toolbar">
                    <div className="ovb-search gguf-search">
                      <Search
                        size={15}
                        strokeWidth={1.75}
                        className="ovb-search__icon gguf-search__icon"
                        aria-hidden="true"
                      />
                      <Input
                        id={searchInputId}
                        type="search"
                        size="sm"
                        className="pl-9"
                        data-testid="gguf-kv-search"
                        aria-label={wb.metadataSearchAriaLabel}
                        placeholder={wb.metadataSearchPlaceholder}
                        value={metadataQuery}
                        onChange={(e) => setMetadataQuery(e.target.value)}
                      />
                    </div>
                    <span
                      className="ovb-mono-muted"
                      role="status"
                      aria-live="polite"
                      aria-atomic="true"
                      data-testid="gguf-kv-count-summary"
                    >
                      {wb.metadataCountSummary(filteredMetadata.length, metadataEntries.length)}
                    </span>
                  </div>

                  {selectedModel.inspection.metadata_truncated && (
                    <div
                      className="gguf-notice gguf-notice--warn"
                      role="status"
                      data-testid="gguf-kv-truncated-notice"
                    >
                      <AlertTriangle
                        size={16}
                        strokeWidth={1.75}
                        className="gguf-notice__icon"
                        aria-hidden="true"
                      />
                      <span>{wb.metadataTruncatedNotice}</span>
                    </div>
                  )}

                  {selectedModel.inspection.metadata_error && (
                    <div
                      className="ovb-error-banner"
                      role="alert"
                      data-testid="gguf-kv-error-notice"
                    >
                      <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        <DiagnosticText
                          message={selectedModel.inspection.metadata_error}
                          prefix={metadataErrorPrefix}
                          suffix={metadataErrorSuffix}
                        />
                      </span>
                    </div>
                  )}

                  <div
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                    data-testid="gguf-kv-empty-status"
                    className={
                      metadataEntries.length === 0 || filteredMetadata.length === 0
                        ? undefined
                        : 'sr-only'
                    }
                  >
                    {metadataEntries.length === 0 ? (
                      <p className="gguf-metadata__empty">{wb.metadataEmpty}</p>
                    ) : filteredMetadata.length === 0 ? (
                      <p className="gguf-metadata__empty">{wb.metadataNoMatch}</p>
                    ) : null}
                  </div>

                  {metadataEntries.length > 0 && filteredMetadata.length > 0 && (
                    <ScrollableRegion
                      as="div"
                      className="gguf-table-wrap"
                      ariaLabel={wb.tabMetadataKv}
                    >
                      <table className="gguf-kv-table" data-testid="gguf-kv-table">
                        <thead>
                          <tr>
                            <th scope="col" className="gguf-kv-table__th">
                              {wb.metadataColumnKey}
                            </th>
                            <th scope="col" className="gguf-kv-table__th">
                              {wb.metadataColumnType}
                            </th>
                            <th scope="col" className="gguf-kv-table__th">
                              {wb.metadataColumnValue}
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredMetadata.map((entry) => (
                            <tr key={`${entry.key}:${entry.value_type}:${entry.value}`}>
                              <td className="gguf-kv-table__key">
                                <code>{entry.key}</code>
                              </td>
                              <td className="gguf-kv-table__type">
                                <span
                                  className={`gguf-type-badge ${typeBadgeTone(entry.value_type)}`}
                                >
                                  {entry.value_type}
                                </span>
                              </td>
                              <td className="gguf-kv-table__value">
                                <code>{entry.value}</code>
                                {entry.truncated && (
                                  <span className="gguf-kv-table__trunc-tag">
                                    {wb.metadataEntryTruncatedTag}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </ScrollableRegion>
                  )}
                </div>
              </TabPanel>

              <TabPanel value="attestation" className="gguf-tab-panel">
                <div className="gguf-attestation" data-testid="gguf-panel-attestation">
                  <div className="gguf-notice gguf-notice--info" role="status">
                    <Info
                      size={16}
                      strokeWidth={1.75}
                      className="gguf-notice__icon"
                      aria-hidden="true"
                    />
                    <span>
                      {!nativeAvailable && selectedIsPrefixOnly
                        ? wb.browserAttestationUnavailableNote
                        : selectedIsStreamingSize
                          ? wb.attestationStreamingNote
                          : wb.attestationFullPayloadNote}
                    </span>
                  </div>

                  <form
                    className="gguf-attestation__form"
                    onSubmit={(e) => void onVerifyAttestation(e)}
                  >
                    <FileDropzone
                      accept=".json,application/json"
                      multiple
                      label={wb.attestationDropzoneTitle}
                      description={wb.attestationDropzoneDescription}
                      buttonLabel={wb.attestationDropzoneButton}
                      invalid={intakeErrors.length > 0}
                      errorAnnouncement={
                        intakeErrors.length > 0 ? intakeErrors.join(' ') : undefined
                      }
                      onFilesSelected={onAttestationFilesSelected}
                    />

                    <div className="app-form__field">
                      <label htmlFor={attestationInputId} className="ovb-text-muted">
                        {wb.attestationJsonLabel}
                      </label>
                      <Textarea
                        id={attestationInputId}
                        rows={4}
                        data-testid="gguf-attestation-json"
                        value={selectedModel.attestationJson}
                        onChange={(e) => updateSelectedFields({ attestationJson: e.target.value })}
                        placeholder={wb.attestationJsonPlaceholder}
                      />
                    </div>

                    <ActiveTrustRootStrip
                      verifyApi={verifyApi}
                      wasmLoading={wasmLoading}
                      onOpenTrustRoots={onOpenTrustRoots}
                      fallbackTrustRootJson={effectiveTrustRootJson}
                      testIdPrefix="gguf-active-trust-root"
                    />

                    <div className="gguf-attestation__actions">
                      <Button
                        type="submit"
                        variant="primary"
                        data-testid="btn-verify-gguf-attestation"
                        disabled={
                          !canVerifySelectedAttestation ||
                          verifyingAttestation ||
                          selectedModel.attestationJson.trim() === '' ||
                          effectiveTrustRootJson.trim() === ''
                        }
                      >
                        <ShieldCheck size={16} strokeWidth={1.75} aria-hidden="true" />
                        <span>
                          {verifyingAttestation
                            ? wb.attestationVerifyingButton
                            : wb.attestationVerifyButton}
                        </span>
                      </Button>
                    </div>
                  </form>

                  {selectedModel.attestationError && (
                    <div
                      className="ovb-error-banner"
                      role="alert"
                      data-testid="gguf-attestation-error"
                    >
                      <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        <DiagnosticText message={selectedModel.attestationError} />
                      </span>
                    </div>
                  )}

                  {selectedModel.attestationReport && (
                    <div
                      className={`gguf-verdict-card${
                        selectedModel.attestationReport.ok
                          ? ' gguf-verdict-card--ok'
                          : ' gguf-verdict-card--fail'
                      }${isSelectedVerdictStale ? ' gguf-verdict-card--stale' : ''}`}
                      role={hasLiveAnnouncer ? undefined : 'status'}
                      aria-live={hasLiveAnnouncer ? undefined : 'polite'}
                      data-testid="gguf-attestation-verdict"
                      data-stale={isSelectedVerdictStale ? 'true' : undefined}
                    >
                      {isSelectedVerdictStale && (
                        <div
                          className="gguf-verdict-card__stale-banner"
                          data-testid="gguf-stale-banner"
                          role="status"
                        >
                          <div className="gguf-verdict-card__stale-copy">
                            <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                            <span>{wb.staleBannerText}</span>
                          </div>
                          <Button
                            type="button"
                            variant="secondary"
                            size="xs"
                            data-testid="btn-reverify-gguf-attestation"
                            disabled={
                              !canVerifySelectedAttestation ||
                              verifyingAttestation ||
                              selectedModel.attestationJson.trim() === '' ||
                              effectiveTrustRootJson.trim() === ''
                            }
                            onClick={() => void runAttestationVerification()}
                          >
                            {wb.reverifyNowButton}
                          </Button>
                        </div>
                      )}
                      <div
                        className={`gguf-verdict-card__body${
                          isSelectedVerdictStale ? ' gguf-verdict-card__body--stale' : ''
                        }`}
                      >
                        <div className="gguf-verdict-card__header">
                          <div className="gguf-verdict-card__title-group">
                            {selectedModel.attestationReport.ok ? (
                              <CheckCircle2 size={18} strokeWidth={2} aria-hidden="true" />
                            ) : (
                              <ShieldX size={18} strokeWidth={2} aria-hidden="true" />
                            )}
                            <h3 className="gguf-verdict-card__title">
                              {selectedModel.attestationReport.ok
                                ? wb.attestationVerdictPassed
                                : wb.attestationVerdictFailed}
                            </h3>
                            {isSelectedVerdictStale && (
                              <Badge status="pending" data-testid="gguf-verdict-stale-badge">
                                {wb.statusStale}
                              </Badge>
                            )}
                          </div>
                          <Badge status={selectedModel.attestationReport.ok ? 'verified' : 'error'}>
                            {selectedModel.attestationReport.binding_mode === 'streaming_digest'
                              ? wb.bindingStreamingDigestBadge
                              : wb.bindingFullPayloadBadge}
                          </Badge>
                        </div>

                        <dl className="gguf-verdict-meta">
                          <div className="gguf-verdict-meta__row">
                            <dt>{wb.attestationPayloadModeLabel}</dt>
                            <dd data-testid="gguf-verdict-binding-mode">
                              {selectedModel.attestationReport.binding_mode === 'streaming_digest'
                                ? wb.attestationPayloadStreamingValue
                                : wb.attestationPayloadFullValue}
                            </dd>
                          </div>
                          <div className="gguf-verdict-meta__row">
                            <dt>{wb.attestationDigestLinkLabel}</dt>
                            <dd>
                              <StatusBadge
                                status={
                                  selectedModel.attestationReport.link?.ok ? 'verified' : 'error'
                                }
                              >
                                {selectedModel.attestationReport.link === null
                                  ? wb.attestationDigestLinkUnavailable
                                  : selectedModel.attestationReport.link.ok
                                    ? wb.attestationDigestLinkMatched
                                    : wb.attestationDigestLinkMismatch}
                              </StatusBadge>
                            </dd>
                          </div>
                        </dl>

                        <ol className="ovb-phases ovb-phases--compact">
                          {attestationStages.map((stage) => {
                            const passed =
                              selectedModel.attestationReport?.attestation[stage.key] ?? false;
                            return (
                              <li key={stage.key} className="ovb-phase">
                                <div className="ovb-phase__row">
                                  <span className="ovb-phase__label">{stage.label}</span>
                                  <Badge status={passed ? 'verified' : 'error'}>
                                    {passed
                                      ? catalog.app.reportCard.stagePassed
                                      : catalog.app.reportCard.stageFailed}
                                  </Badge>
                                </div>
                              </li>
                            );
                          })}
                        </ol>

                        {selectedModel.attestationReport.error && (
                          <p className="ovb-phase__error">
                            <DiagnosticText message={selectedModel.attestationReport.error} />
                          </p>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </TabPanel>
            </Tabs>

            {/* Footer Strip */}
            <footer className="gguf-footer">
              <span>{wb.footerLocalOnly}</span>
              <span aria-hidden="true">·</span>
              <span>{nativeAvailable ? wb.footerChunkInfo : wb.footerBrowserPrefixInfo}</span>
              <span aria-hidden="true">·</span>
              <span>{wb.footerSessionOnly}</span>
            </footer>
          </>
        )}
      </div>
    </section>
  );
}
