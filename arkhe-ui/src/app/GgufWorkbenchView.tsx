import {
  Badge,
  Button,
  FileDropzone,
  ScrollableRegion,
  StatusBadge,
  Textarea,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileSearch,
  HardDrive,
  Info,
  Layers,
  Monitor,
  Search,
  ShieldCheck,
  ShieldX,
  Upload,
} from 'lucide-react';
import {
  type FormEvent,
  type KeyboardEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import {
  type GgufAttestationReport,
  type GgufMetadataEntry,
  inspectGgufModel,
  type ModelInspection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import { parseIntakeFiles } from './intake-parser';
import { copyTextToClipboard } from './ovb-report-export';

const STREAMING_THRESHOLD_BYTES = 256 * 1024 * 1024;
const COPY_FEEDBACK_MS = 1600;

export interface GgufSessionModel {
  id: string;
  inspection: ModelInspection;
  attestationReport: GgufAttestationReport | null;
  attestationError: string | null;
  attestationJson: string;
  trustRootJson: string;
}

export interface GgufWorkbenchViewProps {
  models: readonly GgufSessionModel[];
  selectedModelId: string | null;
  onAddOrUpdateModel: (model: GgufSessionModel) => void;
  onSelectModel: (id: string) => void;
  defaultTrustRootJson: string;
  /** Permite sobrescrever a detecção nativa em testes unitários. */
  isNativeAvailable?: boolean;
}

type DetailTab = 'overview' | 'metadata' | 'attestation';
const DETAIL_TABS: readonly DetailTab[] = ['overview', 'metadata', 'attestation'];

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

function modelStatus(model: GgufSessionModel): {
  kind: 'verified' | 'header-valid' | 'attention' | 'failed';
  badgeStatus: 'verified' | 'pending' | 'error';
} {
  if (!model.inspection.header.ok) {
    return { kind: 'failed', badgeStatus: 'error' };
  }
  if (model.attestationReport !== null) {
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
  defaultTrustRootJson,
  isNativeAvailable,
}: GgufWorkbenchViewProps) {
  const { catalog } = useLocale();
  const wb = catalog.app.ggufWorkbench;
  const nativeAvailable = isNativeAvailable ?? nativeInspectionAvailable();

  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [metadataQuery, setMetadataQuery] = useState('');
  const [copiedDigest, setCopiedDigest] = useState(false);
  const [verifyingAttestation, setVerifyingAttestation] = useState(false);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);

  const mountedRef = useRef(true);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const tabRefs = useRef<Record<DetailTab, HTMLButtonElement | null>>({
    overview: null,
    metadata: null,
    attestation: null,
  });
  const tabIdPrefix = useId();
  const searchInputId = useId();
  const attestationInputId = useId();
  const trustRootInputId = useId();

  const handleTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, tab: DetailTab) => {
      const idx = DETAIL_TABS.indexOf(tab);
      let nextTab: DetailTab | null = null;
      if (event.key === 'ArrowRight') {
        nextTab = DETAIL_TABS[(idx + 1) % DETAIL_TABS.length] ?? null;
      } else if (event.key === 'ArrowLeft') {
        nextTab = DETAIL_TABS[(idx - 1 + DETAIL_TABS.length) % DETAIL_TABS.length] ?? null;
      } else if (event.key === 'Home') {
        nextTab = DETAIL_TABS[0] ?? null;
      } else if (event.key === 'End') {
        nextTab = DETAIL_TABS[DETAIL_TABS.length - 1] ?? null;
      }
      if (nextTab !== null) {
        event.preventDefault();
        setActiveTab(nextTab);
        tabRefs.current[nextTab]?.focus();
      }
    },
    [],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const selectedModel = useMemo(
    () => models.find((m) => m.id === selectedModelId) ?? models[0] ?? null,
    [models, selectedModelId],
  );

  // Reset search query when switching between models via event handler
  const handleSelectModel = useCallback(
    (id: string) => {
      setMetadataQuery('');
      setCopiedDigest(false);
      setIntakeErrors([]);
      onSelectModel(id);
    },
    [onSelectModel],
  );

  const handleInspectPath = useCallback(
    async (filePath: string) => {
      setInspecting(true);
      setInspectError(null);
      const result = await inspectGgufModel(filePath, { catalog });
      if (!mountedRef.current) return;
      setInspecting(false);

      if (result.kind === 'inspected') {
        const existing = models.find((m) => m.inspection.path === result.inspection.path);
        const nextModel: GgufSessionModel = {
          id: existing?.id ?? result.inspection.path,
          inspection: result.inspection,
          attestationReport: null,
          attestationError: null,
          attestationJson: existing?.attestationJson ?? '',
          trustRootJson: existing?.trustRootJson ?? defaultTrustRootJson,
        };
        onAddOrUpdateModel(nextModel);
        onSelectModel(nextModel.id);
        return;
      }

      if (result.kind === 'failed') {
        setInspectError(result.message);
      }
    },
    [catalog, models, defaultTrustRootJson, onAddOrUpdateModel, onSelectModel],
  );

  const onPickFile = useCallback(async () => {
    if (!nativeAvailable || inspecting) return;
    setInspectError(null);
    const picked = await pickGgufModelFile();
    if (!mountedRef.current) return;
    if (picked.kind === 'selected') {
      await handleInspectPath(picked.path);
    } else if (picked.kind === 'failed') {
      setInspectError(picked.message);
    }
  }, [nativeAvailable, inspecting, handleInspectPath]);

  // Native Tauri drag-and-drop subscription
  useEffect(() => {
    if (!nativeAvailable) return undefined;
    return subscribeGgufFileDrop({
      onEnter: () => setDragActive(true),
      onLeave: () => setDragActive(false),
      onDrop: (path) => {
        setDragActive(false);
        void handleInspectPath(path);
      },
      onError: (msg) => {
        setDragActive(false);
        setInspectError(msg);
      },
    });
  }, [nativeAvailable, handleInspectPath]);

  const onCopyDigest = useCallback(() => {
    if (!selectedModel) return;
    const text = `sha256:${selectedModel.inspection.digest_hex}`;
    void copyTextToClipboard(text).then((ok) => {
      if (!mountedRef.current || !ok) return;
      setCopiedDigest(true);
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        if (mountedRef.current) setCopiedDigest(false);
      }, COPY_FEEDBACK_MS);
    });
  }, [selectedModel]);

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
        const patch: Partial<GgufSessionModel> = {};
        if (parsed.attestationJson !== undefined) {
          patch.attestationJson = parsed.attestationJson;
        }
        if (parsed.trustRootJson !== undefined) {
          patch.trustRootJson = parsed.trustRootJson;
        }
        if (Object.keys(patch).length > 0) {
          onAddOrUpdateModel({ ...selectedModel, ...patch });
        }
        setIntakeErrors(parsed.errors);
      });
    },
    [selectedModel, catalog, onAddOrUpdateModel],
  );

  const onVerifyAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!selectedModel || !nativeAvailable || verifyingAttestation) return;
      setVerifyingAttestation(true);
      const result = await verifyModelAttestation(
        selectedModel.inspection.path,
        selectedModel.attestationJson,
        selectedModel.trustRootJson,
        catalog,
      );
      if (!mountedRef.current) return;
      setVerifyingAttestation(false);

      if (result.kind === 'verified') {
        onAddOrUpdateModel({
          ...selectedModel,
          attestationReport: result.report,
          attestationError: null,
        });
      } else if (result.kind === 'failed') {
        onAddOrUpdateModel({
          ...selectedModel,
          attestationReport: null,
          attestationError: result.message,
        });
      }
    },
    [selectedModel, nativeAvailable, verifyingAttestation, catalog, onAddOrUpdateModel],
  );

  const statusLabel = (kind: ReturnType<typeof modelStatus>['kind']): string => {
    switch (kind) {
      case 'verified':
        return wb.statusVerified;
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
      className={`gguf-workbench${dragActive ? ' gguf-workbench--drag-active' : ''}`}
      data-testid="gguf-workbench"
    >
      {/* Left Session Sidebar (280px) */}
      <aside className="gguf-sidebar" aria-label={wb.sidebarTitle}>
        <div className="gguf-sidebar__header">
          <h2 className="gguf-sidebar__title">{wb.sidebarTitle}</h2>
          <span className="gguf-sidebar__count" data-testid="gguf-session-count">
            {models.length}
          </span>
        </div>

        <div className="gguf-sidebar__actions">
          <Button
            type="button"
            variant="primary"
            className="ovb-btn--full"
            data-testid="btn-inspect-gguf"
            disabled={!nativeAvailable || inspecting}
            onClick={() => void onPickFile()}
          >
            <FileSearch size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
          </Button>
          {nativeAvailable && (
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
              const st = modelStatus(item);
              return (
                <li key={item.id}>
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
                      <StatusBadge status={st.badgeStatus}>{statusLabel(st.kind)}</StatusBadge>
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
                </li>
              );
            })}
          </ul>
        )}
      </aside>

      {/* Right Detail Pane */}
      <div className="gguf-detail">
        {!nativeAvailable && selectedModel === null ? (
          <div className="gguf-empty-card" data-testid="gguf-browser-fallback">
            <div className="gguf-empty-card__icon" aria-hidden="true">
              <Monitor size={28} strokeWidth={1.75} />
            </div>
            <Badge status="pending">{wb.browserFallbackBadge}</Badge>
            <h2 className="gguf-empty-card__title">{wb.browserFallbackTitle}</h2>
            <p className="gguf-empty-card__desc">{wb.browserFallbackDescription}</p>
          </div>
        ) : selectedModel === null ? (
          <div className="gguf-empty-card" data-testid="gguf-empty-state">
            <div className="gguf-empty-card__icon" aria-hidden="true">
              <Cpu size={28} strokeWidth={1.75} />
            </div>
            <h2 className="gguf-empty-card__title">{wb.emptyStateTitle}</h2>
            <p className="gguf-empty-card__desc">{wb.emptyStateDescription}</p>
            <Button
              type="button"
              variant="primary"
              disabled={inspecting}
              onClick={() => void onPickFile()}
            >
              <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
            </Button>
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

                  {selectedBindingMode === 'streaming_digest' ? (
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
              </div>

              <div className="gguf-digest-bar">
                <code className="gguf-digest-bar__value" data-testid="gguf-active-digest">
                  sha256:{selectedModel.inspection.digest_hex}
                </code>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                  data-testid="btn-copy-gguf-digest"
                  onClick={onCopyDigest}
                >
                  {copiedDigest ? (
                    <Check size={14} strokeWidth={2} aria-hidden="true" />
                  ) : (
                    <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                  )}
                  <span>{copiedDigest ? wb.copiedDigestButton : wb.copyDigestButton}</span>
                </button>
              </div>
            </header>

            {/* Detail Tabs */}
            <div className="gguf-tabs" role="tablist" aria-label={wb.tabsAriaLabel}>
              <button
                ref={(el) => {
                  tabRefs.current.overview = el;
                }}
                id={`${tabIdPrefix}-tab-overview`}
                type="button"
                role="tab"
                tabIndex={activeTab === 'overview' ? 0 : -1}
                aria-selected={activeTab === 'overview'}
                aria-controls={`${tabIdPrefix}-panel-overview`}
                data-testid="gguf-tab-overview"
                className={`gguf-tabs__btn${activeTab === 'overview' ? ' gguf-tabs__btn--active' : ''}`}
                onClick={() => setActiveTab('overview')}
                onKeyDown={(e) => handleTabKeyDown(e, 'overview')}
              >
                <Layers size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{wb.tabOverview}</span>
              </button>
              <button
                ref={(el) => {
                  tabRefs.current.metadata = el;
                }}
                id={`${tabIdPrefix}-tab-metadata`}
                type="button"
                role="tab"
                tabIndex={activeTab === 'metadata' ? 0 : -1}
                aria-selected={activeTab === 'metadata'}
                aria-controls={`${tabIdPrefix}-panel-metadata`}
                data-testid="gguf-tab-metadata"
                className={`gguf-tabs__btn${activeTab === 'metadata' ? ' gguf-tabs__btn--active' : ''}`}
                onClick={() => setActiveTab('metadata')}
                onKeyDown={(e) => handleTabKeyDown(e, 'metadata')}
              >
                <HardDrive size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>
                  {wb.tabMetadataKv} ({metadataEntries.length})
                </span>
              </button>
              <button
                ref={(el) => {
                  tabRefs.current.attestation = el;
                }}
                id={`${tabIdPrefix}-tab-attestation`}
                type="button"
                role="tab"
                tabIndex={activeTab === 'attestation' ? 0 : -1}
                aria-selected={activeTab === 'attestation'}
                aria-controls={`${tabIdPrefix}-panel-attestation`}
                data-testid="gguf-tab-attestation"
                className={`gguf-tabs__btn${activeTab === 'attestation' ? ' gguf-tabs__btn--active' : ''}`}
                onClick={() => setActiveTab('attestation')}
                onKeyDown={(e) => handleTabKeyDown(e, 'attestation')}
              >
                <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{wb.tabAttestation}</span>
              </button>
            </div>

            {/* Tab Panels */}
            <div
              id={`${tabIdPrefix}-panel-${activeTab}`}
              className="gguf-tab-panel"
              role="tabpanel"
              aria-labelledby={`${tabIdPrefix}-tab-${activeTab}`}
            >
              {activeTab === 'overview' && (
                <div className="gguf-overview" data-testid="gguf-panel-overview">
                  {!selectedModel.inspection.header.ok && selectedModel.inspection.header.error && (
                    <div className="ovb-error-banner" role="alert">
                      <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
                      <div className="ovb-error-banner__body">
                        <p className="ovb-error-banner__summary">{wb.overviewHeaderErrorTitle}</p>
                        <p className="ovb-error-banner__hint">
                          {selectedModel.inspection.header.error}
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
                        {selectedModel.inspection.header.tensor_count !== null
                          ? selectedModel.inspection.header.tensor_count.toLocaleString()
                          : '—'}
                      </dd>
                    </div>
                    <div className="gguf-stat-card">
                      <dt className="gguf-stat-card__label">{wb.overviewKvCount}</dt>
                      <dd className="gguf-stat-card__value">
                        {selectedModel.inspection.header.metadata_kv_count !== null
                          ? selectedModel.inspection.header.metadata_kv_count.toLocaleString()
                          : '—'}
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
              )}

              {activeTab === 'metadata' && (
                <div className="gguf-metadata" data-testid="gguf-panel-metadata">
                  <div className="gguf-metadata__toolbar">
                    <div className="gguf-search">
                      <Search
                        size={15}
                        strokeWidth={1.75}
                        className="gguf-search__icon"
                        aria-hidden="true"
                      />
                      <input
                        id={searchInputId}
                        type="search"
                        className="gguf-search__input"
                        data-testid="gguf-kv-search"
                        aria-label={wb.metadataSearchAriaLabel}
                        placeholder={wb.metadataSearchPlaceholder}
                        value={metadataQuery}
                        onChange={(e) => setMetadataQuery(e.target.value)}
                      />
                    </div>
                    <span className="ovb-mono-muted" data-testid="gguf-kv-count-summary">
                      {wb.metadataCountSummary(filteredMetadata.length, metadataEntries.length)}
                    </span>
                  </div>

                  {selectedModel.inspection.metadata_truncated && (
                    <div
                      className="gguf-notice gguf-notice--warn"
                      role="status"
                      data-testid="gguf-kv-truncated-notice"
                    >
                      <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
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
                      <span>{wb.metadataErrorNotice(selectedModel.inspection.metadata_error)}</span>
                    </div>
                  )}

                  {metadataEntries.length === 0 ? (
                    <p className="gguf-metadata__empty">{wb.metadataEmpty}</p>
                  ) : filteredMetadata.length === 0 ? (
                    <p className="gguf-metadata__empty">{wb.metadataNoMatch}</p>
                  ) : (
                    <ScrollableRegion
                      as="div"
                      className="gguf-table-wrap"
                      ariaLabel={wb.tabMetadataKv}
                    >
                      <table className="gguf-kv-table" data-testid="gguf-kv-table">
                        <thead>
                          <tr>
                            <th scope="col">{wb.metadataColumnKey}</th>
                            <th scope="col">{wb.metadataColumnType}</th>
                            <th scope="col">{wb.metadataColumnValue}</th>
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
              )}

              {activeTab === 'attestation' && (
                <div className="gguf-attestation" data-testid="gguf-panel-attestation">
                  <div className="gguf-notice gguf-notice--info" role="status">
                    <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>
                      {selectedIsStreamingSize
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

                    <div className="app-form__field">
                      <label htmlFor={trustRootInputId} className="ovb-text-muted">
                        {wb.attestationTrustRootLabel}
                      </label>
                      <Textarea
                        id={trustRootInputId}
                        rows={2}
                        data-testid="gguf-trust-root-json"
                        value={selectedModel.trustRootJson}
                        onChange={(e) => updateSelectedFields({ trustRootJson: e.target.value })}
                        placeholder={wb.attestationTrustRootPlaceholder}
                      />
                    </div>

                    <div className="gguf-attestation__actions">
                      <Button
                        type="submit"
                        variant="primary"
                        data-testid="btn-verify-gguf-attestation"
                        disabled={
                          !nativeAvailable ||
                          verifyingAttestation ||
                          selectedModel.attestationJson.trim() === '' ||
                          selectedModel.trustRootJson.trim() === ''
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
                      <span>{selectedModel.attestationError}</span>
                    </div>
                  )}

                  {selectedModel.attestationReport && (
                    <div
                      className={`gguf-verdict-card${
                        selectedModel.attestationReport.ok
                          ? ' gguf-verdict-card--ok'
                          : ' gguf-verdict-card--fail'
                      }`}
                      role="status"
                      aria-live="polite"
                      data-testid="gguf-attestation-verdict"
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
                        <p className="ovb-phase__error">{selectedModel.attestationReport.error}</p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Footer Strip */}
            <footer className="gguf-footer">
              <span>{wb.footerLocalOnly}</span>
              <span aria-hidden="true">·</span>
              <span>{wb.footerChunkInfo}</span>
              <span aria-hidden="true">·</span>
              <span>{wb.footerSessionOnly}</span>
            </footer>
          </>
        )}
      </div>
    </section>
  );
}
