import {
  Badge,
  Button,
  HiddenFileTrigger,
  Input,
  LiveAnnouncerContext,
  SideNav,
  type SideNavItem,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Textarea,
  ThemeToggle,
  TopNav,
  useLocale,
} from '@arkhe/ui';
import {
  Check,
  Copy,
  Cpu,
  Download,
  FileBox,
  FolderOpen,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  type ChangeEvent,
  type FormEvent,
  type KeyboardEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import type { MessageCatalog, SupportedLocale } from '../i18n/types';
import { type MappedError, mapGgufError, mapUpdateError } from './error-mapper';
import { formatByteCount, formatLocaleCount, formatPublishedAt } from './formatters';
import {
  type GgufAttestationReport,
  type InspectionResult,
  inspectGgufModel,
  type ModelAttestationResult,
  type ModelInspection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import {
  buildExportFilename,
  createCustomProfile,
  DEFAULT_PRESET_ID,
  deleteCustomProfile,
  findProfileById,
  formatTrustRootForExport,
  getBuiltInTrustRootPresets,
  getDefaultPreset,
  loadTrustRootStore,
  readTrustRootImportFile,
  renameCustomProfile,
  saveTrustRootStore,
  type TrustRootProfile,
} from './trust-root-store';
import {
  checkForUpdate,
  installUpdate,
  type UpdateCheck,
  type UpdateDownloadProgress,
  type UpdateInfo,
  updaterRuntimeAvailable,
} from './updater-adapter';
import { useGuardedAsync } from './useGuardedAsync';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import {
  IndeterminateProgress,
  Spinner,
  TechnicalDetails,
  useWasmVerifier,
} from './verification/shared-ui';
import type { TrustRootValidation } from './verify-adapter';

export const GGUF_INSPECT_TIMEOUT_MS = 30_000;
export const UPDATE_CHECK_TIMEOUT_MS = 15_000;

type DesktopWorkflow = 'verify' | 'gguf' | 'trust-roots' | 'updates';
type VerifyMode = 'attestation' | 'model-attestation' | 'ovb';
const VERIFY_MODES: readonly VerifyMode[] = ['attestation', 'model-attestation', 'ovb'];

type InstallState =
  | { kind: 'idle' }
  | { kind: 'confirming' }
  | { kind: 'installing'; progress: UpdateDownloadProgress }
  | { kind: 'installed'; update: UpdateInfo }
  | { kind: 'failed'; error: MappedError }
  | { kind: 'unavailable' };

function shortenHex(hex: string): string {
  if (hex.length <= 12) return hex;
  return `${hex.slice(0, 4)}…${hex.slice(-4)}`;
}

function extractFileName(filePath: string): string {
  const parts = filePath.split(/[/\\]/);
  return parts[parts.length - 1] || filePath;
}

function parseTrustRootFingerprints(trustRootJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(trustRootJson);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
      .map((hex) => shortenHex(hex.trim()));
  } catch {
    return [];
  }
}

function CopyDigestButton({ value, label }: { value: string; label: string }) {
  const { catalog } = useLocale();
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  const onCopy = useCallback(() => {
    const write = navigator.clipboard?.writeText;
    if (typeof write !== 'function') return;
    void write.call(navigator.clipboard, value).then(
      () => {
        setCopied(true);
        if (timerRef.current !== null) clearTimeout(timerRef.current);
        timerRef.current = setTimeout(() => setCopied(false), 2000);
      },
      () => undefined,
    );
  }, [value]);

  return (
    <>
      <Button
        type="button"
        variant="secondary"
        aria-label={catalog.app.desktop.copyAriaLabel(label)}
        onClick={onCopy}
      >
        {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
        <span>{copied ? catalog.app.desktop.copiedButton : catalog.app.desktop.copyButton}</span>
      </Button>
      <span className="app-copy__status" role="status" aria-live="polite">
        {copied ? catalog.app.desktop.copiedAnnouncement(label) : ''}
      </span>
    </>
  );
}

interface TrustRootProfilesBarProps {
  profiles: readonly TrustRootProfile[];
  activeProfile: TrustRootProfile | undefined;
  activeProfileId: string;
  trustRootJson: string;
  trustRootValidation: TrustRootValidation | null;
  storageNotice: string | null;
  importError: string | null;
  onSelectProfile: (id: string) => void;
  onSaveProfile: (name: string) => void;
  onRenameProfile: (id: string, name: string) => void;
  onDeleteProfile: (id: string) => void;
  onImportFile: (file: File) => void;
  onExportProfile: () => void;
}

function TrustRootProfilesBar({
  profiles,
  activeProfile,
  activeProfileId,
  trustRootJson,
  trustRootValidation,
  storageNotice,
  importError,
  onSelectProfile,
  onSaveProfile,
  onRenameProfile,
  onDeleteProfile,
  onImportFile,
  onExportProfile,
}: TrustRootProfilesBarProps) {
  const { catalog } = useLocale();
  const [inlineMode, setInlineMode] = useState<'none' | 'save' | 'rename'>('none');
  const [nameDraft, setNameDraft] = useState('');

  const fingerprints = useMemo(() => parseTrustRootFingerprints(trustRootJson), [trustRootJson]);
  const isCustomActive = activeProfile !== undefined && !activeProfile.readonly;

  const openSave = () => {
    setNameDraft('');
    setInlineMode('save');
  };

  const openRename = () => {
    if (!isCustomActive) return;
    setNameDraft(activeProfile.name);
    setInlineMode('rename');
  };

  const confirmInline = () => {
    const trimmed = nameDraft.trim();
    if (!trimmed) return;
    if (inlineMode === 'save') {
      onSaveProfile(trimmed);
    } else if (inlineMode === 'rename' && isCustomActive) {
      onRenameProfile(activeProfile.id, trimmed);
    }
    setInlineMode('none');
    setNameDraft('');
  };

  const onFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (file) {
      onImportFile(file);
    }
  };

  const canSave = trustRootValidation === null || trustRootValidation.ok;

  return (
    <div className="app-trust-root" data-slot="trust-root-profiles">
      <div className="app-trust-root__header">
        <span className="app-form__label">{catalog.app.desktop.trustRootUi.sectionLabel}</span>
        {activeProfile && (
          <span className="app-trust-root__description">{activeProfile.description}</span>
        )}
      </div>

      {storageNotice && (
        <p className="app-trust-root__notice" role="status">
          {storageNotice}
        </p>
      )}

      {importError && (
        <div className="app-intake__errors" role="alert">
          <p className="app-intake__error-item">{importError}</p>
        </div>
      )}

      <div className="app-trust-root__bar">
        <fieldset
          className="app-trust-root__presets"
          aria-label={catalog.app.desktop.trustRootUi.sectionLabel}
        >
          {profiles.map((profile) => {
            const isActive = profile.id === activeProfileId;
            return (
              <button
                key={profile.id}
                type="button"
                className={`app-trust-root__preset-btn ${
                  isActive ? 'app-trust-root__preset-btn--active' : ''
                }`}
                aria-pressed={isActive}
                onClick={() => onSelectProfile(profile.id)}
              >
                {profile.name}
              </button>
            );
          })}
        </fieldset>

        <div className="app-trust-root__actions">
          <Button type="button" variant="secondary" disabled={!canSave} onClick={openSave}>
            {catalog.app.desktop.trustRootUi.saveProfileButton}
          </Button>
          {isCustomActive && (
            <>
              <Button type="button" variant="secondary" onClick={openRename}>
                {catalog.app.desktop.trustRootUi.renameButton}
              </Button>
              <Button
                type="button"
                variant="secondary"
                onClick={() => onDeleteProfile(activeProfile.id)}
              >
                {catalog.app.desktop.trustRootUi.deleteButton}
              </Button>
            </>
          )}
          <HiddenFileTrigger accept=".json,application/json" onChange={onFileChange}>
            {({ open }) => (
              <Button type="button" variant="secondary" onClick={open}>
                {catalog.app.desktop.trustRootUi.importButton}
              </Button>
            )}
          </HiddenFileTrigger>
          <Button type="button" variant="secondary" onClick={onExportProfile}>
            {catalog.app.desktop.trustRootUi.exportButton}
          </Button>
        </div>
      </div>

      {inlineMode !== 'none' && (
        <div className="app-trust-root__inline-form">
          <Input
            id="trust-root-profile-name"
            type="text"
            value={nameDraft}
            placeholder={catalog.app.desktop.trustRootUi.profileNamePlaceholder}
            aria-label={catalog.app.desktop.trustRootUi.profileNamePlaceholder}
            onChange={(e) => setNameDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                confirmInline();
              } else if (e.key === 'Escape') {
                setInlineMode('none');
              }
            }}
          />
          <Button type="button" disabled={nameDraft.trim() === ''} onClick={confirmInline}>
            {inlineMode === 'save'
              ? catalog.app.desktop.trustRootUi.saveConfirmButton
              : catalog.app.desktop.trustRootUi.renameConfirmButton}
          </Button>
          <Button type="button" variant="secondary" onClick={() => setInlineMode('none')}>
            {catalog.app.desktop.cancelButton}
          </Button>
        </div>
      )}

      <div className="app-trust-root__summary">
        {trustRootValidation && trustRootValidation.ok ? (
          <Badge status="verified">
            {catalog.app.desktop.trustRootUi.validKeysCount(trustRootValidation.keyCount)}
          </Badge>
        ) : trustRootValidation && !trustRootValidation.ok ? (
          <Badge status="error">
            {catalog.app.desktop.trustRootUi.invalidError(trustRootValidation.error)}
          </Badge>
        ) : fingerprints.length > 0 ? (
          <Badge status="verified">
            {catalog.app.desktop.trustRootUi.validKeysCount(fingerprints.length)}
          </Badge>
        ) : null}

        {fingerprints.length > 0 && (
          <ul className="app-trust-root__fingerprints">
            {fingerprints.slice(0, 4).map((fp) => (
              <li key={fp} className="app-trust-root__fingerprint">
                {fp}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function LinkedModelAttestationSummary({ report }: { report: GgufAttestationReport }) {
  const { catalog } = useLocale();
  const pipelineStages = [
    report.attestation.sha256,
    report.attestation.signature,
    report.attestation.inclusion,
    report.attestation.quorum,
  ];
  const passedStages = pipelineStages.filter(Boolean).length;
  const linkOk = report.link?.ok ?? report.payload_is_model;

  return (
    <div
      className="app-linked"
      data-status={report.ok ? 'verified' : 'error'}
      data-testid="linked-model-attestation"
    >
      <div className="app-linked__summary">
        <span className="app-linked__verdict">
          {catalog.app.desktop.modelAttestation.linkedSummaryPrefix}{' '}
          {report.ok
            ? catalog.app.reportCard.verdicts.verified
            : catalog.app.reportCard.verdicts.error}
        </span>
        <Badge status={report.ok ? 'verified' : 'error'}>
          {report.ok
            ? catalog.app.reportCard.verdicts.verified
            : catalog.app.reportCard.verdicts.error}
        </Badge>
      </div>
      <ul className="app-linked__checks">
        <li className="app-linked__check" data-ok={String(report.header.ok)}>
          <span>{catalog.app.desktop.modelAttestation.headerCheck}:</span>
          <span>
            {report.header.ok
              ? catalog.app.reportCard.stagePassed
              : catalog.app.reportCard.stageFailed}
          </span>
        </li>
        <li className="app-linked__check" data-ok={String(linkOk)}>
          <span>{catalog.app.desktop.modelAttestation.linkCheck}:</span>
          <span>
            {linkOk ? catalog.app.reportCard.stagePassed : catalog.app.reportCard.stageFailed}
          </span>
        </li>
        <li className="app-linked__check" data-ok={String(report.attestation.ok)}>
          <span>{catalog.app.desktop.modelAttestation.pipelineCheck}:</span>
          <span>
            {catalog.app.desktop.modelAttestation.pipelineStagesCount(
              passedStages,
              pipelineStages.length,
            )}
          </span>
        </li>
      </ul>
      {(report.error ?? report.attestation.error) && (
        <p className="app-result__cause">{report.error ?? report.attestation.error}</p>
      )}
    </div>
  );
}

function buildInspectionAnnouncement(result: InspectionResult, catalog: MessageCatalog): string {
  if (result.kind === 'inspected') {
    const badge = result.inspection.header.ok
      ? catalog.app.inspectionCard.headerValidBadge
      : catalog.app.inspectionCard.headerInvalidBadge;
    return `${catalog.app.inspectionCard.reportTitle}: ${badge}.`;
  }
  if (result.kind === 'failed') {
    return '';
  }
  if (result.kind === 'cancelled') {
    return catalog.app.desktop.inspectionCancelled;
  }
  return `${catalog.app.inspectionCard.unavailableTitle}.`;
}

function buildUpdateAnnouncement(result: UpdateCheck, catalog: MessageCatalog): string {
  switch (result.kind) {
    case 'available':
      return `${catalog.app.updateResultCard.availableTitle}: ${catalog.app.updateResultCard.availableBadge(result.update.version)}.`;
    case 'current':
      return `${catalog.app.updateResultCard.currentTitle}: ${catalog.app.updateResultCard.currentBadge}.`;
    case 'no-release':
      return `${catalog.app.updateResultCard.noReleaseTitle}.`;
    case 'unavailable':
      return `${catalog.app.updateResultCard.unavailableTitle}.`;
    case 'cancelled':
      return catalog.app.desktop.updateCancelled;
    case 'failed':
      return '';
  }
}

export function DesktopApp() {
  const { locale, catalog } = useLocale();
  const liveAnnouncerCtx = useContext(LiveAnnouncerContext);
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const localeRef = useRef<SupportedLocale>(locale);
  localeRef.current = locale;

  const { wasm, onRetryWasm } = useWasmVerifier();

  const hasNativeInspection = nativeInspectionAvailable();
  const hasUpdaterRuntime = updaterRuntimeAvailable();
  const hasAnyDesktopCapability = hasNativeInspection || hasUpdaterRuntime;

  const [workflow, setWorkflow] = useState<DesktopWorkflow>('verify');
  const [navDrawerOpen, setNavDrawerOpen] = useState(false);
  const navDrawerId = useId();
  const menuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [verifyMode, setVerifyMode] = useState<VerifyMode>('attestation');
  const verifyTabRefs = useRef<Record<VerifyMode, HTMLButtonElement | null>>({
    attestation: null,
    'model-attestation': null,
    ovb: null,
  });

  // Shared attestation + trust root state
  const [attestationJson, setAttestationJson] = useState('');
  const [storedTrustRoots] = useState(() => loadTrustRootStore(undefined, catalog));
  const [customProfiles, setCustomProfiles] = useState<TrustRootProfile[]>(
    storedTrustRoots.customProfiles,
  );
  const [activeProfileId, setActiveProfileId] = useState<string>(storedTrustRoots.activeProfileId);
  const [storageNotice, setStorageNotice] = useState<string | null>(storedTrustRoots.notice);
  const [trustRootImportError, setTrustRootImportError] = useState<string | null>(null);

  const builtInPresets = useMemo(() => getBuiltInTrustRootPresets(catalog), [catalog]);
  const allProfiles = useMemo(
    () => [...builtInPresets, ...customProfiles],
    [builtInPresets, customProfiles],
  );
  const activeProfile = useMemo(
    () => findProfileById(customProfiles, activeProfileId, catalog) ?? getDefaultPreset(catalog),
    [customProfiles, activeProfileId, catalog],
  );

  const [trustRootJson, setTrustRootJson] = useState<string>(() => activeProfile.trustRootJson);
  const [trustRootValidation, setTrustRootValidation] = useState<TrustRootValidation | null>(null);

  // Live announcements (3 pre-mounted polite regions with keyed spans for repeated announcements)
  const [reportAnnouncement, setReportAnnouncement] = useState<{ seq: number; text: string }>({
    seq: 0,
    text: '',
  });
  const [inspectionAnnouncement, setInspectionAnnouncement] = useState<{
    seq: number;
    text: string;
  }>({ seq: 0, text: '' });
  const [updateAnnouncement, setUpdateAnnouncement] = useState<{ seq: number; text: string }>({
    seq: 0,
    text: '',
  });

  const announceReport = useCallback(
    (text: string) => {
      if (liveAnnouncerCtx) {
        if (text.trim() === '') {
          liveAnnouncerCtx.clear('polite');
        } else {
          liveAnnouncerCtx.announce(text, 'polite');
        }
        return;
      }
      setReportAnnouncement((prev) => ({ seq: prev.seq + 1, text }));
    },
    [liveAnnouncerCtx],
  );
  const announceInspection = useCallback(
    (text: string) => {
      if (liveAnnouncerCtx) {
        if (text.trim() === '') {
          liveAnnouncerCtx.clear('polite');
        } else {
          liveAnnouncerCtx.announce(text, 'polite');
        }
        return;
      }
      setInspectionAnnouncement((prev) => ({ seq: prev.seq + 1, text }));
    },
    [liveAnnouncerCtx],
  );
  const announceUpdate = useCallback(
    (text: string) => {
      if (liveAnnouncerCtx) {
        if (text.trim() === '') {
          liveAnnouncerCtx.clear('polite');
        } else {
          liveAnnouncerCtx.announce(text, 'polite');
        }
        return;
      }
      setUpdateAnnouncement((prev) => ({ seq: prev.seq + 1, text }));
    },
    [liveAnnouncerCtx],
  );

  // Unified Model + Attestation tab state
  const [modelAttestationPath, setModelAttestationPath] = useState('');
  const [modelAttestationRunning, setModelAttestationRunning] = useState(false);
  const [modelAttestationResult, setModelAttestationResult] =
    useState<ModelAttestationResult | null>(null);

  // GGUF Model inspection state
  const [modelPath, setModelPath] = useState('');
  const [isDraggingGguf, setIsDraggingGguf] = useState(false);
  const [inspectionResult, setInspectionResult] = useState<InspectionResult | null>(null);
  const [inspectedPathSnapshot, setInspectedPathSnapshot] = useState<string | null>(null);
  const [linkedVerificationRunning, setLinkedVerificationRunning] = useState(false);
  const [linkedVerificationResult, setLinkedVerificationResult] =
    useState<ModelAttestationResult | null>(null);

  const ggufAsync = useGuardedAsync<InspectionResult>(GGUF_INSPECT_TIMEOUT_MS);

  // Updates state
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [installState, setInstallState] = useState<InstallState>({ kind: 'idle' });
  const updaterAsync = useGuardedAsync<UpdateCheck>(UPDATE_CHECK_TIMEOUT_MS);

  // Validate trust root JSON via WASM whenever ready (debounced + cancellable)
  useEffect(() => {
    if (wasm.kind !== 'ready' || typeof wasm.api.validateTrustRoot !== 'function') {
      setTrustRootValidation(null);
      return;
    }
    let cancelled = false;
    let activeController: AbortController | null = null;
    const timerId = setTimeout(() => {
      if (cancelled) return;
      const controller = new AbortController();
      activeController = controller;
      void Promise.resolve(
        wasm.api.validateTrustRoot(trustRootJson, { signal: controller.signal }),
      ).then(
        (result) => {
          if (!cancelled && !controller.signal.aborted) {
            setTrustRootValidation(result);
          }
        },
        (error: unknown) => {
          const isAbort =
            (error instanceof Error && error.name === 'AbortError') ||
            (typeof error === 'object' &&
              error !== null &&
              'name' in error &&
              (error as { name?: unknown }).name === 'AbortError');
          if (cancelled || controller.signal.aborted || isAbort) {
            return;
          }
          setTrustRootValidation(null);
        },
      );
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timerId);
      activeController?.abort();
    };
  }, [wasm, trustRootJson]);

  const externalTrustRootError = useMemo(() => {
    if (trustRootValidation === null) return null;
    if (trustRootJson.trim() === '') return catalog.app.desktop.validation.trustRootEmpty;
    if (!trustRootValidation.ok) {
      return catalog.app.desktop.trustRootUi.invalidError(trustRootValidation.error);
    }
    if (trustRootValidation.keyCount === 0) {
      return catalog.app.desktop.trustRootUi.emptyError;
    }
    return null;
  }, [trustRootValidation, trustRootJson, catalog]);

  const persistTrustRoots = useCallback(
    (nextCustom: readonly TrustRootProfile[], nextActiveId: string) => {
      const saved = saveTrustRootStore(
        { customProfiles: nextCustom, activeProfileId: nextActiveId },
        undefined,
        catalogRef.current,
      );
      if (saved.notice) {
        setStorageNotice(saved.notice);
      }
    },
    [],
  );

  const onSelectProfile = useCallback(
    (id: string) => {
      const found = findProfileById(customProfiles, id, catalogRef.current);
      if (!found) return;
      setActiveProfileId(found.id);
      setTrustRootJson(found.trustRootJson);
      persistTrustRoots(customProfiles, found.id);
    },
    [customProfiles, persistTrustRoots],
  );

  const onSaveProfile = useCallback(
    (name: string) => {
      const created = createCustomProfile(name, trustRootJson, undefined, catalogRef.current);
      const nextCustom = [...customProfiles, created];
      setCustomProfiles(nextCustom);
      setActiveProfileId(created.id);
      persistTrustRoots(nextCustom, created.id);
    },
    [customProfiles, trustRootJson, persistTrustRoots],
  );

  const onRenameProfile = useCallback(
    (id: string, name: string) => {
      const nextCustom = renameCustomProfile(customProfiles, id, name);
      setCustomProfiles(nextCustom);
      persistTrustRoots(nextCustom, activeProfileId);
    },
    [customProfiles, activeProfileId, persistTrustRoots],
  );

  const onDeleteProfile = useCallback(
    (id: string) => {
      const nextCustom = deleteCustomProfile(customProfiles, id);
      const nextActiveId = activeProfileId === id ? DEFAULT_PRESET_ID : activeProfileId;
      const nextProfile =
        findProfileById(nextCustom, nextActiveId, catalogRef.current) ??
        getDefaultPreset(catalogRef.current);
      setCustomProfiles(nextCustom);
      setActiveProfileId(nextProfile.id);
      setTrustRootJson(nextProfile.trustRootJson);
      persistTrustRoots(nextCustom, nextProfile.id);
    },
    [customProfiles, activeProfileId, persistTrustRoots],
  );

  const onImportTrustRootFile = useCallback(
    (file: File) => {
      void readTrustRootImportFile(file, catalogRef.current).then(async (result) => {
        if (!result.ok) {
          setTrustRootImportError(result.error);
          return;
        }
        if (wasm.kind === 'ready' && typeof wasm.api.validateTrustRoot === 'function') {
          const validation = await Promise.resolve(wasm.api.validateTrustRoot(result.text));
          if (!validation.ok) {
            setTrustRootJson(result.text);
            setTrustRootValidation(validation);
            setTrustRootImportError(
              `${file.name}: ${catalogRef.current.app.desktop.trustRootUi.invalidError(validation.error)}`,
            );
            return;
          }
        }
        setTrustRootImportError(null);
        setTrustRootJson(result.text);
        const created = createCustomProfile(
          result.suggestedName,
          result.text,
          undefined,
          catalogRef.current,
        );
        const nextCustom = [...customProfiles, created];
        setCustomProfiles(nextCustom);
        setActiveProfileId(created.id);
        setStorageNotice(null);
        persistTrustRoots(nextCustom, created.id);
      });
    },
    [wasm, customProfiles, persistTrustRoots],
  );

  const onExportTrustRootProfile = useCallback(() => {
    const filename = buildExportFilename(activeProfile.name);
    const content = formatTrustRootForExport(trustRootJson);
    try {
      const blob = new Blob([content], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch {
      // ignore in environments without Blob/ObjectURL support
    }
  }, [activeProfile.name, trustRootJson]);

  // Run GGUF inspection
  const runGgufInspection = useCallback(
    async (targetPath: string) => {
      const trimmed = targetPath.trim();
      if (!trimmed) return;
      setLinkedVerificationResult(null);
      announceInspection('');
      const outcome = await ggufAsync.run(({ signal, timeoutMs }) =>
        inspectGgufModel(trimmed, {
          signal,
          timeoutMs,
          catalog: catalogRef.current,
        }),
      );
      if (outcome.status === 'unmounted') return;
      if (outcome.status === 'cancelled') {
        const cancelledResult: InspectionResult = { kind: 'cancelled' };
        setInspectionResult(cancelledResult);
        announceInspection(buildInspectionAnnouncement(cancelledResult, catalogRef.current));
        return;
      }
      if (outcome.status === 'timed-out') {
        const timedOutResult: InspectionResult = {
          kind: 'failed',
          message: catalogRef.current.errors.adapter.ggufTimeout(
            `${Math.round(outcome.timeoutMs / 1000)}s`,
          ),
        };
        setInspectionResult(timedOutResult);
        announceInspection(buildInspectionAnnouncement(timedOutResult, catalogRef.current));
        return;
      }
      setInspectionResult(outcome.value);
      setInspectedPathSnapshot(trimmed);
      announceInspection(buildInspectionAnnouncement(outcome.value, catalogRef.current));
    },
    [ggufAsync, announceInspection],
  );

  // Subscribe to native Tauri file drop when on the GGUF workflow
  useEffect(() => {
    if (!hasNativeInspection || workflow !== 'gguf') return;
    return subscribeGgufFileDrop({
      onEnter: () => setIsDraggingGguf(true),
      onLeave: () => setIsDraggingGguf(false),
      onDrop: (droppedPath) => {
        setIsDraggingGguf(false);
        setModelPath(droppedPath);
        void runGgufInspection(droppedPath);
      },
      onError: (message) => {
        setIsDraggingGguf(false);
        const failed: InspectionResult = { kind: 'failed', message };
        setInspectionResult(failed);
        announceInspection(buildInspectionAnnouncement(failed, catalogRef.current));
      },
    });
  }, [hasNativeInspection, workflow, runGgufInspection, announceInspection]);

  const onBrowseGguf = useCallback(async () => {
    const picked = await pickGgufModelFile();
    if (picked.kind === 'selected') {
      setModelPath(picked.path);
      void runGgufInspection(picked.path);
    } else if (picked.kind === 'failed') {
      const failed: InspectionResult = { kind: 'failed', message: picked.message };
      setInspectionResult(failed);
      announceInspection(buildInspectionAnnouncement(failed, catalogRef.current));
    }
  }, [runGgufInspection, announceInspection]);

  const onBrowseModelAttestation = useCallback(async () => {
    const picked = await pickGgufModelFile();
    if (picked.kind === 'selected') {
      setModelAttestationPath(picked.path);
    }
  }, []);

  const onSubmitGguf = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      void runGgufInspection(modelPath);
    },
    [modelPath, runGgufInspection],
  );

  const onVerifyLinkedModel = useCallback(
    async (inspection: ModelInspection) => {
      if (linkedVerificationRunning) return;
      setLinkedVerificationRunning(true);
      setLinkedVerificationResult(null);
      const result = await verifyModelAttestation(
        inspection.path,
        attestationJson,
        trustRootJson,
        catalogRef.current,
      );
      setLinkedVerificationResult(result);
      setLinkedVerificationRunning(false);
      if (result.kind === 'verified') {
        const verdict = result.report.ok
          ? catalogRef.current.app.reportCard.verdicts.verified
          : catalogRef.current.app.reportCard.verdicts.error;
        announceReport(
          `${catalogRef.current.app.desktop.modelAttestation.linkedSummaryPrefix} ${verdict}.`,
        );
      } else if (result.kind === 'failed') {
        announceReport(
          `${catalogRef.current.app.desktop.modelAttestation.failedTitle}: ${mapGgufError(result.message, catalogRef.current).summary}`,
        );
      }
    },
    [linkedVerificationRunning, attestationJson, trustRootJson, announceReport],
  );

  const onSubmitModelAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (modelAttestationRunning) return;
      const trimmedPath = modelAttestationPath.trim();
      if (!trimmedPath || !attestationJson.trim() || !trustRootJson.trim()) return;
      setModelAttestationRunning(true);
      setModelAttestationResult(null);
      const result = await verifyModelAttestation(
        trimmedPath,
        attestationJson,
        trustRootJson,
        catalogRef.current,
      );
      setModelAttestationResult(result);
      setModelAttestationRunning(false);
      if (result.kind === 'verified') {
        const verdict = result.report.ok
          ? catalogRef.current.app.reportCard.verdicts.verified
          : catalogRef.current.app.reportCard.verdicts.error;
        announceReport(
          `${catalogRef.current.app.desktop.modelAttestation.reportTitle}: ${verdict}.`,
        );
      } else if (result.kind === 'failed') {
        announceReport(
          `${catalogRef.current.app.desktop.modelAttestation.failedTitle}: ${mapGgufError(result.message, catalogRef.current).summary}`,
        );
      }
    },
    [modelAttestationRunning, modelAttestationPath, attestationJson, trustRootJson, announceReport],
  );

  // Updates check & install
  const runUpdateCheck = useCallback(async () => {
    setInstallState({ kind: 'idle' });
    announceUpdate('');
    const outcome = await updaterAsync.run(({ signal, timeoutMs }) =>
      checkForUpdate({
        signal,
        timeoutMs,
        catalog: catalogRef.current,
      }),
    );
    if (outcome.status === 'unmounted') return;
    if (outcome.status === 'cancelled') {
      const cancelled: UpdateCheck = { kind: 'cancelled' };
      setUpdateCheck(cancelled);
      announceUpdate(buildUpdateAnnouncement(cancelled, catalogRef.current));
      return;
    }
    if (outcome.status === 'timed-out') {
      const timedOut: UpdateCheck = {
        kind: 'failed',
        message: catalogRef.current.errors.adapter.updaterTimeout(
          `${Math.round(outcome.timeoutMs / 1000)}s`,
        ),
      };
      setUpdateCheck(timedOut);
      announceUpdate(buildUpdateAnnouncement(timedOut, catalogRef.current));
      return;
    }
    setUpdateCheck(outcome.value);
    announceUpdate(buildUpdateAnnouncement(outcome.value, catalogRef.current));
  }, [updaterAsync, announceUpdate]);

  const runInstallUpdate = useCallback(
    async (info: UpdateInfo) => {
      setInstallState({
        kind: 'installing',
        progress: { phase: 'started', downloaded: 0, total: null },
      });
      const result = await installUpdate(
        info,
        (progress) => {
          setInstallState({ kind: 'installing', progress });
        },
        catalogRef.current,
      );
      if (result.kind === 'installed') {
        setInstallState({ kind: 'installed', update: result.update });
        announceUpdate(
          catalogRef.current.app.updateResultCard.installedRestartNotice(result.update.version),
        );
      } else if (result.kind === 'unavailable') {
        setInstallState({ kind: 'unavailable' });
      } else {
        const mapped = mapUpdateError(result.message, catalogRef.current);
        setInstallState({ kind: 'failed', error: mapped });
        announceUpdate(mapped.summary);
      }
    },
    [announceUpdate],
  );

  const navItems = useMemo<readonly SideNavItem<DesktopWorkflow>[]>(() => {
    const items: SideNavItem<DesktopWorkflow>[] = [
      {
        id: 'verify',
        label: catalog.app.workflows.verify.navLabel,
        icon: <ShieldCheck size={16} strokeWidth={1.75} />,
      },
    ];
    if (hasNativeInspection) {
      items.push({
        id: 'gguf',
        label: catalog.app.workflows.gguf.navLabel,
        icon: <Cpu size={16} strokeWidth={1.75} />,
      });
    }
    items.push({
      id: 'trust-roots',
      label: catalog.app.workflows.trustRoots.navLabel,
      icon: <KeyRound size={16} strokeWidth={1.75} />,
    });
    if (hasUpdaterRuntime) {
      items.push({
        id: 'updates',
        label: catalog.app.workflows.updates.navLabel,
        icon: <Download size={16} strokeWidth={1.75} />,
      });
    }
    return items;
  }, [catalog, hasNativeInspection, hasUpdaterRuntime]);

  const wasmBadgeStatus: 'verified' | 'pending' | 'error' =
    wasm.kind === 'ready' ? 'verified' : wasm.kind === 'loading' ? 'pending' : 'error';
  const wasmBadgeLabel =
    wasm.kind === 'ready'
      ? catalog.app.header.verifierStatus.ready
      : wasm.kind === 'loading'
        ? catalog.app.header.verifierStatus.loading
        : catalog.app.header.verifierStatus.failed;

  const isInspectionStale =
    inspectionResult?.kind === 'inspected' &&
    inspectedPathSnapshot !== null &&
    inspectedPathSnapshot !== modelPath.trim();

  const trustRootBarElement = (
    <TrustRootProfilesBar
      profiles={allProfiles}
      activeProfile={activeProfile}
      activeProfileId={activeProfile.id}
      trustRootJson={trustRootJson}
      trustRootValidation={trustRootValidation}
      storageNotice={storageNotice}
      importError={trustRootImportError}
      onSelectProfile={onSelectProfile}
      onSaveProfile={onSaveProfile}
      onRenameProfile={onRenameProfile}
      onDeleteProfile={onDeleteProfile}
      onImportFile={onImportTrustRootFile}
      onExportProfile={onExportTrustRootProfile}
    />
  );

  const handleVerifyTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, tab: VerifyMode) => {
      const enabledTabs = hasNativeInspection
        ? VERIFY_MODES
        : VERIFY_MODES.filter((mode) => mode !== 'model-attestation');
      const idx = enabledTabs.indexOf(tab);
      if (idx < 0) return;
      let nextTab: VerifyMode | null = null;
      if (event.key === 'ArrowRight') {
        nextTab = enabledTabs[(idx + 1) % enabledTabs.length] ?? null;
      } else if (event.key === 'ArrowLeft') {
        nextTab = enabledTabs[(idx - 1 + enabledTabs.length) % enabledTabs.length] ?? null;
      } else if (event.key === 'Home') {
        nextTab = enabledTabs[0] ?? null;
      } else if (event.key === 'End') {
        nextTab = enabledTabs[enabledTabs.length - 1] ?? null;
      }
      if (nextTab !== null) {
        event.preventDefault();
        setVerifyMode(nextTab);
        verifyTabRefs.current[nextTab]?.focus();
      }
    },
    [hasNativeInspection],
  );

  const activeFingerprints = useMemo(
    () => parseTrustRootFingerprints(trustRootJson),
    [trustRootJson],
  );

  return (
    <div className="app-shell" data-slot="desktop-app">
      <TopNav
        skipToMainHref="#desktop-main"
        rootStatus={wasmBadgeStatus}
        rootLabel={wasmBadgeLabel}
        showLocaleSelector
        menuExpanded={navDrawerOpen}
        menuControlsId={navDrawerId}
        menuTriggerRef={menuTriggerRef}
        onMenuClick={() => setNavDrawerOpen((open) => !open)}
        actions={<ThemeToggle />}
      />

      <div className="app-shell__body">
        <SideNav
          className="app-shell__sidenav"
          items={navItems}
          active={workflow}
          onSelect={setWorkflow}
          drawerId={navDrawerId}
          drawerOpen={navDrawerOpen}
          onDrawerOpenChange={setNavDrawerOpen}
          returnFocusRef={menuTriggerRef}
          showMobileTrigger={false}
          footer={
            <div className="app-shell__rail-footer">
              <span className="app-shell__rail-brand">
                {catalog.app.desktop.brandTitle} {catalog.app.desktop.versionLabel}
              </span>
              <span className="app-shell__rail-runtime">{catalog.app.desktop.railFooter}</span>
            </div>
          }
        />

        <main id="desktop-main" tabIndex={-1} className="app__main">
          {/* Three pre-mounted polite live regions for standalone renders without LiveAnnouncerProvider */}
          {!liveAnnouncerCtx && (
            <>
              <div
                className="app__sr-only"
                role="status"
                aria-live="polite"
                aria-atomic="true"
                data-testid="live-report"
              >
                {reportAnnouncement.text ? (
                  <span key={reportAnnouncement.seq}>{reportAnnouncement.text}</span>
                ) : null}
              </div>
              <div
                className="app__sr-only"
                role="status"
                aria-live="polite"
                aria-atomic="true"
                data-testid="live-inspection"
              >
                {inspectionAnnouncement.text ? (
                  <span key={inspectionAnnouncement.seq}>{inspectionAnnouncement.text}</span>
                ) : null}
              </div>
              <div
                className="app__sr-only"
                role="status"
                aria-live="polite"
                aria-atomic="true"
                data-testid="live-update"
              >
                {updateAnnouncement.text ? (
                  <span key={updateAnnouncement.seq}>{updateAnnouncement.text}</span>
                ) : null}
              </div>
            </>
          )}

          <div className="app__workspace">
            {/* ===================================================== VERIFY */}
            {workflow === 'verify' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.verify.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.verify.lede}</p>
                  <div
                    className="app__badge-row"
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                  >
                    <Badge status={wasmBadgeStatus}>{wasmBadgeLabel}</Badge>
                    <Badge status={hasAnyDesktopCapability ? 'verified' : 'pending'}>
                      {hasAnyDesktopCapability
                        ? catalog.app.shell.runtimeDesktop
                        : catalog.app.shell.runtimeBrowser}
                    </Badge>
                  </div>
                  {!hasAnyDesktopCapability && (
                    <p className="app__capability-note" role="note">
                      {catalog.app.shell.browserCapabilitiesNote}
                    </p>
                  )}
                </header>

                {wasm.kind === 'failed' && (
                  <section className="ovb-card ovb-card--error app-failure-card" role="alert">
                    <div className="ovb-card__header">
                      <h2 className="ovb-card__title">{catalog.app.wasmFailedCard.title}</h2>
                      <Button type="button" variant="secondary" onClick={onRetryWasm}>
                        {catalog.app.wasmFailedCard.retryButton}
                      </Button>
                    </div>
                    <p className="app-result__cause">{wasm.error.summary}</p>
                    <p className="app-error-hint">{wasm.error.hint}</p>
                    <TechnicalDetails
                      detail={wasm.error.rawDetail}
                      ariaLabel={catalog.app.wasmFailedCard.detailsAriaLabel}
                    />
                  </section>
                )}

                <Tabs value={verifyMode} onValueChange={setVerifyMode} idPrefix="">
                  <TabList
                    className="app-mode__tabs"
                    aria-label={catalog.app.workflows.verify.title}
                  >
                    <Tab value="attestation" className="app-mode__tab">
                      {catalog.app.desktop.verificationTabs.attestation}
                    </Tab>
                    <Tab
                      value="model-attestation"
                      className="app-mode__tab"
                      disabled={!hasNativeInspection}
                      aria-describedby={
                        !hasNativeInspection ? 'model-attestation-unavailable-note' : undefined
                      }
                    >
                      {catalog.app.desktop.verificationTabs.modelAttestation}
                    </Tab>
                    <Tab value="ovb" className="app-mode__tab">
                      {catalog.app.desktop.verificationTabs.ovb}
                    </Tab>
                  </TabList>

                  {!hasNativeInspection && (
                    <p
                      id="model-attestation-unavailable-note"
                      className="app-mode__note"
                      role="note"
                    >
                      {catalog.app.desktop.verificationTabs.modelAttestationUnavailableNote}
                    </p>
                  )}

                  <TabPanel value="attestation">
                    <LegacyAttestationPanel
                      wasm={wasm}
                      attestationJson={attestationJson}
                      onAttestationJsonChange={setAttestationJson}
                      trustRootJson={trustRootJson}
                      onTrustRootJsonChange={setTrustRootJson}
                      externalTrustRootError={externalTrustRootError}
                      trustRootProfilesSlot={trustRootBarElement}
                      onAnnounceResult={announceReport}
                    />
                  </TabPanel>

                  <TabPanel value="model-attestation" className="ovb-legacy">
                    <section className="ovb-card">
                      <div className="ovb-card__header">
                        <h2 className="ovb-card__title">
                          {catalog.app.desktop.verificationTabs.modelAttestation}
                        </h2>
                        <Badge status={hasNativeInspection ? 'verified' : 'pending'}>
                          {hasNativeInspection
                            ? catalog.app.ggufForm.badgeAvailable
                            : catalog.app.ggufForm.badgeUnavailable}
                        </Badge>
                      </div>

                      <form
                        className="app-chamber__form"
                        aria-busy={modelAttestationRunning ? 'true' : 'false'}
                        onSubmit={onSubmitModelAttestation}
                      >
                        <div className="app-form__field">
                          <label htmlFor="attestation-model-path" className="app-form__label">
                            {catalog.app.desktop.modelAttestation.pathLabel}
                          </label>
                          <div className="app-inspect__actions">
                            <Input
                              id="attestation-model-path"
                              type="text"
                              value={modelAttestationPath}
                              placeholder={catalog.app.desktop.modelAttestation.pathPlaceholder}
                              onChange={(e) => setModelAttestationPath(e.target.value)}
                            />
                            <Button
                              type="button"
                              variant="secondary"
                              disabled={!hasNativeInspection || modelAttestationRunning}
                              onClick={() => void onBrowseModelAttestation()}
                            >
                              <FolderOpen size={15} aria-hidden="true" />
                              <span>{catalog.app.desktop.ggufPicker.browseButton}</span>
                            </Button>
                          </div>
                        </div>

                        {trustRootBarElement}

                        <div className="app-form__field">
                          <label htmlFor="attestation" className="app-form__label">
                            {catalog.app.attestationForm.attestationLabel}
                          </label>
                          <Textarea
                            id="attestation"
                            rows={4}
                            value={attestationJson}
                            placeholder={catalog.app.attestationForm.attestationPlaceholder}
                            onChange={(e) => setAttestationJson(e.target.value)}
                          />
                        </div>

                        <div className="app-form__field">
                          <label htmlFor="trust-root" className="app-form__label">
                            {catalog.app.attestationForm.trustRootLabel}
                          </label>
                          <Textarea
                            id="trust-root"
                            rows={3}
                            value={trustRootJson}
                            placeholder={catalog.app.attestationForm.trustRootPlaceholder}
                            onChange={(e) => setTrustRootJson(e.target.value)}
                          />
                        </div>

                        <div className="app-chamber__footer-actions">
                          <Button
                            type="submit"
                            disabled={
                              !hasNativeInspection ||
                              modelAttestationRunning ||
                              modelAttestationPath.trim() === '' ||
                              attestationJson.trim() === '' ||
                              trustRootJson.trim() === ''
                            }
                          >
                            {modelAttestationRunning && <Spinner />}
                            <span>{catalog.app.attestationForm.submitButton}</span>
                          </Button>
                        </div>
                      </form>
                    </section>

                    {modelAttestationResult?.kind === 'verified' &&
                      (() => {
                        const r = modelAttestationResult.report;
                        const linkOk = r.link?.ok ?? r.payload_is_model;
                        const anyPassed = r.header.ok || linkOk || r.attestation.ok;
                        const verdictStatus: 'verified' | 'partial' | 'error' = r.ok
                          ? 'verified'
                          : anyPassed
                            ? 'partial'
                            : 'error';
                        const verdictLabel = r.ok
                          ? catalog.app.reportCard.verdicts.verified
                          : anyPassed
                            ? catalog.app.reportCard.verdicts.partial
                            : catalog.app.reportCard.verdicts.error;
                        return (
                          <section className="ovb-card" data-testid="model-attestation-report">
                            <div className="ovb-card__header ovb-card__header--bordered">
                              <h2 className="ovb-card__title">
                                {catalog.app.desktop.modelAttestation.reportTitle}
                              </h2>
                              <Badge status={verdictStatus}>{verdictLabel}</Badge>
                            </div>
                            <LinkedModelAttestationSummary report={r} />
                            <dl className="app-inspect__facts">
                              <div className="app-inspect__fact">
                                <dt className="app-inspect__fact-term">
                                  {catalog.app.inspectionCard.facts.digest}
                                </dt>
                                <dd className="app-inspect__fact-value">
                                  <div className="app-inspect__digest-row">
                                    <code className="app-inspect__digest-code">
                                      {r.model_digest_hex}
                                    </code>
                                    <CopyDigestButton
                                      value={r.model_digest_hex}
                                      label={catalog.app.inspectionCard.facts.digest}
                                    />
                                  </div>
                                </dd>
                              </div>
                              {r.declared_payload_digest_hex && (
                                <div className="app-inspect__fact">
                                  <dt className="app-inspect__fact-term">
                                    {catalog.app.desktop.modelAttestation.declaredDigest}
                                  </dt>
                                  <dd className="app-inspect__fact-value">
                                    <div className="app-inspect__digest-row">
                                      <code className="app-inspect__digest-code">
                                        {r.declared_payload_digest_hex}
                                      </code>
                                      <CopyDigestButton
                                        value={r.declared_payload_digest_hex}
                                        label={catalog.app.desktop.modelAttestation.declaredDigest}
                                      />
                                    </div>
                                  </dd>
                                </div>
                              )}
                            </dl>
                          </section>
                        );
                      })()}

                    {modelAttestationResult?.kind === 'failed' && (
                      <section className="ovb-card ovb-card--error app-failure-card" role="alert">
                        <div className="ovb-card__header">
                          <h2 className="ovb-card__title">
                            {catalog.app.desktop.modelAttestation.failedTitle}
                          </h2>
                        </div>
                        <p className="app-result__cause">
                          {mapGgufError(modelAttestationResult.message, catalog).summary}
                        </p>
                        <p className="app-error-hint">
                          {mapGgufError(modelAttestationResult.message, catalog).hint}
                        </p>
                        <TechnicalDetails
                          detail={modelAttestationResult.message}
                          ariaLabel={catalog.app.inspectionCard.failedDetailsAriaLabel}
                        />
                      </section>
                    )}

                    {modelAttestationResult?.kind === 'unavailable' && (
                      <section className="ovb-card" role="status">
                        <h2 className="ovb-card__title">
                          {catalog.app.desktop.modelAttestation.unavailableTitle}
                        </h2>
                        <p className="app__lede">
                          {catalog.app.desktop.modelAttestation.unavailableDescription}
                        </p>
                      </section>
                    )}
                  </TabPanel>

                  <TabPanel value="ovb">
                    <OvbVerifierPanel
                      wasm={wasm}
                      trustRootJson={trustRootJson}
                      onRestartVerifier={onRetryWasm}
                    />
                  </TabPanel>
                </Tabs>
              </>
            )}

            {/* ===================================================== GGUF */}
            {workflow === 'gguf' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.gguf.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.gguf.lede}</p>
                </header>

                <div className="desktop-split">
                  <div className="desktop-split__primary">
                    <section className={`ovb-card ${ggufAsync.isRunning ? 'app-card--busy' : ''}`}>
                      <div className="ovb-card__header">
                        <h2 className="ovb-card__title">{catalog.app.ggufForm.title}</h2>
                        <Badge status={hasNativeInspection ? 'verified' : 'pending'}>
                          {hasNativeInspection
                            ? catalog.app.ggufForm.badgeAvailable
                            : catalog.app.ggufForm.badgeUnavailable}
                        </Badge>
                      </div>
                      <p className="app__lede">{catalog.app.ggufForm.description}</p>

                      <div
                        data-slot="gguf-dropzone"
                        data-dragging={isDraggingGguf ? 'true' : 'false'}
                        className={`app-gguf-dropzone ${
                          isDraggingGguf ? 'app-gguf-dropzone--dragging' : ''
                        } ${!hasNativeInspection ? 'app-gguf-dropzone--disabled' : ''}`}
                      >
                        <div className="app-gguf-dropzone__icon" aria-hidden="true">
                          <Upload size={20} strokeWidth={1.75} />
                        </div>
                        <div className="app-gguf-dropzone__copy">
                          <p className="app-gguf-dropzone__title">
                            {isDraggingGguf
                              ? catalog.app.desktop.ggufPicker.dropActive
                              : catalog.app.desktop.ggufPicker.dropTitle}
                          </p>
                          <p className="app-gguf-dropzone__subtitle">
                            {catalog.app.desktop.ggufPicker.dropSubtitle}
                          </p>
                        </div>
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={!hasNativeInspection || ggufAsync.isRunning}
                          onClick={() => void onBrowseGguf()}
                        >
                          <FolderOpen size={15} aria-hidden="true" />
                          <span>{catalog.app.desktop.ggufPicker.browseButton}</span>
                        </Button>
                      </div>

                      {modelPath.trim() !== '' && (
                        <div className="app-gguf-selected" data-slot="gguf-selected-file">
                          <div className="app-gguf-selected__info">
                            <FileBox
                              size={16}
                              className="app-gguf-selected__icon"
                              aria-hidden="true"
                            />
                            <span className="app-gguf-selected__name">
                              {extractFileName(modelPath.trim())}
                            </span>
                            {inspectionResult?.kind === 'inspected' &&
                              inspectedPathSnapshot === modelPath.trim() && (
                                <span className="app-gguf-selected__size">
                                  {formatByteCount(inspectionResult.inspection.bytes, locale)}
                                </span>
                              )}
                          </div>
                          <Badge status="verified">
                            {catalog.app.desktop.ggufPicker.selectedBadge}
                          </Badge>
                        </div>
                      )}

                      <form
                        className="app-chamber__form"
                        aria-busy={ggufAsync.isRunning ? 'true' : 'false'}
                        onSubmit={onSubmitGguf}
                      >
                        <div className="app-form__field">
                          <label htmlFor="model-path" className="app-form__label">
                            {catalog.app.ggufForm.pathLabel}
                          </label>
                          <Input
                            id="model-path"
                            type="text"
                            value={modelPath}
                            placeholder={catalog.app.ggufForm.pathPlaceholder}
                            disabled={!hasNativeInspection}
                            onChange={(e) => setModelPath(e.target.value)}
                          />
                        </div>

                        <div className="app-chamber__footer-actions">
                          <Button
                            type="submit"
                            disabled={
                              !hasNativeInspection || ggufAsync.isRunning || modelPath.trim() === ''
                            }
                            aria-busy={ggufAsync.isRunning ? 'true' : 'false'}
                          >
                            {ggufAsync.isRunning && <Spinner />}
                            <span>{catalog.app.ggufForm.submitButton}</span>
                          </Button>
                          {ggufAsync.isRunning && (
                            <Button
                              type="button"
                              variant="secondary"
                              onClick={() => {
                                ggufAsync.cancel();
                                const cancelled: InspectionResult = { kind: 'cancelled' };
                                setInspectionResult(cancelled);
                                announceInspection(
                                  buildInspectionAnnouncement(cancelled, catalogRef.current),
                                );
                              }}
                            >
                              {catalog.app.desktop.cancelButton}
                            </Button>
                          )}
                          <span className="app__hint" role="status" aria-live="polite">
                            {ggufAsync.isRunning
                              ? catalog.app.ggufForm.inspectingHint
                              : inspectionResult?.kind === 'cancelled'
                                ? catalog.app.desktop.inspectionCancelled
                                : ''}
                          </span>
                        </div>
                      </form>

                      {ggufAsync.isRunning && (
                        <IndeterminateProgress label={catalog.app.ggufForm.inspectingHint} />
                      )}
                    </section>

                    {inspectionResult?.kind === 'inspected' && (
                      <section
                        className={`ovb-card app-result-card ${
                          isInspectionStale ? 'app-result-card--stale' : ''
                        }`}
                        data-testid="gguf-inspection-report"
                        data-stale={isInspectionStale ? 'true' : undefined}
                      >
                        <div className="ovb-card__header ovb-card__header--bordered">
                          <h2 className="ovb-card__title">
                            {catalog.app.inspectionCard.reportTitle}
                          </h2>
                          <div className="app-result__badges">
                            {isInspectionStale && (
                              <Badge status="pending">{catalog.app.desktop.staleBadge}</Badge>
                            )}
                            <Badge
                              status={inspectionResult.inspection.header.ok ? 'verified' : 'error'}
                            >
                              {inspectionResult.inspection.header.ok
                                ? catalog.app.inspectionCard.headerValidBadge
                                : catalog.app.inspectionCard.headerInvalidBadge}
                            </Badge>
                          </div>
                        </div>

                        <p className="app__lede">
                          {catalog.app.inspectionCard.readFromPrefix}{' '}
                          <code>{inspectionResult.inspection.path}</code>
                        </p>

                        <dl className="app-inspect__facts">
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.digest}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              <div className="app-inspect__digest-row">
                                <code className="app-inspect__digest-code">
                                  {inspectionResult.inspection.digest_hex}
                                </code>
                                <CopyDigestButton
                                  value={inspectionResult.inspection.digest_hex}
                                  label={catalog.app.inspectionCard.facts.digest}
                                />
                              </div>
                            </dd>
                          </div>
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.bytes}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              {formatByteCount(inspectionResult.inspection.bytes, locale)}
                            </dd>
                          </div>
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.magic}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              {inspectionResult.inspection.header.magic_ok
                                ? catalog.app.inspectionCard.facts.magicValid
                                : catalog.app.inspectionCard.facts.magicInvalid}
                            </dd>
                          </div>
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.version}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              {formatLocaleCount(
                                inspectionResult.inspection.header.version,
                                catalog.app.inspectionCard.absentValue,
                                locale,
                              )}
                            </dd>
                          </div>
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.tensors}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              {formatLocaleCount(
                                inspectionResult.inspection.header.tensor_count,
                                catalog.app.inspectionCard.absentValue,
                                locale,
                              )}
                            </dd>
                          </div>
                          <div className="app-inspect__fact">
                            <dt className="app-inspect__fact-term">
                              {catalog.app.inspectionCard.facts.metadataKv}
                            </dt>
                            <dd className="app-inspect__fact-value">
                              {formatLocaleCount(
                                inspectionResult.inspection.header.metadata_kv_count,
                                catalog.app.inspectionCard.absentValue,
                                locale,
                              )}
                            </dd>
                          </div>
                        </dl>

                        {inspectionResult.inspection.header.error && (
                          <>
                            <p className="app-result__cause">
                              <span className="app-result__cause-term">
                                {catalog.app.inspectionCard.headerCauseLabel}
                              </span>{' '}
                              {inspectionResult.inspection.header.error}
                            </p>
                            <TechnicalDetails
                              detail={inspectionResult.inspection.header.error}
                              ariaLabel={catalog.app.inspectionCard.headerDetailsAriaLabel}
                            />
                          </>
                        )}

                        <div className="app-inspect__footer">
                          <div className="app-inspect__actions">
                            <Button
                              type="button"
                              variant="secondary"
                              disabled={
                                linkedVerificationRunning ||
                                attestationJson.trim() === '' ||
                                trustRootJson.trim() === ''
                              }
                              onClick={() => void onVerifyLinkedModel(inspectionResult.inspection)}
                            >
                              {linkedVerificationRunning && <Spinner />}
                              <span>{catalog.app.desktop.modelAttestation.verifyLinkedButton}</span>
                            </Button>
                          </div>

                          {linkedVerificationResult?.kind === 'verified' && (
                            <LinkedModelAttestationSummary
                              report={linkedVerificationResult.report}
                            />
                          )}
                          {linkedVerificationResult?.kind === 'failed' && (
                            <div className="app-linked" data-status="error" role="alert">
                              <p className="app-result__cause">
                                {mapGgufError(linkedVerificationResult.message, catalog).summary}
                              </p>
                            </div>
                          )}
                        </div>
                      </section>
                    )}

                    {inspectionResult?.kind === 'failed' && (
                      <section className="ovb-card ovb-card--error app-failure-card" role="alert">
                        <div className="ovb-card__header">
                          <h2 className="ovb-card__title">
                            {catalog.app.inspectionCard.failedTitle}
                          </h2>
                          <div className="app-failure__actions">
                            <Button
                              type="button"
                              variant="secondary"
                              disabled={ggufAsync.isRunning || modelPath.trim() === ''}
                              onClick={() => void runGgufInspection(modelPath)}
                            >
                              {catalog.app.wasmFailedCard.retryButton}
                            </Button>
                            <Button
                              type="button"
                              variant="secondary"
                              onClick={() => setInspectionResult(null)}
                            >
                              {catalog.app.desktop.clearButton}
                            </Button>
                          </div>
                        </div>
                        <p className="app-result__cause">
                          {mapGgufError(inspectionResult.message, catalog).summary}
                        </p>
                        <p className="app-error-hint">
                          {mapGgufError(inspectionResult.message, catalog).hint}
                        </p>
                        <TechnicalDetails
                          detail={inspectionResult.message}
                          ariaLabel={catalog.app.inspectionCard.failedDetailsAriaLabel}
                        />
                      </section>
                    )}

                    {inspectionResult?.kind === 'unavailable' && (
                      <section className="ovb-card" role="status">
                        <h2 className="ovb-card__title">
                          {catalog.app.inspectionCard.unavailableTitle}
                        </h2>
                        <p className="app__lede">
                          {catalog.app.inspectionCard.unavailableDescription}
                        </p>
                      </section>
                    )}
                  </div>

                  {/* Right context column (Stitch design 5/12) */}
                  <aside className="desktop-split__context">
                    <section className="ovb-card">
                      <div className="ovb-card__header">
                        <h3 className="ovb-card__eyebrow">
                          {catalog.app.desktop.activeTrustRootEyebrow}
                        </h3>
                        <Badge status="verified">
                          {catalog.app.desktop.trustRootUi.validKeysCount(
                            trustRootValidation?.ok
                              ? trustRootValidation.keyCount
                              : activeFingerprints.length,
                          )}
                        </Badge>
                      </div>
                      <p className="ovb-mono-strong">{activeProfile.name}</p>
                      <p className="app__lede">{activeProfile.description}</p>
                      {activeFingerprints.length > 0 && (
                        <div className="desktop-context-keys">
                          {activeFingerprints.slice(0, 3).map((fp, idx) => (
                            <div key={fp} className="desktop-context-keys__row">
                              <span>#{String(idx + 1).padStart(2, '0')}</span>
                              <code className="desktop-context-keys__fp">{fp}</code>
                            </div>
                          ))}
                        </div>
                      )}
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => setWorkflow('trust-roots')}
                      >
                        {catalog.app.desktop.switchProfileButton}
                      </Button>
                    </section>

                    {hasUpdaterRuntime && (
                      <section className="ovb-card">
                        <div className="ovb-card__header">
                          <h3 className="ovb-card__eyebrow">{catalog.app.updatesCard.title}</h3>
                          <Badge
                            status={
                              updateCheck?.kind === 'available'
                                ? 'partial'
                                : updateCheck?.kind === 'failed'
                                  ? 'error'
                                  : 'verified'
                            }
                          >
                            {updateCheck?.kind === 'available'
                              ? catalog.app.updateResultCard.availableBadge(
                                  updateCheck.update.version,
                                )
                              : updateCheck?.kind === 'current'
                                ? catalog.app.updateResultCard.currentBadge
                                : catalog.app.updatesCard.badgeAvailable}
                          </Badge>
                        </div>
                        <p className="app__lede">{catalog.app.updatesCard.description}</p>
                        <div className="app-inspect__actions">
                          <Button
                            type="button"
                            variant="secondary"
                            disabled={updaterAsync.isRunning}
                            onClick={() => void runUpdateCheck()}
                          >
                            <RefreshCw size={14} aria-hidden="true" />
                            <span>{catalog.app.updatesCard.checkButton}</span>
                          </Button>
                          <Button
                            type="button"
                            variant="secondary"
                            onClick={() => setWorkflow('updates')}
                          >
                            {catalog.app.workflows.updates.navLabel}
                          </Button>
                        </div>
                      </section>
                    )}
                  </aside>
                </div>
              </>
            )}

            {/* ===================================================== TRUST ROOTS */}
            {workflow === 'trust-roots' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.trustRoots.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.trustRoots.lede}</p>
                </header>

                <section className="ovb-card">
                  {trustRootBarElement}

                  <div className="app-form__field">
                    <label htmlFor="trust-root-manager-json" className="app-form__label">
                      {catalog.app.attestationForm.trustRootLabel}
                    </label>
                    <Textarea
                      id="trust-root-manager-json"
                      rows={5}
                      value={trustRootJson}
                      aria-invalid={externalTrustRootError ? 'true' : undefined}
                      aria-describedby={
                        externalTrustRootError ? 'trust-root-manager-json-error' : undefined
                      }
                      onChange={(e) => setTrustRootJson(e.target.value)}
                      placeholder={catalog.app.attestationForm.trustRootPlaceholder}
                    />
                    {externalTrustRootError && (
                      <p
                        id="trust-root-manager-json-error"
                        className="app-form__error"
                        role="alert"
                      >
                        {externalTrustRootError}
                      </p>
                    )}
                  </div>
                </section>
              </>
            )}

            {/* ===================================================== UPDATES */}
            {workflow === 'updates' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.updates.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.updates.lede}</p>
                </header>

                <section className={`ovb-card ${updaterAsync.isRunning ? 'app-card--busy' : ''}`}>
                  <div className="ovb-card__header">
                    <h2 className="ovb-card__title">{catalog.app.updatesCard.title}</h2>
                    <Badge status={hasUpdaterRuntime ? 'verified' : 'pending'}>
                      {hasUpdaterRuntime
                        ? catalog.app.updatesCard.badgeAvailable
                        : catalog.app.updatesCard.badgeUnavailable}
                    </Badge>
                  </div>
                  <p className="app__lede">{catalog.app.updatesCard.description}</p>

                  <div className="app-chamber__footer-actions">
                    <Button
                      type="button"
                      disabled={
                        !hasUpdaterRuntime ||
                        updaterAsync.isRunning ||
                        installState.kind === 'installing'
                      }
                      aria-busy={updaterAsync.isRunning ? 'true' : 'false'}
                      onClick={() => void runUpdateCheck()}
                    >
                      {updaterAsync.isRunning && <Spinner />}
                      <span>{catalog.app.updatesCard.checkButton}</span>
                    </Button>
                    {updaterAsync.isRunning && (
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => {
                          updaterAsync.cancel();
                          const cancelled: UpdateCheck = { kind: 'cancelled' };
                          setUpdateCheck(cancelled);
                          announceUpdate(buildUpdateAnnouncement(cancelled, catalogRef.current));
                        }}
                      >
                        {catalog.app.desktop.cancelButton}
                      </Button>
                    )}
                    <span className="app__hint" role="status" aria-live="polite">
                      {updaterAsync.isRunning
                        ? catalog.app.updatesCard.checkingHint
                        : installState.kind === 'installing'
                          ? catalog.app.updatesCard.installingHint
                          : ''}
                    </span>
                  </div>

                  {updaterAsync.isRunning && (
                    <IndeterminateProgress label={catalog.app.updatesCard.checkingHint} />
                  )}
                </section>

                {updateCheck && (
                  <UpdateResultCard
                    result={updateCheck}
                    installState={installState}
                    isStale={updaterAsync.isRunning}
                    locale={locale}
                    onRetry={() => void runUpdateCheck()}
                    onClear={() => {
                      setUpdateCheck(null);
                      setInstallState({ kind: 'idle' });
                    }}
                    onRequestInstall={() => setInstallState({ kind: 'confirming' })}
                    onCancelInstall={() => setInstallState({ kind: 'idle' })}
                    onConfirmInstall={(info) => void runInstallUpdate(info)}
                  />
                )}
              </>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}

function UpdateResultCard({
  result,
  installState,
  isStale,
  locale,
  onRetry,
  onClear,
  onRequestInstall,
  onCancelInstall,
  onConfirmInstall,
}: {
  result: UpdateCheck;
  installState: InstallState;
  isStale: boolean;
  locale: SupportedLocale;
  onRetry: () => void;
  onClear: () => void;
  onRequestInstall: () => void;
  onCancelInstall: () => void;
  onConfirmInstall: (info: UpdateInfo) => void;
}) {
  const { catalog } = useLocale();

  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message, catalog);
    return (
      <section className="ovb-card ovb-card--error app-failure-card" role="alert">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.updateResultCard.failedTitle}</h2>
          <div className="app-failure__actions">
            <Badge status="error">{catalog.app.updateResultCard.failedBadge}</Badge>
            <Button type="button" variant="secondary" onClick={onRetry}>
              {catalog.app.updateResultCard.retryButton}
            </Button>
            <Button type="button" variant="secondary" onClick={onClear}>
              {catalog.app.desktop.clearButton}
            </Button>
          </div>
        </div>
        <p className="app-result__cause">{mapped.summary}</p>
        <p className="app-error-hint">{mapped.hint}</p>
        <TechnicalDetails
          detail={mapped.rawDetail}
          ariaLabel={catalog.app.updateResultCard.failedDetailsAriaLabel}
        />
      </section>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <section className="ovb-card" role="status">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.updateResultCard.unavailableTitle}</h2>
          <Badge status="pending">{catalog.app.updateResultCard.unavailableBadge}</Badge>
        </div>
        <p className="app__lede">{catalog.app.updateResultCard.unavailableDescription}</p>
      </section>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <section className="ovb-card" role="status">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.updateResultCard.noReleaseTitle}</h2>
          <Badge status="pending">{catalog.app.updateResultCard.noReleaseBadge}</Badge>
        </div>
        <p className="app__lede">{catalog.app.updateResultCard.noReleaseDescription}</p>
      </section>
    );
  }

  if (result.kind === 'cancelled') {
    return (
      <section className="ovb-card" role="status">
        <p className="app__lede">{catalog.app.desktop.updateCancelled}</p>
      </section>
    );
  }

  const info = result.update;
  const isAvailable = result.kind === 'available';

  return (
    <section
      className={`ovb-card app-result-card ${isStale ? 'app-result-card--stale' : ''}`}
      data-testid="update-result-card"
      data-stale={isStale ? 'true' : undefined}
    >
      <div className="ovb-card__header ovb-card__header--bordered">
        <h2 className="ovb-card__title">
          {isAvailable
            ? catalog.app.updateResultCard.availableTitle
            : catalog.app.updateResultCard.currentTitle}
        </h2>
        <div className="app-result__badges">
          {isStale && <Badge status="pending">{catalog.app.desktop.staleBadge}</Badge>}
          <Badge status={isAvailable ? 'partial' : 'verified'}>
            {isAvailable
              ? catalog.app.updateResultCard.availableBadge(info.version)
              : catalog.app.updateResultCard.currentBadge}
          </Badge>
        </div>
      </div>

      <p className="app__lede">
        {isAvailable
          ? catalog.app.updateResultCard.availableSummary(info.currentVersion, info.version)
          : catalog.app.updateResultCard.currentSummary(info.currentVersion, info.version)}
      </p>

      <dl className="app-inspect__facts">
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">
            {catalog.app.updateResultCard.facts.currentVersion}
          </dt>
          <dd className="app-inspect__fact-value">{info.currentVersion}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">
            {catalog.app.updateResultCard.facts.publishedVersion}
          </dt>
          <dd className="app-inspect__fact-value">{info.version}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{catalog.app.updateResultCard.facts.assetName}</dt>
          <dd className="app-inspect__fact-value">{info.assetName}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{catalog.app.updateResultCard.facts.assetKind}</dt>
          <dd className="app-inspect__fact-value">{info.assetKind}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">
            {catalog.app.updateResultCard.facts.publishedAt}
          </dt>
          <dd className="app-inspect__fact-value">
            {formatPublishedAt(
              info.publishedAt,
              catalog.app.updateResultCard.facts.notDeclared,
              locale,
            )}
          </dd>
        </div>
      </dl>

      {info.notes && (
        <div className="app-update__notes">
          <span className="app-form__label">{catalog.app.updateResultCard.notesLabel}</span>
          <p className="app__lede">{info.notes}</p>
        </div>
      )}

      {isAvailable && (
        <div className="app-update__footer">
          {installState.kind === 'idle' && (
            <div className="app-update__actions">
              <Button type="button" onClick={onRequestInstall}>
                {catalog.app.updateResultCard.installButton}
              </Button>
            </div>
          )}

          {installState.kind === 'confirming' && (
            <div className="app-update__notice">
              <p className="app__lede">
                {catalog.app.updateResultCard.confirmInstallNotice(info.version)}
              </p>
              <div className="app-update__actions">
                <Button type="button" onClick={() => onConfirmInstall(info)}>
                  {catalog.app.updateResultCard.confirmInstallButton}
                </Button>
                <Button type="button" variant="secondary" onClick={onCancelInstall}>
                  {catalog.app.updateResultCard.cancelInstallButton}
                </Button>
              </div>
            </div>
          )}

          {installState.kind === 'installing' && (
            <div className="app-update__progress-section">
              <div className="app-update__progress-header">
                <span
                  className="app-update__progress-label"
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  {installState.progress.phase === 'started'
                    ? catalog.app.updateResultCard.startingDownloadLabel
                    : installState.progress.phase === 'finished'
                      ? catalog.app.updateResultCard.finalizingInstallLabel
                      : catalog.app.updateResultCard.downloadingLabel}
                </span>
                <span className="app-update__progress-stats">
                  {installState.progress.total !== null
                    ? `${formatByteCount(installState.progress.downloaded, locale)} / ${formatByteCount(installState.progress.total, locale)}`
                    : formatByteCount(installState.progress.downloaded, locale)}
                </span>
              </div>
              <progress
                className="app-update__progress"
                aria-label={catalog.app.updateResultCard.progressAriaLabel}
                value={
                  installState.progress.total !== null
                    ? installState.progress.downloaded
                    : undefined
                }
                max={installState.progress.total ?? undefined}
              />
            </div>
          )}

          {installState.kind === 'installed' && (
            <div className="app-update__notice app-update__notice--installed" role="status">
              <Badge status="verified">{catalog.app.updateResultCard.installedBadge}</Badge>
              <p className="app-update__progress-label">
                {catalog.app.updateResultCard.installedRestartNotice(installState.update.version)}
              </p>
            </div>
          )}

          {installState.kind === 'unavailable' && (
            <p className="app__lede" role="status">
              {catalog.app.updateResultCard.installUnavailable}
            </p>
          )}

          {installState.kind === 'failed' && (
            <div className="app-update__error" role="alert">
              <p className="app-result__cause">{catalog.app.updateResultCard.installFailedTitle}</p>
              <p className="app__lede">{installState.error.summary}</p>
              <p className="app-error-hint">{installState.error.hint}</p>
              <TechnicalDetails
                detail={installState.error.rawDetail}
                ariaLabel={catalog.app.updateResultCard.installFailedDetailsAriaLabel}
              />
              <div className="app-update__actions">
                <Button type="button" variant="secondary" onClick={() => onConfirmInstall(info)}>
                  {catalog.app.updateResultCard.retryButton}
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
