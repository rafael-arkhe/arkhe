import {
  Badge,
  Button,
  DiagnosticText,
  HiddenFileTrigger,
  Input,
  Select,
  Textarea,
  useLocale,
} from '@arkhe/ui';
import {
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Download,
  KeyRound,
  Plus,
  Upload,
} from 'lucide-react';
import {
  type ChangeEvent,
  type RefObject,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import { useOptionalTrustRoots } from './TrustRootProvider';
import styles from './TrustRootSelector.module.css';
import {
  buildExportFilename,
  formatTrustRootForExport,
  getBuiltInTrustRootPresets,
  getDefaultPreset,
  readTrustRootImportFile,
  type TrustRootProfile,
} from './trust-root-store';
import {
  getCachedTrustRootValidation,
  isAbortError,
  TRUST_ROOT_VALIDATION_DEBOUNCE_MS,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

const VALIDATION_DEBOUNCE_MS = 250;
const trustRootValidationCache = new WeakMap<VerifyApi, Map<string, TrustRootValidation>>();

export function getCachedTrustRootValidation(
  api: VerifyApi,
  trustRootJson: string,
): TrustRootValidation | undefined {
  return trustRootValidationCache.get(api)?.get(trustRootJson);
}

export function setCachedTrustRootValidation(
  api: VerifyApi,
  trustRootJson: string,
  validation: TrustRootValidation,
): void {
  let map = trustRootValidationCache.get(api);
  if (!map) {
    map = new Map<string, TrustRootValidation>();
    trustRootValidationCache.set(api, map);
  }
  map.set(trustRootJson, validation);
}

export function isAbortLikeError(error: unknown): boolean {
  if (error instanceof Error && error.name === 'AbortError') {
    return true;
  }
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: unknown }).code === 'worker-aborted'
  );
}

export interface PendingDropzoneTrustRoot {
  json: string;
  suggestedName: string;
}

export interface TrustRootSelectorProps {
  builtInPresets?: readonly TrustRootProfile[];
  customProfiles?: readonly TrustRootProfile[];
  activeProfile?: TrustRootProfile;
  trustRootJson?: string;
  trustRootInputId?: string;
  validation?: TrustRootValidation | null;
  validating?: boolean;
  storageNotice?: string | null;
  pendingDropzoneProfile?: PendingDropzoneTrustRoot | null;
  onSelectProfile?: (profileId: string) => void;
  onTrustRootJsonChange?: (nextJson: string) => void;
  onCreateProfile?: (name: string, json: string) => void;
  onRenameProfile?: (profileId: string, nextName: string) => void;
  onUpdateProfileJson?: (profileId: string, nextJson: string) => void;
  onDeleteProfile?: (profileId: string) => void;
  onSaveDropzoneProfile?: () => void;
  onValidateImportJson?: (json: string) => Promise<TrustRootValidation>;
  /** Optional WASM verifier API used to validate the active trust root and imports automatically. */
  verifyApi?: VerifyApi | null;
  /** When true, collapses details below the compact header bar by default. */
  collapsible?: boolean;
  /** Controlled expanded state when `collapsible` is true. */
  expanded?: boolean;
  /** Initial expanded state for uncontrolled collapsible mode (default: false). */
  defaultExpanded?: boolean;
  /** Callback invoked when expanded state changes. */
  onExpandedChange?: (expanded: boolean) => void;
  /** Optional ref forwarded to the profile `<select>` element for programmatic focus. */
  selectRef?: RefObject<HTMLSelectElement | null>;
}

type InlineMode = 'none' | 'save-import' | 'save-manual' | 'create-new' | 'rename';

const trustRootValidationCache = new WeakMap<VerifyApi, Map<string, TrustRootValidation>>();

export function getCachedTrustRootValidation(
  api: VerifyApi,
  trustRootJson: string,
): TrustRootValidation | undefined {
  return trustRootValidationCache.get(api)?.get(trustRootJson);
}

export function setCachedTrustRootValidation(
  api: VerifyApi,
  trustRootJson: string,
  validation: TrustRootValidation,
): void {
  let apiCache = trustRootValidationCache.get(api);
  if (!apiCache) {
    apiCache = new Map<string, TrustRootValidation>();
    trustRootValidationCache.set(api, apiCache);
  }
  apiCache.set(trustRootJson, validation);
}

export function isAbortLikeError(error: unknown): boolean {
  return (
    (error instanceof Error && error.name === 'AbortError') ||
    (typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      (error as { code?: unknown }).code === 'worker-aborted')
  );
}

function parseFallbackKeyFingerprints(json: string): string[] {
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
      .map((hex) => {
        const trimmed = hex.trim();
        if (trimmed.length <= 12) return trimmed;
        return `${trimmed.slice(0, 4)}…${trimmed.slice(-4)}`;
      });
  } catch {
    return [];
  }
}

export function TrustRootSelector({
  builtInPresets: propBuiltInPresets,
  customProfiles: propCustomProfiles,
  activeProfile: propActiveProfile,
  trustRootJson: propTrustRootJson,
  trustRootInputId: propTrustRootInputId,
  validation: propValidation,
  validating: propValidating,
  storageNotice: propStorageNotice,
  pendingDropzoneProfile = null,
  onSelectProfile: propOnSelectProfile,
  onTrustRootJsonChange: propOnTrustRootJsonChange,
  onCreateProfile: propOnCreateProfile,
  onRenameProfile: propOnRenameProfile,
  onUpdateProfileJson: propOnUpdateProfileJson,
  onDeleteProfile: propOnDeleteProfile,
  onSaveDropzoneProfile,
  onValidateImportJson: propOnValidateImportJson,
  verifyApi = null,
  collapsible = false,
  expanded: controlledExpanded,
  defaultExpanded = false,
  onExpandedChange,
  selectRef,
}: TrustRootSelectorProps) {
  const { catalog } = useLocale();
  const picker = catalog.trustRoots.picker;
  const ctx = useOptionalTrustRoots();

  const selectId = useId();
  const nameInputId = useId();
  const manualPanelId = useId();
  const bodyPanelId = useId();
  const fallbackTrustRootInputId = useId();
  const trustRootInputId = propTrustRootInputId ?? fallbackTrustRootInputId;

  const builtInPresets = propBuiltInPresets ?? ctx?.presets ?? getBuiltInTrustRootPresets(catalog);
  const customProfiles = propCustomProfiles ?? ctx?.customProfiles ?? [];
  const activeProfile = propActiveProfile ?? ctx?.activeProfile ?? getDefaultPreset(catalog);
  const storageNotice = propStorageNotice !== undefined ? propStorageNotice : (ctx?.notice ?? null);

  const [localDraftJson, setLocalDraftJson] = useState<string>(activeProfile.trustRootJson);
  const prevProfileJsonRef = useRef<string>(activeProfile.trustRootJson);
  useEffect(() => {
    if (prevProfileJsonRef.current !== activeProfile.trustRootJson) {
      prevProfileJsonRef.current = activeProfile.trustRootJson;
      setLocalDraftJson(activeProfile.trustRootJson);
    }
  }, [activeProfile.trustRootJson]);

  const trustRootJson = propTrustRootJson ?? localDraftJson;

  const handleTrustRootJsonChange = useCallback(
    (nextJson: string) => {
      if (propOnTrustRootJsonChange) {
        propOnTrustRootJsonChange(nextJson);
      } else {
        setLocalDraftJson(nextJson);
      }
    },
    [propOnTrustRootJsonChange],
  );

  const onSelectProfile = useCallback(
    (profileId: string) => {
      if (propOnSelectProfile) {
        propOnSelectProfile(profileId);
      } else {
        ctx?.selectProfile(profileId);
      }
    },
    [propOnSelectProfile, ctx],
  );

  const onCreateProfile = useCallback(
    (name: string, json: string) => {
      if (propOnCreateProfile) {
        propOnCreateProfile(name, json);
      } else {
        ctx?.createProfile(name, json, undefined, true);
      }
    },
    [propOnCreateProfile, ctx],
  );

  const onRenameProfile = useCallback(
    (profileId: string, nextName: string) => {
      if (propOnRenameProfile) {
        propOnRenameProfile(profileId, nextName);
      } else {
        ctx?.renameProfile(profileId, nextName);
      }
    },
    [propOnRenameProfile, ctx],
  );

  const onUpdateProfileJson = useCallback(
    (profileId: string, nextJson: string) => {
      if (propOnUpdateProfileJson) {
        propOnUpdateProfileJson(profileId, nextJson);
      } else {
        ctx?.updateProfileJson(profileId, nextJson);
      }
    },
    [propOnUpdateProfileJson, ctx],
  );

  const onDeleteProfile = useCallback(
    (profileId: string) => {
      if (propOnDeleteProfile) {
        propOnDeleteProfile(profileId);
      } else {
        ctx?.deleteProfile(profileId);
      }
    },
    [propOnDeleteProfile, ctx],
  );

  const [uncontrolledExpanded, setUncontrolledExpanded] = useState(defaultExpanded);
  const isExpanded = collapsible ? (controlledExpanded ?? uncontrolledExpanded) : true;

  const setExpanded = useCallback(
    (next: boolean) => {
      if (controlledExpanded === undefined) {
        setUncontrolledExpanded(next);
      }
      onExpandedChange?.(next);
    },
    [controlledExpanded, onExpandedChange],
  );

  // Automatic WASM validation when `verifyApi` is provided and `validation` prop is omitted
  // (cached per VerifyApi instance + debounced 250 ms with AbortController cleanup).
  const [autoValidation, setAutoValidation] = useState<TrustRootValidation | null>(null);
  const [autoValidating, setAutoValidating] = useState(false);

  useEffect(() => {
    if (propValidation !== undefined) return;
    if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setAutoValidation(null);
      setAutoValidating(false);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, trustRootJson);
    if (cached !== undefined) {
      setAutoValidation(cached);
      setAutoValidating(false);
      return;
    }

    const seq = ++validationSeqRef.current;
    let cancelled = false;
    let controller: AbortController | null = null;
    setAutoValidating(true);
    let cancelled = false;
    let activeController: AbortController | null = null;
    const timerId = setTimeout(() => {
      if (cancelled || validationSeqRef.current !== seq) return;
      const controller = new AbortController();
      activeController = controller;
      void validateTrustRootManaged(verifyApi, trustRootJson, { signal: controller.signal }).then(
        (result) => {
          if (cancelled || controller.signal.aborted || validationSeqRef.current !== seq) return;
          setAutoValidation(result);
          setAutoValidating(false);
        },
        (error: unknown) => {
          if (
            cancelled ||
            controller.signal.aborted ||
            isAbortError(error) ||
            validationSeqRef.current !== seq
          ) {
            return;
          }
          setAutoValidation({
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error: error instanceof Error ? error.message : String(error),
          });
          setAutoValidating(false);
        },
      );
    }, TRUST_ROOT_VALIDATION_DEBOUNCE_MS);

    return () => {
      cancelled = true;
      clearTimeout(timerId);
      activeController?.abort();
    };
  }, [propValidation, verifyApi, trustRootJson]);

  const validation = propValidation !== undefined ? propValidation : autoValidation;
  const validating = propValidating !== undefined ? propValidating : autoValidating;

  const onValidateImportJson = useMemo(() => {
    if (propOnValidateImportJson) return propOnValidateImportJson;
    if (verifyApi && typeof verifyApi.validateTrustRoot === 'function') {
      return (json: string) => validateTrustRootManaged(verifyApi, json);
    }
    return undefined;
  }, [propOnValidateImportJson, verifyApi]);

  const fallbackFingerprints = useMemo(
    () => parseFallbackKeyFingerprints(trustRootJson),
    [trustRootJson],
  );

  const [manualOpen, setManualOpen] = useState(false);
  const [inlineMode, setInlineMode] = useState<InlineMode>('none');
  const [draftName, setDraftName] = useState('');
  const [pendingImportJson, setPendingImportJson] = useState<string | null>(null);
  const [inlineError, setInlineError] = useState<string | null>(null);

  const isDirty = trustRootJson !== activeProfile.trustRootJson;

  const handleProfileChange = useCallback(
    (event: ChangeEvent<HTMLSelectElement>) => {
      setInlineMode('none');
      setPendingImportJson(null);
      setInlineError(null);
      onSelectProfile(event.target.value);
    },
    [onSelectProfile],
  );

  const handleImportFileChange = useCallback(
    async (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;

      setInlineError(null);
      const readResult = await readTrustRootImportFile(file, catalog);
      if (!readResult.ok) {
        setInlineError(readResult.error);
        if (collapsible) setExpanded(true);
        return;
      }

      if (onValidateImportJson) {
        try {
          const check = await onValidateImportJson(readResult.text);
          if (!check.ok) {
            setInlineError(check.error || picker.importValidationFailed);
            if (collapsible) setExpanded(true);
            return;
          }
        } catch (error: unknown) {
          setInlineError(error instanceof Error ? error.message : picker.importValidationFailed);
          if (collapsible) setExpanded(true);
          return;
        }
      }

      if (collapsible) {
        setExpanded(true);
      }

      setPendingImportJson(readResult.text);
      setDraftName(readResult.suggestedName);
      setInlineMode('save-import');
      handleTrustRootJsonChange(readResult.text);
    },
    [
      catalog,
      collapsible,
      handleTrustRootJsonChange,
      onValidateImportJson,
      picker.importValidationFailed,
      setExpanded,
    ],
  );

  const handleExport = useCallback(() => {
    const content = formatTrustRootForExport(trustRootJson);
    const filename = buildExportFilename(activeProfile.name);
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }, [activeProfile.name, trustRootJson]);

  const openRenameForm = useCallback(() => {
    if (activeProfile.readonly) return;
    setInlineError(null);
    setDraftName(activeProfile.name);
    setInlineMode('rename');
  }, [activeProfile.name, activeProfile.readonly]);

  const openSaveManualForm = useCallback(() => {
    setInlineError(null);
    setPendingImportJson(null);
    setDraftName(catalog.trustRoots.defaultImportedName);
    setInlineMode('save-manual');
  }, [catalog.trustRoots.defaultImportedName]);

  const openNewProfileForm = useCallback(() => {
    setInlineError(null);
    setPendingImportJson(null);
    setDraftName('');
    setManualOpen(true);
    setInlineMode('create-new');
  }, []);

  const handleCancelInline = useCallback(() => {
    if (inlineMode === 'save-import') {
      handleTrustRootJsonChange(activeProfile.trustRootJson);
    }
    setInlineMode('none');
    setPendingImportJson(null);
    setDraftName('');
    setInlineError(null);
  }, [activeProfile.trustRootJson, handleTrustRootJsonChange, inlineMode]);

  const handleConfirmInline = useCallback(() => {
    const trimmed = draftName.trim();
    if (trimmed === '') {
      setInlineError(picker.emptyNameError);
      return;
    }

    if (inlineMode === 'rename') {
      onRenameProfile(activeProfile.id, trimmed);
    } else if (inlineMode === 'save-import') {
      onCreateProfile(trimmed, pendingImportJson ?? trustRootJson);
    } else if (inlineMode === 'save-manual' || inlineMode === 'create-new') {
      onCreateProfile(trimmed, trustRootJson);
    }

    setInlineMode('none');
    setPendingImportJson(null);
    setDraftName('');
    setInlineError(null);
  }, [
    activeProfile.id,
    draftName,
    inlineMode,
    onCreateProfile,
    onRenameProfile,
    pendingImportJson,
    picker.emptyNameError,
    trustRootJson,
  ]);

  const handleDelete = useCallback(() => {
    if (activeProfile.readonly) return;
    setInlineMode('none');
    setPendingImportJson(null);
    setInlineError(null);
    onDeleteProfile(activeProfile.id);
  }, [activeProfile.id, activeProfile.readonly, onDeleteProfile]);

  const fingerprints =
    validation?.ok && Array.isArray(validation.fingerprints) && validation.fingerprints.length > 0
      ? validation.fingerprints
      : fallbackFingerprints;

  const keyCountBadge = validating ? (
    <Badge status="pending" data-testid="trust-root-validation-badge">
      {picker.validatingKeys}
    </Badge>
  ) : validation ? (
    <Badge status={validation.ok ? 'verified' : 'error'} data-testid="trust-root-validation-badge">
      {validation.ok ? picker.validKeysCount(validation.keyCount) : picker.invalidTrustRoot}
    </Badge>
  ) : fallbackFingerprints.length > 0 ? (
    <Badge status="verified" data-testid="trust-root-validation-badge">
      {picker.validKeysCount(fallbackFingerprints.length)}
    </Badge>
  ) : null;

  return (
    <section
      className={collapsible ? `${styles.root} ${styles.card}` : styles.root}
      data-testid="trust-root-selector"
      data-expanded={String(isExpanded)}
    >
      {/* Row 1: Compact Profile Selector + Key Count + Import/Export + Expand/Collapse */}
      <div className={styles.bar}>
        <div className={styles.selectGroup}>
          <KeyRound size={16} strokeWidth={1.75} className={styles.icon} aria-hidden="true" />
          <label htmlFor={selectId} className={styles.label}>
            {picker.profileLabel}
          </label>
          <Select
            ref={selectRef}
            id={selectId}
            size="sm"
            className={styles.select}
            data-testid="trust-root-profile-select"
            value={activeProfile.id}
            onChange={handleProfileChange}
          >
            {builtInPresets.map((preset) => (
              <option key={preset.id} value={preset.id}>
                {preset.name}
              </option>
            ))}
            {customProfiles.map((profile) => (
              <option key={profile.id} value={profile.id}>
                {profile.name}
              </option>
            ))}
          </Select>
          {keyCountBadge}
        </div>

        <div className={styles.actions}>
          <HiddenFileTrigger
            accept=".json,application/json"
            inputTestId="trust-root-import-input"
            onChange={(e) => {
              void handleImportFileChange(e);
            }}
          >
            {({ open }) => (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="trust-root-import-btn"
                onClick={open}
              >
                <Upload size={13} strokeWidth={1.75} aria-hidden="true" />
                <span>{picker.importButton}</span>
              </Button>
            )}
          </HiddenFileTrigger>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            data-testid="trust-root-export-btn"
            onClick={handleExport}
          >
            <Download size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>{picker.exportButton}</span>
          </Button>
          {!collapsible && (
            <>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="trust-root-rename-btn"
                disabled={activeProfile.readonly}
                onClick={openRenameForm}
              >
                {picker.renameButton}
              </Button>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                data-testid="trust-root-delete-btn"
                disabled={activeProfile.readonly}
                onClick={handleDelete}
              >
                {picker.deleteButton}
              </Button>
            </>
          )}
          {collapsible && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              aria-expanded={isExpanded}
              aria-controls={bodyPanelId}
              data-testid="trust-root-toggle-btn"
              onClick={() => setExpanded(!isExpanded)}
            >
              <span>{isExpanded ? picker.collapseButton : picker.expandButton}</span>
              {isExpanded ? (
                <ChevronUp size={15} strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <ChevronDown size={15} strokeWidth={1.75} aria-hidden="true" />
              )}
            </Button>
          )}
        </div>
      </div>

      {/* Inline errors or storage notices remain visible even when collapsed */}
      {validation && !validation.ok && validation.error && (
        <p className={styles.error} role="alert" data-testid="trust-root-validation-error">
          <DiagnosticText message={validation.error} />
        </p>
      )}

      {inlineError && (
        <p className={styles.error} role="alert" data-testid="trust-root-inline-error">
          {inlineError}
        </p>
      )}

      {storageNotice && (
        <p className={styles.notice} role="status" data-testid="trust-root-storage-notice">
          {storageNotice}
        </p>
      )}

      {/* Collapsible details body */}
      <div
        id={bodyPanelId}
        hidden={!isExpanded}
        className={styles.body}
        data-testid="trust-root-expanded-body"
      >
        {/* Two-column Active Keys + Profile Metadata drawer */}
        <div className={styles.drawerGrid} data-testid="trust-root-metadata-strip">
          <div className={styles.keysColumn}>
            <span className={styles.keysLabel}>{picker.activeKeysLabel}</span>
            {fingerprints.length > 0 && (
              <span className={styles.fingerprintsLine} data-testid="trust-root-fingerprints">
                {fingerprints.map((fp) => (
                  <code key={fp} className={styles.fpChip}>
                    {fp}
                  </code>
                ))}
              </span>
            )}
          </div>

          <div className={styles.metaColumn}>
            <div className={styles.metaHeader}>
              <span className={styles.description} data-testid="trust-root-description">
                {activeProfile.description}
              </span>
              <Badge status="pending" data-testid="trust-root-kind-badge">
                {activeProfile.readonly ? picker.builtInBadge : picker.customBadge}
              </Badge>
            </div>
            <p className={styles.scopeNote}>{picker.scopeNote}</p>
          </div>
        </div>

        {/* Inline Save / Rename form */}
        {inlineMode !== 'none' && (
          <div
            className={styles.inlineForm}
            data-testid={
              inlineMode === 'rename' ? 'trust-root-rename-form' : 'trust-root-save-form'
            }
          >
            <label htmlFor={nameInputId} className="app__sr-only">
              {picker.profileNameLabel}
            </label>
            <Input
              id={nameInputId}
              size="sm"
              value={draftName}
              onChange={(e) => {
                setDraftName(e.target.value);
                if (inlineError) setInlineError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleConfirmInline();
                } else if (e.key === 'Escape') {
                  e.preventDefault();
                  handleCancelInline();
                }
              }}
              placeholder={picker.profileNamePlaceholder}
              data-testid="trust-root-name-input"
            />
            <Button
              type="button"
              variant="primary"
              size="sm"
              data-testid={
                inlineMode === 'rename'
                  ? 'trust-root-confirm-rename-btn'
                  : 'trust-root-confirm-save-btn'
              }
              onClick={handleConfirmInline}
            >
              {picker.saveButton}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="trust-root-cancel-btn"
              onClick={handleCancelInline}
            >
              {picker.cancelButton}
            </Button>
          </div>
        )}

        {/* One-click Save as profile prompt when trust root loaded via FileDropzone */}
        {pendingDropzoneProfile !== null && inlineMode === 'none' && onSaveDropzoneProfile && (
          <div className={styles.dropzoneBanner} data-testid="trust-root-dropzone-banner">
            <span className={styles.description}>
              {picker.dropzoneSavePrompt(pendingDropzoneProfile.suggestedName)}
            </span>
            <Button
              type="button"
              variant="primary"
              size="sm"
              data-testid="trust-root-dropzone-save-btn"
              onClick={onSaveDropzoneProfile}
            >
              {picker.saveAsProfileButton}
            </Button>
          </div>
        )}

        {/* Collapsible "Edit JSON manually" disclosure + Custom Profile Actions */}
        <div className={styles.footerStrip}>
          <div className={styles.disclosure}>
            <button
              type="button"
              className={styles.disclosureBtn}
              aria-expanded={manualOpen}
              aria-controls={manualPanelId}
              data-testid="trust-root-manual-toggle"
              onClick={() => setManualOpen((prev) => !prev)}
            >
              <ChevronRight
                size={16}
                strokeWidth={1.75}
                className={manualOpen ? `${styles.chevron} ${styles.chevronOpen}` : styles.chevron}
                aria-hidden="true"
              />
              <span>{catalog.app.attestationForm.manualEditorToggle}</span>
            </button>
          </div>

          {collapsible && (
            <div className={styles.actions}>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="trust-root-new-btn"
                onClick={openNewProfileForm}
              >
                <Plus size={13} strokeWidth={1.75} aria-hidden="true" />
                <span>{picker.newProfileButton}</span>
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="trust-root-rename-btn"
                disabled={activeProfile.readonly}
                onClick={openRenameForm}
              >
                {picker.renameButton}
              </Button>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                data-testid="trust-root-delete-btn"
                disabled={activeProfile.readonly}
                onClick={handleDelete}
              >
                {picker.deleteButton}
              </Button>
            </div>
          )}
        </div>

        <div
          id={manualPanelId}
          hidden={!manualOpen}
          className={styles.manualPanel}
          data-testid="trust-root-manual-panel"
        >
          <label htmlFor={trustRootInputId} className="app__sr-only">
            {catalog.app.attestationForm.trustRootLabel}
          </label>
          <Textarea
            id={trustRootInputId}
            rows={4}
            value={trustRootJson}
            onChange={(e) => handleTrustRootJsonChange(e.target.value)}
            placeholder={catalog.app.attestationForm.trustRootPlaceholder}
            data-testid="trust-root-textarea"
          />
          {isDirty && (
            <div className={styles.manualActions}>
              {!activeProfile.readonly && (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  data-testid="trust-root-update-btn"
                  onClick={() => onUpdateProfileJson(activeProfile.id, trustRootJson)}
                >
                  {picker.updateProfileButton}
                </Button>
              )}
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="trust-root-save-manual-btn"
                onClick={openSaveManualForm}
              >
                {picker.saveAsProfileButton}
              </Button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
