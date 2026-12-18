import { DiagnosticText, HiddenFileTrigger, Input, Textarea, useLocale } from '@arkhe/ui';
import {
  AlertCircle,
  Code2,
  Copy,
  Download,
  Lock,
  Pencil,
  Plus,
  Save,
  Trash2,
  Upload,
  X,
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

import { useTrustRoots } from './TrustRootProvider';
import {
  buildExportFilename,
  formatTrustRootForExport,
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

const DIAG_SLOT_MARKER = '__ARKHE_DIAG_SLOT__';

export interface TrustRootDrawerProps {
  open: boolean;
  onClose: () => void;
  verifyApi: VerifyApi | null;
  /** Optional fallback element (e.g., top-bar pill) focused if the original invoker unmounts before close. */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
}

type EditorMode =
  | { kind: 'create' }
  | { kind: 'import' }
  | { kind: 'edit'; profileId: string; profileName: string };

type EditorErrorState =
  | { kind: 'message'; message: string }
  | { kind: 'diagnostic'; rawError: string | null };

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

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

export function TrustRootDrawer({
  open,
  onClose,
  verifyApi,
  fallbackFocusRef,
}: TrustRootDrawerProps) {
  const { catalog } = useLocale();
  const drawerCopy = catalog.trustRoots.drawer;
  const {
    presets,
    customProfiles,
    sessionProfiles,
    activeProfile,
    activeValidation,
    notice,
    selectProfile,
    createProfile,
    promoteSessionProfile,
    renameProfile,
    updateProfileJson,
    deleteProfile,
  } = useTrustRoots();

  const titleId = useId();
  const subtitleId = useId();
  const editorNameId = useId();
  const editorDescId = useId();
  const editorJsonId = useId();
  const editorErrorId = useId();
  const editorValidationErrorId = useId();
  const renameInputId = useId();

  const drawerRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const invokerRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  const [inspectedPresetId, setInspectedPresetId] = useState<string | null>(null);
  const [editorMode, setEditorMode] = useState<EditorMode | null>(null);
  const [editorName, setEditorName] = useState('');
  const [editorDescription, setEditorDescription] = useState('');
  const [editorJson, setEditorJson] = useState('[]');
  const [editorError, setEditorError] = useState<EditorErrorState | null>(null);
  const [editorValidation, setEditorValidation] = useState<TrustRootValidation | null>(null);
  const [editorValidating, setEditorValidating] = useState(false);

  const [importError, setImportError] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');

  const [invalidPrefix, invalidSuffix] = useMemo(
    () => catalog.app.desktop.trustRootUi.invalidError(DIAG_SLOT_MARKER).split(DIAG_SLOT_MARKER),
    [catalog.app.desktop.trustRootUi],
  );

  // Capture invoking focus element when opening, and restore focus safely when closing.
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      wasOpenRef.current = true;
      const activeEl =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      invokerRef.current = activeEl && activeEl !== document.body ? activeEl : null;
      setInspectedPresetId(activeProfile.readonly ? activeProfile.id : null);
      closeBtnRef.current?.focus();
      return;
    }

    if (!open && wasOpenRef.current) {
      wasOpenRef.current = false;
      setInspectedPresetId(null);
      setEditorMode(null);
      setEditorError(null);
      setImportError(null);
      setRenamingId(null);

      const target = invokerRef.current;
      invokerRef.current = null;
      if (target?.isConnected) {
        target.focus();
      } else if (fallbackFocusRef?.current?.isConnected) {
        fallbackFocusRef.current.focus();
      }
    }
  }, [open, fallbackFocusRef, activeProfile.id, activeProfile.readonly]);

  // Escape-to-close and Tab keyboard focus trap while open.
  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key === 'Tab') {
        const container = drawerRef.current;
        if (!container) return;
        const focusables = Array.from(
          container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
        ).filter((el) => el.offsetParent !== null || el === document.activeElement);

        if (focusables.length === 0) {
          event.preventDefault();
          return;
        }

        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const current = document.activeElement;

        if (event.shiftKey) {
          if (current === first || !container.contains(current)) {
            event.preventDefault();
            last.focus();
          }
        } else if (current === last || !container.contains(current)) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  // Validate editor JSON live via local WASM (debounced, deduplicated, and abortable).
  useEffect(() => {
    if (!open || editorMode === null) return;
    if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setEditorValidation(null);
      setEditorValidating(false);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, editorJson);
    if (cached !== undefined) {
      setEditorValidation(cached);
      setEditorValidating(false);
      return;
    }

    let cancelled = false;
    let activeController: AbortController | null = null;
    setEditorValidating(true);
    const timerId = setTimeout(() => {
      if (cancelled) return;
      const controller = new AbortController();
      activeController = controller;
      void validateTrustRootManaged(verifyApi, editorJson, { signal: controller.signal }).then(
        (result) => {
          if (cancelled || controller.signal.aborted) return;
          setEditorValidation(result);
          setEditorValidating(false);
        },
        (error: unknown) => {
          if (cancelled || controller.signal.aborted || isAbortError(error)) return;
          setEditorValidation({
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error: error instanceof Error ? error.message : String(error),
          });
          setEditorValidating(false);
        },
      );
    }, TRUST_ROOT_VALIDATION_DEBOUNCE_MS);

    return () => {
      cancelled = true;
      clearTimeout(timerId);
      activeController?.abort();
    };
  }, [open, editorMode, verifyApi, editorJson]);

  const activeFallbackFingerprints = useMemo(
    () => parseFallbackKeyFingerprints(activeProfile.trustRootJson),
    [activeProfile.trustRootJson],
  );

  const activeFingerprints =
    activeValidation.status === 'valid' && activeValidation.fingerprints.length > 0
      ? activeValidation.fingerprints
      : activeFallbackFingerprints;

  const handleImportFileChange = useCallback(
    async (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;

      setImportError(null);
      const readResult = await readTrustRootImportFile(file, catalog);
      if (!readResult.ok) {
        setImportError(readResult.error);
        return;
      }

      setEditorMode({ kind: 'import' });
      setEditorName(readResult.suggestedName);
      setEditorDescription('');
      setEditorJson(readResult.text);
      setEditorError(null);
    },
    [catalog],
  );

  const handleOpenNewProfile = useCallback(() => {
    setImportError(null);
    setRenamingId(null);
    setEditorMode({ kind: 'create' });
    setEditorName('');
    setEditorDescription('');
    setEditorJson('[\n  \n]');
    setEditorError(null);
  }, []);

  const handleOpenEditJson = useCallback((profile: TrustRootProfile) => {
    if (profile.readonly) return;
    setImportError(null);
    setRenamingId(null);
    setEditorMode({ kind: 'edit', profileId: profile.id, profileName: profile.name });
    setEditorName(profile.name);
    setEditorDescription(profile.description);
    setEditorJson(formatTrustRootForExport(profile.trustRootJson));
    setEditorError(null);
  }, []);

  const handleDuplicatePreset = useCallback(
    (preset: TrustRootProfile) => {
      const copyName = drawerCopy.duplicateProfileName(preset.name);
      const created = createProfile(copyName, preset.trustRootJson, preset.description, true);
      setImportError(null);
      setRenamingId(null);
      setInspectedPresetId(null);
      setEditorMode({ kind: 'edit', profileId: created.id, profileName: created.name });
      setEditorName(created.name);
      setEditorDescription(created.description);
      setEditorJson(formatTrustRootForExport(created.trustRootJson));
      setEditorError(null);
    },
    [createProfile, drawerCopy],
  );

  const handleExportProfile = useCallback((profile: TrustRootProfile) => {
    const content = formatTrustRootForExport(profile.trustRootJson);
    const filename = buildExportFilename(profile.name);
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }, []);

  const handleSaveEditor = useCallback(async () => {
    if (!editorMode) return;
    const trimmedName = editorName.trim();
    if (editorMode.kind !== 'edit' && trimmedName === '') {
      setEditorError({ kind: 'message', message: drawerCopy.editor.nameRequiredError });
      return;
    }

    if (verifyApi && typeof verifyApi.validateTrustRoot === 'function') {
      try {
        const result = await validateTrustRootManaged(verifyApi, editorJson);
        setEditorValidation(result);
        if (!result.ok) {
          setEditorError({ kind: 'diagnostic', rawError: result.error });
          return;
        }
      } catch (error: unknown) {
        if (isAbortError(error)) return;
        setEditorError({
          kind: 'diagnostic',
          rawError: error instanceof Error ? error.message : String(error),
        });
        return;
      }
    }

    if (editorMode.kind === 'edit') {
      updateProfileJson(editorMode.profileId, editorJson);
    } else {
      createProfile(trimmedName, editorJson, editorDescription, true);
    }

    setEditorMode(null);
    setEditorError(null);
  }, [
    createProfile,
    drawerCopy.editor.nameRequiredError,
    editorDescription,
    editorJson,
    editorMode,
    editorName,
    updateProfileJson,
    verifyApi,
  ]);

  const handleStartRename = useCallback((profile: TrustRootProfile) => {
    setEditorMode(null);
    setRenamingId(profile.id);
    setRenameDraft(profile.name);
  }, []);

  const handleConfirmRename = useCallback(
    (profileId: string) => {
      const trimmed = renameDraft.trim();
      if (trimmed !== '') {
        renameProfile(profileId, trimmed);
      }
      setRenamingId(null);
      setRenameDraft('');
    },
    [renameDraft, renameProfile],
  );

  if (!open) {
    return null;
  }

  const renderValidationDiagnostic = (rawError: string | null | undefined) => {
    if (rawError === 'empty') {
      return catalog.app.desktop.trustRootUi.emptyError;
    }
    if (rawError && rawError.trim() !== '') {
      return <DiagnosticText message={rawError} prefix={invalidPrefix} suffix={invalidSuffix} />;
    }
    return catalog.app.desktop.trustRootUi.invalidError(null);
  };

  const editorHasValidationError = Boolean(editorValidation && !editorValidation.ok);
  const editorDescribedBy =
    editorError !== null
      ? editorErrorId
      : editorHasValidationError
        ? editorValidationErrorId
        : undefined;

  const renderActiveStatusBadge = () => {
    if (activeValidation.status === 'loading') {
      return (
        <span
          className="ovb-pill ovb-pill--compact ovb-pill--pending"
          data-testid="trust-root-drawer-active-status"
        >
          <span className="ovb-pill__dot" aria-hidden="true" />
          {drawerCopy.activeValidating}
        </span>
      );
    }
    if (activeValidation.status === 'invalid') {
      return (
        <span
          className="ovb-pill ovb-pill--compact ovb-pill--error"
          data-testid="trust-root-drawer-active-status"
        >
          <span className="ovb-pill__dot" aria-hidden="true" />
          {drawerCopy.activeInvalid}
        </span>
      );
    }
    if (activeValidation.status === 'unverified') {
      return (
        <span
          className="ovb-pill ovb-pill--compact ovb-pill--warning"
          data-testid="trust-root-drawer-active-status"
        >
          <span className="ovb-pill__dot" aria-hidden="true" />
          {catalog.trustRoots.summaryBar.unverified}
        </span>
      );
    }
    return (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--verified"
        data-testid="trust-root-drawer-active-status"
      >
        <span className="ovb-pill__dot" aria-hidden="true" />
        {drawerCopy.activeWithKeys(activeValidation.keyCount)}
      </span>
    );
  };

  return (
    <div className="ovb-drawer-root" data-testid="trust-root-drawer-root">
      <div className="ovb-drawer-backdrop" aria-hidden="true" onClick={onClose} />
      <div
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subtitleId}
        className="ovb-drawer"
        data-testid="trust-root-drawer"
      >
        {/* Drawer Header */}
        <div className="ovb-drawer__header">
          <div className="ovb-drawer__titles">
            <h2 id={titleId} className="ovb-drawer__title">
              {drawerCopy.title}
            </h2>
            <p id={subtitleId} className="ovb-drawer__subtitle">
              {drawerCopy.subtitle}
            </p>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="ovb-drawer__close-btn"
            aria-label={drawerCopy.closeAriaLabel}
            data-testid="trust-root-drawer-close"
            onClick={onClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="ovb-drawer__body">
          {notice && (
            <p
              className="app-trust-root__notice"
              role="status"
              data-testid="trust-root-drawer-notice"
            >
              {notice}
            </p>
          )}

          {importError && (
            <p
              className="app-trust-root__error"
              role="alert"
              data-testid="trust-root-drawer-import-error"
            >
              {importError}
            </p>
          )}

          {/* Action Bar: Import .json + New profile */}
          <div className="ovb-drawer__actions">
            <HiddenFileTrigger
              accept=".json,application/json"
              inputTestId="trust-root-drawer-import-input"
              onChange={(event) => {
                void handleImportFileChange(event);
              }}
            >
              {({ open: openFilePicker }) => (
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-drawer__action-btn"
                  data-testid="trust-root-drawer-import-btn"
                  onClick={openFilePicker}
                >
                  <Upload size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>{drawerCopy.importButton}</span>
                </button>
              )}
            </HiddenFileTrigger>

            <button
              type="button"
              className="ovb-btn ovb-btn--primary ovb-drawer__action-btn"
              data-testid="trust-root-drawer-new-btn"
              onClick={handleOpenNewProfile}
            >
              <Plus size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{drawerCopy.newProfileButton}</span>
            </button>
          </div>

          {/* Inline Editor Panel (Create / Import / Edit JSON) */}
          {editorMode !== null && (
            <section className="ovb-drawer-editor" data-testid="trust-root-drawer-editor">
              <h3 className="ovb-drawer-editor__title">
                {editorMode.kind === 'create'
                  ? drawerCopy.editor.createTitle
                  : editorMode.kind === 'import'
                    ? drawerCopy.editor.importTitle
                    : drawerCopy.editor.editTitle(editorMode.profileName)}
              </h3>

              {editorMode.kind !== 'edit' && (
                <>
                  <div className="ovb-drawer-editor__field">
                    <label htmlFor={editorNameId} className="ovb-drawer-editor__label">
                      {drawerCopy.editor.nameLabel}
                    </label>
                    <Input
                      id={editorNameId}
                      size="sm"
                      value={editorName}
                      onChange={(event) => {
                        setEditorName(event.target.value);
                        if (editorError) setEditorError(null);
                      }}
                      placeholder={drawerCopy.editor.namePlaceholder}
                      data-testid="trust-root-drawer-editor-name"
                    />
                  </div>

                  <div className="ovb-drawer-editor__field">
                    <label htmlFor={editorDescId} className="ovb-drawer-editor__label">
                      {drawerCopy.editor.descriptionLabel}
                    </label>
                    <Input
                      id={editorDescId}
                      size="sm"
                      value={editorDescription}
                      onChange={(event) => setEditorDescription(event.target.value)}
                      placeholder={drawerCopy.editor.descriptionPlaceholder}
                      data-testid="trust-root-drawer-editor-description"
                    />
                  </div>
                </>
              )}

              <div className="ovb-drawer-editor__field">
                <label htmlFor={editorJsonId} className="ovb-drawer-editor__label">
                  {drawerCopy.editor.jsonLabel}
                </label>
                <Textarea
                  id={editorJsonId}
                  rows={5}
                  value={editorJson}
                  onChange={(event) => {
                    setEditorJson(event.target.value);
                    if (editorError) setEditorError(null);
                  }}
                  placeholder={drawerCopy.editor.jsonPlaceholder}
                  aria-invalid={editorError !== null || editorHasValidationError ? true : undefined}
                  aria-describedby={editorDescribedBy}
                  data-testid="trust-root-drawer-editor-json"
                />
              </div>

              <div className="ovb-drawer-editor__validation" role="status" aria-live="polite">
                {!verifyApi ? (
                  <span className="ovb-text-muted">{drawerCopy.editor.validationUnavailable}</span>
                ) : editorValidating ? (
                  <span className="ovb-pill ovb-pill--compact ovb-pill--pending">
                    {drawerCopy.editor.validationPending}
                  </span>
                ) : editorValidation?.ok ? (
                  <span className="ovb-pill ovb-pill--compact ovb-pill--verified">
                    {drawerCopy.editor.validationValid(editorValidation.keyCount)}
                  </span>
                ) : editorValidation ? (
                  <div
                    id={editorValidationErrorId}
                    className="ovb-drawer-diagnostic-callout"
                    role="alert"
                    data-testid="trust-root-drawer-editor-validation-error"
                  >
                    <AlertCircle
                      size={16}
                      strokeWidth={1.75}
                      className="ovb-drawer-diagnostic-callout__icon"
                      aria-hidden="true"
                    />
                    <span className="ovb-drawer-diagnostic-callout__text">
                      {renderValidationDiagnostic(editorValidation.error)}
                    </span>
                  </div>
                ) : null}
              </div>

              {editorError && (
                <div
                  id={editorErrorId}
                  className="ovb-drawer-diagnostic-callout"
                  role="alert"
                  data-testid="trust-root-drawer-editor-error"
                >
                  <AlertCircle
                    size={16}
                    strokeWidth={1.75}
                    className="ovb-drawer-diagnostic-callout__icon"
                    aria-hidden="true"
                  />
                  <span className="ovb-drawer-diagnostic-callout__text">
                    {editorError.kind === 'message'
                      ? editorError.message
                      : renderValidationDiagnostic(editorError.rawError)}
                  </span>
                </div>
              )}

              <div className="ovb-drawer-editor__actions">
                <button
                  type="button"
                  className="ovb-btn ovb-btn--primary ovb-btn--compact"
                  data-testid="trust-root-drawer-editor-save"
                  onClick={() => {
                    void handleSaveEditor();
                  }}
                >
                  {editorMode.kind === 'edit'
                    ? drawerCopy.editor.saveButton
                    : drawerCopy.editor.saveAndActivateButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="trust-root-drawer-editor-cancel"
                  onClick={() => {
                    setEditorMode(null);
                    setEditorError(null);
                  }}
                >
                  {drawerCopy.editor.cancelButton}
                </button>
              </div>
            </section>
          )}

          {/* Session Profiles */}
          {sessionProfiles.length > 0 && (
            <section
              className="ovb-drawer__section"
              aria-label={drawerCopy.sessionSectionTitle}
              data-testid="trust-root-session-section"
            >
              <h3 className="ovb-drawer__section-title">{drawerCopy.sessionSectionTitle}</h3>
              <div className="ovb-drawer__list">
                {sessionProfiles.map((session) => {
                  const isActive = session.id === activeProfile.id;
                  const isInspected = inspectedPresetId === session.id;
                  const fps = parseFallbackKeyFingerprints(session.trustRootJson);
                  return (
                    <article
                      key={session.id}
                      className={`ovb-drawer-card ${isActive ? 'ovb-drawer-card--active' : ''}`}
                      data-testid={`trust-root-card-${session.id}`}
                    >
                      <div className="ovb-drawer-card__top">
                        <div className="ovb-drawer-card__info">
                          <div className="ovb-drawer-card__name">{session.name}</div>
                          {!isActive && (
                            <div className="ovb-drawer-card__meta">
                              {fps.length > 0 ? `${fps[0]} · ` : ''}
                              {drawerCopy.keyCount(fps.length)}
                            </div>
                          )}
                        </div>
                        {isActive ? (
                          <span className="ovb-drawer-card__badge">
                            {catalog.trustRoots.summaryBar.sessionOnlyBadge}
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                            data-testid={`trust-root-use-${session.id}`}
                            onClick={() => selectProfile(session.id)}
                          >
                            {drawerCopy.useProfileButton}
                          </button>
                        )}
                      </div>

                      {isActive && (
                        <>
                          <div className="ovb-drawer-card__status">{renderActiveStatusBadge()}</div>
                          {activeValidation.status === 'invalid' && (
                            <div
                              className="ovb-drawer-diagnostic-callout"
                              role="alert"
                              data-testid={`trust-root-active-error-${session.id}`}
                            >
                              <AlertCircle
                                size={16}
                                strokeWidth={1.75}
                                className="ovb-drawer-diagnostic-callout__icon"
                                aria-hidden="true"
                              />
                              <span className="ovb-drawer-diagnostic-callout__text">
                                {renderValidationDiagnostic(activeValidation.error)}
                              </span>
                            </div>
                          )}
                          {activeFingerprints.length > 0 ? (
                            <ul
                              className="ovb-drawer-card__fps"
                              aria-label={drawerCopy.fingerprintsLabel}
                            >
                              {activeFingerprints.map((fp) => (
                                <li key={fp}>
                                  <code className="ovb-drawer-fp">{fp}</code>
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <span className="ovb-text-muted">{drawerCopy.noFingerprints}</span>
                          )}
                        </>
                      )}

                      {isInspected && (
                        <div
                          className="ovb-drawer-readonly"
                          data-testid={`trust-root-readonly-viewer-${session.id}`}
                        >
                          <Textarea
                            readOnly
                            aria-readonly="true"
                            aria-label={drawerCopy.readOnlyJsonLabel(session.name)}
                            rows={5}
                            value={formatTrustRootForExport(session.trustRootJson)}
                            className="ovb-drawer-readonly__textarea"
                            data-testid={`trust-root-readonly-json-${session.id}`}
                          />
                          <div className="ovb-drawer-readonly__notice">
                            <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
                            <span>{drawerCopy.sessionReadOnlyNotice}</span>
                          </div>
                          <button
                            type="button"
                            className="ovb-btn ovb-btn--secondary ovb-drawer-readonly__duplicate-btn"
                            data-testid={`trust-root-duplicate-${session.id}`}
                            onClick={() => handleDuplicatePreset(session)}
                          >
                            <Copy size={15} strokeWidth={1.75} aria-hidden="true" />
                            <span>{drawerCopy.duplicateAsCustomButton}</span>
                          </button>
                        </div>
                      )}

                      <div className="ovb-drawer-card__footer">
                        <div className="ovb-drawer-card__footer-left">
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-inspect-${session.id}`}
                            aria-expanded={isInspected}
                            onClick={() =>
                              setInspectedPresetId((prev) =>
                                prev === session.id ? null : session.id,
                              )
                            }
                          >
                            <Code2 size={12} strokeWidth={1.75} aria-hidden="true" />
                            <span>
                              {isInspected
                                ? drawerCopy.hideJsonButton
                                : drawerCopy.inspectJsonButton}
                            </span>
                          </button>
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-export-${session.id}`}
                            onClick={() => handleExportProfile(session)}
                          >
                            <Download size={12} strokeWidth={1.75} aria-hidden="true" />
                            <span>{drawerCopy.exportButton}</span>
                          </button>
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-promote-${session.id}`}
                            onClick={() => promoteSessionProfile(session.id)}
                          >
                            <Save size={12} strokeWidth={1.75} aria-hidden="true" />
                            <span>{catalog.trustRoots.summaryBar.savePermanentlyButton}</span>
                          </button>
                        </div>

                        <button
                          type="button"
                          className="ovb-drawer-card__link-btn ovb-drawer-card__link-btn--danger"
                          data-testid={`trust-root-dismiss-${session.id}`}
                          onClick={() => deleteProfile(session.id)}
                        >
                          <X size={12} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerCopy.dismissButton}</span>
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            </section>
          )}

          {/* Built-in Presets */}
          <section className="ovb-drawer__section" aria-label={drawerCopy.builtInSectionTitle}>
            <h3 className="ovb-drawer__section-title">{drawerCopy.builtInSectionTitle}</h3>
            <div className="ovb-drawer__list">
              {presets.map((preset) => {
                const isActive = preset.id === activeProfile.id;
                const isInspected = inspectedPresetId === preset.id;
                const fallbackCount = parseFallbackKeyFingerprints(preset.trustRootJson).length;
                return (
                  <article
                    key={preset.id}
                    className={`ovb-drawer-card ${isActive ? 'ovb-drawer-card--active' : ''}`}
                    data-testid={`trust-root-card-${preset.id}`}
                  >
                    <div className="ovb-drawer-card__top">
                      <div className="ovb-drawer-card__info">
                        <div className="ovb-drawer-card__name">{preset.name}</div>
                        {!isActive && (
                          <div className="ovb-drawer-card__meta">
                            {preset.description || drawerCopy.keyCount(fallbackCount)}
                          </div>
                        )}
                      </div>
                      {isActive ? (
                        <span className="ovb-drawer-card__badge">{drawerCopy.readOnlyBadge}</span>
                      ) : (
                        <button
                          type="button"
                          className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                          data-testid={`trust-root-use-${preset.id}`}
                          onClick={() => selectProfile(preset.id)}
                        >
                          {drawerCopy.useProfileButton}
                        </button>
                      )}
                    </div>

                    {isActive && (
                      <>
                        <div className="ovb-drawer-card__status">{renderActiveStatusBadge()}</div>
                        {activeFingerprints.length > 0 ? (
                          <ul
                            className="ovb-drawer-card__fps"
                            aria-label={drawerCopy.fingerprintsLabel}
                          >
                            {activeFingerprints.map((fp) => (
                              <li key={fp}>
                                <code className="ovb-drawer-fp">{fp}</code>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <span className="ovb-text-muted">{drawerCopy.noFingerprints}</span>
                        )}
                      </>
                    )}

                    {isInspected && (
                      <div
                        className="ovb-drawer-readonly"
                        data-testid={`trust-root-readonly-viewer-${preset.id}`}
                      >
                        <Textarea
                          readOnly
                          aria-readonly="true"
                          aria-label={drawerCopy.readOnlyJsonLabel(preset.name)}
                          rows={5}
                          value={formatTrustRootForExport(preset.trustRootJson)}
                          className="ovb-drawer-readonly__textarea"
                          data-testid={`trust-root-readonly-json-${preset.id}`}
                        />
                        <div className="ovb-drawer-readonly__notice">
                          <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerCopy.readOnlyNotice}</span>
                        </div>
                        <button
                          type="button"
                          className="ovb-btn ovb-btn--secondary ovb-drawer-readonly__duplicate-btn"
                          data-testid={`trust-root-duplicate-${preset.id}`}
                          onClick={() => handleDuplicatePreset(preset)}
                        >
                          <Copy size={15} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerCopy.duplicateAsCustomButton}</span>
                        </button>
                      </div>
                    )}

                    <div className="ovb-drawer-card__footer">
                      <div className="ovb-drawer-card__footer-left">
                        <button
                          type="button"
                          className="ovb-drawer-card__link-btn"
                          data-testid={`trust-root-inspect-${preset.id}`}
                          aria-expanded={isInspected}
                          onClick={() =>
                            setInspectedPresetId((prev) => (prev === preset.id ? null : preset.id))
                          }
                        >
                          <Code2 size={12} strokeWidth={1.75} aria-hidden="true" />
                          <span>
                            {isInspected ? drawerCopy.hideJsonButton : drawerCopy.inspectJsonButton}
                          </span>
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          </section>

          {/* Custom Profiles */}
          <section className="ovb-drawer__section" aria-label={drawerCopy.customSectionTitle}>
            <div className="ovb-drawer__section-header">
              <h3 className="ovb-drawer__section-title">{drawerCopy.customSectionTitle}</h3>
              {customProfiles.length > 0 && (
                <span className="ovb-drawer__section-count">
                  {drawerCopy.savedCount(customProfiles.length)}
                </span>
              )}
            </div>

            {customProfiles.length === 0 ? (
              <p className="ovb-drawer__empty">{drawerCopy.emptyCustomMessage}</p>
            ) : (
              <div className="ovb-drawer__list">
                {customProfiles.map((profile) => {
                  const isActive = profile.id === activeProfile.id;
                  const fps = parseFallbackKeyFingerprints(profile.trustRootJson);
                  const isRenaming = renamingId === profile.id;

                  return (
                    <article
                      key={profile.id}
                      className={`ovb-drawer-card ${isActive ? 'ovb-drawer-card--active' : ''}`}
                      data-testid={`trust-root-card-${profile.id}`}
                    >
                      <div className="ovb-drawer-card__top">
                        <div className="ovb-drawer-card__info">
                          {isRenaming ? (
                            <div className="ovb-drawer-rename">
                              <label htmlFor={renameInputId} className="app__sr-only">
                                {drawerCopy.rename.inputAriaLabel}
                              </label>
                              <Input
                                id={renameInputId}
                                size="sm"
                                value={renameDraft}
                                onChange={(event) => setRenameDraft(event.target.value)}
                                onKeyDown={(event) => {
                                  if (event.key === 'Enter') {
                                    event.preventDefault();
                                    handleConfirmRename(profile.id);
                                  }
                                }}
                                data-testid={`trust-root-rename-input-${profile.id}`}
                              />
                              <button
                                type="button"
                                className="ovb-btn ovb-btn--primary ovb-btn--compact"
                                onClick={() => handleConfirmRename(profile.id)}
                              >
                                {drawerCopy.rename.saveButton}
                              </button>
                              <button
                                type="button"
                                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                                onClick={() => setRenamingId(null)}
                              >
                                {drawerCopy.rename.cancelButton}
                              </button>
                            </div>
                          ) : (
                            <>
                              <div className="ovb-drawer-card__name">{profile.name}</div>
                              <div className="ovb-drawer-card__meta">
                                {fps.length > 0 ? `${fps[0]} · ` : ''}
                                {drawerCopy.keyCount(fps.length)}
                              </div>
                            </>
                          )}
                        </div>

                        {!isActive && !isRenaming && (
                          <button
                            type="button"
                            className="ovb-btn ovb-btn--secondary ovb-btn--compact ovb-drawer-card__use-btn"
                            data-testid={`trust-root-use-${profile.id}`}
                            onClick={() => selectProfile(profile.id)}
                          >
                            {drawerCopy.useProfileButton}
                          </button>
                        )}
                      </div>

                      {isActive && (
                        <>
                          <div className="ovb-drawer-card__status">{renderActiveStatusBadge()}</div>
                          {activeValidation.status === 'invalid' && (
                            <div
                              className="ovb-drawer-diagnostic-callout"
                              role="alert"
                              data-testid={`trust-root-active-error-${profile.id}`}
                            >
                              <AlertCircle
                                size={16}
                                strokeWidth={1.75}
                                className="ovb-drawer-diagnostic-callout__icon"
                                aria-hidden="true"
                              />
                              <span className="ovb-drawer-diagnostic-callout__text">
                                {renderValidationDiagnostic(activeValidation.error)}
                              </span>
                            </div>
                          )}
                          {activeFingerprints.length > 0 && (
                            <ul
                              className="ovb-drawer-card__fps"
                              aria-label={drawerCopy.fingerprintsLabel}
                            >
                              {activeFingerprints.map((fp) => (
                                <li key={fp}>
                                  <code className="ovb-drawer-fp">{fp}</code>
                                </li>
                              ))}
                            </ul>
                          )}
                        </>
                      )}

                      <div className="ovb-drawer-card__footer">
                        <div className="ovb-drawer-card__footer-left">
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-edit-${profile.id}`}
                            onClick={() => handleOpenEditJson(profile)}
                          >
                            {drawerCopy.editJsonButton}
                          </button>
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-rename-${profile.id}`}
                            onClick={() => handleStartRename(profile)}
                          >
                            <Pencil size={12} strokeWidth={1.75} aria-hidden="true" />
                            <span>{drawerCopy.renameButton}</span>
                          </button>
                          <button
                            type="button"
                            className="ovb-drawer-card__link-btn"
                            data-testid={`trust-root-export-${profile.id}`}
                            onClick={() => handleExportProfile(profile)}
                          >
                            <Download size={12} strokeWidth={1.75} aria-hidden="true" />
                            <span>{drawerCopy.exportButton}</span>
                          </button>
                        </div>

                        <button
                          type="button"
                          className="ovb-drawer-card__link-btn ovb-drawer-card__link-btn--danger"
                          data-testid={`trust-root-delete-${profile.id}`}
                          onClick={() => deleteProfile(profile.id)}
                        >
                          <Trash2 size={12} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerCopy.deleteButton}</span>
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Drawer Footer */}
        <div className="ovb-drawer__footer">
          <p className="ovb-drawer__scope-note">{drawerCopy.ovbScopeNote}</p>
        </div>
      </div>
    </div>
  );
}
