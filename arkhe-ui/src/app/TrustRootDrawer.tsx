import { HiddenFileTrigger, Textarea, useLocale } from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  Code2,
  Download,
  Info,
  Pencil,
  Plus,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import {
  type ChangeEvent,
  type FormEvent,
  type RefObject,
  useCallback,
  useEffect,
  useId,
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
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export interface TrustRootDrawerProps {
  open: boolean;
  mode: 'ovb' | 'legacy-json';
  verifyApi: VerifyApi | null;
  validations: Record<string, TrustRootValidation>;
  onEnsureValidated: (trustRootJson: string) => void;
  onClose: () => void;
  returnFocusRef: RefObject<HTMLElement | null>;
  restoreFocus?: boolean;
}

type EditorState =
  | {
      kind: 'create' | 'import';
      name: string;
      description: string;
      trustRootJson: string;
    }
  | {
      kind: 'edit';
      profileId: string;
      profileName: string;
      trustRootJson: string;
    };

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

function triggerLocalJsonDownload(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function TrustRootDrawer({
  open,
  mode,
  verifyApi,
  validations,
  onEnsureValidated,
  onClose,
  returnFocusRef,
  restoreFocus = true,
}: TrustRootDrawerProps) {
  const { catalog } = useLocale();
  const {
    presets,
    customProfiles,
    activeProfileId,
    notice,
    selectProfile,
    createProfile,
    renameProfile,
    updateProfileJson,
    deleteProfile,
  } = useTrustRoots();

  const drawerRef = useRef<HTMLElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const wasOpenRef = useRef(false);
  const editorValidationSeqRef = useRef(0);

  const titleId = useId();
  const subtitleId = useId();
  const editorNameId = useId();
  const editorNameErrorId = `${editorNameId}-error`;
  const editorDescId = useId();
  const editorJsonId = useId();
  const editorJsonErrorId = `${editorJsonId}-error`;

  const [editor, setEditor] = useState<EditorState | null>(null);
  const [editorValidation, setEditorValidation] = useState<TrustRootValidation | null>(null);
  const [editorValidating, setEditorValidating] = useState(false);
  const [editorNameError, setEditorNameError] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');

  // Garante que todos os perfis visíveis tenham validação WASM quando o painel abre.
  useEffect(() => {
    if (!open || !verifyApi) return;
    for (const preset of presets) {
      onEnsureValidated(preset.trustRootJson);
    }
    for (const profile of customProfiles) {
      onEnsureValidated(profile.trustRootJson);
    }
  }, [open, verifyApi, presets, customProfiles, onEnsureValidated]);

  // Limpa estados transitórios ao fechar e restaura o foco para o botão acionador.
  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      closeButtonRef.current?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      setEditor(null);
      setEditorValidation(null);
      setEditorValidating(false);
      setEditorNameError(null);
      setImportError(null);
      setRenamingId(null);
      setRenameDraft('');
      if (restoreFocus) {
        returnFocusRef.current?.focus();
      }
    }
  }, [open, restoreFocus, returnFocusRef]);

  // Teclado: Escape fecha o painel e Tab/Shift+Tab mantém o foco preso dentro do diálogo.
  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key !== 'Tab') return;
      const container = drawerRef.current;
      if (!container) return;

      const focusable = getFocusableElements(container);
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!active || active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  // Validação WASM ao vivo para o JSON em edição no editor do painel (debounce 250 ms).
  const editorJson = editor?.trustRootJson ?? null;
  useEffect(() => {
    if (editorJson === null) {
      setEditorValidation(null);
      setEditorValidating(false);
      return;
    }
    if (!verifyApi) {
      setEditorValidation(null);
      setEditorValidating(false);
      return;
    }

    const seq = ++editorValidationSeqRef.current;
    let controller: AbortController | null = null;
    setEditorValidating(true);

    const timerId = setTimeout(() => {
      controller = new AbortController();
      void verifyApi.validateTrustRoot(editorJson, { signal: controller.signal }).then(
        (result) => {
          if (editorValidationSeqRef.current !== seq || controller?.signal.aborted) return;
          setEditorValidation(result);
          setEditorValidating(false);
        },
        (error: unknown) => {
          const isAbort =
            controller?.signal.aborted ||
            (error instanceof Error && error.name === 'AbortError') ||
            (typeof error === 'object' &&
              error !== null &&
              'code' in error &&
              (error as { code?: unknown }).code === 'worker-aborted');
          if (editorValidationSeqRef.current !== seq || isAbort) return;
          setEditorValidation({
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error: error instanceof Error ? error.message : String(error),
          });
          setEditorValidating(false);
        },
      );
    }, 250);

    return () => {
      clearTimeout(timerId);
      controller?.abort();
    };
  }, [editorJson, verifyApi]);

  const onOpenNewEditor = useCallback(() => {
    setImportError(null);
    setEditorNameError(null);
    setRenamingId(null);
    setEditor({
      kind: 'create',
      name: '',
      description: '',
      trustRootJson: '[\n  \n]',
    });
  }, []);

  const onImportFileChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;

      void readTrustRootImportFile(file, catalog).then((result) => {
        if (!result.ok) {
          setImportError(result.error);
          return;
        }
        setImportError(null);
        setEditorNameError(null);
        setRenamingId(null);
        setEditor({
          kind: 'import',
          name: result.suggestedName,
          description: '',
          trustRootJson: result.text,
        });
      });
    },
    [catalog],
  );

  const onOpenEditEditor = useCallback((profile: TrustRootProfile) => {
    setImportError(null);
    setEditorNameError(null);
    setRenamingId(null);
    setEditor({
      kind: 'edit',
      profileId: profile.id,
      profileName: profile.name,
      trustRootJson: formatTrustRootForExport(profile.trustRootJson).trim(),
    });
  }, []);

  const onSaveEditor = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!editor) return;
      if (!verifyApi || editorValidating || !editorValidation?.ok) return;

      if (editor.kind === 'edit') {
        updateProfileJson(editor.profileId, editor.trustRootJson);
        setEditor(null);
        return;
      }

      const trimmedName = editor.name.trim();
      if (trimmedName === '') {
        setEditorNameError(catalog.trustRoots.drawer.editor.nameRequiredError);
        return;
      }

      createProfile(trimmedName, editor.trustRootJson, editor.description, true);
      setEditor(null);
      setEditorNameError(null);
    },
    [
      editor,
      verifyApi,
      editorValidating,
      editorValidation,
      updateProfileJson,
      createProfile,
      catalog.trustRoots.drawer.editor.nameRequiredError,
    ],
  );

  const onStartRename = useCallback((profile: TrustRootProfile) => {
    setEditor(null);
    setRenamingId(profile.id);
    setRenameDraft(profile.name);
  }, []);

  const onSubmitRename = useCallback(
    (event: FormEvent<HTMLFormElement>, profileId: string) => {
      event.preventDefault();
      if (renameDraft.trim() === '') return;
      renameProfile(profileId, renameDraft);
      setRenamingId(null);
      setRenameDraft('');
    },
    [renameDraft, renameProfile],
  );

  const onExportProfile = useCallback((profile: TrustRootProfile) => {
    const filename = buildExportFilename(profile.name);
    const content = formatTrustRootForExport(profile.trustRootJson);
    triggerLocalJsonDownload(filename, content);
  }, []);

  if (!open) return null;

  const drawerText = catalog.trustRoots.drawer;

  const renderFingerprints = (validation: TrustRootValidation | undefined) => {
    if (!validation?.ok) return null;
    return (
      <output
        className="ovb-trust-fingerprints"
        aria-label={drawerText.fingerprintsLabel}
        data-testid="trust-root-fingerprints"
      >
        {validation.fingerprints.length > 0
          ? validation.fingerprints.join(' · ')
          : drawerText.noFingerprints}
      </output>
    );
  };

  return (
    <div className="ovb-drawer-layer" data-testid="trust-root-drawer-layer">
      <button
        type="button"
        className="ovb-drawer-backdrop"
        data-testid="trust-root-drawer-backdrop"
        aria-label={drawerText.closeAriaLabel}
        tabIndex={-1}
        onClick={onClose}
      />
      <aside
        ref={drawerRef}
        className="ovb-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subtitleId}
        data-testid="trust-root-drawer"
      >
        {/* Cabeçalho do painel */}
        <div className="ovb-drawer__header">
          <div className="ovb-drawer__titles">
            <h2 id={titleId} className="ovb-drawer__title">
              {drawerText.title}
            </h2>
            <p id={subtitleId} className="ovb-drawer__subtitle">
              {drawerText.subtitle}
            </p>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="ovb-drawer__close"
            aria-label={drawerText.closeAriaLabel}
            data-testid="trust-root-drawer-close"
            onClick={onClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        {/* Barra de ações principais: Importar .json e Novo perfil */}
        <div className="ovb-drawer__toolbar">
          <HiddenFileTrigger
            accept=".json,application/json"
            inputTestId="trust-root-import-input"
            onChange={onImportFileChange}
          >
            {({ open }) => (
              <button
                type="button"
                className="ovb-btn ovb-btn--primary ovb-drawer__toolbar-btn"
                data-testid="trust-root-import-btn"
                onClick={open}
              >
                <Upload size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{drawerText.importButton}</span>
              </button>
            )}
          </HiddenFileTrigger>
          <button
            type="button"
            className="ovb-btn ovb-btn--secondary ovb-drawer__toolbar-btn"
            data-testid="trust-root-new-btn"
            onClick={onOpenNewEditor}
          >
            <Plus size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{drawerText.newProfileButton}</span>
          </button>
        </div>

        {/* Conteúdo rolável */}
        <div className="ovb-drawer__body">
          {/* Aviso de escopo honesto no modo .ovb */}
          {mode === 'ovb' && (
            <div
              className="ovb-drawer__banner ovb-drawer__banner--info"
              role="note"
              data-testid="trust-root-ovb-scope-note"
            >
              <Info size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{drawerText.ovbScopeNote}</span>
            </div>
          )}

          {/* Aviso de localStorage (indisponível, bloqueado ou corrompido) */}
          {notice !== null && (
            <div
              className="ovb-drawer__banner ovb-drawer__banner--warning"
              role="status"
              data-testid="trust-root-drawer-notice"
            >
              <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{notice}</span>
            </div>
          )}

          {/* Erro de leitura ao importar arquivo */}
          {importError !== null && (
            <div
              className="ovb-drawer__banner ovb-drawer__banner--error"
              role="alert"
              data-testid="trust-root-import-error"
            >
              <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{importError}</span>
            </div>
          )}

          {/* Editor inline (criar, importar ou editar JSON) */}
          {editor !== null && (
            <form
              className="ovb-trust-editor"
              data-testid="trust-root-editor"
              onSubmit={onSaveEditor}
            >
              <div className="ovb-trust-editor__header">
                <h3 className="ovb-trust-editor__title">
                  {editor.kind === 'edit'
                    ? drawerText.editor.editTitle(editor.profileName)
                    : editor.kind === 'create'
                      ? drawerText.editor.createTitle
                      : drawerText.editor.importTitle}
                </h3>
              </div>

              {editor.kind !== 'edit' && (
                <>
                  <div className="app-form__field">
                    <label htmlFor={editorNameId} className="ovb-text-muted">
                      {drawerText.editor.nameLabel}
                    </label>
                    <input
                      id={editorNameId}
                      type="text"
                      className="ovb-trust-input"
                      data-testid="trust-root-editor-name"
                      value={editor.name}
                      aria-invalid={editorNameError ? 'true' : undefined}
                      aria-describedby={editorNameError ? editorNameErrorId : undefined}
                      placeholder={drawerText.editor.namePlaceholder}
                      aria-invalid={editorNameError ? 'true' : undefined}
                      aria-describedby={editorNameError ? editorNameErrorId : undefined}
                      onChange={(e) => {
                        setEditorNameError(null);
                        setEditor({ ...editor, name: e.target.value });
                      }}
                    />
                    {editorNameError && (
                      <p id={editorNameErrorId} className="ovb-trust-editor__error" role="alert">
                        {editorNameError}
                      </p>
                    )}
                  </div>

                  <div className="app-form__field">
                    <label htmlFor={editorDescId} className="ovb-text-muted">
                      {drawerText.editor.descriptionLabel}
                    </label>
                    <input
                      id={editorDescId}
                      type="text"
                      className="ovb-trust-input"
                      data-testid="trust-root-editor-description"
                      value={editor.description}
                      placeholder={drawerText.editor.descriptionPlaceholder}
                      onChange={(e) => setEditor({ ...editor, description: e.target.value })}
                    />
                  </div>
                </>
              )}

              <div className="app-form__field">
                <label htmlFor={editorJsonId} className="ovb-text-muted">
                  {drawerText.editor.jsonLabel}
                </label>
                <Textarea
                  id={editorJsonId}
                  rows={5}
                  data-testid="trust-root-editor-json"
                  value={editor.trustRootJson}
                  aria-invalid={
                    verifyApi && !editorValidating && editorValidation && !editorValidation.ok
                      ? 'true'
                      : undefined
                  }
                  aria-describedby={
                    verifyApi && !editorValidating && editorValidation && !editorValidation.ok
                      ? editorJsonErrorId
                      : undefined
                  }
                  placeholder={drawerText.editor.jsonPlaceholder}
                  aria-invalid={
                    verifyApi && !editorValidating && editorValidation && !editorValidation.ok
                      ? 'true'
                      : undefined
                  }
                  aria-describedby={
                    verifyApi && !editorValidating && editorValidation && !editorValidation.ok
                      ? editorJsonErrorId
                      : undefined
                  }
                  onChange={(e) => setEditor({ ...editor, trustRootJson: e.target.value })}
                />
              </div>

              {/* Feedback de validação WASM ao vivo */}
              <div className="ovb-trust-editor__validation" aria-live="polite">
                {!verifyApi ? (
                  <p className="ovb-text-muted">{drawerText.editor.validationUnavailable}</p>
                ) : editorValidating ? (
                  <p className="ovb-text-muted">{drawerText.editor.validationPending}</p>
                ) : editorValidation?.ok ? (
                  <div className="ovb-trust-editor__valid" data-testid="trust-root-editor-valid">
                    <span className="ovb-pill ovb-pill--compact ovb-pill--verified">
                      <Check size={12} strokeWidth={2.25} aria-hidden="true" />
                      <span>{drawerText.editor.validationValid(editorValidation.keyCount)}</span>
                    </span>
                    {renderFingerprints(editorValidation)}
                  </div>
                ) : editorValidation ? (
                  <div
                    id={editorJsonErrorId}
                    className="ovb-drawer__banner ovb-drawer__banner--error"
                    role="alert"
                    data-testid="trust-root-editor-error"
                  >
                    <AlertCircle size={15} strokeWidth={1.75} aria-hidden="true" />
                    <span>
                      {drawerText.editor.validationInvalidPrefix} {editorValidation.error}
                    </span>
                  </div>
                ) : null}
              </div>

              <div className="ovb-trust-editor__actions">
                <button
                  type="submit"
                  className="ovb-btn ovb-btn--primary"
                  data-testid="trust-root-editor-save"
                  disabled={!verifyApi || editorValidating || !editorValidation?.ok}
                >
                  {editor.kind === 'edit'
                    ? drawerText.editor.saveButton
                    : drawerText.editor.saveAndActivateButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary"
                  data-testid="trust-root-editor-cancel"
                  onClick={() => setEditor(null)}
                >
                  {drawerText.editor.cancelButton}
                </button>
              </div>
            </form>
          )}

          {/* Seção 1: Predefinições integradas (somente leitura) */}
          <section className="ovb-drawer__section" aria-label={drawerText.builtInSectionTitle}>
            <div className="ovb-drawer__section-head">
              <h3 className="ovb-card__eyebrow">{drawerText.builtInSectionTitle}</h3>
              <span className="ovb-drawer__section-meta">{drawerText.readOnlyBadge}</span>
            </div>

            <div className="ovb-trust-list">
              {presets.map((preset) => {
                const isActive = preset.id === activeProfileId;
                const validation = validations[preset.trustRootJson];

                return (
                  <article
                    key={preset.id}
                    className={`ovb-trust-card ${isActive ? 'ovb-trust-card--active' : ''}`}
                    data-testid={`trust-root-preset-${preset.id}`}
                  >
                    <div className="ovb-trust-card__top">
                      <div className="ovb-trust-card__heading">
                        <span className="ovb-trust-card__name">{preset.name}</span>
                        <span className="ovb-trust-card__badge">{drawerText.readOnlyBadge}</span>
                      </div>
                      {validation?.ok ? (
                        <span className="ovb-mono-muted">
                          {drawerText.keyCount(validation.keyCount)}
                        </span>
                      ) : null}
                    </div>

                    <p className="ovb-text-muted">{preset.description}</p>

                    {isActive ? (
                      <>
                        <div className="ovb-trust-card__status">
                          <span className="ovb-pill ovb-pill--compact ovb-pill--verified">
                            <span className="ovb-pill__dot" aria-hidden="true" />
                            <span>
                              {validation?.ok
                                ? drawerText.activeWithKeys(validation.keyCount)
                                : drawerText.activeValidating}
                            </span>
                          </span>
                        </div>
                        {renderFingerprints(validation)}
                      </>
                    ) : (
                      <div className="ovb-trust-card__use-row">
                        <button
                          type="button"
                          className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                          data-testid={`trust-root-use-${preset.id}`}
                          onClick={() => selectProfile(preset.id)}
                        >
                          {drawerText.useProfileButton}
                        </button>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </section>

          {/* Seção 2: Perfis personalizados */}
          <section className="ovb-drawer__section" aria-label={drawerText.customSectionTitle}>
            <div className="ovb-drawer__section-head">
              <h3 className="ovb-card__eyebrow">{drawerText.customSectionTitle}</h3>
              <span className="ovb-drawer__section-meta">
                {drawerText.savedCount(customProfiles.length)}
              </span>
            </div>

            {customProfiles.length === 0 ? (
              <p className="ovb-trust-empty" data-testid="trust-root-custom-empty">
                {drawerText.emptyCustomMessage}
              </p>
            ) : (
              <div className="ovb-trust-list">
                {customProfiles.map((profile) => {
                  const isActive = profile.id === activeProfileId;
                  const isRenaming = renamingId === profile.id;
                  const validation = validations[profile.trustRootJson];

                  return (
                    <article
                      key={profile.id}
                      className={`ovb-trust-card ${isActive ? 'ovb-trust-card--active' : ''}`}
                      data-testid={`trust-root-custom-${profile.id}`}
                    >
                      {isRenaming ? (
                        <form
                          className="ovb-trust-rename"
                          onSubmit={(e) => onSubmitRename(e, profile.id)}
                        >
                          <input
                            type="text"
                            className="ovb-trust-input"
                            aria-label={drawerText.rename.inputAriaLabel}
                            data-testid={`trust-root-rename-input-${profile.id}`}
                            value={renameDraft}
                            onChange={(e) => setRenameDraft(e.target.value)}
                          />
                          <div className="ovb-trust-rename__actions">
                            <button
                              type="submit"
                              className="ovb-btn ovb-btn--primary ovb-btn--compact"
                              data-testid={`trust-root-rename-save-${profile.id}`}
                              disabled={renameDraft.trim() === ''}
                            >
                              {drawerText.rename.saveButton}
                            </button>
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                              onClick={() => {
                                setRenamingId(null);
                                setRenameDraft('');
                              }}
                            >
                              {drawerText.rename.cancelButton}
                            </button>
                          </div>
                        </form>
                      ) : (
                        <div className="ovb-trust-card__top">
                          <div className="ovb-trust-card__heading">
                            <span className="ovb-trust-card__name">{profile.name}</span>
                          </div>
                          {!isActive ? (
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                              data-testid={`trust-root-use-${profile.id}`}
                              onClick={() => selectProfile(profile.id)}
                            >
                              {drawerText.useProfileButton}
                            </button>
                          ) : null}
                        </div>
                      )}

                      {profile.description && (
                        <p className="ovb-text-muted">{profile.description}</p>
                      )}

                      {isActive ? (
                        <div className="ovb-trust-card__status">
                          <span
                            className={`ovb-pill ovb-pill--compact ${
                              validation && !validation.ok
                                ? 'ovb-pill--error'
                                : validation?.ok
                                  ? 'ovb-pill--verified'
                                  : 'ovb-pill--pending'
                            }`}
                          >
                            <span className="ovb-pill__dot" aria-hidden="true" />
                            <span>
                              {validation?.ok
                                ? drawerText.activeWithKeys(validation.keyCount)
                                : validation
                                  ? drawerText.activeInvalid
                                  : drawerText.activeValidating}
                            </span>
                          </span>
                        </div>
                      ) : validation?.ok ? (
                        <span className="ovb-mono-muted">
                          {drawerText.keyCount(validation.keyCount)}
                        </span>
                      ) : null}

                      {validation?.ok && renderFingerprints(validation)}

                      {validation && !validation.ok && validation.error && (
                        <p className="ovb-phase__error" role="alert">
                          {validation.error}
                        </p>
                      )}

                      <div className="ovb-trust-card__actions">
                        <button
                          type="button"
                          className="ovb-trust-action"
                          data-testid={`trust-root-edit-${profile.id}`}
                          onClick={() => onOpenEditEditor(profile)}
                        >
                          <Code2 size={14} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerText.editJsonButton}</span>
                        </button>
                        <button
                          type="button"
                          className="ovb-trust-action"
                          data-testid={`trust-root-rename-${profile.id}`}
                          onClick={() => onStartRename(profile)}
                        >
                          <Pencil size={14} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerText.renameButton}</span>
                        </button>
                        <button
                          type="button"
                          className="ovb-trust-action"
                          data-testid={`trust-root-export-${profile.id}`}
                          onClick={() => onExportProfile(profile)}
                        >
                          <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerText.exportButton}</span>
                        </button>
                        <button
                          type="button"
                          className="ovb-trust-action ovb-trust-action--danger"
                          data-testid={`trust-root-delete-${profile.id}`}
                          onClick={() => deleteProfile(profile.id)}
                        >
                          <Trash2 size={14} strokeWidth={1.75} aria-hidden="true" />
                          <span>{drawerText.deleteButton}</span>
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}
