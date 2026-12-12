import { Input, Textarea, useLocale } from '@arkhe/ui';
import { ChevronRight } from 'lucide-react';
import { type ChangeEvent, useCallback, useId, useRef, useState } from 'react';

import {
  buildExportFilename,
  formatTrustRootForExport,
  readTrustRootImportFile,
  type TrustRootProfile,
} from './trust-root-store';
import type { TrustRootValidation } from './verify-adapter';

export interface PendingDropzoneTrustRoot {
  json: string;
  suggestedName: string;
}

export interface TrustRootSelectorProps {
  builtInPresets: readonly TrustRootProfile[];
  customProfiles: readonly TrustRootProfile[];
  activeProfile: TrustRootProfile;
  trustRootJson: string;
  trustRootInputId: string;
  validation: TrustRootValidation | null;
  validating: boolean;
  storageNotice: string | null;
  pendingDropzoneProfile: PendingDropzoneTrustRoot | null;
  onSelectProfile: (profileId: string) => void;
  onTrustRootJsonChange: (nextJson: string) => void;
  onCreateProfile: (name: string, json: string) => void;
  onRenameProfile: (profileId: string, nextName: string) => void;
  onUpdateProfileJson: (profileId: string, nextJson: string) => void;
  onDeleteProfile: (profileId: string) => void;
  onSaveDropzoneProfile: () => void;
  onValidateImportJson?: (json: string) => Promise<TrustRootValidation>;
}

type InlineMode = 'none' | 'save-import' | 'save-manual' | 'rename';

export function TrustRootSelector({
  builtInPresets,
  customProfiles,
  activeProfile,
  trustRootJson,
  trustRootInputId,
  validation,
  validating,
  storageNotice,
  pendingDropzoneProfile,
  onSelectProfile,
  onTrustRootJsonChange,
  onCreateProfile,
  onRenameProfile,
  onUpdateProfileJson,
  onDeleteProfile,
  onSaveDropzoneProfile,
  onValidateImportJson,
}: TrustRootSelectorProps) {
  const { catalog } = useLocale();
  const picker = catalog.trustRoots.picker;

  const selectId = useId();
  const nameInputId = useId();
  const manualPanelId = useId();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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
        return;
      }

      if (onValidateImportJson) {
        try {
          const check = await onValidateImportJson(readResult.text);
          if (!check.ok) {
            setInlineError(check.error || picker.importValidationFailed);
            return;
          }
        } catch (error: unknown) {
          setInlineError(error instanceof Error ? error.message : picker.importValidationFailed);
          return;
        }
      }

      setPendingImportJson(readResult.text);
      setDraftName(readResult.suggestedName);
      setInlineMode('save-import');
      onTrustRootJsonChange(readResult.text);
    },
    [catalog, onValidateImportJson, onTrustRootJsonChange, picker.importValidationFailed],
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

  const handleCancelInline = useCallback(() => {
    if (inlineMode === 'save-import') {
      onTrustRootJsonChange(activeProfile.trustRootJson);
    }
    setInlineMode('none');
    setPendingImportJson(null);
    setDraftName('');
    setInlineError(null);
  }, [activeProfile.trustRootJson, inlineMode, onTrustRootJsonChange]);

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
    } else if (inlineMode === 'save-manual') {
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

  return (
    <section className="app-trust-root" data-testid="trust-root-selector">
      {/* Row 1: Profile selector + inline actions */}
      <div className="app-trust-root__bar">
        <div className="app-trust-root__select-group">
          <label htmlFor={selectId} className="app-trust-root__label">
            {picker.profileLabel}
          </label>
          <select
            id={selectId}
            className="app-trust-root__select"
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
          </select>
        </div>

        <div className="app-trust-root__actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            tabIndex={-1}
            aria-hidden="true"
            className="hidden"
            aria-label={picker.importButton}
            data-testid="trust-root-import-input"
            onChange={(e) => {
              void handleImportFileChange(e);
            }}
          />
          <button
            type="button"
            className="app-trust-root__action-btn"
            data-testid="trust-root-import-btn"
            onClick={() => fileInputRef.current?.click()}
          >
            {picker.importButton}
          </button>
          <button
            type="button"
            className="app-trust-root__action-btn"
            data-testid="trust-root-export-btn"
            onClick={handleExport}
          >
            {picker.exportButton}
          </button>
          <button
            type="button"
            className="app-trust-root__action-btn"
            data-testid="trust-root-rename-btn"
            disabled={activeProfile.readonly}
            onClick={openRenameForm}
          >
            {picker.renameButton}
          </button>
          <button
            type="button"
            className="app-trust-root__action-btn app-trust-root__action-btn--danger"
            data-testid="trust-root-delete-btn"
            disabled={activeProfile.readonly}
            onClick={handleDelete}
          >
            {picker.deleteButton}
          </button>
        </div>
      </div>

      {/* Inline Save / Rename form */}
      {inlineMode !== 'none' && (
        <div
          className="app-trust-root__inline-form"
          data-testid={inlineMode === 'rename' ? 'trust-root-rename-form' : 'trust-root-save-form'}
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
          <button
            type="button"
            className="ovb-btn ovb-btn--primary app-trust-root__form-btn"
            data-testid={
              inlineMode === 'rename'
                ? 'trust-root-confirm-rename-btn'
                : 'trust-root-confirm-save-btn'
            }
            onClick={handleConfirmInline}
          >
            {picker.saveButton}
          </button>
          <button
            type="button"
            className="app-trust-root__action-btn"
            data-testid="trust-root-cancel-btn"
            onClick={handleCancelInline}
          >
            {picker.cancelButton}
          </button>
        </div>
      )}

      {/* One-click Save as profile prompt when trust root loaded via FileDropzone */}
      {pendingDropzoneProfile !== null && inlineMode === 'none' && (
        <div className="app-trust-root__dropzone-banner" data-testid="trust-root-dropzone-banner">
          <span className="app-trust-root__description">
            {picker.dropzoneSavePrompt(pendingDropzoneProfile.suggestedName)}
          </span>
          <button
            type="button"
            className="ovb-btn ovb-btn--primary app-trust-root__form-btn"
            data-testid="trust-root-dropzone-save-btn"
            onClick={onSaveDropzoneProfile}
          >
            {picker.saveAsProfileButton}
          </button>
        </div>
      )}

      {/* Row 2: Metadata Strip (description + status + WASM-validated key count + short fingerprints) */}
      <div className="app-trust-root__metadata-strip" data-testid="trust-root-metadata-strip">
        <div className="app-trust-root__summary-left">
          <span className="app-trust-root__description" data-testid="trust-root-description">
            {activeProfile.description}
          </span>
          <span className="app-trust-root__kind-tag" data-testid="trust-root-kind-badge">
            {activeProfile.readonly ? picker.builtInBadge : picker.customBadge}
          </span>
          {validating ? (
            <span
              className="ovb-pill ovb-pill--compact ovb-pill--pending"
              data-testid="trust-root-validation-badge"
            >
              {picker.validatingKeys}
            </span>
          ) : validation ? (
            <span
              className={`ovb-pill ovb-pill--compact ${
                validation.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
              }`}
              data-testid="trust-root-validation-badge"
            >
              {validation.ok ? picker.validKeysCount(validation.keyCount) : picker.invalidTrustRoot}
            </span>
          ) : null}
        </div>

        {validation?.ok &&
          Array.isArray(validation.fingerprints) &&
          validation.fingerprints.length > 0 && (
            <span
              className="app-trust-root__fingerprints-line"
              data-testid="trust-root-fingerprints"
            >
              {validation.fingerprints.join(' · ')}
            </span>
          )}
      </div>

      {/* Inline validation error, import error, or storage degradation notice */}
      {validation && !validation.ok && validation.error && (
        <p className="app-trust-root__error" role="alert" data-testid="trust-root-validation-error">
          {validation.error}
        </p>
      )}

      {inlineError && (
        <p className="app-trust-root__error" role="alert" data-testid="trust-root-inline-error">
          {inlineError}
        </p>
      )}

      {storageNotice && (
        <p className="app-trust-root__notice" role="status" data-testid="trust-root-storage-notice">
          {storageNotice}
        </p>
      )}

      {/* Row 3: Collapsible "Edit JSON manually" disclosure */}
      <div className="app-trust-root__disclosure">
        <button
          type="button"
          className="app-trust-root__disclosure-btn"
          aria-expanded={manualOpen}
          aria-controls={manualPanelId}
          data-testid="trust-root-manual-toggle"
          onClick={() => setManualOpen((prev) => !prev)}
        >
          <ChevronRight
            size={16}
            strokeWidth={1.75}
            className={`app-trust-root__chevron ${manualOpen ? 'app-trust-root__chevron--open' : ''}`}
            aria-hidden="true"
          />
          <span>{catalog.app.attestationForm.manualEditorToggle}</span>
        </button>

        <div
          id={manualPanelId}
          hidden={!manualOpen}
          className="app-trust-root__manual-panel"
          data-testid="trust-root-manual-panel"
        >
          <label htmlFor={trustRootInputId} className="app__sr-only">
            {catalog.app.attestationForm.trustRootLabel}
          </label>
          <Textarea
            id={trustRootInputId}
            rows={4}
            value={trustRootJson}
            onChange={(e) => onTrustRootJsonChange(e.target.value)}
            placeholder={catalog.app.attestationForm.trustRootPlaceholder}
            data-testid="trust-root-textarea"
          />
          {isDirty && (
            <div className="app-trust-root__manual-actions">
              {!activeProfile.readonly && (
                <button
                  type="button"
                  className="app-trust-root__action-btn"
                  data-testid="trust-root-update-btn"
                  onClick={() => onUpdateProfileJson(activeProfile.id, trustRootJson)}
                >
                  {picker.updateProfileButton}
                </button>
              )}
              <button
                type="button"
                className="app-trust-root__action-btn"
                data-testid="trust-root-save-manual-btn"
                onClick={openSaveManualForm}
              >
                {picker.saveAsProfileButton}
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
