import { Button, DiagnosticText, Textarea, useLocale } from '@arkhe/ui';
import { Info, Lock } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { useTrustRoots } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { isSessionProfile } from './trust-root-store';
import {
  getCachedTrustRootValidation,
  isAbortError,
  TRUST_ROOT_VALIDATION_DEBOUNCE_MS,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import { VERIFIER_SHELL_TAB_TEST_IDS } from './verification/shared-ui';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

const DIAG_SLOT_MARKER = '__ARKHE_DIAG_SLOT__';

/**
 * Canonical `data-testid` contract for `TrustRootsView` navigation and profile controls.
 */
export const TRUST_ROOTS_VIEW_TEST_IDS = {
  root: 'trust-roots-view',
  tab: VERIFIER_SHELL_TAB_TEST_IDS['trust-roots'],
  readonlyBanner: 'trust-root-readonly-banner',
  duplicateButton: 'trust-root-duplicate-btn',
  sessionBanner: 'trust-root-session-banner',
  promoteButton: 'trust-root-promote-btn',
  managerJson: 'trust-root-manager-json',
} as const;

export interface TrustRootsViewProps {
  verifyApi: VerifyApi | null;
}

/**
 * Dedicated Trust Roots management view shared by Web and Desktop shells.
 *
 * Delegates profile switching, JSON import/export, and custom profile CRUD to
 * `TrustRootSelector`, and provides a full-width JSON inspector/editor backed by
 * `TrustRootProvider` and optional WASM validation. Built-in presets are locked
 * as read-only and offer one-click duplication into an editable custom profile.
 */
export function TrustRootsView({ verifyApi }: TrustRootsViewProps) {
  const { catalog } = useLocale();
  const { activeProfile, createProfile, promoteSessionProfile, updateProfileJson } =
    useTrustRoots();
  const isSession = isSessionProfile(activeProfile);
  const [draftJson, setDraftJson] = useState(activeProfile.trustRootJson);
  const [validation, setValidation] = useState<TrustRootValidation | null>(null);
  const errorId = 'trust-root-manager-json-error';

  useEffect(() => {
    setDraftJson(activeProfile.trustRootJson);
  }, [activeProfile.trustRootJson]);

  const handleDuplicateAsCustom = useCallback(() => {
    const duplicateName = catalog.trustRoots.view.duplicateProfileName(activeProfile.name);
    createProfile(duplicateName, activeProfile.trustRootJson, activeProfile.description, true);
  }, [activeProfile, catalog.trustRoots.view, createProfile]);

  useEffect(() => {
    if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setValidation(null);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, draftJson);
    if (cached !== undefined) {
      setValidation(cached);
      return;
    }

    let cancelled = false;
    let activeController: AbortController | null = null;
    const timerId = setTimeout(() => {
      if (cancelled) return;
      const controller = new AbortController();
      activeController = controller;
      void validateTrustRootManaged(verifyApi, draftJson, { signal: controller.signal }).then(
        (result) => {
          if (!cancelled && !controller.signal.aborted) {
            setValidation(result);
          }
        },
        (error: unknown) => {
          if (cancelled || controller.signal.aborted || isAbortError(error)) {
            return;
          }
          setValidation(null);
        },
      );
    }, TRUST_ROOT_VALIDATION_DEBOUNCE_MS);

    return () => {
      cancelled = true;
      clearTimeout(timerId);
      activeController?.abort();
    };
  }, [verifyApi, draftJson]);

  const hasValidationError = Boolean(validation && !validation.ok);
  const isEmptyValidationError = Boolean(
    validation && !validation.ok && validation.error === 'empty',
  );
  const rawValidationError =
    validation && !validation.ok && validation.error && validation.error !== 'empty'
      ? validation.error
      : null;
  const [invalidPrefix, invalidSuffix] = catalog.app.desktop.trustRootUi
    .invalidError(DIAG_SLOT_MARKER)
    .split(DIAG_SLOT_MARKER);

  return (
    <div className="ovb-stack" data-testid={TRUST_ROOTS_VIEW_TEST_IDS.root}>
      <TrustRootSelector verifyApi={verifyApi} collapsible={false} />

      <section className="ovb-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.attestationForm.trustRootLabel}</h2>
          <span className="ovb-pill ovb-pill--brand">
            {activeProfile.readonly && <Lock size={12} strokeWidth={2} aria-hidden="true" />}
            {activeProfile.readonly ? catalog.trustRoots.picker.builtInBadge : activeProfile.name}
          </span>
        </div>

        {activeProfile.readonly && (
          <div
            className="ovb-readonly-banner"
            data-testid={TRUST_ROOTS_VIEW_TEST_IDS.readonlyBanner}
          >
            <div className="ovb-readonly-banner__info">
              <Info
                size={16}
                strokeWidth={1.75}
                className="ovb-readonly-banner__icon"
                aria-hidden="true"
              />
              <p className="ovb-readonly-banner__text">{catalog.trustRoots.view.readOnlyNotice}</p>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid={TRUST_ROOTS_VIEW_TEST_IDS.duplicateButton}
              onClick={handleDuplicateAsCustom}
            >
              {catalog.trustRoots.view.duplicateButton}
            </Button>
          </div>
        )}

        {isSession && (
          <div
            className="ovb-readonly-banner"
            data-testid={TRUST_ROOTS_VIEW_TEST_IDS.sessionBanner}
          >
            <div className="ovb-readonly-banner__info">
              <Info
                size={16}
                strokeWidth={1.75}
                className="ovb-readonly-banner__icon"
                aria-hidden="true"
              />
              <p className="ovb-readonly-banner__text">{catalog.trustRoots.view.sessionNotice}</p>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid={TRUST_ROOTS_VIEW_TEST_IDS.promoteButton}
              onClick={() => promoteSessionProfile(activeProfile.id)}
            >
              {catalog.trustRoots.view.savePermanentlyButton}
            </Button>
          </div>
        )}

        <label className="app-form__label" htmlFor="trust-root-manager-json">
          {catalog.app.attestationForm.trustRootLabel}
        </label>
        <Textarea
          id="trust-root-manager-json"
          data-testid={TRUST_ROOTS_VIEW_TEST_IDS.managerJson}
          rows={6}
          readOnly={activeProfile.readonly}
          value={draftJson}
          onChange={(event) => {
            if (activeProfile.readonly) {
              return;
            }
            const nextValue = event.target.value;
            setDraftJson(nextValue);
            updateProfileJson(activeProfile.id, nextValue);
          }}
          aria-invalid={hasValidationError ? true : undefined}
          aria-describedby={hasValidationError ? errorId : undefined}
          placeholder={catalog.app.attestationForm.trustRootPlaceholder}
        />

        {hasValidationError && (
          <p id={errorId} className="app-form__error" role="alert">
            {isEmptyValidationError ? (
              catalog.app.desktop.trustRootUi.emptyError
            ) : rawValidationError ? (
              <DiagnosticText
                message={rawValidationError}
                prefix={invalidPrefix}
                suffix={invalidSuffix}
              />
            ) : (
              catalog.app.desktop.trustRootUi.invalidError(null)
            )}
          </p>
        )}
      </section>
    </div>
  );
}
