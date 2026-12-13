import { Textarea, useLocale } from '@arkhe/ui';
import { useEffect, useState } from 'react';

import { useTrustRoots } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import {
  getCachedTrustRootValidation,
  isAbortError,
  TRUST_ROOT_VALIDATION_DEBOUNCE_MS,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export interface TrustRootsViewProps {
  verifyApi: VerifyApi | null;
}

/**
 * Dedicated Trust Roots management view for the Desktop application.
 *
 * Delegates profile switching, JSON import/export, and custom profile CRUD to
 * `TrustRootSelector`, and provides a full-width JSON inspector/editor backed by
 * `TrustRootProvider` and optional WASM validation.
 */
export function TrustRootsView({ verifyApi }: TrustRootsViewProps) {
  const { catalog } = useLocale();
  const { activeProfile, updateProfileJson } = useTrustRoots();
  const [draftJson, setDraftJson] = useState(activeProfile.trustRootJson);
  const [validation, setValidation] = useState<TrustRootValidation | null>(null);
  const errorId = 'trust-root-manager-json-error';

  useEffect(() => {
    setDraftJson(activeProfile.trustRootJson);
  }, [activeProfile.trustRootJson]);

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

  const validationError =
    validation && !validation.ok
      ? validation.error === 'empty'
        ? catalog.app.desktop.trustRootUi.emptyError
        : catalog.app.desktop.trustRootUi.invalidError(validation.error ?? '')
      : null;

  return (
    <div className="ovb-stack" data-testid="trust-roots-view">
      <TrustRootSelector verifyApi={verifyApi} collapsible={false} />

      <section className="ovb-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.attestationForm.trustRootLabel}</h2>
          <span className="ovb-pill ovb-pill--brand">
            {activeProfile.readonly ? catalog.trustRoots.picker.builtInBadge : activeProfile.name}
          </span>
        </div>

        <label className="app-form__label" htmlFor="trust-root-manager-json">
          {catalog.app.attestationForm.trustRootLabel}
        </label>
        <Textarea
          id="trust-root-manager-json"
          data-testid="trust-root-manager-json"
          rows={6}
          value={draftJson}
          onChange={(event) => {
            const nextValue = event.target.value;
            setDraftJson(nextValue);
            if (!activeProfile.readonly) {
              updateProfileJson(activeProfile.id, nextValue);
            }
          }}
          aria-invalid={validationError !== null ? true : undefined}
          aria-describedby={validationError !== null ? errorId : undefined}
          placeholder={catalog.app.attestationForm.trustRootPlaceholder}
        />

        {validationError !== null && (
          <p id={errorId} className="app-form__error" role="alert">
            {validationError}
          </p>
        )}
      </section>
    </div>
  );
}
