import { useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { useOptionalTrustRoots } from './TrustRootProvider';
import {
  getCachedTrustRootValidation,
  isAbortError,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export interface ActiveTrustRootStripProps {
  verifyApi?: VerifyApi | null;
  wasmLoading?: boolean;
  onOpenTrustRoots?: () => void;
  /** Optional fallback trust root JSON when rendered outside `TrustRootProvider`. */
  fallbackTrustRootJson?: string;
  /** Marks the global profile strip as muted when a per-model override is active. */
  overridden?: boolean;
  /** Optional custom label prefix (e.g. "Global profile (overridden):"). */
  labelOverride?: string;
  testIdPrefix?: string;
}

function parseFallbackKeyCount(json: string): number | null {
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return null;
    const validStrings = parsed.filter(
      (item): item is string => typeof item === 'string' && item.trim().length > 0,
    );
    return validStrings.length === parsed.length ? validStrings.length : null;
  } catch {
    return null;
  }
}

/**
 * Compact active trust root summary strip shared across `.ovb`, Legacy JSON,
 * and GGUF verification workflows. Opens the unified `TrustRootDrawer`.
 */
export function ActiveTrustRootStrip({
  verifyApi = null,
  wasmLoading = false,
  onOpenTrustRoots,
  fallbackTrustRootJson,
  overridden = false,
  labelOverride,
  testIdPrefix = 'active-trust-root',
}: ActiveTrustRootStripProps) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const activeJson = trustRootContext?.activeProfile.trustRootJson ?? fallbackTrustRootJson ?? null;
  const profileName =
    trustRootContext?.activeProfile.name ?? catalog.trustRoots.presets.officialName;

  const [validation, setValidation] = useState<TrustRootValidation | null>(() =>
    verifyApi && activeJson !== null
      ? (getCachedTrustRootValidation(verifyApi, activeJson) ?? null)
      : null,
  );

  useEffect(() => {
    if (activeJson === null || !verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setValidation(null);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, activeJson);
    if (cached !== undefined) {
      setValidation(cached);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    void validateTrustRootManaged(verifyApi, activeJson, { signal: controller.signal }).then(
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

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [verifyApi, activeJson]);

  const fallbackKeyCount = useMemo(
    () => (activeJson !== null ? parseFallbackKeyCount(activeJson) : null),
    [activeJson],
  );

  if (trustRootContext === null && fallbackTrustRootJson === undefined) {
    return null;
  }

  const statusBadge =
    validation !== null ? (
      <span
        className={`ovb-pill ovb-pill--compact ${
          validation.ok ? 'ovb-pill--verified ovb-tabular-nums' : 'ovb-pill--error'
        }`}
        data-testid={`${testIdPrefix}-status`}
      >
        {validation.ok
          ? catalog.trustRoots.summaryBar.validKeys(validation.keyCount)
          : catalog.trustRoots.summaryBar.invalidProfile}
      </span>
    ) : fallbackKeyCount !== null ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.validKeys(fallbackKeyCount)}
      </span>
    ) : wasmLoading ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--pending"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.validating}
      </span>
    ) : null;

  const isSessionProfile = Boolean(
    trustRootContext?.sessionProfiles.some(
      (profile) => profile.id === trustRootContext.activeProfile.id,
    ),
  );
  const previousProfileId = trustRootContext?.previousProfileId ?? null;

  return (
    <div
      className={`ovb-trust-root-strip${isSessionProfile ? ' ovb-trust-root-strip--session' : ''}${overridden ? ' ovb-trust-root-strip--overridden' : ''}`}
      data-testid={`${testIdPrefix}-strip`}
      data-overridden={overridden ? 'true' : undefined}
    >
      <div className="ovb-trust-root-strip__row">
        <div className="ovb-trust-root-strip__info">
          <KeyRound
            size={16}
            strokeWidth={1.75}
            className="ovb-trust-root-strip__icon"
            aria-hidden="true"
          />
          <span className="ovb-trust-root-strip__text">
            {labelOverride ?? catalog.trustRoots.summaryBar.label}{' '}
            <strong className="ovb-trust-root-strip__name" data-testid={`${testIdPrefix}-name`}>
              {profileName}
            </strong>
          </span>
          {!overridden && isSessionProfile && (
            <span
              className="ovb-pill ovb-pill--compact ovb-pill--pending"
              data-testid={`${testIdPrefix}-session-badge`}
            >
              {catalog.trustRoots.summaryBar.sessionOnlyBadge}
            </span>
          )}
          {!overridden && statusBadge}
        </div>
        <div className="ovb-trust-root-strip__actions">
          {!overridden && isSessionProfile && trustRootContext && (
            <>
              <button
                type="button"
                className="ovb-trust-root-strip__secondary-btn"
                data-testid={`${testIdPrefix}-promote-btn`}
                onClick={() =>
                  trustRootContext.promoteSessionProfile(trustRootContext.activeProfile.id)
                }
              >
                {catalog.trustRoots.summaryBar.savePermanentlyButton}
              </button>
              {previousProfileId !== null && (
                <button
                  type="button"
                  className="ovb-trust-root-strip__secondary-btn"
                  data-testid={`${testIdPrefix}-switch-back-btn`}
                  onClick={() => trustRootContext.selectProfile(previousProfileId)}
                >
                  {catalog.trustRoots.summaryBar.switchBackButton}
                </button>
              )}
            </>
          )}
          {onOpenTrustRoots && (
            <button
              type="button"
              className="ovb-trust-root-strip__action"
              data-testid={`${testIdPrefix}-manage-btn`}
              aria-haspopup="dialog"
              onClick={onOpenTrustRoots}
            >
              {catalog.trustRoots.summaryBar.manageButton}
            </button>
          )}
        </div>
      </div>
      {!overridden && isSessionProfile && (
        <p className="ovb-trust-root-strip__note" data-testid={`${testIdPrefix}-session-note`}>
          {catalog.trustRoots.summaryBar.sessionScopeNote}
        </p>
      )}
    </div>
  );
}
