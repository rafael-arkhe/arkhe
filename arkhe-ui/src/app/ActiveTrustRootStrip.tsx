import { useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { useEffect, useState } from 'react';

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

type ValidationStatus =
  | { kind: 'validating' }
  | { kind: 'valid'; keyCount: number }
  | { kind: 'invalid' }
  | { kind: 'unverified' };

interface TrackedValidation {
  verifyApi: VerifyApi | null;
  activeJson: string | null;
  status: ValidationStatus;
}

function statusFromValidation(result: TrustRootValidation | null | undefined): ValidationStatus {
  if (!result || typeof result.ok !== 'boolean') {
    return { kind: 'unverified' };
  }
  return result.ok && result.keyCount > 0
    ? { kind: 'valid', keyCount: result.keyCount }
    : { kind: 'invalid' };
}

function deriveInitialStatus(
  verifyApi: VerifyApi | null,
  activeJson: string | null,
  wasmLoading: boolean,
): ValidationStatus {
  if (wasmLoading) {
    return { kind: 'validating' };
  }
  if (activeJson === null || !verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
    return { kind: 'unverified' };
  }
  const cached = getCachedTrustRootValidation(verifyApi, activeJson);
  if (cached !== undefined) {
    return statusFromValidation(cached);
  }
  return { kind: 'validating' };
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

  const [trackedValidation, setTrackedValidation] = useState<TrackedValidation>(() => ({
    verifyApi,
    activeJson,
    status: deriveInitialStatus(verifyApi, activeJson, wasmLoading),
  }));

  useEffect(() => {
    if (wasmLoading) {
      setTrackedValidation({
        verifyApi,
        activeJson,
        status: { kind: 'validating' },
      });
      return;
    }

    if (activeJson === null || !verifyApi || typeof verifyApi.validateTrustRoot !== 'function') {
      setTrackedValidation({
        verifyApi,
        activeJson,
        status: { kind: 'unverified' },
      });
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, activeJson);
    if (cached !== undefined) {
      setTrackedValidation({
        verifyApi,
        activeJson,
        status: statusFromValidation(cached),
      });
      return;
    }

    setTrackedValidation({
      verifyApi,
      activeJson,
      status: { kind: 'validating' },
    });

    const controller = new AbortController();
    let cancelled = false;
    void validateTrustRootManaged(verifyApi, activeJson, { signal: controller.signal }).then(
      (result) => {
        if (!cancelled && !controller.signal.aborted) {
          setTrackedValidation({
            verifyApi,
            activeJson,
            status: statusFromValidation(result),
          });
        }
      },
      (error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) {
          return;
        }
        setTrackedValidation({
          verifyApi,
          activeJson,
          status: { kind: 'unverified' },
        });
      },
    );

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [verifyApi, activeJson, wasmLoading]);

  if (trustRootContext === null && fallbackTrustRootJson === undefined) {
    return null;
  }

  const validationStatus: ValidationStatus = wasmLoading
    ? { kind: 'validating' }
    : trackedValidation.verifyApi === verifyApi && trackedValidation.activeJson === activeJson
      ? trackedValidation.status
      : deriveInitialStatus(verifyApi, activeJson, false);

  const statusBadge =
    validationStatus.kind === 'valid' ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.validKeys(validationStatus.keyCount)}
      </span>
    ) : validationStatus.kind === 'invalid' ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--error"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.invalidProfile}
      </span>
    ) : validationStatus.kind === 'validating' ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--pending"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.validating}
      </span>
    ) : (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--pending"
        data-testid={`${testIdPrefix}-status`}
      >
        {catalog.trustRoots.summaryBar.unverified}
      </span>
    );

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
