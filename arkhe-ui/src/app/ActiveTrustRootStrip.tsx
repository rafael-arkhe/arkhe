import { Button, useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { useEffect, useState } from 'react';

import { type TrustRootValidationState, useOptionalTrustRoots } from './TrustRootProvider';
import {
  getCachedTrustRootValidation,
  isAbortError,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export type TrustRootStatusLiveRegionProps =
  | {
      readonly role: 'status';
      readonly 'aria-live': 'polite';
      readonly 'aria-atomic': 'true';
    }
  | {
      readonly role: 'alert';
      readonly 'aria-live': 'assertive';
      readonly 'aria-atomic': 'true';
    };

/**
 * Mapeamento semântico de live regions (WCAG 2.2 SC 4.1.3) para transições do
 * badge de validação do trust root.
 */
export const TRUST_ROOT_STATUS_LIVE_REGION: Readonly<
  Record<TrustRootValidationState['status'], TrustRootStatusLiveRegionProps>
> = {
  loading: { role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' },
  valid: { role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' },
  unverified: { role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' },
  invalid: { role: 'alert', 'aria-live': 'assertive', 'aria-atomic': 'true' },
};

export interface DomainParityBadgeProps {
  /** Domínio de tarefa avaliado (ex.: "Verificação criptográfica"). */
  readonly domain: string;
  /**
   * Piso de paridade em percentual (0 a 100) em relação a um humano competente.
   * Quando ausente, `null`, `NaN` ou fora de [0, 100], degrada fail-closed para `NÃO VERIFICADO`.
   */
  readonly parityFloor?: number | null;
  /** Indica se o domínio possui histórico conhecido de jagged frontier. */
  readonly jaggedFrontier: boolean;
  /** Nota opcional em pt-BR detalhando o risco de jagged frontier no domínio. */
  readonly jaggedFrontierNote?: string;
}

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
  /** Resumo tipado de paridade humana por domínio (ou lista de domínios). */
  domainParity?: readonly DomainParityBadgeProps[] | DomainParityBadgeProps | null;
  testIdPrefix?: string;
}

function toValidationState(
  result: TrustRootValidation | null | undefined,
): TrustRootValidationState {
  if (!result || typeof result.ok !== 'boolean') {
    return { status: 'unverified' };
  }
  if (result.ok && result.keyCount > 0) {
    return { status: 'valid', keyCount: result.keyCount, fingerprints: result.fingerprints };
  }
  return { status: 'invalid', error: result.error };
}

function getInitialStandaloneValidation(
  verifyApi: VerifyApi | null,
  wasmLoading: boolean,
  fallbackTrustRootJson: string | undefined,
): TrustRootValidationState {
  if (wasmLoading) {
    return { status: 'loading' };
  }
  if (
    fallbackTrustRootJson === undefined ||
    !verifyApi ||
    typeof verifyApi.validateTrustRoot !== 'function'
  ) {
    return { status: 'unverified' };
  }
  const cached = getCachedTrustRootValidation(verifyApi, fallbackTrustRootJson);
  if (cached !== undefined) {
    return toValidationState(cached);
  }
  return { status: 'loading' };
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
  const profileName =
    trustRootContext?.activeProfile.name ?? catalog.trustRoots.presets.officialName;

  const [standaloneValidation, setStandaloneValidation] = useState<TrustRootValidationState>(() =>
    trustRootContext === null
      ? getInitialStandaloneValidation(verifyApi, wasmLoading, fallbackTrustRootJson)
      : { status: 'unverified' },
  );

  // Only run local validation when rendered standalone outside TrustRootProvider.
  useEffect(() => {
    if (trustRootContext !== null) {
      return;
    }
    if (wasmLoading) {
      setStandaloneValidation({ status: 'loading' });
      return;
    }
    if (
      fallbackTrustRootJson === undefined ||
      !verifyApi ||
      typeof verifyApi.validateTrustRoot !== 'function'
    ) {
      setStandaloneValidation({ status: 'unverified' });
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, fallbackTrustRootJson);
    if (cached !== undefined) {
      setStandaloneValidation(toValidationState(cached));
      return;
    }

    setStandaloneValidation({ status: 'loading' });
    const controller = new AbortController();
    let cancelled = false;
    void validateTrustRootManaged(verifyApi, fallbackTrustRootJson, {
      signal: controller.signal,
    }).then(
      (result) => {
        if (!cancelled && !controller.signal.aborted) {
          setStandaloneValidation(toValidationState(result));
        }
      },
      (error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) {
          return;
        }
        setStandaloneValidation({
          status: 'unverified',
          error: error instanceof Error ? error.message : String(error),
        });
      },
    );

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [trustRootContext, verifyApi, wasmLoading, fallbackTrustRootJson]);

  if (trustRootContext === null && fallbackTrustRootJson === undefined) {
    return null;
  }

  const validationState =
    trustRootContext !== null ? trustRootContext.activeValidation : standaloneValidation;

  const statusBadgeLiveRegion = TRUST_ROOT_STATUS_LIVE_REGION[validationState.status];
  const statusBadgeClassName =
    validationState.status === 'valid'
      ? 'ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums'
      : validationState.status === 'invalid'
        ? 'ovb-pill ovb-pill--compact ovb-pill--error'
        : validationState.status === 'loading'
          ? 'ovb-pill ovb-pill--compact ovb-pill--pending'
          : 'ovb-pill ovb-pill--compact ovb-pill--warning';
  const statusBadgeText =
    validationState.status === 'valid'
      ? catalog.trustRoots.summaryBar.validKeys(validationState.keyCount)
      : validationState.status === 'invalid'
        ? catalog.trustRoots.summaryBar.invalidProfile
        : validationState.status === 'loading'
          ? catalog.trustRoots.summaryBar.validating
          : catalog.trustRoots.summaryBar.unverified;

  const statusBadge = (
    <span
      className={statusBadgeClassName}
      data-testid={`${testIdPrefix}-status`}
      {...statusBadgeLiveRegion}
    >
      {statusBadgeText}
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
              <Button
                type="button"
                variant="secondary"
                size="xs"
                data-testid={`${testIdPrefix}-promote-btn`}
                onClick={() =>
                  trustRootContext.promoteSessionProfile(trustRootContext.activeProfile.id)
                }
              >
                {catalog.trustRoots.summaryBar.savePermanentlyButton}
              </Button>
              {previousProfileId !== null && (
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  data-testid={`${testIdPrefix}-switch-back-btn`}
                  onClick={() => trustRootContext.selectProfile(previousProfileId)}
                >
                  {catalog.trustRoots.summaryBar.switchBackButton}
                </Button>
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
