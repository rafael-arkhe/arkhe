import { useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { useOptionalTrustRoots } from './TrustRootProvider';
import {
  getCachedTrustRootValidation,
  isAbortError,
  TRUST_ROOT_VALIDATION_DEBOUNCE_MS,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

function countFallbackTrustRootKeys(json: string): number | null {
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return null;
    return parsed.filter((item) => typeof item === 'string' && item.trim().length > 0).length;
  } catch {
    return null;
  }
}

export interface ActiveTrustRootStripProps {
  verifyApi?: VerifyApi | null;
  /** Callback that navigates to the dedicated Trust Roots tab. */
  onOpenTrustRoots?: () => void;
  /** Optional fallback trust root JSON when rendered outside `TrustRootProvider`. */
  fallbackTrustRootJson?: string;
  /** Optional prefix for `data-testid` attributes (default: `'trust-root'`). */
  testIdPrefix?: string;
}

/**
 * Compact read-only summary strip showing the currently active trust root profile,
 * key-count validation badge, and a `Manage profiles` link to the Trust Roots tab.
 */
export function ActiveTrustRootStrip({
  verifyApi = null,
  onOpenTrustRoots,
  fallbackTrustRootJson = '',
  testIdPrefix = 'trust-root',
}: ActiveTrustRootStripProps) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const profileName =
    trustRootContext?.activeProfile.name ?? catalog.trustRoots.presets.officialName;
  const trustRootJson = trustRootContext?.activeProfile.trustRootJson ?? fallbackTrustRootJson;

  const [validation, setValidation] = useState<TrustRootValidation | null>(null);

  useEffect(() => {
    if (!verifyApi || typeof verifyApi.validateTrustRoot !== 'function' || !trustRootJson) {
      setValidation(null);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, trustRootJson);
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
      void validateTrustRootManaged(verifyApi, trustRootJson, { signal: controller.signal }).then(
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
  }, [verifyApi, trustRootJson]);

  const fallbackKeyCount = useMemo(
    () => (trustRootJson ? countFallbackTrustRootKeys(trustRootJson) : null),
    [trustRootJson],
  );

  const statusBadge =
    validation !== null ? (
      <span
        className={`ovb-pill ovb-pill--compact ovb-tabular-nums ${
          validation.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
        }`}
        data-testid={`${testIdPrefix}-active-trust-root-status`}
      >
        {validation.ok
          ? catalog.trustRoots.summaryBar.validKeys(validation.keyCount)
          : catalog.trustRoots.summaryBar.invalidProfile}
      </span>
    ) : fallbackKeyCount !== null ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums"
        data-testid={`${testIdPrefix}-active-trust-root-status`}
      >
        {catalog.trustRoots.summaryBar.validKeys(fallbackKeyCount)}
      </span>
    ) : null;

  return (
    <div className="ovb-trust-root-strip" data-testid={`${testIdPrefix}-active-trust-root-strip`}>
      <div className="ovb-trust-root-strip__info">
        <KeyRound
          size={16}
          strokeWidth={1.75}
          className="ovb-trust-root-strip__icon"
          aria-hidden="true"
        />
        <span className="ovb-trust-root-strip__text">
          {catalog.trustRoots.summaryBar.label}{' '}
          <strong
            className="ovb-trust-root-strip__name"
            data-testid={`${testIdPrefix}-active-trust-root-name`}
          >
            {profileName}
          </strong>
        </span>
        {statusBadge}
      </div>
      {onOpenTrustRoots && (
        <button
          type="button"
          className="ovb-trust-root-strip__action"
          data-testid={`${testIdPrefix}-active-trust-root-manage-btn`}
          onClick={onOpenTrustRoots}
        >
          {catalog.trustRoots.summaryBar.manageButton}
        </button>
      )}
    </div>
  );
}
