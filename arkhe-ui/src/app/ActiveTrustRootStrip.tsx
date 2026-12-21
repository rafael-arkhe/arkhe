import {
  Button,
  createEpistemicTauRecord,
  EpistemicTauBadge,
  type EpistemicTauRecord,
  useLocale,
} from '@arkhe/ui';
import { FlaskConical, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';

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
 * badge de validação da raiz de confiança.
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

/**
 * Origem epistêmica do veredito exibido na faixa de raiz de confiança:
 * - `exploratory_forecast`: previsão exploratória ou não assinada (sem lastro pré-registrado).
 * - `signed_prereg_verdict`: veredito respaldado por protocolo pré-registrado com digest e assinatura.
 */
export type EpistemicVerdictOrigin =
  | { readonly kind: 'exploratory_forecast' }
  | {
      readonly kind: 'signed_prereg_verdict';
      readonly preregDigest: string;
      readonly signatureVerified: boolean;
    };

export type ResolvedVerdictOriginKind = 'exploratory_forecast' | 'signed_prereg_verdict';

/**
 * Resolve de forma fail-closed a origem epistêmica do veredito.
 * Qualquer origem ausente, com `signatureVerified !== true` ou sem digest
 * pré-registrado degrada explicitamente para `exploratory_forecast`.
 */
export function resolveEpistemicVerdictOrigin(
  origin: EpistemicVerdictOrigin | null | undefined,
): ResolvedVerdictOriginKind {
  if (
    origin?.kind === 'signed_prereg_verdict' &&
    origin.signatureVerified === true &&
    typeof origin.preregDigest === 'string' &&
    origin.preregDigest.trim().length > 0
  ) {
    return 'signed_prereg_verdict';
  }
  return 'exploratory_forecast';
}

/**
 * Estado do envelope operacional vinculado à carga verificada pela raiz de confiança.
 * Quando em `breached_hold`, a interface deve reter a confiança em estado epistêmico `HOLD`
 * e sobrepor visualmente qualquer indicador verde de chaves válidas.
 */
export interface OperationalEnvelopeState {
  readonly status: 'within_envelope' | 'breached_hold';
  readonly breachReason?: string;
  readonly workloadId?: string;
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
  /**
   * Origem epistêmica do veredito (`exploratory_forecast` vs. `signed_prereg_verdict`).
   * Comportamento fail-closed: quando ausente ou com `signatureVerified !== true`,
   * degrada explicitamente para o selo `Exploratório / Não Assinado`.
   */
  verdictOrigin?: EpistemicVerdictOrigin | null;
  /** Estado do envelope operacional da carga verificada (sinaliza violação em estado `HOLD`). */
  operationalEnvelope?: OperationalEnvelopeState;
  testIdPrefix?: string;
}

function isDomainParityList(
  value: readonly DomainParityBadgeProps[] | DomainParityBadgeProps,
): value is readonly DomainParityBadgeProps[] {
  return Array.isArray(value);
}

function normalizeDomainParityEntries(
  domainParity: ActiveTrustRootStripProps['domainParity'],
): readonly DomainParityBadgeProps[] {
  if (!domainParity) {
    return [];
  }
  return isDomainParityList(domainParity) ? domainParity : [domainParity];
}

function isValidParityFloor(value: number | null | undefined): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100;
}

function formatParityFloorPtBr(floor: number): string {
  const formatted = Number.isInteger(floor) ? String(floor) : floor.toFixed(1).replace('.', ',');
  return `${formatted}%`;
}

interface ResolvedDomainParitySummary {
  readonly status: 'verified' | 'jagged-frontier' | 'unverified';
  readonly hasJaggedFrontier: boolean;
  readonly badgeClassName: string;
  readonly badgeText: string;
  readonly tooltipText: string;
}

function resolveDomainParitySummary(
  domainParity: ActiveTrustRootStripProps['domainParity'],
): ResolvedDomainParitySummary {
  const entries = normalizeDomainParityEntries(domainParity);
  if (entries.length === 0) {
    return {
      status: 'unverified',
      hasJaggedFrontier: false,
      badgeClassName: 'ovb-pill ovb-pill--compact ovb-pill--warning',
      badgeText: 'Paridade por domínio: NÃO VERIFICADO',
      tooltipText:
        'Resumo de paridade humana por domínio: NÃO VERIFICADO — dados de paridade indisponíveis; não inferir paridade nominal.',
    };
  }

  let hasInvalidEntry = false;
  let hasJaggedFrontier = false;
  let minFloor = Number.POSITIVE_INFINITY;
  const detailLines: string[] = [];

  for (const entry of entries) {
    const domainName = entry.domain.trim() || 'Domínio sem identificação';
    const hasValidDomain = entry.domain.trim().length > 0;
    const floorValid = isValidParityFloor(entry.parityFloor);
    const noteSuffix = entry.jaggedFrontierNote?.trim()
      ? ` (${entry.jaggedFrontierNote.trim()})`
      : '';
    const jaggedSuffix = entry.jaggedFrontier
      ? ` — ATENÇÃO: jagged frontier conhecido${noteSuffix}`
      : '';

    if (entry.jaggedFrontier) {
      hasJaggedFrontier = true;
    }

    if (hasValidDomain && floorValid) {
      if (entry.parityFloor < minFloor) {
        minFloor = entry.parityFloor;
      }
      detailLines.push(
        `• ${domainName}: piso de ${formatParityFloorPtBr(entry.parityFloor)} vs. humano competente${jaggedSuffix}`,
      );
    } else {
      hasInvalidEntry = true;
      detailLines.push(
        `• ${domainName}: NÃO VERIFICADO (dados de paridade indisponíveis; não inferir paridade nominal)${jaggedSuffix}`,
      );
    }
  }

  const tooltipText = `Resumo de paridade humana por domínio:\n${detailLines.join('\n')}`;

  if (hasInvalidEntry || !Number.isFinite(minFloor)) {
    return {
      status: 'unverified',
      hasJaggedFrontier,
      badgeClassName: 'ovb-pill ovb-pill--compact ovb-pill--warning',
      badgeText: hasJaggedFrontier
        ? 'Paridade por domínio: NÃO VERIFICADO · jagged frontier'
        : 'Paridade por domínio: NÃO VERIFICADO',
      tooltipText,
    };
  }

  const floorLabel = formatParityFloorPtBr(minFloor);
  const scopeLabel = entries.length === 1 ? entries[0].domain.trim() : `${entries.length} domínios`;
  const jaggedLabel = hasJaggedFrontier ? ' · jagged frontier' : '';

  return {
    status: hasJaggedFrontier ? 'jagged-frontier' : 'verified',
    hasJaggedFrontier,
    badgeClassName: hasJaggedFrontier
      ? 'ovb-pill ovb-pill--compact ovb-pill--warning ovb-tabular-nums'
      : 'ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums',
    badgeText: `Paridade (${scopeLabel}): piso ${floorLabel}${jaggedLabel}`,
    tooltipText,
  };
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

const DEFAULT_ENVELOPE_BREACH_REASON =
  'Violação de envelope operacional detectada; validação retida em estado epistêmico HOLD.';

/**
 * Resolve de forma fail-closed o estado epistêmico `τ` da faixa de raiz de confiança
 * a partir do envelope operacional, validação das chaves e origem do veredito.
 */
export function resolveTrustRootEpistemicTau(params: {
  readonly operationalEnvelope?: OperationalEnvelopeState;
  readonly validationState: TrustRootValidationState;
  readonly verdictOrigin?: EpistemicVerdictOrigin | null;
}): EpistemicTauRecord {
  const { operationalEnvelope, validationState, verdictOrigin } = params;
  const workloadId = operationalEnvelope?.workloadId?.trim() || null;

  if (operationalEnvelope?.status === 'breached_hold') {
    return createEpistemicTauRecord({
      state: 'HOLD',
      justificationPtBr: operationalEnvelope.breachReason?.trim() || DEFAULT_ENVELOPE_BREACH_REASON,
      provenance: {
        source: 'trust-root-strip',
        workloadId,
        cryptographicallyVerified: false,
      },
    });
  }

  if (validationState.status === 'invalid') {
    return createEpistemicTauRecord({
      state: 'NAO_DEMONSTRADO',
      justificationPtBr:
        validationState.error?.trim() ||
        'Perfil de raiz de confiança inválido; verificação não demonstrada.',
      provenance: {
        source: 'trust-root-strip',
        workloadId,
        cryptographicallyVerified: false,
      },
    });
  }

  const resolvedOrigin = resolveEpistemicVerdictOrigin(verdictOrigin);
  if (
    validationState.status === 'valid' &&
    resolvedOrigin === 'signed_prereg_verdict' &&
    verdictOrigin?.kind === 'signed_prereg_verdict'
  ) {
    return createEpistemicTauRecord({
      state: 'VERIFICADO',
      justificationPtBr:
        'Raiz de confiança válida e veredito respaldado por pré-registro assinado.',
      provenance: {
        source: 'trust-root-strip',
        receiptDigest: verdictOrigin.preregDigest.trim(),
        workloadId,
        cryptographicallyVerified: true,
      },
    });
  }

  return createEpistemicTauRecord({
    state: 'INDETERMINATE',
    justificationPtBr:
      validationState.status === 'loading'
        ? 'Validação criptográfica da raiz de confiança em andamento.'
        : 'Origem exploratória sem pré-registro assinado ou raiz de confiança ainda não verificada.',
    provenance: {
      source: 'trust-root-strip',
      workloadId,
      cryptographicallyVerified: false,
    },
  });
}

function renderOperationalEnvelopeSlot(params: {
  operationalEnvelope?: OperationalEnvelopeState;
  epistemicTau: EpistemicTauRecord;
  overridden: boolean;
  isSessionProfile: boolean;
  sessionScopeNote: string;
  testIdPrefix: string;
}): ReactNode {
  const {
    operationalEnvelope,
    epistemicTau,
    overridden,
    isSessionProfile,
    sessionScopeNote,
    testIdPrefix,
  } = params;

  if (operationalEnvelope?.status === 'breached_hold') {
    const breachReason = operationalEnvelope.breachReason?.trim() || DEFAULT_ENVELOPE_BREACH_REASON;
    const workloadId = operationalEnvelope.workloadId?.trim();

    return (
      <div
        className="ovb-trust-root-strip__envelope-banner"
        data-testid={`${testIdPrefix}-envelope-hold-banner`}
        role="alert"
        aria-live="assertive"
        aria-atomic="true"
      >
        <div className="ovb-trust-root-strip__envelope-header">
          <ShieldAlert
            size={16}
            strokeWidth={1.75}
            className="ovb-trust-root-strip__envelope-icon"
            aria-hidden="true"
          />
          <span
            className="ovb-pill ovb-pill--compact ovb-pill--error"
            data-testid={`${testIdPrefix}-envelope-hold-badge`}
          >
            HOLD · ENVELOPE VIOLADO
          </span>
          <EpistemicTauBadge
            record={epistemicTau}
            compact
            data-testid={`${testIdPrefix}-epistemic-tau`}
          />
          {workloadId && (
            <span
              className="ovb-trust-root-strip__envelope-workload"
              data-testid={`${testIdPrefix}-envelope-hold-workload`}
            >
              Carga afetada:{' '}
              <code className="ovb-trust-root-strip__envelope-workload-id">{workloadId}</code>
            </span>
          )}
        </div>
        <p
          className="ovb-trust-root-strip__envelope-reason"
          data-testid={`${testIdPrefix}-envelope-hold-reason`}
        >
          {breachReason}
        </p>
      </div>
    );
  }

  if (!overridden && isSessionProfile) {
    return (
      <p className="ovb-trust-root-strip__note" data-testid={`${testIdPrefix}-session-note`}>
        {sessionScopeNote}
      </p>
    );
  }

  return null;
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
  domainParity,
  verdictOrigin,
  operationalEnvelope,
  testIdPrefix = 'active-trust-root',
}: ActiveTrustRootStripProps) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const parityTooltipId = `${useId()}-domain-parity-tooltip`;
  const [parityOpen, setParityOpen] = useState(false);
  const parityContainerRef = useRef<HTMLSpanElement | null>(null);
  const parityTriggerRef = useRef<HTMLButtonElement | null>(null);
  const profileName =
    trustRootContext?.activeProfile.name ?? catalog.trustRoots.presets.officialName;

  useEffect(() => {
    if (!parityOpen) {
      return;
    }

    const handlePointerDown = (event: MouseEvent) => {
      if (
        parityContainerRef.current &&
        event.target instanceof Node &&
        !parityContainerRef.current.contains(event.target)
      ) {
        setParityOpen(false);
      }
    };

    const handleFocusIn = (event: FocusEvent) => {
      if (
        parityContainerRef.current &&
        event.target instanceof Node &&
        !parityContainerRef.current.contains(event.target)
      ) {
        setParityOpen(false);
      }
    };

    const handleDocumentKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setParityOpen(false);
        parityTriggerRef.current?.focus();
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('focusin', handleFocusIn);
    document.addEventListener('keydown', handleDocumentKeyDown);

    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('focusin', handleFocusIn);
      document.removeEventListener('keydown', handleDocumentKeyDown);
    };
  }, [parityOpen]);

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

  const paritySummary = resolveDomainParitySummary(domainParity);
  const handleParityTriggerKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === 'Escape') {
      if (parityOpen) {
        event.preventDefault();
        event.stopPropagation();
        setParityOpen(false);
      }
      return;
    }
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setParityOpen((prev) => !prev);
    }
  };

  const resolvedVerdictOrigin = resolveEpistemicVerdictOrigin(verdictOrigin);
  const isSignedPreregVerdict = resolvedVerdictOrigin === 'signed_prereg_verdict';
  const signedPreregDigest =
    isSignedPreregVerdict && verdictOrigin?.kind === 'signed_prereg_verdict'
      ? verdictOrigin.preregDigest.trim()
      : null;
  const epistemicTau = resolveTrustRootEpistemicTau({
    operationalEnvelope,
    validationState,
    verdictOrigin,
  });

  const profileStatusBadges = (
    <>
      <span
        className={statusBadgeClassName}
        data-testid={`${testIdPrefix}-status`}
        {...statusBadgeLiveRegion}
      >
        {statusBadgeText}
      </span>
      <EpistemicTauBadge
        record={epistemicTau}
        compact
        data-testid={`${testIdPrefix}-epistemic-tau`}
      />
      {isSignedPreregVerdict ? (
        <span
          className="ovb-pill ovb-pill--compact ovb-pill--verified"
          data-testid={`${testIdPrefix}-verdict-origin`}
          data-verdict-origin="signed_prereg_verdict"
          data-prereg-digest={signedPreregDigest ?? undefined}
          title={signedPreregDigest ?? undefined}
        >
          <ShieldCheck size={12} strokeWidth={2} aria-hidden="true" />
          {catalog.trustRoots.summaryBar.signedPreregVerdictOrigin}
        </span>
      ) : (
        <span
          className="ovb-pill ovb-pill--compact ovb-pill--warning"
          data-testid={`${testIdPrefix}-verdict-origin`}
          data-verdict-origin="exploratory_forecast"
        >
          <FlaskConical size={12} strokeWidth={2} aria-hidden="true" />
          {catalog.trustRoots.summaryBar.exploratoryVerdictOrigin}
        </span>
      )}
      <span ref={parityContainerRef} className="ovb-trust-root-strip__parity">
        <button
          ref={parityTriggerRef}
          type="button"
          className={`${paritySummary.badgeClassName} ovb-trust-root-strip__parity-trigger`}
          data-testid={`${testIdPrefix}-domain-parity`}
          data-parity-status={paritySummary.status}
          data-jagged-frontier={paritySummary.hasJaggedFrontier ? 'true' : 'false'}
          aria-expanded={parityOpen}
          aria-controls={parityTooltipId}
          onClick={() => setParityOpen((prev) => !prev)}
          onKeyDown={handleParityTriggerKeyDown}
        >
          {paritySummary.badgeText}
        </button>
        <span
          id={parityTooltipId}
          className="ovb-trust-root-strip__parity-tooltip"
          data-testid={`${testIdPrefix}-domain-parity-tooltip`}
          hidden={!parityOpen}
        >
          {paritySummary.tooltipText}
        </span>
      </span>
    </>
  );

  const isSessionProfile = Boolean(
    trustRootContext?.sessionProfiles.some(
      (profile) => profile.id === trustRootContext.activeProfile.id,
    ),
  );
  const previousProfileId = trustRootContext?.previousProfileId ?? null;
  const isEnvelopeBreached = operationalEnvelope?.status === 'breached_hold';

  return (
    <div
      className={`ovb-trust-root-strip${isSessionProfile ? ' ovb-trust-root-strip--session' : ''}${overridden ? ' ovb-trust-root-strip--overridden' : ''}${isEnvelopeBreached ? ' ovb-trust-root-strip--envelope-breached' : ''}`}
      data-testid={`${testIdPrefix}-strip`}
      data-overridden={overridden ? 'true' : undefined}
      data-envelope-status={operationalEnvelope?.status ?? 'within_envelope'}
      data-epistemic-tau={epistemicTau.state}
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
          {!overridden && !isEnvelopeBreached && profileStatusBadges}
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
      {renderOperationalEnvelopeSlot({
        operationalEnvelope,
        epistemicTau,
        overridden,
        isSessionProfile,
        sessionScopeNote: catalog.trustRoots.summaryBar.sessionScopeNote,
        testIdPrefix,
      })}
    </div>
  );
}
