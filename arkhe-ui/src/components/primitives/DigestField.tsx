import { Check, Copy, Eye, EyeOff, XCircle } from 'lucide-react';
import * as React from 'react';

import { copyToClipboardResult } from '../../app/browser-io';
import { type MessageCatalog, useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import { useLiveAnnouncer } from './LiveAnnouncer';

export type DigestFieldLayout = 'stacked' | 'compact' | 'bar';

export type DigestFieldCopyStatus = 'idle' | 'copied' | 'error';

export type DigestFieldCopyErrorReason = 'unavailable' | 'rejected';

export interface DigestFieldProps {
  /** Cryptographic digest or hash value. Renders `emptyText` without actions when null or empty. */
  value: string | null | undefined;
  /** Human-readable field label used for button `aria-label`s and polite copy announcements. */
  label: string;
  /** Visual layout variant: stacked metadata row, compact table cell, or full-width digest bar. */
  layout?: DigestFieldLayout;
  /** Optional algorithm prefix (e.g. `"blake3"`, `"mmr"`, `"sha256"`). */
  prefix?: string;
  /** Exact value written to the clipboard. Defaults to `value` (or `${prefix}:${value}` in bar layout). */
  copyValue?: string;
  /** Optional custom formatter for the collapsed value. */
  formatCollapsed?: (value: string) => string;
  /** Optional custom formatter for the expanded/full value. */
  formatExpanded?: (value: string) => string;
  /** Whether to render a keyboard-operable reveal toggle (`aria-pressed`). Defaults to `layout !== 'bar'`. */
  revealable?: boolean;
  /** Whether the full digest value starts revealed. Defaults to `false`. */
  defaultRevealed?: boolean;
  /** Highlights the digest and action buttons as mismatched/invalid. */
  mismatch?: boolean;
  /** Visible text for the copy button (used in `'bar'` layout). */
  copyButtonLabel?: string;
  /** Visible text for the copy button after a successful copy (used in `'bar'` layout). */
  copiedButtonLabel?: string;
  /** Optional custom polite live-region announcement on copy success. */
  announcement?: string;
  /** Optional custom assertive live-region announcement on copy failure. */
  errorAnnouncement?: string;
  /** Placeholder text when `value` is null or empty. Defaults to `'—'`. */
  emptyText?: string;
  /** Optional catalog override when rendered outside `<LocaleProvider>`. */
  catalog?: MessageCatalog;
  /** Optional `data-testid` applied to the digest value element. */
  valueTestId?: string;
  /** Optional `data-testid` applied to the reveal toggle button. */
  revealButtonTestId?: string;
  /** Optional `data-testid` applied to the copy button. */
  copyButtonTestId?: string;
  /** Optional extra CSS class on the root container. */
  className?: string;
  /** Optional callback invoked only after the clipboard write succeeds. */
  onCopied?: (copiedText: string) => void;
  /** Optional callback invoked when the clipboard write is unavailable or rejected. */
  onCopyError?: (reason: DigestFieldCopyErrorReason) => void;
}

const COPY_FEEDBACK_MS = 1500;

function defaultFormatCollapsed(value: string, prefix?: string): string {
  if (prefix) {
    if (value.length <= 12) return `${prefix}:${value}`;
    return `${prefix}:${value.slice(0, 4)}…${value.slice(-4)}`;
  }
  if (value.length <= 14) return value;
  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}

/**
 * Shared accessible cryptographic digest primitive (`@arkhe/ui`).
 *
 * Encodes keyboard-operable full-value reveal (`aria-pressed`), safe clipboard
 * copying with fallback handling, and polite live-region announcements via
 * `useLiveAnnouncer` without moving focus (WCAG 2.2 SC 2.1.1 G202, SC 4.1.3 ARIA22).
 */
export function DigestField({
  value,
  label,
  layout = 'stacked',
  prefix,
  copyValue,
  formatCollapsed,
  formatExpanded,
  revealable,
  defaultRevealed = false,
  mismatch = false,
  copyButtonLabel,
  copiedButtonLabel,
  announcement,
  errorAnnouncement,
  emptyText = '—',
  catalog: catalogOverride,
  valueTestId,
  revealButtonTestId,
  copyButtonTestId,
  className,
  onCopied,
  onCopyError,
}: DigestFieldProps) {
  const { catalog: contextCatalog } = useLocale();
  const catalog = catalogOverride ?? contextCatalog;
  const { announce } = useLiveAnnouncer();

  const [isRevealed, setIsRevealed] = React.useState(defaultRevealed);
  const [copyStatus, setCopyStatus] = React.useState<DigestFieldCopyStatus>('idle');
  const mountedRef = React.useRef(true);
  const copyTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const copyRequestSeqRef = React.useRef(0);

  const clearCopyTimer = React.useCallback(() => {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, []);

  const scheduleCopyReset = React.useCallback(() => {
    clearCopyTimer();
    copyTimerRef.current = setTimeout(() => {
      copyTimerRef.current = null;
      if (mountedRef.current) {
        setCopyStatus('idle');
      }
    }, COPY_FEEDBACK_MS);
  }, [clearCopyTimer]);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearCopyTimer();
    };
  }, [clearCopyTimer]);

  const normalizedValue = value && value.length > 0 ? value : null;
  const canReveal = revealable ?? layout !== 'bar';
  const showFull = !canReveal || isRevealed;

  const displayValue = React.useMemo(() => {
    if (!normalizedValue) return emptyText;
    if (showFull) {
      if (formatExpanded) return formatExpanded(normalizedValue);
      if (layout === 'bar' && prefix) return `${prefix}:${normalizedValue}`;
      return normalizedValue;
    }
    if (formatCollapsed) return formatCollapsed(normalizedValue);
    return defaultFormatCollapsed(normalizedValue, prefix);
  }, [normalizedValue, emptyText, showFull, formatExpanded, formatCollapsed, layout, prefix]);

  const clipboardPayload = React.useMemo(() => {
    if (!normalizedValue) return '';
    if (copyValue !== undefined) return copyValue;
    if (layout === 'bar' && prefix) return `${prefix}:${normalizedValue}`;
    return normalizedValue;
  }, [normalizedValue, copyValue, layout, prefix]);

  const resolvedErrorAnnouncement =
    errorAnnouncement ?? catalog.app.ovb.copyErrorAnnouncement(label);

  const handleCopy = React.useCallback(() => {
    if (!normalizedValue) return;
    const seq = ++copyRequestSeqRef.current;
    clearCopyTimer();
    void copyToClipboardResult(clipboardPayload).then((result) => {
      if (!mountedRef.current || copyRequestSeqRef.current !== seq) return;
      if (result.ok) {
        setCopyStatus('copied');
        announce(announcement ?? catalog.app.ovb.copiedAnnouncement(label), 'polite');
        onCopied?.(clipboardPayload);
        scheduleCopyReset();
        return;
      }
      const reason: DigestFieldCopyErrorReason =
        result.reason === 'unavailable' ? 'unavailable' : 'rejected';
      setCopyStatus('error');
      announce(resolvedErrorAnnouncement, 'assertive');
      onCopyError?.(reason);
      scheduleCopyReset();
    });
  }, [
    normalizedValue,
    clearCopyTimer,
    clipboardPayload,
    announce,
    announcement,
    resolvedErrorAnnouncement,
    catalog,
    label,
    onCopied,
    onCopyError,
    scheduleCopyReset,
  ]);

  const toggleReveal = React.useCallback(() => {
    setIsRevealed((prev) => !prev);
  }, []);

  const revealAriaLabel = isRevealed
    ? catalog.app.ovb.hideFullValueAriaLabel(label)
    : catalog.app.ovb.revealFullValueAriaLabel(label);
  const copyAriaLabel = catalog.app.ovb.copyDigestAriaLabel(label);
  const iconSize = layout === 'stacked' ? 15 : 14;
  const isCopied = copyStatus === 'copied';
  const isError = copyStatus === 'error';

  if (layout === 'bar') {
    const visibleCopyText = isCopied
      ? (copiedButtonLabel ?? catalog.app.ovb.copiedLabel)
      : isError
        ? resolvedErrorAnnouncement
        : (copyButtonLabel ?? catalog.app.ovb.copyButton);

    return (
      <div
        className={cn('gguf-digest-bar arkhe-digest-field arkhe-digest-field--bar', className)}
        data-slot="digest-field"
        data-layout="bar"
        data-copy-status={copyStatus}
        data-mismatch={mismatch ? 'true' : undefined}
      >
        <code
          className={cn(
            'gguf-digest-bar__value arkhe-tabular',
            mismatch && 'ovb-mono-code--danger',
          )}
          data-testid={valueTestId}
          title={normalizedValue ? clipboardPayload : undefined}
        >
          {displayValue}
        </code>
        {normalizedValue && (
          <div className="arkhe-digest-field__actions">
            {canReveal && (
              <button
                type="button"
                className={cn('ovb-icon-btn', mismatch && 'ovb-icon-btn--danger')}
                aria-pressed={isRevealed}
                aria-label={revealAriaLabel}
                title={revealAriaLabel}
                data-testid={revealButtonTestId}
                onClick={toggleReveal}
              >
                {isRevealed ? (
                  <EyeOff size={iconSize} strokeWidth={1.75} aria-hidden="true" />
                ) : (
                  <Eye size={iconSize} strokeWidth={1.75} aria-hidden="true" />
                )}
              </button>
            )}
            <button
              type="button"
              className={cn(
                'ovb-btn ovb-btn--compact',
                isError ? 'ovb-btn--danger-outline' : 'ovb-btn--secondary',
              )}
              title={isError ? resolvedErrorAnnouncement : undefined}
              data-copy-status={copyStatus}
              data-testid={copyButtonTestId}
              onClick={handleCopy}
            >
              {isCopied ? (
                <Check size={iconSize} strokeWidth={2} aria-hidden="true" />
              ) : isError ? (
                <XCircle size={iconSize} strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <Copy size={iconSize} strokeWidth={1.75} aria-hidden="true" />
              )}
              <span>{visibleCopyText}</span>
            </button>
          </div>
        )}
      </div>
    );
  }

  const rootClassName =
    layout === 'compact'
      ? cn('arkhe-digest-field arkhe-digest-field--compact', className)
      : cn('ovb-meta-list__value-row arkhe-digest-field arkhe-digest-field--stacked', className);

  const valueClassName = cn(
    'ovb-mono-code arkhe-tabular',
    mismatch && 'ovb-mono-code--danger',
    showFull ? 'ovb-mono-code--expanded' : 'ovb-mono-code--truncate',
  );

  const copyTitle = isCopied
    ? catalog.app.ovb.copiedLabel
    : isError
      ? resolvedErrorAnnouncement
      : copyAriaLabel;

  return (
    <div
      className={rootClassName}
      data-slot="digest-field"
      data-layout={layout}
      data-copy-status={copyStatus}
      data-mismatch={mismatch ? 'true' : undefined}
    >
      <span
        className={valueClassName}
        data-testid={valueTestId}
        title={normalizedValue ?? undefined}
      >
        {displayValue}
      </span>
      {normalizedValue && (
        <div
          className={
            layout === 'stacked' ? 'ovb-meta-list__actions' : 'arkhe-digest-field__actions'
          }
        >
          {canReveal && (
            <button
              type="button"
              className={cn('ovb-icon-btn', mismatch && 'ovb-icon-btn--danger')}
              aria-pressed={isRevealed}
              aria-label={revealAriaLabel}
              title={revealAriaLabel}
              data-testid={revealButtonTestId}
              onClick={toggleReveal}
            >
              {isRevealed ? (
                <EyeOff size={iconSize} strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <Eye size={iconSize} strokeWidth={1.75} aria-hidden="true" />
              )}
            </button>
          )}
          <button
            type="button"
            className={cn('ovb-icon-btn', (mismatch || isError) && 'ovb-icon-btn--danger')}
            aria-label={copyAriaLabel}
            title={copyTitle}
            data-copy-status={copyStatus}
            data-testid={copyButtonTestId}
            onClick={handleCopy}
          >
            {isCopied ? (
              <Check size={iconSize} strokeWidth={2} aria-hidden="true" />
            ) : isError ? (
              <XCircle size={iconSize} strokeWidth={1.75} aria-hidden="true" />
            ) : (
              <Copy size={iconSize} strokeWidth={1.75} aria-hidden="true" />
            )}
          </button>
        </div>
      )}
    </div>
  );
}

DigestField.displayName = 'DigestField';
