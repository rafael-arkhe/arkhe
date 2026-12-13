import { DiagnosticText } from '@arkhe/ui';
import { Check, ChevronDown, ChevronRight, Copy, X } from 'lucide-react';
import { useMemo } from 'react';

import type { MessageCatalog } from '../i18n/types';
import { resolveOvbCheckLabel, resolveOvbDiagnostic } from './ovb-diagnostics';
import { resolveOvbPhaseLabel } from './ovb-phase-label';
import type { OvbPhaseReport, OvbReceiptSummary } from './verify-protocol';

export interface OvbPhaseAccordionProps {
  phases: readonly OvbPhaseReport[];
  receipts: readonly OvbReceiptSummary[];
  receiptCount: number;
  expandedPhases: ReadonlySet<number>;
  failedOnlyReceipts: boolean;
  copiedKey: string | null;
  catalog: MessageCatalog;
  failTone?: 'warning' | 'error';
  onTogglePhase: (phaseNumber: number) => void;
  onToggleFailedOnly: (checked: boolean) => void;
  onCopy: (key: string, value: string, label: string) => void;
}

function formatReceiptIndex(index: number): string {
  return `#${String(index + 1).padStart(2, '0')}`;
}

function formatShortReceiptHex(hex: string): string {
  if (hex.length <= 16) return `blake3:${hex}`;
  return `blake3:${hex.slice(0, 8)}…${hex.slice(-6)}`;
}

export function OvbPhaseAccordion({
  phases,
  receipts,
  receiptCount,
  expandedPhases,
  failedOnlyReceipts,
  copiedKey,
  catalog,
  failTone = 'error',
  onTogglePhase,
  onToggleFailedOnly,
  onCopy,
}: OvbPhaseAccordionProps) {
  const visibleReceipts = useMemo(
    () => (failedOnlyReceipts ? receipts.filter((r) => !r.ok) : receipts),
    [receipts, failedOnlyReceipts],
  );

  return (
    <ol className="ovb-phases" data-testid="ovb-phases-list">
      {phases.map((phase) => {
        const isExpanded = expandedPhases.has(phase.number);
        const panelId = `ovb-phase-panel-${phase.number}`;
        const failText =
          phase.key === 'final_verdict'
            ? catalog.app.ovb.phaseRejected
            : catalog.app.ovb.phaseFailed;
        const isReceiptsPhase = phase.key === 'afir_receipts';

        return (
          <li
            key={phase.key}
            className={`ovb-phase ${isExpanded ? 'ovb-phase--expanded' : ''} ${
              !phase.ok ? 'ovb-phase--failed' : ''
            }`}
            data-testid={`ovb-phase-${phase.number}`}
            data-ok={String(phase.ok)}
          >
            <button
              type="button"
              className="ovb-phase__trigger"
              aria-expanded={isExpanded}
              aria-controls={panelId}
              data-testid={`ovb-phase-${phase.number}-toggle`}
              onClick={() => onTogglePhase(phase.number)}
            >
              <span className="ovb-phase__heading">
                <span className="ovb-phase__chevron" aria-hidden="true">
                  {isExpanded ? (
                    <ChevronDown size={16} strokeWidth={2} />
                  ) : (
                    <ChevronRight size={16} strokeWidth={2} />
                  )}
                </span>
                <span
                  className={`ovb-phase__label ${
                    phase.key === 'final_verdict' || !phase.ok ? 'ovb-phase__label--strong' : ''
                  }`}
                >
                  {resolveOvbPhaseLabel(phase, receiptCount, catalog).node}
                </span>
              </span>

              <span className="ovb-phase__status">
                <span className={`ovb-mono-muted ${!phase.ok ? 'ovb-mono-code--danger' : ''}`}>
                  {phase.passedChecks}/{phase.totalChecks}
                </span>
                <span
                  className={`ovb-pill ovb-pill--compact ${
                    phase.ok ? 'ovb-pill--verified' : `ovb-pill--${failTone}`
                  }`}
                >
                  {phase.ok ? (
                    <Check size={12} strokeWidth={2.25} aria-hidden="true" />
                  ) : (
                    <X size={12} strokeWidth={2.25} aria-hidden="true" />
                  )}
                  <span>{phase.ok ? catalog.app.ovb.phasePassed : failText}</span>
                </span>
              </span>
            </button>

            {isExpanded &&
              (() => {
                const resolvedPhaseError = !phase.ok
                  ? resolveOvbDiagnostic(
                      { code: phase.code, params: phase.params, message: phase.error },
                      catalog,
                    )
                  : null;

                return (
                  <div
                    id={panelId}
                    className="ovb-phase__panel"
                    data-testid={`ovb-phase-${phase.number}-panel`}
                  >
                    {resolvedPhaseError && (
                      <div
                        className={`ovb-phase__error ${
                          failTone === 'warning' ? 'ovb-phase__error--warning' : ''
                        }`}
                        role="status"
                      >
                        <span className="ovb-phase__error-text">
                          {resolvedPhaseError.isFallback ? (
                            <DiagnosticText message={resolvedPhaseError.text} catalog={catalog} />
                          ) : (
                            resolvedPhaseError.node
                          )}
                        </span>
                        {resolvedPhaseError.code && (
                          <span className="ovb-diag-ref">
                            <code
                              className="ovb-diag-code"
                              data-testid={`ovb-phase-${phase.number}-code`}
                            >
                              {resolvedPhaseError.code}
                            </code>
                          </span>
                        )}
                      </div>
                    )}

                    {(phase.checks ?? []).length > 0 ? (
                      <ul
                        className="ovb-checks-list"
                        data-testid={`ovb-phase-${phase.number}-checks`}
                      >
                        {(phase.checks ?? []).map((check) => {
                          const resolvedCheckLabel = resolveOvbCheckLabel(check, catalog);
                          const resolvedDetail = resolveOvbDiagnostic(
                            { code: check.code, params: check.params, message: check.detail },
                            catalog,
                          );
                          const diagCode = resolvedDetail?.code ?? check.code ?? null;

                          return (
                            <li
                              key={check.id}
                              className={`ovb-check-row ${
                                check.ok ? 'ovb-check-row--passed' : 'ovb-check-row--failed'
                              }`}
                              data-testid={`ovb-check-${check.id}`}
                              data-ok={String(check.ok)}
                            >
                              <div className="ovb-check-row__main">
                                <span className="ovb-check-row__id">{check.id}</span>
                                <span className="ovb-check-row__label">
                                  {resolvedCheckLabel.node}
                                </span>
                                <span
                                  className={`ovb-check-row__status ${
                                    check.ok
                                      ? 'ovb-check-row__status--passed'
                                      : 'ovb-check-row__status--failed'
                                  }`}
                                >
                                  {check.ok
                                    ? catalog.app.ovb.checkPassed
                                    : catalog.app.ovb.checkFailed}
                                </span>
                              </div>
                              {(resolvedDetail || diagCode) && (
                                <div className="ovb-check-row__detail-row">
                                  {resolvedDetail && (
                                    <p className="ovb-check-row__detail">
                                      {resolvedDetail.isFallback ? (
                                        <DiagnosticText
                                          message={resolvedDetail.text}
                                          catalog={catalog}
                                        />
                                      ) : (
                                        resolvedDetail.node
                                      )}
                                    </p>
                                  )}
                                  {diagCode && (
                                    <span className="ovb-diag-ref">
                                      <code className="ovb-diag-code">{diagCode}</code>
                                    </span>
                                  )}
                                </div>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      !resolvedPhaseError && (
                        <p className="ovb-text-muted">{catalog.app.ovb.noChecksInPhase}</p>
                      )
                    )}

                    {isReceiptsPhase && receipts.length > 0 && (
                      <div className="ovb-receipts" data-testid="ovb-receipts-inspector">
                        <div className="ovb-receipts__toolbar">
                          <span className="ovb-text-muted" data-testid="ovb-receipts-summary">
                            {catalog.app.ovb.receiptsSectionSummary(
                              visibleReceipts.length,
                              receipts.length,
                            )}
                          </span>
                          <label className="ovb-receipts__filter">
                            <input
                              type="checkbox"
                              checked={failedOnlyReceipts}
                              data-testid="ovb-receipts-failed-only"
                              onChange={(event) => onToggleFailedOnly(event.target.checked)}
                            />
                            <span>{catalog.app.ovb.receiptsFailedOnlyLabel}</span>
                          </label>
                        </div>

                        {visibleReceipts.length === 0 ? (
                          <p className="ovb-text-muted" data-testid="ovb-receipts-empty">
                            {catalog.app.ovb.receiptsAllPassedEmpty}
                          </p>
                        ) : (
                          <ul className="ovb-receipts-list">
                            {visibleReceipts.map((receipt) => {
                              const actualKey = `receipt-actual-${receipt.index}`;
                              const expectedKey = `receipt-expected-${receipt.index}`;
                              const hasMismatch =
                                receipt.expectedBlake3Hex !== null &&
                                receipt.expectedBlake3Hex !== receipt.blake3Hex;
                              const receiptTag = `${formatReceiptIndex(receipt.index)} ${receipt.path}`;

                              return (
                                <li
                                  key={receipt.index}
                                  className={`ovb-receipt-row ${
                                    receipt.ok
                                      ? 'ovb-receipt-row--passed'
                                      : 'ovb-receipt-row--failed'
                                  }`}
                                  data-testid={`ovb-receipt-${receipt.index}`}
                                  data-ok={String(receipt.ok)}
                                >
                                  <div className="ovb-receipt-row__header">
                                    <div className="ovb-receipt-row__identity">
                                      <span className="ovb-receipt-row__index">
                                        {formatReceiptIndex(receipt.index)}
                                      </span>
                                      <span className="ovb-receipt-row__path">{receipt.path}</span>
                                      {receipt.receiptId && (
                                        <span className="ovb-receipt-row__id">
                                          {receipt.receiptId}
                                        </span>
                                      )}
                                    </div>
                                    <span
                                      className={`ovb-pill ovb-pill--compact ${
                                        receipt.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                                      }`}
                                    >
                                      {receipt.ok
                                        ? catalog.app.ovb.checkPassed
                                        : catalog.app.ovb.checkFailed}
                                    </span>
                                  </div>

                                  <div className="ovb-receipt-row__digests">
                                    {receipt.expectedBlake3Hex !== null && (
                                      <div className="ovb-receipt-digest">
                                        <div className="ovb-receipt-digest__text">
                                          <span className="ovb-receipt-digest__label">
                                            {catalog.app.ovb.receiptExpectedLabel}:
                                          </span>
                                          <code
                                            className={`ovb-receipt-digest__value ${
                                              hasMismatch
                                                ? 'ovb-receipt-digest__value--expected'
                                                : ''
                                            }`}
                                            title={`blake3:${receipt.expectedBlake3Hex}`}
                                            data-testid={`ovb-receipt-expected-${receipt.index}`}
                                          >
                                            {receipt.ok
                                              ? formatShortReceiptHex(receipt.expectedBlake3Hex)
                                              : `blake3:${receipt.expectedBlake3Hex}`}
                                          </code>
                                        </div>
                                        <button
                                          type="button"
                                          className="ovb-icon-btn"
                                          data-testid={`btn-copy-receipt-expected-${receipt.index}`}
                                          aria-label={catalog.app.ovb.copyDigestAriaLabel(
                                            `${receiptTag} (${catalog.app.ovb.receiptExpectedLabel})`,
                                          )}
                                          title={catalog.app.ovb.copyDigestAriaLabel(
                                            `${receiptTag} (${catalog.app.ovb.receiptExpectedLabel})`,
                                          )}
                                          onClick={() =>
                                            onCopy(
                                              expectedKey,
                                              receipt.expectedBlake3Hex ?? '',
                                              `${receiptTag} (${catalog.app.ovb.receiptExpectedLabel})`,
                                            )
                                          }
                                        >
                                          {copiedKey === expectedKey ? (
                                            <Check size={14} strokeWidth={2} aria-hidden="true" />
                                          ) : (
                                            <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                                          )}
                                        </button>
                                      </div>
                                    )}

                                    <div
                                      className={`ovb-receipt-digest ${
                                        hasMismatch || !receipt.ok
                                          ? 'ovb-receipt-digest--mismatch'
                                          : ''
                                      }`}
                                    >
                                      <div className="ovb-receipt-digest__text">
                                        <span className="ovb-receipt-digest__label">
                                          {catalog.app.ovb.receiptActualLabel}:
                                        </span>
                                        <code
                                          className={`ovb-receipt-digest__value ${
                                            hasMismatch || !receipt.ok
                                              ? 'ovb-receipt-digest__value--error'
                                              : ''
                                          }`}
                                          title={`blake3:${receipt.blake3Hex}`}
                                          data-testid={`ovb-receipt-actual-${receipt.index}`}
                                        >
                                          {receipt.ok
                                            ? formatShortReceiptHex(receipt.blake3Hex)
                                            : `blake3:${receipt.blake3Hex}`}
                                        </code>
                                      </div>
                                      <button
                                        type="button"
                                        className="ovb-icon-btn"
                                        data-testid={`btn-copy-receipt-actual-${receipt.index}`}
                                        aria-label={catalog.app.ovb.copyDigestAriaLabel(
                                          `${receiptTag} (${catalog.app.ovb.receiptActualLabel})`,
                                        )}
                                        title={catalog.app.ovb.copyDigestAriaLabel(
                                          `${receiptTag} (${catalog.app.ovb.receiptActualLabel})`,
                                        )}
                                        onClick={() =>
                                          onCopy(
                                            actualKey,
                                            receipt.blake3Hex,
                                            `${receiptTag} (${catalog.app.ovb.receiptActualLabel})`,
                                          )
                                        }
                                      >
                                        {copiedKey === actualKey ? (
                                          <Check size={14} strokeWidth={2} aria-hidden="true" />
                                        ) : (
                                          <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                                        )}
                                      </button>
                                    </div>
                                  </div>

                                  {(() => {
                                    const resolvedReceiptError = resolveOvbDiagnostic(
                                      {
                                        code: receipt.code,
                                        params: receipt.params,
                                        message: receipt.error,
                                      },
                                      catalog,
                                    );
                                    if (!resolvedReceiptError) return null;
                                    return (
                                      <div className="ovb-receipt-row__error-row">
                                        <p
                                          className="ovb-receipt-row__error"
                                          data-testid={`ovb-receipt-error-${receipt.index}`}
                                        >
                                          {resolvedReceiptError.isFallback ? (
                                            <DiagnosticText
                                              message={resolvedReceiptError.text}
                                              catalog={catalog}
                                            />
                                          ) : (
                                            resolvedReceiptError.node
                                          )}
                                        </p>
                                        {resolvedReceiptError.code && (
                                          <span className="ovb-diag-ref">
                                            <code className="ovb-diag-code">
                                              {resolvedReceiptError.code}
                                            </code>
                                          </span>
                                        )}
                                      </div>
                                    );
                                  })()}
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}
          </li>
        );
      })}
    </ol>
  );
}
