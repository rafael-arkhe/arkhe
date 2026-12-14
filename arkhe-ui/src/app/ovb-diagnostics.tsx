import { LangText } from '@arkhe/ui';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';

import type { MessageCatalog } from '../i18n/types';
import { getOvbDiagnosticDocsUrl } from './docs-links';
import type { OvbCheckReport } from './verify-protocol';

export interface ResolvedOvbText {
  /** Plain localized text for aria-labels and string contexts. */
  text: string;
  /** Structured diagnostic code when present (e.g., OVB_DIGEST_MISMATCH). */
  code: string | null;
  /** True when falling back to canonical English text emitted by WASM. */
  isFallback: boolean;
  /** Ready-to-render React node (wraps unmapped English fallback in `<LangText lang="en">`). */
  node: ReactNode;
  /** Documentation link anchored to the OVB spec when a diagnostic code is present. */
  docsUrl?: string;
}

const RECEIPT_LABEL_RE = /^(?:Receipt|Recibo)\s+(.+?)\s+\(([^)]+)\):/;

/**
 * Resolves the localized label of an individual OVB verification check.
 *
 * Uses `catalog.app.ovb.checks[check.id]` for static checks, `receiptCheckLabel`
 * for per-receipt Phase 8 checks, and wraps any unknown canonical English label
 * in `<LangText lang="en">` per WCAG 2.2 SC 3.1.2.
 */
export function resolveOvbCheckLabel(
  check: Pick<OvbCheckReport, 'id' | 'label' | 'code' | 'params'>,
  catalog: MessageCatalog,
): ResolvedOvbText {
  const code = check.code ?? null;
  const docsUrl = code ? getOvbDiagnosticDocsUrl(code) : undefined;

  if (check.id.startsWith('8.')) {
    if (check.code === 'OVB_NO_AFIR_RECEIPTS') {
      const text = catalog.app.ovb.checks['8.1_empty'];
      if (text) {
        return { text, code, isFallback: false, node: text, docsUrl };
      }
    }
    const match = RECEIPT_LABEL_RE.exec(check.label);
    const receiptId = check.params?.receipt_id ?? match?.[1];
    const path = check.params?.path ?? match?.[2];
    if (receiptId && path) {
      const text = catalog.app.ovb.receiptCheckLabel(receiptId, path);
      return { text, code, isFallback: false, node: text, docsUrl };
    }
  }

  if (Object.hasOwn(catalog.app.ovb.checks, check.id)) {
    const text = catalog.app.ovb.checks[check.id];
    if (text) {
      return { text, code, isFallback: false, node: text, docsUrl };
    }
  }

  return {
    text: check.label,
    code,
    isFallback: true,
    node: <LangText lang="en">{check.label}</LangText>,
    docsUrl,
  };
}

/**
 * Resolves a localized diagnostic message from an OVB structured code and params
 * (phase error, check detail, receipt error, or top-level report error).
 *
 * Wraps any unrecognized fallback message in `<LangText lang="en">` per
 * WCAG 2.2 SC 3.1.2.
 */
export function resolveOvbDiagnostic(
  input: {
    code?: string | null;
    params?: Record<string, string> | null;
    message?: string | null;
  },
  catalog: MessageCatalog,
): ResolvedOvbText | null {
  const code = input.code ?? null;
  const docsUrl = code ? getOvbDiagnosticDocsUrl(code) : undefined;
  if (code && Object.hasOwn(catalog.app.ovb.diagnostics, code)) {
    const resolver = catalog.app.ovb.diagnostics[code];
    if (resolver) {
      const text = resolver(input.params ?? {});
      return { text, code, isFallback: false, node: text, docsUrl };
    }
  }

  const fallback = input.message?.trim() ?? '';
  if (!fallback) {
    return null;
  }

  return {
    text: fallback,
    code,
    isFallback: true,
    node: <LangText lang="en">{fallback}</LangText>,
    docsUrl,
  };
}

export interface OvbDiagnosticCodeDisclosureProps {
  /** Structured uppercase diagnostic code (e.g., OVB_DIGEST_MISMATCH). */
  code: string;
  /** Active UI message catalog for localized toggle label. */
  catalog: MessageCatalog;
  /** Optional `data-testid` applied to the rendered `<code>` element. */
  codeTestId?: string;
  /** Optional prefix for disclosure wrapper/toggle/panel `data-testid` attributes. */
  testIdPrefix?: string;
}

/**
 * Collapsible technical details disclosure for raw OVB diagnostic codes.
 *
 * Keeps primary user-facing error sentences clean by default while allowing
 * auditors and automated tests to inspect the structured code on demand.
 */
export function OvbDiagnosticCodeDisclosure({
  code,
  catalog,
  codeTestId,
  testIdPrefix,
}: OvbDiagnosticCodeDisclosureProps) {
  const [open, setOpen] = useState(false);
  const panelId = useId();

  return (
    <div
      className="ovb-diag-disclosure"
      data-testid={testIdPrefix ? `${testIdPrefix}-details` : undefined}
    >
      <button
        type="button"
        className="ovb-diag-disclosure__trigger"
        aria-expanded={open}
        aria-controls={panelId}
        data-testid={testIdPrefix ? `${testIdPrefix}-details-toggle` : undefined}
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? (
          <ChevronDown size={13} strokeWidth={2} aria-hidden="true" />
        ) : (
          <ChevronRight size={13} strokeWidth={2} aria-hidden="true" />
        )}
        <span>{catalog.app.technicalDetails.toggleLabel}</span>
      </button>
      <div
        id={panelId}
        className="ovb-diag-disclosure__panel"
        hidden={!open}
        data-testid={testIdPrefix ? `${testIdPrefix}-details-panel` : undefined}
      >
        <code className="ovb-diag-code" data-testid={codeTestId}>
          {code}
        </code>
      </div>
    </div>
  );
}
