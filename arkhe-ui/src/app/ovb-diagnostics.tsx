import { LangText } from '@arkhe/ui';
import type { ReactNode } from 'react';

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
 * Falls back to the raw canonical English message wrapped in `<LangText lang="en">`
 * when `code` is absent or unrecognized.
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
