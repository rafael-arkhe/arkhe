import { LangText } from '@arkhe/ui';
import { Check, ChevronDown, ChevronRight, Copy, ExternalLink } from 'lucide-react';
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

interface WasmFallbackRule {
  pattern: RegExp;
  code: string;
  extractParams?: (match: RegExpExecArray) => Record<string, string>;
}

/**
 * Known hardcoded Portuguese error strings emitted by `arkhe-verify-wasm/src/ovb.rs`
 * when structured diagnostic codes are absent. Mapped to catalog diagnostic keys
 * so the UI renders localized copy in the active locale without rebuilding WASM.
 */
const WASM_PORTUGUESE_FALLBACK_RULES: readonly WasmFallbackRule[] = [
  {
    pattern: /^digest inválido para '(.+)' em 'files'$/,
    code: 'OVB_MANIFEST_FILE_DIGEST_INVALID',
    extractParams: (match) => ({ path: match[1] ?? '?' }),
  },
  {
    pattern: /^digest BLAKE3 inválido para '(.+)':\s*(.+)$/,
    code: 'OVB_MANIFEST_FILE_DIGEST_INVALID',
    extractParams: (match) => ({ path: match[1] ?? '?', reason: match[2] ?? '' }),
  },
  {
    pattern: /^policy\.cbor vazio ou acima do limite permitido$/,
    code: 'OVB_POLICY_CBOR_INVALID',
  },
  {
    pattern: /^wasm\/verify\.wasm inválido ou acima do limite permitido$/,
    code: 'OVB_WASM_HEADER_INVALID',
  },
  {
    pattern: /^tamanho do pacote fora dos limites$/,
    code: 'OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS',
  },
  {
    pattern: /^ZIP inválido(?::\s*(.+))?$/,
    code: 'OVB_INVALID_ZIP',
  },
  {
    pattern: /^número de entradas ZIP fora dos limites$/,
    code: 'OVB_ENTRY_COUNT_OUT_OF_BOUNDS',
  },
];

function resolveKnownWasmFallback(
  message: string,
  catalog: MessageCatalog,
  explicitCode: string | null,
): ResolvedOvbText | null {
  for (const rule of WASM_PORTUGUESE_FALLBACK_RULES) {
    const match = rule.pattern.exec(message);
    if (!match) continue;
    const resolver = catalog.app.ovb.diagnostics[rule.code];
    if (!resolver) continue;
    const params = rule.extractParams ? rule.extractParams(match) : {};
    const text = resolver(params);
    return {
      text,
      code: explicitCode,
      isFallback: false,
      node: text,
    };
  }
  return null;
}

/**
 * Resolves a localized diagnostic message from an OVB structured code and params
 * (phase error, check detail, receipt error, or top-level report error).
 *
 * Translates known hardcoded Portuguese WASM fallback strings via the UI catalog
 * when structured codes are absent, and wraps any unrecognized fallback message
 * in `<LangText lang="en">` per WCAG 2.2 SC 3.1.2.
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

  const mappedFallback = resolveKnownWasmFallback(fallback, catalog, code);
  if (mappedFallback) {
    return mappedFallback;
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
  /** Optional documentation URL anchored to the OVB spec for this code. */
  docsUrl?: string;
  /** Optional `data-testid` applied to the rendered code link/element. */
  codeTestId?: string;
  /** Optional `data-testid` applied to the inner `.ovb-diag-ref` container. */
  refTestId?: string;
  /** Optional prefix for disclosure wrapper/toggle/panel `data-testid` attributes. */
  testIdPrefix?: string;
  /** Optional copy callback for the diagnostic code. */
  onCopy?: () => void;
  /** Whether the code was recently copied. */
  copied?: boolean;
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
  docsUrl,
  codeTestId,
  refTestId,
  testIdPrefix,
  onCopy,
  copied = false,
}: OvbDiagnosticCodeDisclosureProps) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const resolvedDocsUrl = docsUrl ?? getOvbDiagnosticDocsUrl(code);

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
        <div className="ovb-diag-ref" data-testid={refTestId}>
          <a
            href={resolvedDocsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="ovb-diag-code ovb-diag-code--link"
            data-testid={codeTestId}
            aria-label={catalog.app.ovb.diagnosticDocsAriaLabel(code)}
            title={catalog.app.ovb.diagnosticDocsAriaLabel(code)}
          >
            <code>{code}</code>
            <ExternalLink size={11} strokeWidth={2} aria-hidden="true" />
          </a>
          {onCopy && (
            <button
              type="button"
              className="ovb-icon-btn ovb-diag-ref__copy"
              aria-label={catalog.app.ovb.copyFieldAriaLabel(code)}
              title={copied ? catalog.app.ovb.copiedLabel : catalog.app.ovb.copyButton}
              onClick={onCopy}
            >
              {copied ? (
                <Check size={13} strokeWidth={2} aria-hidden="true" />
              ) : (
                <Copy size={13} strokeWidth={1.75} aria-hidden="true" />
              )}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
