import type * as React from 'react';

import { type MessageCatalog, useLocale } from '../../i18n';
import { LangText } from './LangText';

export interface DiagnosticTextProps {
  /** Optional structured OVB diagnostic code (e.g. `"OVB_DIGEST_MISMATCH"`). */
  code?: string | null;
  /** Optional interpolation parameters for structured OVB diagnostics. */
  params?: Readonly<Record<string, string>> | null;
  /** Raw engine diagnostic message or fallback text when `code` is absent/unmapped. */
  message?: string | null;
  /** BCP 47 language tag of the raw `message` (defaults to `"en"`). */
  sourceLang?: string;
  /** Optional localized content rendered before the diagnostic outside `<LangText>`. */
  prefix?: React.ReactNode;
  /** Optional localized content rendered after the diagnostic outside `<LangText>`. */
  suffix?: React.ReactNode;
  /** When true and `code` is present, renders the diagnostic code pill alongside the message. */
  showCode?: boolean;
  /** Optional `data-testid` applied to the diagnostic code pill when `showCode` is true. */
  codeTestId?: string;
  /** CSS class applied to the diagnostic code pill (defaults to `"ovb-diag-code"`). */
  codeClassName?: string;
  /** Optional catalog override when rendered outside `<LocaleProvider>`. */
  catalog?: MessageCatalog;
  /** Optional CSS class on the outer wrapper span. */
  className?: string;
}

/**
 * Shared accessible diagnostic text primitive (`@arkhe/ui`).
 *
 * Resolves structured OVB diagnostic codes through the active localized catalog
 * and automatically wraps unmapped or raw engine messages in `<LangText lang={sourceLang}>`
 * whenever the active UI locale differs from `sourceLang`, satisfying
 * WCAG 2.2 SC 3.1.2 (Language of Parts / Technique H58).
 */
export function DiagnosticText({
  code,
  params,
  message,
  sourceLang = 'en',
  prefix,
  suffix,
  showCode = false,
  codeTestId,
  codeClassName = 'ovb-diag-code',
  catalog: catalogOverride,
  className,
}: DiagnosticTextProps) {
  const { locale, catalog: contextCatalog } = useLocale();
  const catalog = catalogOverride ?? contextCatalog;

  const normalizedCode = code ?? null;
  let resolvedText: string | null = null;
  let isFallback = false;

  if (normalizedCode && Object.hasOwn(catalog.app.ovb.diagnostics, normalizedCode)) {
    const resolver = catalog.app.ovb.diagnostics[normalizedCode];
    if (resolver) {
      resolvedText = resolver(params ?? {});
    }
  }

  if (resolvedText === null) {
    const trimmed = message?.trim() ?? '';
    if (!trimmed) {
      return null;
    }
    resolvedText = trimmed;
    isFallback = true;
  }

  const needsLangWrapper = isFallback && locale.toLowerCase() !== sourceLang.toLowerCase();
  const bodyNode = needsLangWrapper ? (
    <LangText lang={sourceLang}>{resolvedText}</LangText>
  ) : (
    resolvedText
  );

  return (
    <span data-slot="diagnostic-text" className={className}>
      {prefix}
      {bodyNode}
      {suffix}
      {showCode && normalizedCode ? (
        <>
          {' '}
          <code className={codeClassName} data-testid={codeTestId}>
            {normalizedCode}
          </code>
        </>
      ) : null}
    </span>
  );
}

DiagnosticText.displayName = 'DiagnosticText';
