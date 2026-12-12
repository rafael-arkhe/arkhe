import { Globe } from 'lucide-react';
import * as React from 'react';

import {
  applyDocumentLocale,
  DEFAULT_LOCALE,
  getCatalog,
  isSupportedLocale,
  LocaleContext,
  SUPPORTED_LOCALES,
  type SupportedLocale,
} from '../../i18n';
import { cn } from '../../lib/cn';

export type LocaleSelectorProps = Omit<React.ComponentPropsWithRef<'div'>, 'onChange'> & {
  /** Idioma controlado; quando omitido, consome o `LocaleProvider` mais próximo. */
  locale?: SupportedLocale;
  /** Callback quando o usuário seleciona um idioma. */
  onLocaleChange?: (locale: SupportedLocale) => void;
};

/**
 * Seletor acessível de idioma (`pt-BR`, `pt-PT`, `en`) com sincronização
 * automática ao `LocaleProvider` e degradação segura para `pt-BR` quando usado
 * isoladamente.
 */
export function LocaleSelector({
  className,
  locale: controlledLocale,
  onLocaleChange,
  ...props
}: LocaleSelectorProps) {
  const context = React.useContext(LocaleContext);
  const [fallbackLocale, setFallbackLocale] = React.useState<SupportedLocale>(DEFAULT_LOCALE);

  const currentLocale = controlledLocale ?? context?.locale ?? fallbackLocale;
  const catalog = getCatalog(currentLocale);

  const handleChange: React.ChangeEventHandler<HTMLSelectElement> = (event) => {
    const next = event.target.value;
    if (!isSupportedLocale(next)) return;

    if (onLocaleChange) {
      onLocaleChange(next);
      return;
    }
    if (context) {
      context.setLocale(next);
      return;
    }
    setFallbackLocale(next);
    applyDocumentLocale(next);
  };

  return (
    <div
      data-slot="locale-selector"
      data-locale={currentLocale}
      className={cn(
        'inline-flex max-w-full items-center gap-1.5 rounded-full border border-border-control bg-panel px-2.5 py-1 text-xs font-medium text-fg transition-colors focus-within-ring',
        className,
      )}
      {...props}
    >
      <Globe className="size-3.5 shrink-0 text-fg-muted" strokeWidth={1.75} aria-hidden="true" />
      <select
        data-testid="locale-selector"
        aria-label={catalog.shell.localeSelector.ariaLabel}
        value={currentLocale}
        onChange={handleChange}
        className="min-w-0 max-w-full cursor-pointer border-none bg-transparent pr-1 text-xs font-medium text-fg outline-none"
      >
        {SUPPORTED_LOCALES.map((code) => (
          <option key={code} value={code} lang={code} className="bg-surface text-fg">
            {catalog.shell.localeSelector.options[code]}
          </option>
        ))}
      </select>
    </div>
  );
}
