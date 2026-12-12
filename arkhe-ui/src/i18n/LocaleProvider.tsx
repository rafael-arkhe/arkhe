import * as React from 'react';

import { EN } from './en';
import { PT_BR } from './pt-BR';
import { PT_PT } from './pt-PT';
import {
  DEFAULT_LOCALE,
  isSupportedLocale,
  LOCALE_STORAGE_KEY,
  type MessageCatalog,
  type SupportedLocale,
} from './types';

export const CATALOGS: Record<SupportedLocale, MessageCatalog> = {
  'pt-BR': PT_BR,
  'pt-PT': PT_PT,
  en: EN,
};

export function getCatalog(locale: SupportedLocale): MessageCatalog {
  return CATALOGS[locale] ?? PT_BR;
}

export interface LocaleContextValue {
  /** Idioma ativo na interface (`pt-BR`, `pt-PT` ou `en`). */
  locale: SupportedLocale;
  /** Catálogo tipado correspondente ao idioma ativo. */
  catalog: MessageCatalog;
  /** Atualiza o idioma ativo, persiste em localStorage e sincroniza `<html lang>`. */
  setLocale: (locale: SupportedLocale) => void;
}

export const LocaleContext = React.createContext<LocaleContextValue | null>(null);

const FALLBACK_LOCALE_CONTEXT: LocaleContextValue = {
  locale: DEFAULT_LOCALE,
  catalog: PT_BR,
  setLocale: () => {
    // Sem LocaleProvider montado (Storybook ou testes isolados): mantém fallback pt-BR.
  },
};

function readStoredLocale(storageKey: string, fallback: SupportedLocale): SupportedLocale {
  if (typeof window === 'undefined') return fallback;
  try {
    const stored = window.localStorage.getItem(storageKey);
    return isSupportedLocale(stored) ? stored : fallback;
  } catch {
    return fallback;
  }
}

function writeStoredLocale(storageKey: string, locale: SupportedLocale): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(storageKey, locale);
  } catch {
    // Storage indisponível (modo privado restrito ou sandbox) — ignora sem falhar.
  }
}

export type DocumentTitleKey = keyof MessageCatalog['app']['documentTitles'];

export function applyDocumentLocale(locale: SupportedLocale): void {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = locale;
  document.title = getCatalog(locale).documentTitle;
}

export function applyDocumentTitle(title: string): void {
  if (typeof document === 'undefined') return;
  const trimmed = title.trim();
  if (trimmed !== '') {
    document.title = trimmed;
  }
}

export interface LocaleProviderProps {
  children: React.ReactNode;
  /** Idioma padrão quando não há preferência válida salva. */
  defaultLocale?: SupportedLocale;
  /** Chave usada em `localStorage`. */
  storageKey?: string;
}

export function LocaleProvider({
  children,
  defaultLocale = DEFAULT_LOCALE,
  storageKey = LOCALE_STORAGE_KEY,
}: LocaleProviderProps) {
  const safeDefault = isSupportedLocale(defaultLocale) ? defaultLocale : DEFAULT_LOCALE;
  const [locale, setLocaleState] = React.useState<SupportedLocale>(() =>
    readStoredLocale(storageKey, safeDefault),
  );

  React.useLayoutEffect(() => {
    applyDocumentLocale(locale);
  }, [locale]);

  const setLocale = React.useCallback(
    (next: SupportedLocale) => {
      const resolved = isSupportedLocale(next) ? next : DEFAULT_LOCALE;
      setLocaleState(resolved);
      writeStoredLocale(storageKey, resolved);
      applyDocumentLocale(resolved);
    },
    [storageKey],
  );

  const value = React.useMemo<LocaleContextValue>(
    () => ({
      locale,
      catalog: getCatalog(locale),
      setLocale,
    }),
    [locale, setLocale],
  );

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>;
}

/**
 * Retorna o idioma ativo, o catálogo de mensagens e o setter.
 *
 * Quando usado fora de um `<LocaleProvider>` (ex.: Storybook ou testes
 * unitários isolados de componentes `@arkhe/ui`), degrada automaticamente para
 * `pt-BR` sem lançar exceções.
 */
export function useLocale(): LocaleContextValue {
  const context = React.useContext(LocaleContext);
  return context ?? FALLBACK_LOCALE_CONTEXT;
}

/**
 * Sincroniza `document.title` com a visualização e o idioma ativos (WCAG 2.4.2).
 *
 * Aceita uma chave de `catalog.app.documentTitles` (`'ovb'`, `'legacy'` ou
 * `'error'`) ou uma função que recebe o catálogo ativo e devolve o título final.
 * Funciona com fallback seguro para `pt-BR` mesmo fora de `<LocaleProvider>`.
 */
export function useDocumentTitle(
  titleOrSelector: DocumentTitleKey | ((catalog: MessageCatalog) => string),
): void {
  const { catalog } = useLocale();
  const resolvedTitle =
    typeof titleOrSelector === 'function'
      ? titleOrSelector(catalog)
      : catalog.app.documentTitles[titleOrSelector];

  React.useEffect(() => {
    applyDocumentTitle(resolvedTitle);
  }, [resolvedTitle]);
}
