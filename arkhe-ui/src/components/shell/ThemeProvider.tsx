import * as React from 'react';

export type ThemePreference = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'arkhe-theme';

const LIGHT_MEDIA_QUERY = '(prefers-color-scheme: light)';

export interface ThemeContextValue {
  /** Preferência escolhida pelo utilizador (`system`, `light` ou `dark`). */
  theme: ThemePreference;
  /** Tema efectivo aplicado ao documento (`light` ou `dark`). */
  resolvedTheme: ResolvedTheme;
  /** Actualiza a preferência, persiste em localStorage e sincroniza `data-theme`. */
  setTheme: (theme: ThemePreference) => void;
}

export const ThemeContext = React.createContext<ThemeContextValue | null>(null);

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

export function getSystemTheme(): ResolvedTheme {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return 'dark';
  }
  return window.matchMedia(LIGHT_MEDIA_QUERY).matches ? 'light' : 'dark';
}

export function resolveTheme(
  preference: ThemePreference,
  systemTheme: ResolvedTheme,
): ResolvedTheme {
  return preference === 'system' ? systemTheme : preference;
}

function readStoredTheme(storageKey: string, fallback: ThemePreference): ThemePreference {
  if (typeof window === 'undefined') return fallback;
  try {
    const stored = window.localStorage.getItem(storageKey);
    return isThemePreference(stored) ? stored : fallback;
  } catch {
    return fallback;
  }
}

function writeStoredTheme(storageKey: string, preference: ThemePreference): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(storageKey, preference);
  } catch {
    // Storage indisponível (modo privado restrito ou sandbox) — ignora sem falhar.
  }
}

export function applyDocumentTheme(resolved: ResolvedTheme): void {
  if (typeof document === 'undefined') return;
  document.documentElement.dataset.theme = resolved;
}

export interface ThemeProviderProps {
  children: React.ReactNode;
  /** Preferência por omissão quando não existe valor guardado. */
  defaultTheme?: ThemePreference;
  /** Chave usada em `localStorage`. */
  storageKey?: string;
}

export function ThemeProvider({
  children,
  defaultTheme = 'system',
  storageKey = THEME_STORAGE_KEY,
}: ThemeProviderProps) {
  const [theme, setThemeState] = React.useState<ThemePreference>(() =>
    readStoredTheme(storageKey, defaultTheme),
  );
  const [systemTheme, setSystemTheme] = React.useState<ResolvedTheme>(getSystemTheme);

  const resolvedTheme = resolveTheme(theme, systemTheme);

  React.useEffect(() => {
    applyDocumentTheme(resolvedTheme);
  }, [resolvedTheme]);

  React.useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }

    const mediaQuery = window.matchMedia(LIGHT_MEDIA_QUERY);
    const handleChange = (event: MediaQueryListEvent) => {
      setSystemTheme(event.matches ? 'light' : 'dark');
    };

    setSystemTheme(mediaQuery.matches ? 'light' : 'dark');

    if (typeof mediaQuery.addEventListener === 'function') {
      mediaQuery.addEventListener('change', handleChange);
      return () => mediaQuery.removeEventListener('change', handleChange);
    }

    mediaQuery.addListener(handleChange);
    return () => mediaQuery.removeListener(handleChange);
  }, []);

  const setTheme = React.useCallback(
    (next: ThemePreference) => {
      setThemeState(next);
      writeStoredTheme(storageKey, next);
      applyDocumentTheme(resolveTheme(next, getSystemTheme()));
    },
    [storageKey],
  );

  const value = React.useMemo<ThemeContextValue>(
    () => ({ theme, resolvedTheme, setTheme }),
    [theme, resolvedTheme, setTheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const context = React.useContext(ThemeContext);
  if (context === null) {
    throw new Error('useTheme tem de ser usado dentro de um <ThemeProvider>.');
  }
  return context;
}
