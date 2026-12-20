import { Contrast, Moon, Sun } from 'lucide-react';
import * as React from 'react';

import { useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import {
  applyDocumentTheme,
  getSystemTheme,
  resolveTheme,
  ThemeContext,
  type ThemePreference,
} from './ThemeProvider';

const THEME_ICONS: ReadonlyArray<{
  id: ThemePreference;
  Icon: React.ComponentType<{ className?: string; strokeWidth?: number; 'aria-hidden'?: boolean }>;
}> = [
  { id: 'system', Icon: Contrast },
  { id: 'light', Icon: Sun },
  { id: 'dark', Icon: Moon },
];

export type ThemeToggleProps = Omit<React.ComponentPropsWithRef<'div'>, 'onChange'> & {
  /** Preferência controlada; quando omitida, consome o `ThemeProvider` mais próximo. */
  theme?: ThemePreference;
  /** Callback quando o usuário escolhe uma preferência. */
  onThemeChange?: (theme: ThemePreference) => void;
};

export function ThemeToggle({
  className,
  theme: controlledTheme,
  onThemeChange,
  ...props
}: ThemeToggleProps) {
  const { catalog } = useLocale();
  const context = React.useContext(ThemeContext);
  const [fallbackTheme, setFallbackTheme] = React.useState<ThemePreference>('system');

  const currentTheme = controlledTheme ?? context?.theme ?? fallbackTheme;

  const handleSelect = (next: ThemePreference) => {
    if (onThemeChange) {
      onThemeChange(next);
      return;
    }
    if (context) {
      context.setTheme(next);
      return;
    }
    setFallbackTheme(next);
    applyDocumentTheme(resolveTheme(next, getSystemTheme()));
  };

  return (
    // biome-ignore lint/a11y/useSemanticElements: intentional ARIA group role for theme toggle buttons
    <div
      data-slot="theme-toggle"
      data-theme-preference={currentTheme}
      role="group"
      aria-label={catalog.shell.themeToggle.groupAriaLabel}
      className={cn(
        'inline-flex max-w-full flex-wrap items-center gap-0.5 rounded-full border border-border-control bg-panel p-0.5',
        className,
      )}
      {...props}
    >
      {THEME_ICONS.map(({ id, Icon }) => {
        const active = id === currentTheme;
        const label = catalog.shell.themeToggle[id];
        return (
          <button
            key={id}
            type="button"
            data-testid={`theme-${id}`}
            data-state={active ? 'active' : 'inactive'}
            data-motion-policy="calibrated"
            aria-pressed={active}
            onClick={() => handleSelect(id)}
            className={cn(
              'inline-flex min-h-6 min-w-6 items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium arkhe-tactile',
              'focus-ring',
              active
                ? 'bg-brand text-on-brand font-semibold shadow-surface'
                : 'text-fg-muted hover:bg-control hover:text-fg',
            )}
          >
            <Icon className="size-3.5 shrink-0" strokeWidth={1.75} aria-hidden />
            <span>{label}</span>
          </button>
        );
      })}
    </div>
  );
}
