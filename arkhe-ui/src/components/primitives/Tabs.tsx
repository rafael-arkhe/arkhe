import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';

import { cn } from '../../lib/cn';

export const tabListVariants = cva('inline-flex items-center', {
  variants: {
    variant: {
      segmented: 'gap-1 rounded-lg border border-border-control bg-surface p-1',
      underline: 'flex-wrap gap-6 border-b border-border-control bg-surface px-6',
    },
  },
  defaultVariants: {
    variant: 'segmented',
  },
});

export const tabVariants = cva(
  [
    'inline-flex cursor-pointer items-center justify-center font-medium whitespace-nowrap',
    'text-fg-muted arkhe-tactile select-none',
    'focus-ring',
    'hover:text-fg',
    'disabled:pointer-events-none disabled:opacity-50',
  ],
  {
    variants: {
      variant: {
        segmented: [
          'rounded-control border border-transparent px-3 py-1.5 text-sm leading-tight',
          'aria-selected:border-border-control aria-selected:bg-control aria-selected:font-semibold aria-selected:text-fg aria-selected:shadow-surface',
        ],
        underline: [
          'relative border-0 border-b-2 border-transparent bg-transparent py-3 text-sm',
          'arkhe-tab-indicator',
          'aria-selected:border-brand aria-selected:text-brand',
        ],
      },
    },
    defaultVariants: {
      variant: 'segmented',
    },
  },
);

interface TabsContextValue {
  value: string;
  onValueChange: (nextValue: string) => void;
  getTabId: (tabValue: string) => string;
  getPanelId: (tabValue: string) => string;
}

const TabsContext = React.createContext<TabsContextValue | null>(null);

function useTabsContext(componentName: string): TabsContextValue {
  const ctx = React.useContext(TabsContext);
  if (!ctx) {
    throw new Error(`${componentName} deve ser renderizado dentro de <Tabs>.`);
  }
  return ctx;
}

export interface TabsProps<T extends string = string> {
  /** Aba ativa (modo controlado). */
  value?: T;
  /** Aba inicial (modo não controlado). */
  defaultValue?: T;
  /** Callback acionado quando a aba ativa muda por clique ou teclado. */
  onValueChange?: (value: T) => void;
  /**
   * Prefixo determinístico para os atributos `id`, `aria-controls` e
   * `aria-labelledby`.
   * - `"ovb"` gera `ovb-tab-<value>` e `ovb-panel-<value>`
   * - `""` gera `tab-<value>` e `panel-<value>`
   * - Omitido usa `React.useId()` como prefixo.
   */
  idPrefix?: string;
  children: React.ReactNode;
}

/**
 * Primitivo acessível de abas (WAI-ARIA Tabs Pattern / WCAG 2.2 SC 1.3.1,
 * SC 4.1.2, Technique ARIA16).
 *
 * Garante vínculos determinísticos `id` / `aria-controls` / `aria-labelledby`,
 * `aria-selected`, `tabIndex` móvel (roving tabIndex) e navegação por teclado
 * (`ArrowLeft`, `ArrowRight`, `Home`, `End`) pulando abas desabilitadas.
 */
export function Tabs<T extends string = string>({
  value: controlledValue,
  defaultValue,
  onValueChange,
  idPrefix,
  children,
}: TabsProps<T>) {
  const generatedId = React.useId();
  const [uncontrolledValue, setUncontrolledValue] = React.useState<string>(defaultValue ?? '');

  const isControlled = controlledValue !== undefined;
  const activeValue = isControlled ? controlledValue : uncontrolledValue;

  const handleValueChange = React.useCallback(
    (nextValue: string) => {
      if (!isControlled) {
        setUncontrolledValue(nextValue);
      }
      onValueChange?.(nextValue as T);
    },
    [isControlled, onValueChange],
  );

  const prefix = idPrefix === undefined ? generatedId : idPrefix;

  const getTabId = React.useCallback(
    (tabValue: string) => (prefix === '' ? `tab-${tabValue}` : `${prefix}-tab-${tabValue}`),
    [prefix],
  );

  const getPanelId = React.useCallback(
    (tabValue: string) => (prefix === '' ? `panel-${tabValue}` : `${prefix}-panel-${tabValue}`),
    [prefix],
  );

  const contextValue = React.useMemo<TabsContextValue>(
    () => ({
      value: activeValue,
      onValueChange: handleValueChange,
      getTabId,
      getPanelId,
    }),
    [activeValue, handleValueChange, getTabId, getPanelId],
  );

  return <TabsContext.Provider value={contextValue}>{children}</TabsContext.Provider>;
}

export type TabListProps = React.ComponentPropsWithRef<'div'> &
  VariantProps<typeof tabListVariants>;

export function TabList({ className, variant, onKeyDown, ref, ...props }: TabListProps) {
  const { onValueChange } = useTabsContext('TabList');
  const innerRef = React.useRef<HTMLDivElement | null>(null);

  const assignRef = React.useCallback(
    (node: HTMLDivElement | null) => {
      innerRef.current = node;
      if (typeof ref === 'function') {
        ref(node);
      } else if (ref && 'current' in ref) {
        (ref as React.MutableRefObject<HTMLDivElement | null>).current = node;
      }
    },
    [ref],
  );

  const handleKeyDown = React.useCallback(
    (event: React.KeyboardEvent<HTMLDivElement>) => {
      onKeyDown?.(event);
      if (event.defaultPrevented) return;

      const listEl = innerRef.current;
      if (!listEl) return;

      const enabledTabs = Array.from(
        listEl.querySelectorAll<HTMLButtonElement>(
          '[role="tab"]:not(:disabled):not([aria-disabled="true"])',
        ),
      );
      if (enabledTabs.length === 0) return;

      const target = event.target as HTMLElement | null;
      const currentTab = target?.closest<HTMLButtonElement>('[role="tab"]') ?? null;
      const currentIndex = currentTab ? enabledTabs.indexOf(currentTab) : -1;
      if (currentIndex < 0) return;

      const isRtl =
        listEl.dir === 'rtl' ||
        listEl.closest('[dir]')?.getAttribute('dir') === 'rtl' ||
        (typeof window !== 'undefined' && window.getComputedStyle(listEl).direction === 'rtl');

      let nextIndex: number | null = null;
      if (event.key === 'ArrowRight') {
        nextIndex = isRtl
          ? (currentIndex - 1 + enabledTabs.length) % enabledTabs.length
          : (currentIndex + 1) % enabledTabs.length;
      } else if (event.key === 'ArrowLeft') {
        nextIndex = isRtl
          ? (currentIndex + 1) % enabledTabs.length
          : (currentIndex - 1 + enabledTabs.length) % enabledTabs.length;
      } else if (event.key === 'Home') {
        nextIndex = 0;
      } else if (event.key === 'End') {
        nextIndex = enabledTabs.length - 1;
      }

      if (nextIndex === null) return;

      const nextTab = enabledTabs[nextIndex];
      if (!nextTab) return;

      event.preventDefault();
      nextTab.focus();
      const nextValue = nextTab.dataset.tabValue;
      if (nextValue !== undefined) {
        onValueChange(nextValue);
      }
    },
    [onKeyDown, onValueChange],
  );

  return (
    <div
      ref={assignRef}
      data-slot="tab-list"
      data-variant={variant ?? 'segmented'}
      role="tablist"
      className={cn(tabListVariants({ variant }), className)}
      onKeyDown={handleKeyDown}
      {...props}
    />
  );
}

export interface TabProps
  extends Omit<React.ComponentPropsWithRef<'button'>, 'value'>,
    VariantProps<typeof tabVariants> {
  /** Valor único que identifica esta aba e seu `TabPanel` correspondente. */
  value: string;
}

export function Tab({ value, id, disabled, className, variant, onClick, ...props }: TabProps) {
  const { value: activeValue, onValueChange, getTabId, getPanelId } = useTabsContext('Tab');
  const isSelected = activeValue === value;

  const handleClick = React.useCallback(
    (event: React.MouseEvent<HTMLButtonElement>) => {
      onClick?.(event);
      if (event.defaultPrevented || disabled) return;
      onValueChange(value);
    },
    [onClick, disabled, onValueChange, value],
  );

  return (
    <button
      id={id ?? getTabId(value)}
      type="button"
      role="tab"
      data-slot="tab"
      data-variant={variant ?? 'segmented'}
      data-tab-value={value}
      data-state={isSelected ? 'active' : 'inactive'}
      data-motion-policy="calibrated"
      aria-selected={isSelected}
      aria-controls={getPanelId(value)}
      tabIndex={isSelected ? 0 : -1}
      disabled={disabled}
      className={cn(tabVariants({ variant }), className)}
      onClick={handleClick}
      {...props}
    />
  );
}

export interface TabPanelProps extends React.ComponentPropsWithRef<'div'> {
  /** Valor da aba que controla este painel. */
  value: string;
  /**
   * Quando `true` (padrão), mantém o painel montado no DOM com atributo `hidden`
   * enquanto inativo para preservar a validade de `aria-controls`. Quando `false`,
   * desmonta painéis inativos.
   */
  keepMounted?: boolean;
  /**
   * Quando `true`, mantém o contêiner `<div role="tabpanel" hidden>` no DOM
   * para preservar a validade de `aria-controls`, mas só monta os filhos na
   * primeira vez em que a aba fica ativa e os mantém montados depois disso.
   */
  mountOnFirstVisit?: boolean;
}

export function TabPanel({
  value,
  id,
  keepMounted = true,
  mountOnFirstVisit = false,
  children,
  ...props
}: TabPanelProps) {
  const { value: activeValue, getTabId, getPanelId } = useTabsContext('TabPanel');
  const isSelected = activeValue === value;
  const [hasVisited, setHasVisited] = React.useState(isSelected);

  if (isSelected && !hasVisited) {
    setHasVisited(true);
  }

  if (!isSelected && !keepMounted && !mountOnFirstVisit) {
    return null;
  }

  const shouldRenderChildren = !mountOnFirstVisit || isSelected || hasVisited;

  return (
    <div
      id={id ?? getPanelId(value)}
      role="tabpanel"
      data-slot="tab-panel"
      aria-labelledby={getTabId(value)}
      hidden={!isSelected}
      {...props}
    >
      {shouldRenderChildren ? children : null}
    </div>
  );
}
