import { Menu, X } from 'lucide-react';
import * as React from 'react';
import { type MessageCatalog, PT_BR, useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import { TEXT } from './text';

/**
 * Side nav rail — a barra lateral persistente, o segundo componente comum.
 *
 * Em telas abaixo de 1024px (`lg`), colapsa para uma gaveta modal deslizante
 * com gestão de foco, fechamento por `Escape` ou seleção de item e restauração
 * do foco ao botão acionador.
 */
const NAV_TAB_IDS = [
  'overview',
  'artifacts',
  'models',
  'ledger',
  'gates',
  'forensics',
  'wormgraph',
  'network',
  'keys',
  'settings',
] as const;

const DESKTOP_MEDIA_QUERY = '(min-width: 1024px)';

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

export type NavTabId = (typeof NAV_TAB_IDS)[number];

export type SideNavItem<T extends string = string> = {
  readonly id: T;
  readonly label: string;
  readonly icon?: React.ReactNode;
};

/** Resolve os dez separadores padrão no catálogo de idioma ativo. */
export function getNavTabs(catalog: MessageCatalog): readonly SideNavItem<NavTabId>[] {
  return NAV_TAB_IDS.map((id) => ({
    id,
    label: catalog.shell.sideNav.tabs[id],
  }));
}

/** Lista padrão em pt-BR mantida para compatibilidade com consumidores estáticos. */
export const NAV_TABS: readonly SideNavItem<NavTabId>[] = getNavTabs(PT_BR);

export type SideNavProps<T extends string = NavTabId> = Omit<
  React.ComponentPropsWithRef<'nav'>,
  'onSelect'
> & {
  /** Separadores a apresentar. Por omissão os dez separadores do blueprint (`NAV_TABS`). */
  items?: readonly SideNavItem<T>[];
  /** Separador activo. */
  active?: T;
  /** Chamado com o separador escolhido. */
  onSelect?: (id: T) => void;
  /** Selo do nó, mostrado por cima dos separadores. */
  nodeSeal?: React.ReactNode;
  /** Rodapé opcional no fundo da barra lateral. */
  footer?: React.ReactNode;
  /** Controla externamente o estado da gaveta modal em telas abaixo de 1024px. */
  drawerOpen?: boolean;
  /** Notificado quando a gaveta modal abre ou fecha. */
  onDrawerOpenChange?: (open: boolean) => void;
  /** ID do elemento da gaveta modal para associação com `aria-controls`. */
  drawerId?: string;
  /** Elemento acionador externo que deve receber o foco ao fechar a gaveta. */
  returnFocusRef?: React.RefObject<HTMLElement | null>;
  /** Exibe a barra móvel interna de abertura da gaveta abaixo de 1024px. Por padrão `true`. */
  showMobileTrigger?: boolean;
};

export function SideNav<T extends string = NavTabId>({
  className,
  items,
  active,
  onSelect,
  nodeSeal,
  footer,
  drawerOpen: controlledDrawerOpen,
  onDrawerOpenChange,
  drawerId,
  returnFocusRef,
  showMobileTrigger = true,
  ...props
}: SideNavProps<T>) {
  const { catalog } = useLocale();
  const resolvedItems = (items ?? getNavTabs(catalog)) as readonly SideNavItem<T>[];
  const resolvedActive = active ?? ((items === undefined ? 'overview' : resolvedItems[0]?.id) as T);
  const activeTabLabel =
    resolvedItems.find((item) => item.id === resolvedActive)?.label ??
    resolvedItems[0]?.label ??
    '';

  const generatedDrawerId = React.useId();
  const titleId = React.useId();
  const descriptionId = React.useId();
  const resolvedDrawerId = drawerId ?? generatedDrawerId;

  const [uncontrolledOpen, setUncontrolledOpen] = React.useState(false);
  const isControlled = controlledDrawerOpen !== undefined;
  const isDrawerOpen = isControlled ? controlledDrawerOpen : uncontrolledOpen;

  const drawerRef = React.useRef<HTMLDivElement | null>(null);
  const closeButtonRef = React.useRef<HTMLButtonElement | null>(null);
  const internalTriggerRef = React.useRef<HTMLButtonElement | null>(null);
  const wasOpenRef = React.useRef(false);

  const setDrawerOpen = React.useCallback(
    (next: boolean) => {
      if (!isControlled) {
        setUncontrolledOpen(next);
      }
      onDrawerOpenChange?.(next);
    },
    [isControlled, onDrawerOpenChange],
  );

  // Fecha a gaveta automaticamente ao cruzar para o layout desktop (>= 1024px).
  React.useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mediaQuery = window.matchMedia(DESKTOP_MEDIA_QUERY);
    const handleChange = (event: MediaQueryListEvent) => {
      if (event.matches) {
        setDrawerOpen(false);
      }
    };
    if (typeof mediaQuery.addEventListener === 'function') {
      mediaQuery.addEventListener('change', handleChange);
      return () => mediaQuery.removeEventListener('change', handleChange);
    }
    return undefined;
  }, [setDrawerOpen]);

  // Move o foco para dentro da gaveta ao abrir e devolve ao acionador ao fechar.
  React.useEffect(() => {
    if (isDrawerOpen) {
      wasOpenRef.current = true;
      closeButtonRef.current?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      (returnFocusRef?.current ?? internalTriggerRef.current)?.focus();
    }
  }, [isDrawerOpen, returnFocusRef]);

  // Trava rolagem do documento enquanto a gaveta modal está aberta.
  React.useEffect(() => {
    if (!isDrawerOpen || typeof document === 'undefined') return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [isDrawerOpen]);

  // Gestão de teclado: Escape fecha e Tab/Shift+Tab mantém o foco preso dentro da gaveta.
  React.useEffect(() => {
    if (!isDrawerOpen || typeof document === 'undefined') return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setDrawerOpen(false);
        return;
      }

      if (event.key !== 'Tab') return;
      const container = drawerRef.current;
      if (!container) return;

      const focusable = getFocusableElements(container);
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const current = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!current || current === first || !container.contains(current)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!current || current === last || !container.contains(current)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isDrawerOpen, setDrawerOpen]);

  const handleDrawerSelect = (id: T) => {
    onSelect?.(id);
    setDrawerOpen(false);
  };

  return (
    <>
      {showMobileTrigger && (
        <div
          data-slot="side-nav-mobile-bar"
          className="flex items-center justify-between gap-2 border-b border-border-default bg-panel px-3 py-2 lg:hidden"
        >
          <button
            ref={internalTriggerRef}
            type="button"
            data-testid="sidenav-drawer-trigger"
            aria-expanded={isDrawerOpen}
            aria-controls={resolvedDrawerId}
            aria-label={catalog.shell.sideNav.openDrawerAriaLabel}
            onClick={() => setDrawerOpen(!isDrawerOpen)}
            className={cn(
              'inline-flex min-h-9 items-center gap-2 rounded-control border border-border-control bg-control px-3 py-1.5 text-fg',
              'transition-colors duration-150 hover:border-brand hover:text-brand',
              'focus-ring',
              TEXT.labelSm,
            )}
          >
            <Menu className="size-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.shell.sideNav.drawerTitle}</span>
          </button>
          <span className={cn(TEXT.labelXs, 'min-w-0 break-words text-right text-brand')}>
            {activeTabLabel}
          </span>
        </div>
      )}

      {isDrawerOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            data-slot="side-nav-drawer-overlay"
            aria-hidden="true"
            onClick={() => setDrawerOpen(false)}
            className="fixed inset-0 z-50 bg-surface/80 backdrop-blur-[2px] transition-opacity duration-200 motion-reduce:transition-none"
          />
          <div
            ref={drawerRef}
            id={resolvedDrawerId}
            role="dialog"
            aria-modal="true"
            aria-labelledby={titleId}
            aria-describedby={descriptionId}
            data-slot="side-nav-drawer"
            data-testid="sidenav-drawer"
            className="fixed inset-y-0 left-0 z-50 flex w-[80%] max-w-[292px] flex-col border-r border-border-default bg-panel py-4 shadow-xl transition-transform duration-200 motion-reduce:transition-none focus:outline-none"
          >
            <div className="mb-2 flex items-center justify-between gap-2 border-b border-border-default px-4 pb-3">
              <h2 id={titleId} className="font-sans text-base font-semibold text-fg">
                {catalog.shell.sideNav.drawerTitle}
              </h2>
              <button
                ref={closeButtonRef}
                type="button"
                data-testid="sidenav-drawer-close"
                aria-label={catalog.shell.sideNav.closeDrawerAriaLabel}
                onClick={() => setDrawerOpen(false)}
                className="inline-flex size-8 shrink-0 items-center justify-center rounded-control text-fg-muted transition-colors duration-150 hover:bg-control hover:text-fg focus-ring"
              >
                <X className="size-4" strokeWidth={1.75} aria-hidden="true" />
              </button>
            </div>
            <p id={descriptionId} className="sr-only">
              {catalog.shell.sideNav.drawerDescription}
            </p>

            {nodeSeal !== undefined && (
              <div
                data-slot="side-nav-drawer-seal"
                className="mx-4 mb-2 border-b border-border-default pb-3 text-fg-muted"
              >
                {nodeSeal}
              </div>
            )}

            <nav
              aria-label={catalog.shell.sideNav.ariaLabel}
              className="flex flex-1 flex-col gap-1 overflow-y-auto px-2"
            >
              {resolvedItems.map(({ id, label, icon }) => {
                const activo = id === resolvedActive;
                return (
                  <button
                    key={id}
                    type="button"
                    data-testid={`nav-drawer-${id}`}
                    aria-current={activo ? 'page' : undefined}
                    onClick={() => handleDrawerSelect(id)}
                    className={cn(
                      'flex min-h-10 items-center gap-3 rounded-control px-3 py-2 text-left',
                      'transition-colors duration-150',
                      'focus-ring',
                      TEXT.labelSm,
                      activo
                        ? 'border-l-2 border-brand bg-control text-brand'
                        : 'border-l-2 border-transparent text-fg-muted hover:bg-control hover:text-fg',
                    )}
                  >
                    {icon !== undefined && (
                      <span className="inline-flex shrink-0 items-center" aria-hidden="true">
                        {icon}
                      </span>
                    )}
                    <span>{label}</span>
                  </button>
                );
              })}
            </nav>

            {footer !== undefined && (
              <div
                data-slot="side-nav-drawer-footer"
                className="mt-2 border-t border-border-default px-4 pt-3 text-fg-muted"
              >
                {footer}
              </div>
            )}
          </div>
        </div>
      )}

      <nav
        data-slot="side-nav"
        aria-label={catalog.shell.sideNav.ariaLabel}
        aria-hidden={isDrawerOpen || undefined}
        className={cn(
          'hidden w-52 shrink-0 flex-col justify-between gap-4 border-r border-border-default bg-panel p-3 lg:flex',
          className,
        )}
        {...props}
      >
        <div className="flex flex-col gap-1">
          {nodeSeal !== undefined && (
            <div
              data-slot="side-nav-seal"
              className="mb-2 border-b border-border-default pb-3 text-fg-muted"
            >
              {nodeSeal}
            </div>
          )}

          {resolvedItems.map(({ id, label, icon }) => {
            const activo = id === resolvedActive;
            return (
              <button
                key={id}
                type="button"
                data-testid={`nav-${id}`}
                aria-current={activo ? 'page' : undefined}
                onClick={() => onSelect?.(id)}
                className={cn(
                  'flex items-center gap-2 rounded-control px-2 py-1.5 text-left',
                  'transition-colors duration-150',
                  'focus-ring',
                  TEXT.labelSm,
                  activo
                    ? 'border-l-2 border-brand bg-control text-brand'
                    : 'border-l-2 border-transparent text-fg-muted hover:bg-control hover:text-fg',
                )}
              >
                {icon !== undefined && (
                  <span className="inline-flex shrink-0 items-center" aria-hidden="true">
                    {icon}
                  </span>
                )}
                <span>{label}</span>
              </button>
            );
          })}
        </div>

        {footer !== undefined && (
          <div
            data-slot="side-nav-footer"
            className="border-t border-border-default pt-3 text-fg-muted"
          >
            {footer}
          </div>
        )}
      </nav>
    </>
  );
}
