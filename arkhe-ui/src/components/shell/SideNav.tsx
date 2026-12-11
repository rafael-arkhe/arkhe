import type * as React from 'react';
import { type MessageCatalog, PT_BR, useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import { TEXT } from './text';

/**
 * Side nav rail — a barra lateral persistente, o segundo componente comum.
 *
 * O blueprint chama-lhe `SIDE NAV BAR (Persistent Rail Shared Component)` e dá
 * dez separadores. A ordem abaixo é a do blueprint, lida do ecrã de entrada e
 * dos restantes; não é uma invenção de arrumação.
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
};

export function SideNav<T extends string = NavTabId>({
  className,
  items,
  active,
  onSelect,
  nodeSeal,
  footer,
  ...props
}: SideNavProps<T>) {
  const { catalog } = useLocale();
  const resolvedItems = (items ?? getNavTabs(catalog)) as readonly SideNavItem<T>[];
  const resolvedActive = active ?? ((items === undefined ? 'overview' : resolvedItems[0]?.id) as T);

  return (
    <nav
      data-slot="side-nav"
      aria-label={catalog.shell.sideNav.ariaLabel}
      className={cn(
        'flex w-52 shrink-0 flex-col justify-between gap-4 border-r border-border-default bg-panel p-3',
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
  );
}
