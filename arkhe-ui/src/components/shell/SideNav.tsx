import {
  BookText,
  Cpu,
  KeyRound,
  LayoutDashboard,
  Menu,
  Microscope,
  Network,
  Package,
  Settings,
  Share2,
  Shield,
  X,
} from 'lucide-react';
import { Dialog } from 'radix-ui';
import * as React from 'react';
import { PT_PT } from '../../i18n/pt-PT';
import { cn } from '../../lib/cn';
import { TEXT } from './text';

/**
 * Side nav rail — a barra lateral persistente, o segundo componente comum.
 *
 * O blueprint chama-lhe `SIDE NAV BAR (Persistent Rail Shared Component)` e dá
 * dez separadores. A ordem abaixo é a do blueprint, lida do ecrã de entrada e
 * dos restantes; não é uma invenção de arrumação.
 *
 * Em viewports de 1024px ou mais (`lg:`), mantém-se como carril persistente
 * `w-52`. Abaixo de 1024px, colapsa num botão compacto que abre uma gaveta
 * modal (`radix-ui` Dialog) com retenção de foco, fecho por Escape ou clique
 * no fundo e devolução automática de foco ao botão de abertura (WCAG 2.2
 * SC 1.4.10 Reflow / C32).
 */
export const NAV_TABS = [
  { id: 'overview', label: PT_PT.shell.sideNav.tabs.overview },
  { id: 'artifacts', label: PT_PT.shell.sideNav.tabs.artifacts },
  { id: 'models', label: PT_PT.shell.sideNav.tabs.models },
  { id: 'ledger', label: PT_PT.shell.sideNav.tabs.ledger },
  { id: 'gates', label: PT_PT.shell.sideNav.tabs.gates },
  { id: 'forensics', label: PT_PT.shell.sideNav.tabs.forensics },
  { id: 'wormgraph', label: PT_PT.shell.sideNav.tabs.wormgraph },
  { id: 'network', label: PT_PT.shell.sideNav.tabs.network },
  { id: 'keys', label: PT_PT.shell.sideNav.tabs.keys },
  { id: 'settings', label: PT_PT.shell.sideNav.tabs.settings },
] as const;

export type NavTabId = (typeof NAV_TABS)[number]['id'];

const NAV_TAB_ICONS: Record<NavTabId, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  overview: LayoutDashboard,
  artifacts: Package,
  models: Cpu,
  ledger: BookText,
  gates: Shield,
  forensics: Microscope,
  wormgraph: Share2,
  network: Network,
  keys: KeyRound,
  settings: Settings,
};

const DESKTOP_MEDIA_QUERY = '(min-width: 1024px)';

export type SideNavProps = Omit<React.ComponentPropsWithRef<'nav'>, 'onSelect'> & {
  /** Separador activo. */
  active?: NavTabId;
  /** Chamado com o separador escolhido. */
  onSelect?: (id: NavTabId) => void;
  /** Selo do nó, mostrado por cima dos separadores. */
  nodeSeal?: React.ReactNode;
};

export function SideNav({
  className,
  active = 'overview',
  onSelect,
  nodeSeal,
  ...props
}: SideNavProps) {
  const [drawerOpen, setDrawerOpen] = React.useState(false);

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
  }, []);

  const activeTabLabel = NAV_TABS.find((tab) => tab.id === active)?.label ?? NAV_TABS[0].label;

  const handleDrawerSelect = (id: NavTabId) => {
    onSelect?.(id);
    setDrawerOpen(false);
  };

  return (
    <>
      <Dialog.Root open={drawerOpen} onOpenChange={setDrawerOpen} modal>
        <nav
          data-slot="side-nav-mobile-bar"
          aria-label={PT_PT.shell.sideNav.ariaLabel}
          className="flex items-center justify-between gap-2 border-b border-border-default bg-panel px-3 py-2 lg:hidden"
        >
          <Dialog.Trigger asChild>
            <button
              type="button"
              data-testid="sidenav-drawer-trigger"
              aria-expanded={drawerOpen}
              aria-label={PT_PT.shell.sideNav.openDrawerAriaLabel}
              className={cn(
                'inline-flex min-h-9 items-center gap-2 rounded-control border border-border-control bg-control px-3 py-1.5 text-fg',
                'transition-colors duration-150 hover:border-brand hover:text-brand',
                'focus-ring',
                TEXT.labelSm,
              )}
            >
              <Menu className="size-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
              <span>{PT_PT.shell.sideNav.drawerTitle}</span>
            </button>
          </Dialog.Trigger>
          <span className={cn(TEXT.labelXs, 'min-w-0 break-words text-right text-brand')}>
            {activeTabLabel}
          </span>
        </nav>

        <Dialog.Portal>
          <Dialog.Overlay
            data-slot="side-nav-drawer-overlay"
            className="fixed inset-0 z-50 bg-surface/80 backdrop-blur-[2px] transition-opacity duration-200 motion-reduce:transition-none"
          />
          <Dialog.Content
            data-slot="side-nav-drawer"
            data-testid="sidenav-drawer"
            aria-modal="true"
            className="fixed inset-y-0 left-0 z-50 flex w-[75%] max-w-[292px] flex-col border-r border-border-default bg-panel py-4 transition-transform duration-200 motion-reduce:transition-none focus:outline-none"
          >
            <div className="mb-2 flex items-center justify-between gap-2 border-b border-border-default px-4 pb-4">
              <Dialog.Title className="font-sans text-base font-semibold text-fg">
                {PT_PT.shell.sideNav.drawerTitle}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  data-testid="sidenav-drawer-close"
                  aria-label={PT_PT.shell.sideNav.closeDrawerAriaLabel}
                  className="inline-flex size-8 shrink-0 items-center justify-center rounded-control text-fg-muted transition-colors duration-150 hover:bg-control hover:text-fg focus-ring"
                >
                  <X className="size-4" strokeWidth={1.75} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <Dialog.Description className="sr-only">
              {PT_PT.shell.sideNav.drawerDescription}
            </Dialog.Description>

            {nodeSeal !== undefined && (
              <div
                data-slot="side-nav-drawer-seal"
                className="mx-4 mb-2 border-b border-border-default pb-3 text-fg-muted"
              >
                {nodeSeal}
              </div>
            )}

            <nav
              aria-label={PT_PT.shell.sideNav.ariaLabel}
              className="flex flex-1 flex-col overflow-y-auto"
            >
              {NAV_TABS.map(({ id, label }) => {
                const activo = id === active;
                const Icon = NAV_TAB_ICONS[id];
                return (
                  <button
                    key={id}
                    type="button"
                    data-testid={`nav-drawer-${id}`}
                    aria-current={activo ? 'page' : undefined}
                    onClick={() => handleDrawerSelect(id)}
                    className={cn(
                      'flex min-h-10 items-center gap-3 px-4 py-2.5 text-left',
                      'transition-colors duration-150',
                      'focus-ring',
                      TEXT.labelSm,
                      activo
                        ? 'border-l-2 border-brand bg-control text-brand'
                        : 'border-l-2 border-transparent text-fg-muted hover:bg-control hover:text-fg',
                    )}
                  >
                    <Icon className="size-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
                    <span>{label}</span>
                  </button>
                );
              })}
            </nav>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      <nav
        data-slot="side-nav"
        aria-label={PT_PT.shell.sideNav.ariaLabel}
        className={cn(
          'hidden w-52 shrink-0 flex-col gap-1 border-r border-border-default bg-panel p-3 lg:flex',
          className,
        )}
        {...props}
      >
        {nodeSeal !== undefined && (
          <div
            data-slot="side-nav-seal"
            className="mb-2 border-b border-border-default pb-3 text-fg-muted"
          >
            {nodeSeal}
          </div>
        )}

        {NAV_TABS.map(({ id, label }) => {
          const activo = id === active;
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
              {label}
            </button>
          );
        })}
      </nav>
    </>
  );
}
