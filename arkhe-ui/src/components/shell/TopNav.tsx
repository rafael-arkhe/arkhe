import { ExternalLink, Hexagon, Lock, Menu, Search, Shield, Terminal } from 'lucide-react';
import * as React from 'react';
import { useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import { IconButton } from '../primitives/IconButton';
import { StatusBadge } from '../primitives/StatusBadge';
import { LocaleSelector } from './LocaleSelector';
import { type Mode, ModeToggle } from './ModeToggle';
import { TEXT } from './text';

/**
 * Top nav bar — o componente mais reutilizado do blueprint.
 *
 * Aparece comentado como `SHARED COMPONENT EXECUTION` em todos os 20 ecrãs.
 * Estrutura, da esquerda para a direita:
 *
 *   identidade    → `ARKHE // OS` + alternador de modo
 *   pesquisa      → consola com o atalho `^K` (inline em `lg+`, expansível abaixo de `lg`)
 *   integridade   → os dois badges: `[ED25519: ROOT VALIDATED]` e `HITL OVERRIDE`
 *   acções        → terminal, shield, lock
 *
 * Os dois badges de integridade **não** são decorativos e não são opcionais no
 * desenho: o `DESIGN.md` põe a autoridade criptográfica à vista, não escondida
 * em metadados. Por isso o componente recebe os seus estados como props e
 * desenha-os sempre — se não houver estado, o badge diz `pending`, em vez de
 * desaparecer. Um espaço vazio onde devia haver prova de integridade é a
 * informação errada.
 */
export type TopNavProps = Omit<React.ComponentPropsWithRef<'header'>, 'onChange'> & {
  /** Modo activo (o alternador Básico/Expert). */
  mode?: Mode;
  /** Notificado quando o modo muda. */
  onModeChange?: (mode: Mode) => void;
  /** Exibe o alternador de modo. Por padrão `true`. */
  showModeToggle?: boolean;
  /** Navegação personalizada exibida junto à marca. */
  navigation?: React.ReactNode;
  /** Exibe o campo de pesquisa desktop/mobile e o atalho Ctrl/Cmd+K. Por padrão `true`. */
  showSearch?: boolean;
  /** Estado da raiz de confiança. Por omissão `pending` — nunca se presume. */
  rootStatus?: 'verified' | 'partial' | 'pending' | 'error';
  /** Texto do badge da raiz, se quiser sobrepor o texto por omissão. */
  rootLabel?: React.ReactNode;
  /** Estado do override humano. */
  hitlStatus?: 'pending' | 'error';
  /** Slot personalizado para substituir os badges de integridade padrão. */
  statusSlot?: React.ReactNode;
  /** Ícone opcional da marca à esquerda do nome. */
  brandIcon?: React.ReactNode;
  /** Acções de ícone à direita. Sem elas, desenham-se as três do blueprint. */
  actions?: React.ReactNode;
  /** Exibe o seletor de idioma no cabeçalho. Por padrão `true`. */
  showLocaleSelector?: boolean;
  /** Destino do link "Ir para o conteúdo principal" (ex.: `#ovb-main`). */
  skipToMainHref?: string;
  /** Rótulo localizado do link de salto para o conteúdo principal. */
  skipToMainLabel?: string;
  /** URL externa de documentação exibida na barra superior. */
  docsHref?: string;
  /** Rótulo opcional do link de documentação. */
  docsLabel?: string;
  /** Botão personalizado para abrir a navegação lateral em telas estreitas. */
  menuTrigger?: React.ReactNode;
  /** Indica se a gaveta de navegação lateral está aberta (`aria-expanded`). */
  menuExpanded?: boolean;
  /** ID da gaveta de navegação controlada pelo botão de menu (`aria-controls`). */
  menuControlsId?: string;
  /** Rótulo acessível opcional para o botão de menu em telas estreitas. */
  menuAriaLabel?: string;
  /** Referência ao botão de menu para restauração de foco ao fechar a gaveta. */
  menuTriggerRef?: React.Ref<HTMLButtonElement>;
  /** Callback acionado ao clicar no botão de menu em telas estreitas. */
  onMenuClick?: () => void;
  /** Chamado quando a pesquisa é submetida. */
  onSearch?: (query: string) => void;
};

const DESKTOP_MEDIA_QUERY = '(min-width: 1024px)';
const HEADER_SCROLL_CLEARANCE_PX = 8;

export function TopNav({
  ref,
  className,
  mode = 'basic',
  onModeChange,
  showModeToggle = true,
  navigation,
  showSearch = true,
  rootStatus = 'pending',
  rootLabel,
  hitlStatus = 'pending',
  statusSlot,
  brandIcon,
  actions,
  showLocaleSelector = true,
  skipToMainHref,
  skipToMainLabel,
  docsHref,
  docsLabel,
  menuTrigger,
  menuExpanded = false,
  menuControlsId,
  menuAriaLabel,
  menuTriggerRef,
  onMenuClick,
  onSearch,
  ...props
}: TopNavProps) {
  const { catalog } = useLocale();
  const rotuloRaiz = rootLabel ?? catalog.shell.topNav.rootValidated;
  const mobileSearchId = React.useId();
  const [mobileSearchOpen, setMobileSearchOpen] = React.useState(false);

  const headerRef = React.useRef<HTMLElement | null>(null);
  const desktopSearchInputRef = React.useRef<HTMLInputElement>(null);
  const mobileSearchInputRef = React.useRef<HTMLInputElement>(null);
  const mobileSearchTriggerRef = React.useRef<HTMLButtonElement>(null);

  const setHeaderRef = React.useCallback(
    (node: HTMLElement | null) => {
      headerRef.current = node;
      if (typeof ref === 'function') {
        ref(node);
      } else if (ref) {
        ref.current = node;
      }
    },
    [ref],
  );

  React.useEffect(() => {
    const header = headerRef.current;
    if (!header || typeof document === 'undefined') return;

    const applyHeaderOffset = (measuredHeight: number) => {
      const height = Math.ceil(measuredHeight);
      if (height > 0) {
        document.documentElement.style.setProperty(
          '--arkhe-header-height',
          `${height + HEADER_SCROLL_CLEARANCE_PX}px`,
        );
      }
    };

    applyHeaderOffset(header.getBoundingClientRect().height);

    if (typeof ResizeObserver === 'undefined') {
      return () => {
        document.documentElement.style.removeProperty('--arkhe-header-height');
      };
    }

    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      const measured =
        entry?.borderBoxSize?.[0]?.blockSize ||
        header.getBoundingClientRect().height ||
        entry?.contentRect?.height ||
        0;
      applyHeaderOffset(measured);
    });

    observer.observe(header);
    return () => {
      observer.disconnect();
      document.documentElement.style.removeProperty('--arkhe-header-height');
    };
  }, []);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const campo = new FormData(event.currentTarget).get('query');
    onSearch?.(typeof campo === 'string' ? campo : '');
  };

  const closeMobileSearch = React.useCallback((restoreFocus: boolean) => {
    setMobileSearchOpen(false);
    if (restoreFocus) {
      mobileSearchTriggerRef.current?.focus();
    }
  }, []);

  React.useEffect(() => {
    if (mobileSearchOpen) {
      mobileSearchInputRef.current?.focus();
    }
  }, [mobileSearchOpen]);

  React.useEffect(() => {
    if (!showSearch) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k') {
        return;
      }
      event.preventDefault();

      const isDesktop =
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia(DESKTOP_MEDIA_QUERY).matches;

      if (isDesktop) {
        desktopSearchInputRef.current?.focus();
        return;
      }

      if (mobileSearchOpen) {
        mobileSearchInputRef.current?.focus();
      } else {
        setMobileSearchOpen(true);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileSearchOpen, showSearch]);

  const showDivider = Boolean(navigation) || showModeToggle;

  return (
    <header
      ref={setHeaderRef}
      data-slot="top-nav"
      className={cn(
        'relative z-40 w-full border-b border-border-default bg-surface lg:sticky lg:top-0',
        className,
      )}
      {...props}
    >
      {skipToMainHref && (
        <a
          href={skipToMainHref}
          data-slot="skip-link"
          data-testid="topnav-skip-link"
          className={cn(
            TEXT.label,
            'sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50',
            'focus-visible:not-sr-only focus-visible:fixed focus-visible:left-2 focus-visible:top-2 focus-visible:z-50',
            'inline-flex max-w-[calc(100vw-1rem)] items-center rounded-full border border-brand bg-panel px-3.5 py-1.5 whitespace-normal text-brand shadow-md',
            'focus-ring',
          )}
        >
          {skipToMainLabel ?? catalog.shell.topNav.skipToMain}
        </a>
      )}

      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-3 py-2 lg:min-h-12 lg:gap-x-4 lg:gap-y-2 lg:px-5 lg:py-1.5">
        <div className="flex max-w-full min-w-0 shrink-0 items-center gap-1.5">
          {menuTrigger ? (
            <div className="inline-flex shrink-0 items-center lg:hidden">{menuTrigger}</div>
          ) : onMenuClick ? (
            <IconButton
              ref={menuTriggerRef}
              data-testid="topnav-menu-trigger"
              aria-label={
                menuAriaLabel ??
                (menuExpanded
                  ? catalog.shell.sideNav.closeDrawerAriaLabel
                  : catalog.shell.sideNav.openDrawerAriaLabel)
              }
              aria-expanded={menuExpanded}
              aria-controls={menuControlsId}
              title={
                menuAriaLabel ??
                (menuExpanded
                  ? catalog.shell.sideNav.closeDrawerAriaLabel
                  : catalog.shell.sideNav.openDrawerAriaLabel)
              }
              className="lg:hidden"
              onClick={onMenuClick}
            >
              <Menu strokeWidth={1.75} aria-hidden="true" />
            </IconButton>
          ) : null}
          <span className="inline-flex shrink-0 text-brand" aria-hidden="true">
            {brandIcon ?? (
              <Hexagon className="size-4 shrink-0 text-brand" strokeWidth={2} aria-hidden="true" />
            )}
          </span>
          <span className={cn(TEXT.label, 'truncate font-bold tracking-[0.2em] text-brand')}>
            {catalog.shell.brand}
          </span>
        </div>

        {showDivider && (
          <div className="hidden h-4 w-px shrink-0 bg-border-default lg:block" aria-hidden="true" />
        )}

        {navigation && (
          <div className="flex min-w-0 flex-wrap items-center gap-2 lg:shrink-0">{navigation}</div>
        )}

        {showModeToggle && (
          <ModeToggle
            mode={mode}
            onModeChange={onModeChange}
            className="w-full rounded-control border border-border-control bg-panel p-0.5 transition-colors hover:border-border-control-strong lg:w-auto lg:shrink-0 lg:border-0 lg:bg-transparent lg:p-0"
          />
        )}

        {showSearch && (
          /* biome-ignore lint/a11y/useSemanticElements: intentional form with search landmark role */
          <form
            role="search"
            aria-label={catalog.shell.topNav.searchAriaLabel}
            className="hidden min-w-0 flex-1 items-center gap-2 lg:flex"
            onSubmit={handleSearchSubmit}
          >
            <div className="flex w-full max-w-md items-center gap-2 rounded-control border border-border-control bg-panel px-2 py-1 focus-within-ring">
              <Search
                className="size-3.5 shrink-0 text-fg-subtle"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <input
                ref={desktopSearchInputRef}
                name="query"
                type="search"
                data-testid="topnav-search"
                aria-label={catalog.shell.topNav.searchAriaLabel}
                placeholder={catalog.shell.topNav.searchPlaceholder}
                className={cn(
                  TEXT.codeSm,
                  'w-full min-w-0 border-none bg-transparent p-0 text-fg outline-none',
                  'placeholder:text-fg-subtle focus:ring-0',
                )}
              />
              <kbd
                className={cn(
                  TEXT.labelXs,
                  'rounded border border-border-default px-1 text-fg-subtle',
                )}
              >
                ^K
              </kbd>
            </div>
          </form>
        )}

        {statusSlot !== null && (
          <div className="flex w-full flex-wrap items-center gap-1.5 lg:w-auto lg:gap-3">
            {statusSlot !== undefined ? (
              statusSlot
            ) : (
              <>
                <StatusBadge status={rootStatus} data-testid="topnav-root-status">
                  {rotuloRaiz}
                </StatusBadge>
                <StatusBadge
                  status={hitlStatus === 'error' ? 'error' : 'pending'}
                  data-testid="topnav-hitl"
                >
                  {catalog.shell.topNav.hitlOverride}
                </StatusBadge>
              </>
            )}
          </div>
        )}

        <div className="flex max-w-full flex-wrap items-center gap-1">
          {showSearch && (
            <IconButton
              ref={mobileSearchTriggerRef}
              data-testid="topnav-search-toggle"
              aria-label={catalog.shell.topNav.searchAriaLabel}
              aria-expanded={mobileSearchOpen}
              aria-controls={mobileSearchId}
              title={catalog.shell.topNav.searchAriaLabel}
              className={cn(
                'lg:hidden',
                mobileSearchOpen && 'border border-brand bg-control text-brand',
              )}
              onClick={() => setMobileSearchOpen((open) => !open)}
            >
              <Search strokeWidth={1.75} aria-hidden="true" />
            </IconButton>
          )}

          {showLocaleSelector && <LocaleSelector />}

          {docsHref && (
            <a
              href={docsHref}
              target="_blank"
              rel="noopener noreferrer"
              data-slot="top-nav-docs-link"
              data-testid="topnav-docs-link"
              title={catalog.shell.topNav.docsLinkAriaLabel}
              className={cn(
                TEXT.label,
                'inline-flex min-h-8 shrink-0 items-center gap-1 rounded-control px-2.5 py-1 text-fg-muted transition-colors hover:bg-control hover:text-fg focus-ring',
              )}
            >
              <span>{docsLabel ?? catalog.shell.topNav.docsLinkLabel}</span>
              <ExternalLink className="size-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            </a>
          )}

          {actions ?? (
            <div className="flex items-center gap-1">
              <IconButton
                aria-label={catalog.shell.topNav.actions.terminal}
                title={catalog.shell.topNav.actions.terminal}
              >
                <Terminal strokeWidth={1.75} aria-hidden="true" />
              </IconButton>
              <IconButton
                aria-label={catalog.shell.topNav.actions.shield}
                title={catalog.shell.topNav.actions.shield}
              >
                <Shield strokeWidth={1.75} aria-hidden="true" />
              </IconButton>
              <IconButton
                aria-label={catalog.shell.topNav.actions.vault}
                title={catalog.shell.topNav.actions.vault}
              >
                <Lock strokeWidth={1.75} aria-hidden="true" />
              </IconButton>
            </div>
          )}
        </div>
      </div>

      {showSearch && mobileSearchOpen && (
        <div
          id={mobileSearchId}
          data-slot="top-nav-mobile-search"
          className="border-t border-border-default bg-surface px-3 py-2 lg:hidden"
        >
          {/* biome-ignore lint/a11y/useSemanticElements: intentional form with search landmark role */}
          <form
            role="search"
            aria-label={catalog.shell.topNav.mobileSearchAriaLabel}
            className="flex w-full items-center gap-2 rounded-control border border-border-control bg-panel px-2.5 py-1.5 focus-within-ring"
            onSubmit={handleSearchSubmit}
            onKeyDown={(event) => {
              if (event.key === 'Escape') {
                event.preventDefault();
                closeMobileSearch(true);
              }
            }}
          >
            <Search
              className="size-3.5 shrink-0 text-brand"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <input
              ref={mobileSearchInputRef}
              name="query"
              type="search"
              data-testid="topnav-mobile-search"
              aria-label={catalog.shell.topNav.searchAriaLabel}
              placeholder={catalog.shell.topNav.searchPlaceholder}
              className={cn(
                TEXT.codeSm,
                'w-full min-w-0 border-none bg-transparent p-0 text-fg outline-none',
                'placeholder:text-fg-subtle focus:ring-0',
              )}
            />
            <button
              type="button"
              data-testid="topnav-mobile-search-close"
              aria-label={catalog.shell.topNav.closeSearchAriaLabel}
              onClick={() => closeMobileSearch(true)}
              className={cn(
                TEXT.labelXs,
                'inline-flex min-h-6 min-w-6 shrink-0 items-center justify-center rounded border border-border-control bg-control px-1.5 text-fg-muted transition-colors hover:border-brand hover:text-fg focus-ring',
              )}
            >
              ESC
            </button>
          </form>
        </div>
      )}
    </header>
  );
}
