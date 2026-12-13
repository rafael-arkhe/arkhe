import { SideNav, type SideNavItem, TopNav, type TopNavProps } from '@arkhe/ui';
import { type ReactNode, useId, useRef, useState } from 'react';

export interface VerifierShellSideNavProps<T extends string = string> {
  /** Classe CSS opcional aplicada ao `SideNav`. */
  className?: string;
  /** Itens de navegação lateral. */
  items: readonly SideNavItem<T>[];
  /** Item ativo na navegação lateral. */
  active: T;
  /** Callback acionado ao selecionar um item. */
  onSelect: (id: T) => void;
  /** Rodapé opcional da barra lateral. */
  footer?: ReactNode;
}

export interface VerifierShellProps<T extends string = string> {
  /** Classe CSS do contêiner raiz do shell (ex.: `ovb-app` ou `app-shell`). */
  className?: string;
  /** Atributo opcional `data-slot` no contêiner raiz (ex.: `desktop-app`). */
  dataSlot?: string;
  /** ID do elemento `<main>` e destino `#${mainId}` do link de salto do `TopNav`. */
  mainId: string;
  /** Classe CSS do elemento `<main>` (ex.: `ovb-main` ou `app__main`). */
  mainClassName?: string;
  /** Classe CSS do contêiner intermediário quando `sideNav` está presente. */
  bodyClassName?: string;
  /** Propriedades encaminhadas ao `TopNav` (link de salto e gaveta são geridos pelo shell). */
  topNavProps?: Omit<
    TopNavProps,
    'skipToMainHref' | 'menuExpanded' | 'menuControlsId' | 'menuTriggerRef' | 'onMenuClick'
  >;
  /** Configuração opcional da barra lateral com gestão de gaveta móvel e retorno de foco. */
  sideNav?: VerifierShellSideNavProps<T>;
  /** Conteúdo opcional renderizado após `<main>` dentro do contêiner raiz (ex.: gavetas). */
  afterMain?: ReactNode;
  /** Conteúdo principal renderizado dentro de `<main id={mainId} tabIndex={-1}>`. */
  children: ReactNode;
}

/**
 * Casco compartilhado pelas aplicações web (`App.tsx`) e desktop (`DesktopApp.tsx`).
 *
 * Centraliza `TopNav`, o alvo de foco `<main id={mainId} tabIndex={-1}>` do
 * link de salto e, quando `sideNav` é fornecido, o estado controlado da gaveta
 * móvel (`navDrawerOpen`, `navDrawerId`, `menuTriggerRef`) com restauração de
 * foco ao acionador.
 */
export function VerifierShell<T extends string = string>({
  className,
  dataSlot,
  mainId,
  mainClassName,
  bodyClassName = 'app-shell__body',
  topNavProps,
  sideNav,
  afterMain,
  children,
}: VerifierShellProps<T>) {
  const [navDrawerOpen, setNavDrawerOpen] = useState(false);
  const navDrawerId = useId();
  const menuTriggerRef = useRef<HTMLButtonElement | null>(null);

  const mainElement = (
    <main id={mainId} tabIndex={-1} className={mainClassName}>
      {children}
    </main>
  );

  return (
    <div className={className} data-slot={dataSlot}>
      <TopNav
        {...topNavProps}
        skipToMainHref={`#${mainId}`}
        {...(sideNav
          ? {
              menuExpanded: navDrawerOpen,
              menuControlsId: navDrawerId,
              menuTriggerRef,
              onMenuClick: () => setNavDrawerOpen((open) => !open),
            }
          : {})}
      />

      {sideNav ? (
        <div className={bodyClassName}>
          <SideNav
            className={sideNav.className}
            items={sideNav.items}
            active={sideNav.active}
            onSelect={sideNav.onSelect}
            drawerId={navDrawerId}
            drawerOpen={navDrawerOpen}
            onDrawerOpenChange={setNavDrawerOpen}
            returnFocusRef={menuTriggerRef}
            showMobileTrigger={false}
            footer={sideNav.footer}
          />
          {mainElement}
        </div>
      ) : (
        mainElement
      )}

      {afterMain}
    </div>
  );
}
