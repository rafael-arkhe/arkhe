import { Button, Tab, TabList, Tabs, ThemeToggle, TopNav, useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import type { ReactNode, RefObject } from 'react';
import { DOCS_URLS } from './docs-links';
import type { CommandPaletteAction, EpistemicTopBarState } from './epistemic-top-bar';
import { useOptionalTrustRoots } from './TrustRootProvider';
import styles from './VerifierShell.module.css';
import {
  TechnicalDetails,
  TroubleshootingLink,
  VERIFIER_A11Y_TEST_IDS,
  VERIFIER_SHELL_TAB_TEST_IDS,
  type WasmState,
} from './verification/shared-ui';

export { VERIFIER_SHELL_TAB_TEST_IDS };

export function verifierShellTabTestId(tabId: string): string {
  return `nav-tab-${tabId}`;
}

export interface VerifierShellTab<T extends string = string> {
  id: T;
  label: string;
  testId?: string;
  disabled?: boolean;
}

export interface VerifierShellProps<T extends string = string> {
  tabs: readonly VerifierShellTab<T>[];
  activeTab: T;
  onTabChange: (tab: T) => void;
  idPrefix?: string;
  navAriaLabel: string;
  skipToMainLabel?: string;
  header?: ReactNode;
  wasm?: WasmState;
  onRetryWasm?: () => void;
  /** Whether the global TrustRootDrawer is currently open. */
  trustRootDrawerOpen?: boolean;
  /** Callback invoked when the user clicks the top-bar trust root pill. */
  onOpenTrustRoots?: () => void;
  /** Optional ref forwarded to the top-bar trust root pill for focus restoration. */
  trustRootTriggerRef?: RefObject<HTMLButtonElement | null>;
  /** Estado fail-closed da Top Bar Epistêmica persistente. */
  epistemicState?: EpistemicTopBarState;
  /** Ações declarativas do Command Palette global (`Cmd/Ctrl + K`). */
  commandActions?: readonly CommandPaletteAction[];
  /** Callback acionado ao selecionar uma ação no Command Palette. */
  onExecuteCommand?: (action: CommandPaletteAction) => void;
  /** Callback acionado ao trocar o workspace isolado via Command Palette. */
  onSelectWorkspace?: (workspaceId: string) => void;
  children: ReactNode;
  className?: string;
  dataTestId?: string;
}

/**
 * Shared top-level application shell used by both Web (`App.tsx`) and Desktop (`DesktopApp.tsx`).
 *
 * Guarantees a single `#ovb-main` skip link via `TopNav`, deterministic WAI-ARIA `Tabs`
 * navigation in the top bar, consistent theme/locale/trust-root controls, and a single `<main id="ovb-main">`.
 */
export function VerifierShell<T extends string = string>({
  tabs,
  activeTab,
  onTabChange,
  idPrefix = 'shell',
  navAriaLabel,
  skipToMainLabel,
  header,
  wasm,
  onRetryWasm,
  trustRootDrawerOpen = false,
  onOpenTrustRoots,
  trustRootTriggerRef,
  children,
  className,
  dataTestId,
}: VerifierShellProps<T>) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const activeProfileName = trustRootContext?.activeProfile.name ?? null;

  return (
    <div className={className ? `ovb-app ${className}` : 'ovb-app'} data-testid={dataTestId}>
      <Tabs value={activeTab} onValueChange={onTabChange} idPrefix={idPrefix}>
        <TopNav
          skipToMainHref="#ovb-main"
          skipToMainLabel={skipToMainLabel ?? catalog.app.ovb.skipToMain}
          docsHref={DOCS_URLS.index}
          docsLabel={catalog.shell.topNav.docsLinkLabel}
          showModeToggle={false}
          showLocaleSelector
          navigation={
            <TabList className={styles.tabList} aria-label={navAriaLabel}>
              {tabs.map((tab) => (
                <Tab
                  key={tab.id}
                  value={tab.id}
                  disabled={tab.disabled}
                  data-testid={tab.testId ?? verifierShellTabTestId(tab.id)}
                  className={
                    activeTab === tab.id ? `${styles.tab} ${styles.tabActive}` : styles.tab
                  }
                >
                  {tab.label}
                </Tab>
              ))}
            </TabList>
          }
          actions={
            <>
              {activeProfileName !== null && onOpenTrustRoots && (
                <button
                  ref={trustRootTriggerRef}
                  type="button"
                  className="ovb-pill ovb-pill--brand ovb-topbar-trigger"
                  data-testid={VERIFIER_A11Y_TEST_IDS.trustRootTrigger}
                  title={catalog.trustRoots.topbar.pillLabel(activeProfileName)}
                  aria-label={catalog.trustRoots.topbar.pillAriaLabel(activeProfileName)}
                  aria-haspopup="dialog"
                  aria-expanded={trustRootDrawerOpen}
                  aria-controls={trustRootDrawerOpen ? 'trust-root-drawer' : undefined}
                  onClick={onOpenTrustRoots}
                >
                  <KeyRound size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span className="ovb-topbar-trigger__label">
                    {catalog.trustRoots.topbar.pillLabel(activeProfileName)}
                  </span>
                </button>
              )}
              <ThemeToggle />
            </>
          }
        />

        <main id="ovb-main" tabIndex={-1} className="ovb-main">
          {header}

          {wasm?.kind === 'failed' && (
            <section className="ovb-card ovb-card--error" role="alert">
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{catalog.app.wasmFailedCard.title}</h2>
                {onRetryWasm && (
                  <Button type="button" variant="secondary" onClick={onRetryWasm}>
                    {catalog.app.wasmFailedCard.retryButton}
                  </Button>
                )}
              </div>
              <p className="ovb-text-muted">{wasm.error.summary}</p>
              <p className="ovb-text-muted">{wasm.error.hint}</p>
              <div className="ovb-error-meta">
                {wasm.error.docsUrl && (
                  <TroubleshootingLink href={wasm.error.docsUrl} testId="wasm-error-docs-link" />
                )}
                <TechnicalDetails
                  detail={wasm.error.rawDetail}
                  ariaLabel={catalog.app.wasmFailedCard.detailsAriaLabel}
                />
              </div>
            </section>
          )}

          {children}
        </main>
      </Tabs>
    </div>
  );
}
