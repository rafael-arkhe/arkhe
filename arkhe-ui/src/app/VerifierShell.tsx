import { Button, Tab, TabList, Tabs, ThemeToggle, TopNav, useLocale } from '@arkhe/ui';
import { KeyRound } from 'lucide-react';
import { type ReactNode, type RefObject, useCallback, useRef, useState } from 'react';
import { AgiCommandPalette, AgiEpistemicTopBar } from './AgiCommandPalette';
import type {
  AgiCommandItem,
  AgiNodeMode,
  AgiShellEpistemicState,
  AgiWorkspaceId,
  AgiWorkspaceIsolatedState,
} from './agi-shell-contract';
import { DOCS_URLS } from './docs-links';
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

export interface VerifierAgiShellConfig {
  readonly state: AgiShellEpistemicState;
  readonly workspaceState: AgiWorkspaceIsolatedState;
  readonly commands: readonly AgiCommandItem[];
  readonly onNodeModeChange: (mode: AgiNodeMode) => void;
  readonly onWorkspaceChange: (workspaceId: AgiWorkspaceId) => void;
  readonly onExecuteCommand: (command: AgiCommandItem) => void;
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
  /** Configuração opcional do shell epistêmico AGI (Top Bar `tau` + Command Palette `Cmd/Ctrl+K`). */
  agiShell?: VerifierAgiShellConfig;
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
  agiShell,
  children,
  className,
  dataTestId,
}: VerifierShellProps<T>) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const activeProfileName = trustRootContext?.activeProfile.name ?? null;
  const [paletteOpen, setPaletteOpen] = useState(false);
  const paletteTriggerRef = useRef<HTMLButtonElement | null>(null);

  const openPalette = useCallback(() => {
    setPaletteOpen(true);
  }, []);

  const closePalette = useCallback(() => {
    setPaletteOpen(false);
  }, []);

  return (
    <div className={className ? `ovb-app ${className}` : 'ovb-app'} data-testid={dataTestId}>
      <Tabs value={activeTab} onValueChange={onTabChange} idPrefix={idPrefix}>
        <TopNav
          skipToMainHref="#ovb-main"
          skipToMainLabel={skipToMainLabel ?? catalog.app.ovb.skipToMain}
          docsHref={DOCS_URLS.index}
          docsLabel={catalog.shell.topNav.docsLinkLabel}
          showModeToggle={false}
          showSearch={false}
          onCommandPaletteOpen={agiShell ? openPalette : undefined}
          statusSlot={null}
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

        {agiShell && (
          <AgiEpistemicTopBar
            state={agiShell.state}
            workspaceState={agiShell.workspaceState}
            paletteOpen={paletteOpen}
            paletteTriggerRef={paletteTriggerRef}
            onOpenPalette={openPalette}
            onNodeModeChange={agiShell.onNodeModeChange}
            onWorkspaceChange={agiShell.onWorkspaceChange}
          />
        )}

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

      {agiShell && (
        <AgiCommandPalette
          open={paletteOpen}
          state={agiShell.state}
          commands={agiShell.commands}
          fallbackFocusRef={paletteTriggerRef}
          onClose={closePalette}
          onExecuteCommand={agiShell.onExecuteCommand}
        />
      )}
    </div>
  );
}
