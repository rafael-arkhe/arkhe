import { Button, Tab, TabList, Tabs, ThemeToggle, TopNav, useLocale } from '@arkhe/ui';
import type { ReactNode } from 'react';
import { DOCS_URLS } from './docs-links';
import styles from './VerifierShell.module.css';
import { TechnicalDetails, TroubleshootingLink, type WasmState } from './verification/shared-ui';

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
  children: ReactNode;
  className?: string;
  dataTestId?: string;
}

/**
 * Shared top-level application shell used by both Web (`App.tsx`) and Desktop (`DesktopApp.tsx`).
 *
 * Guarantees a single `#ovb-main` skip link via `TopNav`, deterministic WAI-ARIA `Tabs`
 * navigation in the top bar, consistent theme/locale controls, and a single `<main id="ovb-main">`.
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
  children,
  className,
  dataTestId,
}: VerifierShellProps<T>) {
  const { catalog } = useLocale();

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
          statusSlot={null}
          showLocaleSelector
          navigation={
            <TabList className={styles.tabList} aria-label={navAriaLabel}>
              {tabs.map((tab) => (
                <Tab
                  key={tab.id}
                  value={tab.id}
                  disabled={tab.disabled}
                  data-testid={tab.testId ?? `nav-tab-${tab.id}`}
                  className={
                    activeTab === tab.id ? `${styles.tab} ${styles.tabActive}` : styles.tab
                  }
                >
                  {tab.label}
                </Tab>
              ))}
            </TabList>
          }
          actions={<ThemeToggle />}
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
