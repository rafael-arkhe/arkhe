import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  GgufFileDropHandlers,
  InspectGgufOptions,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type {
  CheckForUpdateOptions,
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
} from '../src/app/updater-adapter';
import type {
  AttestationReport,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from '../src/app/verify-adapter';
import { PT_BR } from '../src/i18n/pt-BR';
import { cleanupAll, click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();
const nativeInspectionAvailableMock = vi.fn<() => boolean>();
const inspectGgufModelMock =
  vi.fn<(path: string, options?: InspectGgufOptions) => Promise<InspectionResult>>();
const pickGgufModelFileMock = vi.fn<() => Promise<FilePickResult>>();
const subscribeGgufFileDropMock = vi.fn<(handlers: GgufFileDropHandlers) => () => void>();
const verifyModelAttestationMock =
  vi.fn<(path: string, att: string, tr: string) => Promise<ModelAttestationResult>>();
const updaterRuntimeAvailableMock = vi.fn<() => boolean>();
const checkForUpdateMock = vi.fn<(options?: CheckForUpdateOptions) => Promise<UpdateCheck>>();
const installUpdateMock =
  vi.fn<
    (
      info: UpdateInfo,
      onProgress?: (progress: UpdateDownloadProgress) => void,
    ) => Promise<UpdateInstallResult>
  >();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', async () => {
  const actual =
    await vi.importActual<typeof import('../src/app/gguf-adapter')>('../src/app/gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => nativeInspectionAvailableMock(),
    inspectGgufModel: (path: string, options?: InspectGgufOptions) =>
      inspectGgufModelMock(path, options),
    pickGgufModelFile: () => pickGgufModelFileMock(),
    subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) => subscribeGgufFileDropMock(handlers),
    verifyModelAttestation: (path: string, att: string, tr: string) =>
      verifyModelAttestationMock(path, att, tr),
  };
});

vi.mock('../src/app/updater-adapter', async () => {
  const actual = await vi.importActual<typeof import('../src/app/updater-adapter')>(
    '../src/app/updater-adapter',
  );
  return {
    ...actual,
    updaterRuntimeAvailable: () => updaterRuntimeAvailableMock(),
    checkForUpdate: (options?: CheckForUpdateOptions) => checkForUpdateMock(options),
    installUpdate: (info: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
      installUpdateMock(info, onProgress),
  };
});

import { App } from '../src/app/App';
import { DesktopApp } from '../src/app/DesktopApp';
import { ErrorBoundary } from '../src/app/ErrorBoundary';

function must<T>(value: T | null | undefined): T {
  expect(value).not.toBeNull();
  expect(value).not.toBeUndefined();
  if (value === null || value === undefined) {
    throw new Error('Expected non-null value');
  }
  return value;
}

function buildOvbReport(ok = true): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 44 : 40,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
        label: '1. ZIP parse',
        ok,
        passedChecks: ok ? 2 : 1,
        totalChecks: 2,
        checks: [{ id: '1.1', label: 'Archive structure', ok, detail: null }],
        error: ok ? null : 'Corrupted archive',
      },
    ],
    receipts: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'a'.repeat(64),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'b'.repeat(64),
      computedMmrRoot: 'b'.repeat(64),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 4,
      archiveBytes: 2048,
    },
    error: ok ? null : 'Integrity violation',
  };
}

const VALID_TRUST_ROOT: TrustRootValidation = {
  ok: true,
  keyCount: 2,
  fingerprints: ['aaaa…1111', 'bbbb…2222'],
  error: null,
};

function makeVerifyApi(overrides: Partial<VerifyApi> = {}): VerifyApi {
  return {
    verifyAttestation: vi.fn(
      async (): Promise<AttestationReport> => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
    ),
    validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT),
    verifyOvbBundle: vi.fn(async () => buildOvbReport(true)),
    tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3, 4])),
    dispose: vi.fn(),
    ...overrides,
  };
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function pressKey(el: Element, key: string): void {
  act(() => {
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function ThrowingChild({ shouldThrow }: { shouldThrow: { current: boolean } }) {
  if (shouldThrow.current) {
    throw new Error('falha fatal na inicialização da UI');
  }
  return <DesktopApp />;
}

describe('VerifierShell accessibility — landmarks, focus, keyboard navigation, live regions, and axe-core', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    window.localStorage.clear();
    loadVerifyMock.mockReset();
    nativeInspectionAvailableMock.mockReset();
    inspectGgufModelMock.mockReset();
    pickGgufModelFileMock.mockReset();
    subscribeGgufFileDropMock.mockReset();
    subscribeGgufFileDropMock.mockReturnValue(() => {});
    verifyModelAttestationMock.mockReset();
    updaterRuntimeAvailableMock.mockReset();
    checkForUpdateMock.mockReset();
    installUpdateMock.mockReset();

    nativeInspectionAvailableMock.mockReturnValue(true);
    updaterRuntimeAvailableMock.mockReturnValue(true);
    loadVerifyMock.mockResolvedValue(makeVerifyApi());
  });

  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('expõe landmarks semânticos e skip-link como primeiro elemento focável em App (5 abas) e DesktopApp (6 abas)', async () => {
    const { container: webContainer } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => webContainer.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const webSkipLink = must(
      webContainer.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]'),
    );
    const webHeader = must(webContainer.querySelector('header[data-slot="top-nav"]'));
    const webTablist = must(webHeader.querySelector('[role="tablist"]'));
    const webMain = must(webContainer.querySelector<HTMLElement>('main#ovb-main'));

    expect(webContainer.querySelectorAll('a[href="#ovb-main"]')).toHaveLength(1);
    expect(webSkipLink.getAttribute('href')).toBe('#ovb-main');
    expect(webSkipLink.textContent?.trim()).toBe(PT_BR.app.ovb.skipToMain);
    expect(webHeader.firstElementChild).toBe(webSkipLink);
    expect(webTablist.getAttribute('aria-label')).toBeTruthy();
    expect(webMain.getAttribute('tabindex')).toBe('-1');
    expect(webHeader.querySelectorAll('[role="tab"]')).toHaveLength(5);

    const webFocusables = webContainer.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(webFocusables[0]).toBe(webSkipLink);

    const webAxe = await axe.run(webContainer);
    expect(webAxe.violations).toEqual([]);
    cleanupAll();

    const { container: desktopContainer } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => desktopContainer.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const desktopSkipLink = must(
      desktopContainer.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]'),
    );
    const desktopMain = must(desktopContainer.querySelector<HTMLElement>('main#ovb-main'));

    expect(desktopContainer.querySelectorAll('a[href="#ovb-main"]')).toHaveLength(1);
    expect(desktopMain.getAttribute('tabindex')).toBe('-1');
    expect(
      desktopContainer.querySelectorAll('header[data-slot="top-nav"] [role="tab"]'),
    ).toHaveLength(6);

    const desktopFocusables = desktopContainer.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(desktopFocusables[0]).toBe(desktopSkipLink);

    const desktopAxe = await axe.run(desktopContainer);
    expect(desktopAxe.violations).toEqual([]);
  });

  it('implementa navegação por teclado (ArrowRight, ArrowLeft, Home, End) e roving tabIndex nas 6 abas do DesktopApp', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(() => container.querySelector('#desktop-shell-tab-ovb') !== null);

    const tabOvb = must(container.querySelector<HTMLButtonElement>('#desktop-shell-tab-ovb'));
    const tabLegacy = must(
      container.querySelector<HTMLButtonElement>('#desktop-shell-tab-legacy-json'),
    );
    const tabUsf = must(
      container.querySelector<HTMLButtonElement>('#desktop-shell-tab-usf-studio'),
    );

    expect(tabOvb.getAttribute('aria-controls')).toBe('desktop-shell-panel-ovb');
    expect(tabOvb.getAttribute('aria-selected')).toBe('true');
    expect(tabOvb.tabIndex).toBe(0);
    expect(tabLegacy.tabIndex).toBe(-1);

    tabOvb.focus();
    pressKey(tabOvb, 'ArrowRight');
    expect(document.activeElement).toBe(tabLegacy);
    expect(tabLegacy.getAttribute('aria-selected')).toBe('true');
    expect(tabLegacy.tabIndex).toBe(0);
    expect(tabOvb.tabIndex).toBe(-1);

    const legacyPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json');
    expect(legacyPanel?.getAttribute('aria-labelledby')).toBe('desktop-shell-tab-legacy-json');

    pressKey(tabLegacy, 'End');
    expect(document.activeElement).toBe(tabUsf);
    expect(tabUsf.getAttribute('aria-selected')).toBe('true');

    pressKey(tabUsf, 'Home');
    expect(document.activeElement).toBe(tabOvb);
    expect(tabOvb.getAttribute('aria-selected')).toBe('true');

    pressKey(tabOvb, 'ArrowLeft');
    expect(document.activeElement).toBe(tabUsf);
    expect(tabUsf.getAttribute('aria-selected')).toBe('true');
  });

  it('mantém a região live do status WASM montada e permite recuperar de falha com detalhes técnicos focáveis', async () => {
    const firstAttempt = createDeferred<VerifyApi>();
    const secondAttempt = createDeferred<VerifyApi>();
    loadVerifyMock
      .mockReset()
      .mockReturnValueOnce(firstAttempt.promise)
      .mockReturnValueOnce(secondAttempt.promise);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const badgeContainer = must(container.querySelector('.ovb-header__badges'));
    const statusBadge = must(container.querySelector('[data-testid="wasm-status-badge"]'));
    expect(badgeContainer.getAttribute('role')).toBe('status');
    expect(badgeContainer.getAttribute('aria-live')).toBe('polite');
    expect(statusBadge.textContent).toContain(PT_BR.app.ovb.wasmLoading);

    await act(async () => {
      firstAttempt.reject(new Error('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)'));
      await firstAttempt.promise.catch(() => {});
    });

    expect(container.querySelector('.ovb-header__badges')).toBe(badgeContainer);
    expect(statusBadge.textContent).toContain(PT_BR.app.ovb.wasmFailed);

    const alertCard = must(container.querySelector('section.ovb-card--error[role="alert"]'));
    expect(alertCard.textContent).toContain(PT_BR.app.wasmFailedCard.title);

    const detailsTrigger = must(alertCard.querySelector<HTMLButtonElement>('[aria-expanded]'));
    expect(detailsTrigger.getAttribute('aria-expanded')).toBe('false');
    click(detailsTrigger);
    expect(detailsTrigger.getAttribute('aria-expanded')).toBe('true');

    const detailRegion = must(
      alertCard.querySelector<HTMLElement>('[role="region"][tabindex="0"]'),
    );
    expect(detailRegion.textContent).toContain(
      'Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)',
    );
    detailRegion.focus();
    expect(document.activeElement).toBe(detailRegion);

    const retryButton = must(
      Array.from(alertCard.querySelectorAll<HTMLButtonElement>('button')).find((button) =>
        button.textContent?.includes(PT_BR.app.wasmFailedCard.retryButton),
      ),
    );
    click(retryButton);
    await waitForCondition(() => loadVerifyMock.mock.calls.length === 2);
    expect(loadVerifyMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('section.ovb-card--error[role="alert"]')).toBeNull();
    expect(statusBadge.textContent).toContain(PT_BR.app.ovb.wasmLoading);

    await act(async () => {
      secondAttempt.resolve(makeVerifyApi());
      await secondAttempt.promise;
    });

    expect(statusBadge.textContent).toContain(PT_BR.app.ovb.wasmReady);
  });

  it('anuncia vereditos OVB e Legacy JSON via LiveAnnouncerProvider sem duplicar live region inline', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const politeLiveRegion = must(
      container.querySelector<HTMLDivElement>('[data-slot="live-announcer-polite"]'),
    );
    expect(politeLiveRegion.getAttribute('role')).toBe('status');
    expect(politeLiveRegion.getAttribute('aria-live')).toBe('polite');
    expect(politeLiveRegion.getAttribute('aria-atomic')).toBe('true');
    expect(politeLiveRegion.textContent).toContain(PT_BR.app.ovb.verdictPassed(10, 10, 44, 44));

    // Inline OVB verdict pill must not double-announce when LiveAnnouncerProvider is active
    const ovbPill = must(container.querySelector('[data-testid="ovb-overall-verdict"]'));
    expect(ovbPill.getAttribute('role')).toBeNull();
    expect(ovbPill.getAttribute('aria-live')).toBeNull();

    // Switch to Legacy JSON tab and load valid sample
    click(must(container.querySelector('[data-testid="nav-tab-legacy-json"]')));
    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-active-trust-root-strip"]') !== null,
    );

    const loadSampleBtn = must(
      Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes(PT_BR.app.attestationForm.loadSampleButton),
      ),
    );
    click(loadSampleBtn);
    await waitForCondition(() =>
      (politeLiveRegion.textContent ?? '').includes(PT_BR.app.reportCard.verdicts.verified),
    );
    expect(politeLiveRegion.textContent).toContain(PT_BR.app.reportCard.verdicts.verified);
  });

  it('associa #trust-root-manager-json ao alerta de erro via aria-invalid e aria-describedby em TrustRootsView', async () => {
    loadVerifyMock.mockResolvedValue(
      makeVerifyApi({
        validateTrustRoot: vi.fn(async (json: string) =>
          json.includes('invalid')
            ? { ok: false, keyCount: 0, fingerprints: [], error: 'JSON inválido' }
            : VALID_TRUST_ROOT,
        ),
      }),
    );

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    click(must(container.querySelector('[data-testid="nav-tab-trust-roots"]')));
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-duplicate-btn"]') !== null,
    );

    // Built-in preset is read-only; duplicate to edit
    click(must(container.querySelector('[data-testid="trust-root-duplicate-btn"]')));
    const textarea = must(container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json'));
    expect(textarea.readOnly).toBe(false);

    setInputValue(textarea, '{invalid');
    await waitForCondition(
      () => container.querySelector('#trust-root-manager-json-error') !== null,
    );

    const errorEl = must(container.querySelector<HTMLElement>('#trust-root-manager-json-error'));
    expect(errorEl.getAttribute('role')).toBe('alert');
    expect(textarea.getAttribute('aria-invalid')).toBe('true');
    expect(textarea.getAttribute('aria-describedby')).toBe('trust-root-manager-json-error');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('expõe nota role="note" em UpdatesView fora do Tauri e mapeia erro com TechnicalDetails e aria-busy no desktop', async () => {
    updaterRuntimeAvailableMock.mockReturnValue(false);

    const { container: browserContainer } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    click(must(browserContainer.querySelector('[data-testid="nav-tab-updates"]')));
    await waitForCondition(
      () =>
        browserContainer.querySelector('[data-testid="updates-desktop-required-note"]') !== null,
    );

    const note = must(
      browserContainer.querySelector('[data-testid="updates-desktop-required-note"]'),
    );
    expect(note.getAttribute('role')).toBe('note');
    expect(browserContainer.textContent).not.toContain('npm run tauri:dev');
    cleanupAll();

    updaterRuntimeAvailableMock.mockReturnValue(true);
    const updateDeferred = createDeferred<UpdateCheck>();
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container: desktopContainer } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    click(must(desktopContainer.querySelector('[data-testid="nav-tab-updates"]')));
    await waitForCondition(
      () => desktopContainer.querySelector('[data-testid="btn-check-updates"]') !== null,
    );

    const checkBtn = must(
      desktopContainer.querySelector<HTMLButtonElement>('[data-testid="btn-check-updates"]'),
    );
    expect(checkBtn.getAttribute('aria-busy')).toBe('false');
    click(checkBtn);
    expect(checkBtn.getAttribute('aria-busy')).toBe('true');

    await act(async () => {
      updateDeferred.resolve({
        kind: 'failed',
        message: 'no update asset matched target linux-x86_64',
      });
      await updateDeferred.promise;
    });

    expect(checkBtn.getAttribute('aria-busy')).toBe('false');
    const alertCard = must(desktopContainer.querySelector('[role="alert"]'));
    expect(alertCard.textContent).toContain('sistema operacional');
  });

  it('encerra o worker via dispose() ao desmontar o DesktopApp', async () => {
    const dispose = vi.fn();
    loadVerifyMock.mockResolvedValueOnce(makeVerifyApi({ dispose }));

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    cleanupAll();
    expect(dispose).toHaveBeenCalledTimes(1);
  });

  it('ErrorBoundary envolve DesktopApp e apresenta cartão de recuperação role="alert"', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();
    const shouldThrow = { current: true };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <ErrorBoundary onReload={onReload}>
              <ThrowingChild shouldThrow={shouldThrow} />
            </ErrorBoundary>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const alertCard = must(container.querySelector('[role="alert"]'));
    expect(alertCard.textContent).toContain('Ocorreu um erro inesperado');
    expect(alertCard.querySelector('pre.app-failure__detail')?.textContent).toBe(
      'falha fatal na inicialização da UI',
    );

    const reloadButton = must(
      Array.from(alertCard.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes('Recarregar aplicativo'),
      ),
    );
    click(reloadButton);
    expect(onReload).toHaveBeenCalledTimes(1);

    shouldThrow.current = false;
    const retryButton = must(
      Array.from(alertCard.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes('Tentar novamente'),
      ),
    );
    click(retryButton);

    expect(container.querySelector('main#ovb-main')).not.toBeNull();
    consoleErrorSpy.mockRestore();
  });
});
