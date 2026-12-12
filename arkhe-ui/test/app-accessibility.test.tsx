import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { LocaleProvider, ThemeProvider } from '../src';
import type {
  AttestationReport,
  OvbVerificationReport,
  VerifyApi,
} from '../src/app/verify-adapter';
import { LOCALE_STORAGE_KEY } from '../src/i18n';
import { click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

import { App } from '../src/app/App';
import { ErrorBoundary } from '../src/app/ErrorBoundary';

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeSampleOvbReport(ok = true): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 9,
    totalPhases: 10,
    passedChecks: ok ? 44 : 43,
    totalChecks: 44,
    error: ok ? null : 'bundle rejected',
    metadata: {
      bundleId: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
      formatVersion: 2,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'f0e1d2c3b4a5968778695a4b3c2d1e0f',
      computedMmrRoot: 'f0e1d2c3b4a5968778695a4b3c2d1e0f',
      wasmDigest: '0123456789abcdef0123456789abcdef',
      policyDigest: 'fedcba9876543210fedcba9876543210',
      receiptCount: 12,
      archiveBytes: 4096,
    },
    phases: [
      {
        number: 1,
        key: 'archive_structure',
        label: '1. Estrutura do arquivo',
        ok: true,
        passedChecks: 4,
        totalChecks: 4,
        error: null,
        checks: [],
      },
      {
        number: 8,
        key: 'afir_receipts',
        label: '8. Recibos AFiR (12)',
        ok,
        passedChecks: ok ? 12 : 11,
        totalChecks: 12,
        error: ok ? null : 'digest mismatch in receipts/04.cbor',
        checks: [],
      },
      {
        number: 10,
        key: 'final_verdict',
        label: '10. Veredito final',
        ok,
        passedChecks: ok ? 1 : 0,
        totalChecks: 1,
        error: ok ? null : 'bundle rejected',
        checks: [],
      },
    ],
    receipts: [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'r-01',
        blake3Hex: '11111111111111111111111111111111',
        expectedBlake3Hex: '11111111111111111111111111111111',
        ok: true,
        error: null,
      },
      {
        index: 1,
        path: 'receipts/02.cbor',
        receiptId: 'r-02',
        blake3Hex: '22222222222222222222222222222222',
        expectedBlake3Hex: '22222222222222222222222222222222',
        ok: true,
        error: null,
      },
      {
        index: 2,
        path: 'receipts/03.cbor',
        receiptId: 'r-03',
        blake3Hex: '33333333333333333333333333333333',
        expectedBlake3Hex: '33333333333333333333333333333333',
        ok: true,
        error: null,
      },
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'r-04',
        blake3Hex: '44444444444444444444444444444444',
        expectedBlake3Hex: '44444444444444444444444444444444',
        ok,
        error: ok ? null : 'digest mismatch',
      },
    ],
  };
}

function makeMockApi(overrides: Partial<VerifyApi> = {}): VerifyApi {
  return {
    verifyAttestation: vi.fn(
      async (): Promise<AttestationReport> => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      }),
    ),
    validateTrustRoot: vi.fn(async () => ({
      ok: true,
      keyCount: 3,
      fingerprints: [],
      error: null,
    })),
    verifyOvbBundle: vi.fn(async () => makeSampleOvbReport(true)),
    tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
    dispose: vi.fn(),
    ...overrides,
  };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

function getHeadingLevels(container: HTMLElement): number[] {
  return Array.from(container.querySelectorAll('h1, h2, h3, h4, h5, h6')).map((el) =>
    Number(el.tagName.slice(1)),
  );
}

function Boom(): never {
  throw new Error('falha fatal na inicialização da UI');
}

describe('App accessibility — @arkhe/ui primitives, heading order, mode switcher, and themes', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.removeAttribute('data-theme');
  });

  afterEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.removeAttribute('data-theme');
  });

  it('renderiza primitivos @arkhe/ui (Button, Badge, StatusBadge, Card, FileDropzone) com bordas --border-control', async () => {
    loadVerifyMock.mockResolvedValueOnce(makeMockApi());

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <App />
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // StatusBadge no cabeçalho
    const wasmStatus = container.querySelector('[data-testid="wasm-status-badge"]');
    expect(wasmStatus).not.toBeNull();
    expect(wasmStatus?.getAttribute('data-slot')).toBe('status-badge');

    // Cards @arkhe/ui
    const cards = container.querySelectorAll('[data-slot="card"]');
    expect(cards.length).toBeGreaterThanOrEqual(1);

    // FileDropzone @arkhe/ui com borda opaca border-border-control
    const dropzone = container.querySelector('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(dropzone?.getAttribute('data-slot')).toBe('file-dropzone');
    expect(dropzone?.className).toContain('border-border-control');

    // TopNav + SideNav restaurados com 4 seções
    expect(container.querySelector('header[data-slot="top-nav"]')).not.toBeNull();
    expect(container.querySelector('nav[data-slot="side-nav"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-verify"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-trust-roots"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-updates"]')).not.toBeNull();

    // Botão de tamper no Laboratório de Adulteração usa Button destructive
    click(container.querySelector('[data-testid="nav-tab-tamper-lab"]')!);
    const tamperBtn = container.querySelector('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn?.getAttribute('data-slot')).toBe('button');
    expect(tamperBtn?.getAttribute('data-variant')).toBe('destructive');
  });

  it('mantém região live de status WASM nas transições loading -> ready e loading -> failed com retry', async () => {
    const firstAttempt = createDeferred<VerifyApi>();
    const secondAttempt = createDeferred<VerifyApi>();
    loadVerifyMock
      .mockReturnValueOnce(firstAttempt.promise)
      .mockReturnValueOnce(secondAttempt.promise);

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    const badgeRow = container.querySelector('.ovb-header__badges');
    expect(badgeRow).not.toBeNull();
    expect(badgeRow?.getAttribute('role')).toBe('status');
    expect(badgeRow?.getAttribute('aria-live')).toBe('polite');
    expect(badgeRow?.textContent).toContain('Verificador local: carregando');

    await act(async () => {
      firstAttempt.reject(new Error('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)'));
      await firstAttempt.promise.catch(() => {});
    });

    expect(badgeRow?.textContent).toContain('Verificador local: indisponível');
    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard?.getAttribute('data-slot')).toBe('card');
    expect(alertCard?.querySelector('h2')?.textContent).toContain(
      'Não foi possível carregar o verificador local',
    );

    const retryButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((btn) =>
      btn.textContent?.includes('Tentar novamente'),
    );
    expect(retryButton).toBeDefined();
    if (retryButton) click(retryButton);

    expect(loadVerifyMock).toHaveBeenCalledTimes(2);
    expect(badgeRow?.textContent).toContain('Verificador local: carregando');

    await act(async () => {
      secondAttempt.resolve(makeMockApi());
      await secondAttempt.promise;
    });

    expect(badgeRow?.textContent).toContain('Verificador local: pronto');
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('exibe um único alternador de modo segmentado com rótulos explícitos em pt-BR, pt-PT e en', async () => {
    loadVerifyMock.mockResolvedValueOnce(makeMockApi());

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Apenas um nav de sub-modos e um botão toggle-legacy-mode
    const navs = container.querySelectorAll('nav.ovb-subnav');
    expect(navs).toHaveLength(1);
    expect(container.querySelectorAll('[data-testid="toggle-legacy-mode"]')).toHaveLength(1);

    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="toggle-legacy-mode"]',
    );
    expect(ovbTab?.textContent).toBe('Verificador Offline');
    expect(legacyTab?.textContent).toBe('JSON Legado');
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
    expect(legacyTab?.getAttribute('aria-current')).toBeNull();

    // Troca para inglês
    const localeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="locale-selector"]',
    );
    expect(localeSelect).not.toBeNull();
    act(() => {
      if (localeSelect) {
        localeSelect.value = 'en';
        localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(ovbTab?.textContent).toBe('Offline Verifier');
    expect(legacyTab?.textContent).toBe('Legacy JSON');

    // Troca para Legacy JSON e volta para Offline Verifier
    if (legacyTab) click(legacyTab);
    expect(legacyTab?.getAttribute('aria-current')).toBe('page');
    expect(ovbTab?.getAttribute('aria-current')).toBeNull();

    if (ovbTab) click(ovbTab);
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
    expect(legacyTab?.getAttribute('aria-current')).toBeNull();
  });

  for (const theme of ['dark', 'light'] as const) {
    it(`mantém hierarquia de títulos válida (h1 -> h2 sem saltos) e zero violações axe no tema ${theme} em ambos os modos`, async () => {
      document.documentElement.setAttribute('data-theme', theme);
      const mockApi = makeMockApi({
        verifyAttestation: vi.fn(async () => {
          throw new Error('malformed json payload');
        }),
      });
      loadVerifyMock.mockResolvedValueOnce(mockApi);

      const { container } = render(
        <LocaleProvider>
          <ThemeProvider defaultTheme={theme}>
            <App />
          </ThemeProvider>
        </LocaleProvider>,
      );
      await flushMicrotasks();

      // Modo .ovb: h1 seguido apenas de h2 (incluindo Metadados Criptográficos)
      const ovbLevels = getHeadingLevels(container);
      expect(ovbLevels[0]).toBe(1);
      expect(ovbLevels.slice(1).every((lvl) => lvl === 2)).toBe(true);
      expect(container.querySelectorAll('h3')).toHaveLength(0);

      const metadataHeading = Array.from(container.querySelectorAll('h2')).find((el) =>
        el.textContent?.includes('Metadados Criptográficos'),
      );
      expect(metadataHeading).toBeDefined();

      const ovbAxe = await axe.run(container, {
        rules: { 'color-contrast': { enabled: false } },
      });
      expect(ovbAxe.violations).toEqual([]);

      // Modo Legacy JSON + cartão de falha com h2
      const legacyTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="toggle-legacy-mode"]',
      );
      expect(legacyTab).not.toBeNull();
      if (legacyTab) click(legacyTab);

      const form = container.querySelector('main form') as HTMLFormElement;
      expect(form).not.toBeNull();
      await act(async () => {
        form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
        await Promise.resolve();
      });

      const failureAlert = container.querySelector('[role="alert"]');
      expect(failureAlert).not.toBeNull();
      expect(failureAlert?.querySelector('h2')?.textContent).toContain(
        'Não foi possível verificar a atestação',
      );
      expect(container.querySelectorAll('h3')).toHaveLength(0);

      const legacyLevels = getHeadingLevels(container);
      expect(legacyLevels[0]).toBe(1);
      expect(legacyLevels.slice(1).every((lvl) => lvl === 2)).toBe(true);

      const legacyAxe = await axe.run(container, {
        rules: { 'color-contrast': { enabled: false } },
      });
      expect(legacyAxe.violations).toEqual([]);
    });
  }

  it('ErrorBoundary envolve App e apresenta cartão de recuperação quando ocorre erro de renderização', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();

    const { container } = render(
      <LocaleProvider>
        <ErrorBoundary onReload={onReload}>
          <Boom />
        </ErrorBoundary>
      </LocaleProvider>,
    );

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard?.textContent).toContain('Ocorreu um erro inesperado');

    const reloadButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((b) =>
      b.textContent?.includes('Recarregar aplicativo'),
    );
    expect(reloadButton).toBeDefined();
    if (reloadButton) click(reloadButton);
    expect(onReload).toHaveBeenCalledTimes(1);

    consoleErrorSpy.mockRestore();
  });
});
