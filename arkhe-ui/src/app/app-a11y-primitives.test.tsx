import { LiveAnnouncerProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { LocaleProvider } from '../i18n/LocaleProvider';
import { PT_BR } from '../i18n/pt-BR';
import { DEFAULT_LOCALE, LOCALE_STORAGE_KEY } from '../i18n/types';
import { VERIFIER_SHELL_TAB_TEST_IDS } from './verification/shared-ui';
import type { AttestationReport, OvbVerificationReport, VerifyApi } from './verify-adapter';
import { readOvbBundleBytes } from './verify-protocol';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

import { App } from './App';

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeOvbReport(ok = true): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 44 : 38,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'final_verdict',
        label: 'Veredito final',
        ok,
        passedChecks: ok ? 1 : 0,
        totalChecks: 1,
        checks: [],
        error: ok ? null : 'Adulteração detectada',
      },
    ],
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'receipt-04',
        blake3Hex: 'abcdef1234567890',
        expectedBlake3Hex: 'abcdef1234567890',
        ok,
        error: ok ? null : 'hash mismatch',
      },
    ],
    metadata: {
      formatVersion: 1,
      bundleId: '0123456789abcdef',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'fedcba9876543210',
      computedMmrRoot: 'fedcba9876543210',
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 4096,
    },
    error: ok ? null : 'Adulteração detectada',
  };
}

function makeLegacyReport(ok = true): AttestationReport {
  return {
    ok,
    sha256: ok,
    signature: true,
    inclusion: true,
    quorum: true,
    error: ok ? null : 'SHA-256 mismatch',
  };
}

const VALID_TRUST_ROOT_RESULT = {
  ok: true,
  keyCount: 1,
  fingerprints: ['0123456789abcdef'],
  error: null,
};

function dropFiles(dropzone: Element, files: File[]): void {
  const event = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
  Object.defineProperty(event, 'dataTransfer', {
    value: { files },
  });
  act(() => {
    dropzone.dispatchEvent(event);
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe('App accessibility — errors, live status regions, headings, and locale metadata', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
    document.title = PT_BR.documentTitle;
  });

  afterEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
    document.title = PT_BR.documentTitle;
  });

  it('mantém região role="status" persistente no modo OVB e hierarquia de cabeçalhos válida sem <h3>', async () => {
    const ovbDeferred = createDeferred<OvbVerificationReport>();
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: async () => makeLegacyReport(true),
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      verifyOvbBundle: () => ovbDeferred.promise,
      tamperOvbReceiptByte: async (bytes) => readOvbBundleBytes(bytes),
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <App />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const liveStatus = container.querySelector<HTMLElement>(
      '[data-slot="live-announcer-polite"][role="status"][aria-live="polite"][aria-atomic="true"]',
    );
    expect(liveStatus).not.toBeNull();

    await flushMicrotasks();
    const verifyingBadge = container.querySelector<HTMLElement>(
      '[data-testid="ovb-verifying-badge"]',
    );
    expect(verifyingBadge?.textContent).toContain(PT_BR.app.ovb.verifyingLabel);

    await act(async () => {
      ovbDeferred.resolve(makeOvbReport(true));
      await ovbDeferred.promise;
    });
    await flushMicrotasks();

    expect(
      container.querySelector(
        '[data-slot="live-announcer-polite"][role="status"][aria-live="polite"][aria-atomic="true"]',
      ),
    ).toBe(liveStatus);
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.textContent).toContain(
      'Verificada',
    );
    expect(liveStatus?.textContent).toContain(PT_BR.app.ovb.verdictPassed(10, 10, 44, 44));

    expect(container.querySelectorAll('h1')).toHaveLength(1);
    expect(container.querySelectorAll('h3')).toHaveLength(0);
    const h2Texts = Array.from(container.querySelectorAll('h2')).map((el) =>
      el.textContent?.trim(),
    );
    expect(h2Texts).toContain(PT_BR.app.ovb.bundleCardTitle);
    expect(h2Texts).toContain(PT_BR.app.ovb.resultsTitle);

    const axeResults = await axe.run(container, {
      runOnly: { type: 'rule', values: ['heading-order', 'page-has-heading-one', 'valid-lang'] },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('associa erros de upload ao FileDropzone, anuncia verificação legada em role="status" persistente e usa <h2> em falhas', async () => {
    const legacyDeferred = createDeferred<AttestationReport>();
    const verifyAttestation = vi
      .fn<(a: string, t: string) => Promise<AttestationReport>>()
      .mockImplementationOnce(() => legacyDeferred.promise)
      .mockRejectedValueOnce(new Error('malformed json'));

    loadVerifyMock.mockResolvedValue({
      verifyAttestation,
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      verifyOvbBundle: async () => makeOvbReport(true),
      tamperOvbReceiptByte: async (bytes) => readOvbBundleBytes(bytes),
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const toggleLegacy = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
    );
    expect(toggleLegacy).not.toBeNull();
    if (toggleLegacy) click(toggleLegacy);
    await act(async () => {
      await vi.dynamicImportSettled();
    });

    let dropzone: HTMLElement | null = null;
    for (let i = 0; i < 100; i += 1) {
      dropzone = container.querySelector<HTMLElement>('[data-slot="file-dropzone"]');
      if (dropzone) break;
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
      });
    }
    expect(dropzone).not.toBeNull();
    if (dropzone) {
      dropFiles(dropzone, [
        new File(['not-valid-json'], 'quebrado.json', { type: 'application/json' }),
      ]);
    }
    await flushMicrotasks();

    const errorEl = container.querySelector<HTMLElement>('[data-slot="file-dropzone-error"]');
    expect(errorEl).not.toBeNull();
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(errorEl?.id).toBeTruthy();
    expect(dropzone?.getAttribute('aria-invalid')).toBe('true');
    const describedByIds = (dropzone?.getAttribute('aria-describedby') ?? '').split(/\s+/);
    expect(describedByIds).toContain(errorEl?.id);

    const legacyStatus = container.querySelector<HTMLElement>(
      '[data-testid="legacy-verification-status"]',
    );
    expect(legacyStatus).not.toBeNull();
    expect(legacyStatus?.getAttribute('role')).toBe('status');
    expect(legacyStatus?.getAttribute('aria-live')).toBe('polite');
    expect(legacyStatus?.getAttribute('aria-atomic')).toBe('true');
    expect(legacyStatus?.textContent).toBe('');

    const form = container.querySelector('form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect(legacyStatus?.textContent).toBe(PT_BR.app.attestationForm.verifyingHint);

    await act(async () => {
      legacyDeferred.resolve(makeLegacyReport(true));
      await legacyDeferred.promise;
    });

    expect(container.querySelector('[data-testid="legacy-verification-status"]')).toBe(
      legacyStatus,
    );
    expect(legacyStatus?.textContent).toContain(PT_BR.app.reportCard.verdicts.verified);

    // Dispara falha de verificação para garantir <h2> no cartão de erro legado
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect(container.querySelector('.ovb-card--error h2.ovb-card__title')?.textContent).toBe(
      PT_BR.app.verificationFailureCard.title,
    );
    expect(container.querySelectorAll('h3')).toHaveLength(0);

    const axeResults = await axe.run(container, {
      runOnly: { type: 'rule', values: ['heading-order', 'page-has-heading-one', 'valid-lang'] },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('expõe lang por opção no LocaleSelector e sincroniza document.title ao trocar idioma', async () => {
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: async () => makeLegacyReport(true),
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      verifyOvbBundle: async () => makeOvbReport(true),
      tamperOvbReceiptByte: async (bytes) => readOvbBundleBytes(bytes),
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();
    expect(document.documentElement.lang).toBe('pt-BR');
    expect(document.title).toBe(PT_BR.app.documentTitles.ovb);

    const options = Array.from(select?.querySelectorAll('option') ?? []);
    expect(options.map((opt) => [opt.value, opt.getAttribute('lang')])).toEqual([
      ['pt-BR', 'pt-BR'],
      ['pt-PT', 'pt-PT'],
      ['en', 'en'],
    ]);

    act(() => {
      if (!select) return;
      select.value = 'en';
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });

    expect(document.documentElement.lang).toBe('en');
    expect(document.title).toBe(EN.app.documentTitles.ovb);
  });
});
