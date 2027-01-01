import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { click, render as renderBase } from '../../test/render';
import { LocaleProvider } from '../i18n';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { VERIFIER_A11Y_TEST_IDS, VERIFIER_SHELL_TAB_TEST_IDS } from './verification/shared-ui';
import type { VerifyApi } from './verify-adapter';

function render(ui: React.ReactElement) {
  return renderBase(<LocaleProvider>{ui}</LocaleProvider>);
}

const mockVerifyApi: VerifyApi = {
  verifyAttestation: vi.fn(async () => ({
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  })),
  validateTrustRoot: vi.fn(async () => ({
    ok: true,
    keyCount: 1,
    fingerprints: [],
    error: null,
  })),
  verifyOvbBundle: vi.fn(async () => ({
    ok: true,
    verdictKind: 'verified' as const,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'manifest',
        label: '1. Manifesto e esquema do pacote',
        ok: true,
        passedChecks: 4,
        totalChecks: 4,
        checks: [],
        error: null,
      },
    ],
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'receipt-04',
        blake3Hex: 'a1b2c3d4e5f60718293a4b5c',
        expectedBlake3Hex: 'a1b2c3d4e5f60718293a4b5c',
        ok: true,
        error: null,
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'deadbeef0123456789abcdef',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'cafebabe0123456789abcdef',
      computedMmrRoot: 'cafebabe0123456789abcdef',
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 4096,
    },
    error: null,
  })),
  tamperOvbReceiptByte: vi.fn(async (bundleInput: Uint8Array | Blob) =>
    bundleInput instanceof Uint8Array
      ? bundleInput
      : new Uint8Array(await bundleInput.arrayBuffer()),
  ),
  dispose: vi.fn(),
};

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(async () => mockVerifyApi),
}));

import { App } from './App';

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App OVB accessibility remediation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders a localized skip link inside TopNav targeting <main id="ovb-main" tabIndex={-1}>', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const header = container.querySelector('header[data-slot="top-nav"]');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(header).not.toBeNull();
    expect(main).not.toBeNull();

    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(skipLink?.textContent?.trim()).toBe('Pular para o conteúdo principal');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // Skip link is the first element inside <header data-slot="top-nav">
    expect(header?.firstElementChild).toBe(skipLink);

    // First focusable control in the document is the skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);
  });

  it('exposes the trust root trigger in TopNav as a keyboard-focusable dialog button with Escape close', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    expect(container.querySelector('.ovb-topbar__icon')).toBeNull();

    const triggerBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.trustRootTrigger}"]`,
    );
    expect(triggerBtn).not.toBeNull();
    expect(triggerBtn?.tagName).toBe('BUTTON');
    expect(triggerBtn?.getAttribute('aria-haspopup')).toBe('dialog');
    expect(triggerBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(triggerBtn?.getAttribute('aria-label')).toBeTruthy();
    expect(triggerBtn?.getAttribute('title')).toBeTruthy();

    act(() => {
      triggerBtn?.focus();
    });
    expect(document.activeElement).toBe(triggerBtn);

    click(triggerBtn as HTMLButtonElement);
    await act(async () => {
      await vi.dynamicImportSettled();
    });
    await flushMicrotasks();

    let drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    for (let i = 0; i < 50 && !drawer; i += 1) {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
      });
      drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    }
    expect(drawer).not.toBeNull();
    expect(triggerBtn?.getAttribute('aria-expanded')).toBe('true');
    expect(triggerBtn?.getAttribute('aria-controls')).toBe('trust-root-drawer');

    // Escape closes the trust root drawer and restores aria-expanded="false"
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(triggerBtn?.getAttribute('aria-expanded')).toBe('false');
  });

  it('exposes the OVB dropzone with excluded native file inputs (no invisible tab stops)', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(dropzone?.getAttribute('aria-label')).toBeTruthy();

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs.length).toBeGreaterThan(0);
    for (const input of fileInputs) {
      expect(input.tabIndex).toBe(-1);
      expect(input.getAttribute('aria-hidden')).toBe('true');
      expect(input.className).toContain('hidden');
    }

    // Bundle summary, upload trigger, and Re-verify button remain accessible
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-upload-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-reverify-ovb"]')).not.toBeNull();
  });

  it('updates skip-link text across locales and passes axe-core with zero violations', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();

    act(() => {
      if (select) {
        select.value = 'en';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(container.querySelector('[data-testid="topnav-skip-link"]')?.textContent).toBe(
      'Skip to main content',
    );

    act(() => {
      if (select) {
        select.value = 'pt-PT';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(container.querySelector('[data-testid="topnav-skip-link"]')?.textContent).toBe(
      'Saltar para o conteúdo principal',
    );

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    // Also verify switching to legacy mode still works
    const toggle = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
    );
    expect(toggle).not.toBeNull();
    click(toggle as HTMLElement);
    let legacyForm: Element | null = null;
    for (let i = 0; i < 100; i += 1) {
      legacyForm = container.querySelector('form.app-chamber__form');
      if (legacyForm) break;
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
      });
    }
    expect(legacyForm).not.toBeNull();
  });
});

describe('Targeted focus attributes for OVB verifier', () => {
  it('excludes the hidden file input in OvbVerifierPanel from the keyboard tab order', async () => {
    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api: mockVerifyApi }} />);
    await flushMicrotasks();

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs.length).toBeGreaterThan(0);
    for (const input of fileInputs) {
      expect(input.tabIndex).toBe(-1);
      expect(input.getAttribute('aria-hidden')).toBe('true');
      expect(input.className).toContain('hidden');
    }
  });
});
