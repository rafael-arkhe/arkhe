import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { click, render as renderBase } from '../../test/render';
import { LocaleProvider } from '../i18n';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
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
  validateTrustRoot: vi.fn(async () => ({ ok: true, keyCount: 1, fingerprints: [], error: null })),
  verifyOvbBundle: vi.fn(async () => ({
    ok: true,
    verdictKind: 'verified' as const,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    error: null,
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
        path: 'r3',
        receiptId: 'r3',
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
      archiveBytes: 2048,
    },
  })),
  tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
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

  it('exposes the TopNav trust root trigger as a keyboard-focusable button with dialog semantics', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    expect(container.querySelector('.ovb-topbar__icon')).toBeNull();

    const triggerBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(triggerBtn).not.toBeNull();
    expect(triggerBtn?.tagName).toBe('BUTTON');
    expect(triggerBtn?.getAttribute('aria-haspopup')).toBe('dialog');
    expect(triggerBtn?.getAttribute('aria-expanded')).toBe('false');
  });

  it('excludes the OVB native file input from the tab order (no invisible tab stops)', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs).toHaveLength(1);
    expect(fileInputs[0].tabIndex).toBe(-1);
    expect(fileInputs[0].getAttribute('aria-hidden')).toBe('true');

    // Bundle summary and Re-verify button remain accessible
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')).not.toBeNull();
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
    const toggle = container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy"]');
    expect(toggle).not.toBeNull();
    click(toggle as HTMLElement);
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();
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
