import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { click, render as renderBase } from '../../test/render';
import { LocaleProvider } from '../i18n';
import { PT_BR } from '../i18n/pt-BR';
import { OvbAuditConsole } from './OvbAuditConsole';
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
  validateTrustRoot: vi.fn(async () => ({ ok: true, keyCount: 1, error: null })),
  verifyOvbBundle: vi.fn(async () => ({
    ok: true,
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
        error: null,
      },
    ],
    receipts: [{ index: 3, blake3Hex: 'a1b2c3d4e5f60718293a4b5c' }],
    metadata: {
      bundleId: 'deadbeef0123456789abcdef',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'cafebabe0123456789abcdef',
      receiptCount: 12,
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

  it('renders a localized skip link before header targeting <main id="ovb-main" tabIndex={-1}>', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const skipLink = container.querySelector<HTMLAnchorElement>('a.ovb-skip-link');
    const header = container.querySelector('header.ovb-topbar');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(header).not.toBeNull();
    expect(main).not.toBeNull();

    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(skipLink?.textContent?.trim()).toBe('Pular para o conteúdo principal');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // Skip link appears before <header> in DOM order
    expect(
      (skipLink as HTMLElement).compareDocumentPosition(header as HTMLElement) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // First focusable control in the document is the skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);
  });

  it('exposes the shield status as a keyboard-focusable IconButton with accessible label and tooltip', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    expect(container.querySelector('.ovb-topbar__icon')).toBeNull();

    const shieldBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-shield-status"]',
    );
    expect(shieldBtn).not.toBeNull();
    expect(shieldBtn?.tagName).toBe('BUTTON');
    expect(shieldBtn?.getAttribute('aria-label')).toBe('Verificação criptográfica offline');

    const tooltipId = shieldBtn?.getAttribute('aria-describedby');
    expect(tooltipId).toBeTruthy();
    const tooltip = container.querySelector(`#${CSS.escape(tooltipId as string)}`);
    expect(tooltip?.getAttribute('role')).toBe('tooltip');
    expect(tooltip?.textContent).toBe('Verificação criptográfica offline');

    // Escape dismisses the tooltip without throwing
    act(() => {
      shieldBtn?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(shieldBtn?.closest('.ovb-shield')?.classList.contains('ovb-shield--dismissed')).toBe(
      true,
    );
  });

  it('reuses shared FileDropzone for OVB upload with excluded native file input (no invisible tab stops)', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(dropzone?.getAttribute('data-slot')).toBe('file-dropzone');
    expect(dropzone?.getAttribute('role')).toBe('button');
    expect(dropzone?.getAttribute('tabindex')).toBe('0');

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs).toHaveLength(1);
    expect(fileInputs[0].getAttribute('data-slot')).toBe('file-dropzone-input');
    expect(fileInputs[0].tabIndex).toBe(-1);
    expect(fileInputs[0].getAttribute('aria-hidden')).toBe('true');
    expect(fileInputs[0].className).toContain('hidden');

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
    expect(container.querySelector('a.ovb-skip-link')?.textContent).toBe('Skip to main content');

    act(() => {
      if (select) {
        select.value = 'pt-PT';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(container.querySelector('a.ovb-skip-link')?.textContent).toBe(
      'Saltar para o conteúdo principal',
    );

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    // Also verify switching to legacy mode still works
    const toggle = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(toggle).not.toBeNull();
    click(toggle as HTMLElement);
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();
  });
});

describe('Targeted focus attributes for OVB verifier and audit console', () => {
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

  it('makes .ovb-table-wrap and .ovb-json-pre keyboard-focusable regions with localized aria-labels and zero axe violations', async () => {
    const report = {
      ok: true,
      passedPhases: 10,
      totalPhases: 10,
      passedChecks: 44,
      totalChecks: 44,
      phases: [
        {
          number: 1,
          key: 'manifest',
          label: '1. Manifesto',
          ok: true,
          passedChecks: 4,
          totalChecks: 4,
          checks: [],
          error: null,
        },
      ],
      receipts: [
        {
          index: 0,
          path: 'receipts/000.afir',
          receiptId: 'rcpt-000',
          ok: true,
          actualDigest: 'a'.repeat(64),
          expectedDigest: 'a'.repeat(64),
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
        receiptCount: 1,
        archiveBytes: 2048,
      },
      error: null,
    };

    const { container } = render(
      <OvbAuditConsole
        bundleName="sample.ovb"
        report={report}
        verifying={false}
        disabled={false}
        tamperedReceiptIndex={null}
        catalog={PT_BR}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const tableWrap = container.querySelector<HTMLElement>('.ovb-table-wrap');
    expect(tableWrap).not.toBeNull();
    expect(tableWrap?.tabIndex).toBe(0);
    expect(tableWrap?.getAttribute('role')).toBe('region');
    expect(tableWrap?.getAttribute('aria-label')).toBe(PT_BR.app.ovb.receiptsTableAriaLabel);

    const jsonPre = container.querySelector<HTMLElement>('.ovb-json-pre');
    expect(jsonPre).not.toBeNull();
    expect(jsonPre?.tabIndex).toBe(0);
    expect(jsonPre?.getAttribute('role')).toBe('region');
    expect(jsonPre?.getAttribute('aria-label')).toBe(PT_BR.app.ovb.rawJsonTitle);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
