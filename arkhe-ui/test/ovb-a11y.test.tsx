import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { OvbVerificationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const MOCK_OVB_REPORT: OvbVerificationReport = {
  ok: true,
  verdictKind: 'verified',
  passedPhases: 10,
  totalPhases: 10,
  passedChecks: 44,
  totalChecks: 44,
  metadata: {
    formatVersion: 2,
    bundleId: 'abcdef0123456789abcdef0123456789',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: '1234567890abcdef1234567890abcdef',
    computedMmrRoot: '1234567890abcdef1234567890abcdef',
    wasmDigest: null,
    policyDigest: null,
    receiptCount: 12,
    archiveBytes: 4096,
  },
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
      blake3Hex: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
      expectedBlake3Hex: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
      ok: true,
      error: null,
    },
  ],
  error: null,
};

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

import { App } from '../src/app/App';

async function flushAsync(): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20));
  });
}

describe('App verifier shell, skip link, shield badge, and FileDropzone accessibility', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: vi.fn(async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      })),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 2,
        fingerprints: [],
        error: null,
      })),
      verifyOvbBundle: vi.fn(async () => MOCK_OVB_REPORT),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      dispose: vi.fn(),
    });
  });

  it('usa TopNav compartilhado com skip link para #ovb-main, badge de escudo acessível e FileDropzone compacto sem input focável oculto', async () => {
    const { container } = render(<App />);
    await flushAsync();

    // 1. Shared TopNav + skip link targeting <main id="ovb-main" tabIndex={-1}>
    const topNav = container.querySelector('[data-slot="top-nav"]');
    expect(topNav).not.toBeNull();

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    expect(skipLink).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');

    const main = container.querySelector<HTMLElement>('main#ovb-main');
    expect(main).not.toBeNull();
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // 2. Accessible offline shield StatusBadge (no hover-only title on icon wrapper)
    const shieldBadge = container.querySelector('[data-testid="ovb-offline-shield"]');
    expect(shieldBadge).not.toBeNull();
    expect(shieldBadge?.getAttribute('data-slot')).toBe('status-badge');
    expect(shieldBadge?.textContent).toContain('Verificação criptográfica offline');
    expect(container.querySelector('.ovb-topbar__icon')).toBeNull();

    // 3. Shared FileDropzone (size="compact") with hidden non-tabbable native file input
    const dropzone = container.querySelector('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(dropzone?.getAttribute('data-slot')).toBe('file-dropzone');
    expect(dropzone?.getAttribute('data-size')).toBe('compact');
    expect(dropzone?.getAttribute('role')).toBe('button');
    expect(dropzone?.getAttribute('tabindex')).toBe('0');

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs).toHaveLength(1);
    expect(fileInputs[0].getAttribute('tabindex')).toBe('-1');
    expect(fileInputs[0].getAttribute('aria-hidden')).toBe('true');
    expect(fileInputs[0].className).toContain('hidden');

    // 4. axe-core passes with zero violations in OVB mode
    const ovbAxe = await axe.run(container);
    expect(ovbAxe.violations).toEqual([]);

    // 5. Switch to legacy mode and verify axe-core passes as well
    const switchBtn = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(switchBtn).not.toBeNull();
    if (switchBtn) click(switchBtn);
    await flushAsync();

    const legacyAxe = await axe.run(container);
    expect(legacyAxe.violations).toEqual([]);
  });
});
