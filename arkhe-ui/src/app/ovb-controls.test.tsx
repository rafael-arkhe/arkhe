import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import type { OvbVerificationReport, VerifyApi } from './verify-adapter';

const mockReport: OvbVerificationReport = {
  ok: true,
  verdictKind: 'verified',
  passedPhases: 10,
  totalPhases: 10,
  passedChecks: 44,
  totalChecks: 44,
  error: null,
  metadata: {
    formatVersion: 2,
    bundleId: 'abcdef0123456789',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: '9876543210fedcba',
    computedMmrRoot: '9876543210fedcba',
    wasmDigest: null,
    policyDigest: null,
    receiptCount: 12,
    archiveBytes: 4096,
  },
  phases: [
    {
      number: 1,
      key: 'archive_structure',
      label: 'Estrutura do pacote',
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
      path: 'receipts/01.cbor',
      receiptId: 'receipt-01',
      blake3Hex: '00112233445566778899aabbccddeeff',
      expectedBlake3Hex: '00112233445566778899aabbccddeeff',
      ok: true,
      error: null,
    },
    {
      index: 1,
      path: 'receipts/02.cbor',
      receiptId: 'receipt-02',
      blake3Hex: '112233445566778899aabbccddeeff00',
      expectedBlake3Hex: '112233445566778899aabbccddeeff00',
      ok: true,
      error: null,
    },
    {
      index: 2,
      path: 'receipts/03.cbor',
      receiptId: 'receipt-03',
      blake3Hex: '2233445566778899aabbccddeeff0011',
      expectedBlake3Hex: '2233445566778899aabbccddeeff0011',
      ok: true,
      error: null,
    },
    {
      index: 3,
      path: 'receipts/04.cbor',
      receiptId: 'receipt-04',
      blake3Hex: '33445566778899aabbccddeeff001122',
      expectedBlake3Hex: '33445566778899aabbccddeeff001122',
      ok: true,
      error: null,
    },
  ],
  error: null,
};

const verifyOvbBundleMock = vi.fn<(bytes: Uint8Array) => Promise<OvbVerificationReport>>();
const tamperOvbReceiptByteMock =
  vi.fn<(bytes: Uint8Array, receiptIndex: number) => Promise<Uint8Array>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(
    async (): Promise<VerifyApi> => ({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      }),
      validateTrustRoot: async () => ({ ok: true, keyCount: 1, fingerprints: [], error: null }),
      verifyOvbBundle: async (bundleInput) =>
        verifyOvbBundleMock(
          bundleInput instanceof Uint8Array
            ? bundleInput
            : new Uint8Array(await bundleInput.arrayBuffer()),
        ),
      tamperOvbReceiptByte: async (bundleInput, idx) =>
        tamperOvbReceiptByteMock(
          bundleInput instanceof Uint8Array
            ? bundleInput
            : new Uint8Array(await bundleInput.arrayBuffer()),
          idx,
        ),
      dispose: () => undefined,
    }),
  ),
}));

import { App } from './App';

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));
  });
}

describe('App OVB controls migrated to shared primitives', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    verifyOvbBundleMock.mockResolvedValue(mockReport);
    tamperOvbReceiptByteMock.mockResolvedValue(new Uint8Array([1, 2, 3, 4]));
  });

  it('renders OVB dropzone and action buttons with all data-testid hooks and file picker trigger', async () => {
    const { container } = render(<App />);
    await flushAsync();

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')).not.toBeNull();

    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-ovb"]',
    );
    expect(reverifyBtn).not.toBeNull();

    const uploadBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-upload-ovb"]');
    expect(uploadBtn).not.toBeNull();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const clickSpy = vi.spyOn(fileInput as HTMLInputElement, 'click');

    click(uploadBtn as HTMLButtonElement);
    expect(clickSpy).toHaveBeenCalledTimes(1);

    // Trigger tamper to reveal btn-restore-ovb
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLButtonElement);
    await flushAsync();

    const restoreBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restore-ovb"]',
    );
    expect(restoreBtn).not.toBeNull();
  });

  it('does not duplicate role="alert" announcements when an OVB verification error occurs', async () => {
    verifyOvbBundleMock.mockRejectedValueOnce(new Error('invalid bundle'));
    const { container } = render(<App />);
    await flushAsync();

    const alerts = container.querySelectorAll('[role="alert"]');
    expect(alerts).toHaveLength(1);
    expect(alerts[0]?.className).toContain('ovb-error-banner');
  });

  it('defines OVB dropzone and secondary button styles in verifier.css', () => {
    const cssPath = resolve(process.cwd(), 'src/app/verifier.css');
    const css = readFileSync(cssPath, 'utf8');
    expect(css).toContain('.ovb-dropzone');
    expect(css).toContain('.ovb-btn--secondary');
  });
});
