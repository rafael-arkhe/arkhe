import { act, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { render } from '../../../test/render';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { OvbVerifierPanel } from './OvbVerifierPanel';

function makeReport(overrides: Partial<OvbVerificationReport>): OvbVerificationReport {
  return {
    ok: false,
    verdictKind: 'untrusted_signer',
    passedPhases: 8,
    totalPhases: 10,
    passedChecks: 42,
    totalChecks: 45,
    phases: [
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. Assinatura ML-DSA-65',
        ok: false,
        passedChecks: 5,
        totalChecks: 6,
        checks: [
          {
            id: '3.6',
            label: 'Chave pública ML-DSA-65 autorizada no trust root',
            ok: false,
            detail: 'signatário não confiável',
          },
        ],
        error: 'signatário não confiável',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcdef0123456789',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '9876543210fedcba',
      computedMmrRoot: '9876543210fedcba',
      wasmDigest: '001122334455',
      policyDigest: '554433221100',
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'AFIR-01',
        blake3Hex: '00112233445566778899aabbccddeeff',
        expectedBlake3Hex: '00112233445566778899aabbccddeeff',
        ok: true,
        error: null,
      },
    ],
    error: 'signatário não confiável',
    ...overrides,
  };
}

function makeVerifyApi(
  verifyOvbBundle: (bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>,
): VerifyApi {
  return {
    verifyAttestation: async () => ({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    }),
    validateTrustRoot: async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: [],
      error: null,
    }),
    verifyOvbBundle,
    tamperOvbReceiptByte: async (bytes) => bytes,
    dispose: () => undefined,
  };
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));
  });
}

function TrustRootChangeHarness({
  api,
  initialTrustRoot,
  onRegisterUpdater,
}: {
  api: VerifyApi;
  initialTrustRoot: string;
  onRegisterUpdater: (updater: (next: string) => void) => void;
}) {
  const [currentTrustRoot, setCurrentTrustRoot] = useState(initialTrustRoot);
  onRegisterUpdater(setCurrentTrustRoot);
  return <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={currentTrustRoot} />;
}

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string) => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBeUndefined();

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--warning');
    expect(verdict?.className).not.toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('untrusted_signer');

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();
  });

  it('forwards trustRootJson and renders verified state only when the trust root authorizes the signer', async () => {
    const trustRootJson = '["abcd1234"]';
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
      tr === trustRootJson
        ? makeReport({
            ok: true,
            verdictKind: 'verified',
            passedPhases: 10,
            totalPhases: 10,
            passedChecks: 45,
            totalChecks: 45,
            phases: [],
            error: null,
          })
        : makeReport({}),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={trustRootJson} />,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBe(trustRootJson);

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
  });

  it('re-verifies automatically when trustRootJson prop changes and updates verdict', async () => {
    const initialTrustRoot = '["untrusted_key_0000"]';
    const trustedTrustRoot = '["trusted_key_1234"]';
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
      tr === trustedTrustRoot
        ? makeReport({
            ok: true,
            verdictKind: 'verified',
            passedPhases: 10,
            totalPhases: 10,
            passedChecks: 45,
            totalChecks: 45,
            phases: [],
            error: null,
          })
        : makeReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    let updateTrustRoot: ((next: string) => void) | null = null;
    const { container } = render(
      <TrustRootChangeHarness
        api={api}
        initialTrustRoot={initialTrustRoot}
        onRegisterUpdater={(updater) => {
          updateTrustRoot = updater;
        }}
      />,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBe(initialTrustRoot);
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('untrusted_signer');

    await act(async () => {
      updateTrustRoot?.(trustedTrustRoot);
    });
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(verifyOvbBundle.mock.calls[1]?.[1]).toBe(trustedTrustRoot);
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.className).toContain(
      'ovb-pill--verified',
    );
  });
});
