import { LocaleProvider, useLocale } from '@arkhe/ui';
import { act } from 'react';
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

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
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
});

function LocaleSwitchHelper() {
  const { setLocale } = useLocale();
  return (
    <div>
      <button type="button" data-testid="set-en" onClick={() => setLocale('en')}>
        EN
      </button>
      <button type="button" data-testid="set-pt-br" onClick={() => setLocale('pt-BR')}>
        PT-BR
      </button>
      <button type="button" data-testid="set-pt-pt" onClick={() => setLocale('pt-PT')}>
        PT-PT
      </button>
    </div>
  );
}

describe('OvbVerifierPanel error mapping and live locale switching', () => {
  it('maps verification errors through mapOvbError with collapsed TechnicalDetails and updates live on locale switch without re-running WASM', async () => {
    const verifyOvbBundle = vi.fn(async () => {
      throw new Error('corrupted zip central directory');
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-panel-error-locale">
        <LocaleSwitchHelper />
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-invalid-archive');
    expect(banner?.textContent).toContain('.ovb');
    expect(banner?.textContent).toContain('Technical details');

    // TechnicalDetails should be collapsed by default (aria-expanded="false").
    const toggleBtn = banner?.querySelector('button[aria-expanded]') as HTMLButtonElement | null;
    expect(toggleBtn).not.toBeNull();
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('false');
    await act(async () => {
      toggleBtn?.click();
    });
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('true');
    expect(banner?.textContent).toContain('corrupted zip central directory');

    // Switch to pt-BR: banner updates immediately without re-calling verifyOvbBundle.
    await act(async () => {
      (container.querySelector('[data-testid="set-pt-br"]') as HTMLButtonElement).click();
    });
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(banner?.textContent).toContain('Detalhes técnicos');
    expect(banner?.textContent).not.toContain('Technical details');

    // Switch to pt-PT: European Portuguese wording appears without re-calling verifyOvbBundle.
    await act(async () => {
      (container.querySelector('[data-testid="set-pt-pt"]') as HTMLButtonElement).click();
    });
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(banner?.textContent).toContain('ficheiro');
  });

  it('localizes structured phase diagnostics and renders monospace code pill across locales without re-running WASM', async () => {
    const verifyOvbBundle = vi.fn(async () =>
      makeReport({
        ok: false,
        verdictKind: 'integrity_violation',
        passedPhases: 6,
        totalPhases: 10,
        passedChecks: 40,
        totalChecks: 45,
        code: 'OVB_DIGEST_MISMATCH',
        params: { path: 'receipts/04.cbor' },
        error: 'BLAKE3 digest mismatch on receipts/04.cbor',
        phases: [
          {
            number: 5,
            key: 'file_integrity',
            label: '5. File integrity',
            ok: false,
            passedChecks: 4,
            totalChecks: 6,
            checks: [],
            code: 'OVB_DIGEST_MISMATCH',
            params: { path: 'receipts/04.cbor' },
            error: 'BLAKE3 digest mismatch on receipts/04.cbor',
          },
        ],
      }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-panel-phase-locale">
        <LocaleSwitchHelper />
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    const phase5 = container.querySelector('[data-testid="ovb-phase-5"]');
    expect(phase5?.textContent).toContain('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(container.querySelector('[data-testid="ovb-phase-5-code"]')?.textContent).toBe(
      'OVB_DIGEST_MISMATCH',
    );

    // Switch to pt-BR without re-running WASM.
    await act(async () => {
      (container.querySelector('[data-testid="set-pt-br"]') as HTMLButtonElement).click();
    });
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(phase5?.textContent).toContain('Resumo BLAKE3 divergente em receipts/04.cbor');
    expect(phase5?.textContent).toContain('5. Integridade de arquivos');
    expect(container.querySelector('[data-testid="ovb-phase-5-code"]')?.textContent).toBe(
      'OVB_DIGEST_MISMATCH',
    );

    // Switch to pt-PT without re-running WASM.
    await act(async () => {
      (container.querySelector('[data-testid="set-pt-pt"]') as HTMLButtonElement).click();
    });
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(phase5?.textContent).toContain('5. Integridade de ficheiros');
  });
});
