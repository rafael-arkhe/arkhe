import { LocaleProvider, useLocale } from '@arkhe/ui';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { click, render } from '../../../test/render';
import { EN } from '../../i18n/en';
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

function LocaleSwitchHarness({ api }: { api: VerifyApi }) {
  const { setLocale } = useLocale();
  return (
    <>
      <button type="button" data-testid="switch-to-en" onClick={() => setLocale('en')}>
        English
      </button>
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
    </>
  );
}

describe('OvbVerifierPanel locale propagation and error mapping', () => {
  it('passes active BCP-47 locale to verifyOvbBundle and displays Report locale badge', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string, locale?: string) =>
      makeReport({
        ok: true,
        verdictKind: 'verified',
        locale: locale ?? 'en-US',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 45,
        totalChecks: 45,
        phases: [],
        error: null,
      }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-locale-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd1234"]' />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[2]).toBe('en-US');

    const localeBadge = container.querySelector('[data-testid="ovb-report-locale"]');
    expect(localeBadge).not.toBeNull();
    expect(localeBadge?.textContent).toContain(EN.app.ovb.reportLocaleLabel('en-US'));
  });

  it('re-verifies the active bundle when UI locale switches and updates localized diagnostics', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string, locale?: string) => {
      if (locale === 'en-US') {
        return makeReport({
          ok: false,
          verdictKind: 'integrity_violation',
          locale: 'en-US',
          phases: [
            {
              number: 5,
              key: 'file_integrity',
              label: '5. File Integrity',
              ok: false,
              passedChecks: 11,
              totalChecks: 12,
              checks: [
                {
                  id: '5.4',
                  label: 'File receipts/04.cbor matches BLAKE3 digest',
                  ok: false,
                  detail: 'Corrupted file: receipts/04.cbor',
                },
              ],
              error: 'Corrupted file: receipts/04.cbor',
            },
          ],
          error: 'Corrupted file: receipts/04.cbor',
        });
      }
      return makeReport({
        ok: false,
        verdictKind: 'integrity_violation',
        locale: 'pt-BR',
        phases: [
          {
            number: 5,
            key: 'file_integrity',
            label: '5. Integridade de arquivos',
            ok: false,
            passedChecks: 11,
            totalChecks: 12,
            checks: [
              {
                id: '5.4',
                label: 'Arquivo receipts/04.cbor corresponde ao digest BLAKE3',
                ok: false,
                detail: 'Arquivo corrompido: receipts/04.cbor',
              },
            ],
            error: 'Arquivo corrompido: receipts/04.cbor',
          },
        ],
        error: 'Arquivo corrompido: receipts/04.cbor',
      });
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-ovb-locale-switch">
        <LocaleSwitchHarness api={api} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[2]).toBe('pt-BR');
    expect(container.textContent).toContain('Arquivo corrompido: receipts/04.cbor');
    expect(container.querySelector('[data-testid="ovb-report-locale"]')?.textContent).toContain(
      'pt-BR',
    );

    const switchBtn = container.querySelector('[data-testid="switch-to-en"]') as HTMLButtonElement;
    click(switchBtn);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(verifyOvbBundle.mock.calls[1]?.[2]).toBe('en-US');
    expect(container.textContent).toContain('Corrupted file: receipts/04.cbor');
    expect(container.textContent).not.toContain('Arquivo corrompido');
    expect(container.querySelector('[data-testid="ovb-report-locale"]')?.textContent).toContain(
      'en-US',
    );
  });

  it('maps unexpected errors via mapOvbError and keeps raw details inside collapsed TechnicalDetails', async () => {
    const rawDetail = 'RuntimeError: unreachable wasm trap at 0x004f';
    const verifyOvbBundle = vi.fn(async () => {
      throw new Error(rawDetail);
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-error-mapping">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const errorCard = container.querySelector('[data-testid="ovb-error-card"]');
    expect(errorCard).not.toBeNull();
    expect(errorCard?.getAttribute('role')).toBe('alert');

    // Summary and hint are localized and do not leak the raw exception
    const summary = errorCard?.querySelector('.ovb-error-card__summary');
    expect(summary?.textContent).toBe(EN.errors.ovb.unknown.summary);
    expect(summary?.textContent).not.toContain(rawDetail);

    // TechnicalDetails is collapsed by default and reveals the raw error when opened
    const toggle = errorCard?.querySelector(
      '[data-testid="ovb-error-details-toggle"]',
    ) as HTMLButtonElement | null;
    const panel = errorCard?.querySelector('[data-testid="ovb-error-details-panel"]');
    expect(toggle).not.toBeNull();
    expect(panel).not.toBeNull();
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hasAttribute('hidden')).toBe(true);
    expect(panel?.textContent).toContain(rawDetail);

    if (toggle) {
      click(toggle);
    }
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hasAttribute('hidden')).toBe(false);
  });

  it('marks unmapped fallback phase labels with lang="en" in OvbPhaseAccordion', async () => {
    const verifyOvbBundle = vi.fn(async () =>
      makeReport({
        ok: false,
        verdictKind: 'integrity_violation',
        locale: 'pt-BR',
        phases: [
          {
            number: 99,
            key: 'custom_unknown_phase' as unknown as import('../verify-adapter').OvbPhaseKey,
            label: '99. Custom Canonical Phase',
            ok: false,
            passedChecks: 0,
            totalChecks: 1,
            checks: [],
            error: 'Custom phase failed',
          },
        ],
        error: 'Custom phase failed',
      }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-ovb-phase-lang-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const fallbackSpan = container.querySelector('span[lang="en"]');
    expect(fallbackSpan).not.toBeNull();
    expect(fallbackSpan?.textContent).toBe('99. Custom Canonical Phase');
    expect(container.querySelector('span[lang="pt-BR"]')).toBeNull();
  });
});
