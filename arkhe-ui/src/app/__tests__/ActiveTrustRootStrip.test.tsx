import { LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import { ActiveTrustRootStrip, type OperationalEnvelopeState } from '../ActiveTrustRootStrip';
import { TrustRootProvider } from '../TrustRootProvider';
import type { VerifyApi } from '../verify-adapter';

const VALID_TRUST_ROOT_JSON = JSON.stringify(['11'.repeat(32), '22'.repeat(32)]);

function createValidVerifyApi(): VerifyApi {
  return {
    verifyAttestation: vi.fn(),
    verifyOvbBundle: vi.fn(),
    tamperOvbReceiptByte: vi.fn(),
    validateTrustRoot: vi.fn(async () => ({
      ok: true,
      keyCount: 2,
      fingerprints: ['1111…1111', '2222…2222'],
      error: null,
    })),
    dispose: vi.fn(),
  };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('ActiveTrustRootStrip — envelope operacional (HOLD)', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('renders_operational_envelope_breach_hold_banner', async () => {
    const verifyApi = createValidVerifyApi();
    const breachedEnvelope: OperationalEnvelopeState = {
      status: 'breached_hold',
      breachReason: 'Deriva de regime detectada fora do envelope calibrado (ECE acima do limiar).',
      workloadId: 'workload-inference-br-01',
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <TrustRootProvider verifyApi={verifyApi}>
          <ActiveTrustRootStrip
            verifyApi={verifyApi}
            operationalEnvelope={breachedEnvelope}
            testIdPrefix="envelope-strip"
          />
        </TrustRootProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const strip = container.querySelector<HTMLElement>('[data-testid="envelope-strip-strip"]');
    expect(strip).not.toBeNull();
    expect(strip?.classList.contains('ovb-trust-root-strip--envelope-breached')).toBe(true);
    expect(strip?.getAttribute('data-envelope-status')).toBe('breached_hold');

    // Mesmo com chaves válidas na raiz de confiança, o badge verde não deve ser exibido em HOLD.
    expect(container.querySelector('.ovb-pill--verified')).toBeNull();
    expect(container.querySelector('[data-testid="envelope-strip-status"]')).toBeNull();

    const banner = container.querySelector<HTMLElement>(
      '[data-testid="envelope-strip-envelope-hold-banner"]',
    );
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.getAttribute('aria-live')).toBe('assertive');
    expect(banner?.getAttribute('aria-atomic')).toBe('true');

    const badge = container.querySelector<HTMLElement>(
      '[data-testid="envelope-strip-envelope-hold-badge"]',
    );
    expect(badge?.textContent).toBe('HOLD · ENVELOPE VIOLADO');
    expect(badge?.classList.contains('ovb-pill--error')).toBe(true);

    const reason = container.querySelector<HTMLElement>(
      '[data-testid="envelope-strip-envelope-hold-reason"]',
    );
    expect(reason?.textContent).toBe(breachedEnvelope.breachReason);

    const workload = container.querySelector<HTMLElement>(
      '[data-testid="envelope-strip-envelope-hold-workload"]',
    );
    expect(workload?.textContent).toContain('Carga afetada:');
    expect(workload?.textContent).toContain('workload-inference-br-01');

    const results = await axe.run(strip as HTMLElement);
    expect(results.violations).toEqual([]);
  });

  it('preserva o badge verde de chaves válidas quando o envelope operacional está within_envelope', async () => {
    const verifyApi = createValidVerifyApi();
    const withinEnvelope: OperationalEnvelopeState = {
      status: 'within_envelope',
      workloadId: 'workload-inference-br-01',
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          verifyApi={verifyApi}
          fallbackTrustRootJson={VALID_TRUST_ROOT_JSON}
          operationalEnvelope={withinEnvelope}
          testIdPrefix="healthy-strip"
        />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const strip = container.querySelector<HTMLElement>('[data-testid="healthy-strip-strip"]');
    expect(strip?.classList.contains('ovb-trust-root-strip--envelope-breached')).toBe(false);
    expect(strip?.getAttribute('data-envelope-status')).toBe('within_envelope');

    const statusBadge = container.querySelector<HTMLElement>(
      '[data-testid="healthy-strip-status"]',
    );
    expect(statusBadge).not.toBeNull();
    expect(statusBadge?.classList.contains('ovb-pill--verified')).toBe(true);
    expect(statusBadge?.textContent).toBe('2 chaves válidas');
    expect(
      container.querySelector('[data-testid="healthy-strip-envelope-hold-banner"]'),
    ).toBeNull();
  });
});
