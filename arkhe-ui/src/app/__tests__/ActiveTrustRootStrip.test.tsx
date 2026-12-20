import { LocaleProvider, PT_BR } from '@arkhe/ui';
import axe from 'axe-core';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import {
  ActiveTrustRootStrip,
  type EpistemicVerdictOrigin,
  type OperationalEnvelopeState,
  resolveEpistemicVerdictOrigin,
} from '../ActiveTrustRootStrip';
import { TrustRootProvider } from '../TrustRootProvider';
import type { VerifyApi } from '../verify-adapter';

const mountedRoots: Array<{ root: Root; container: HTMLDivElement }> = [];

function renderWithRerender(ui: ReactElement): {
  container: HTMLDivElement;
  rerender: (nextUi: ReactElement) => void;
} {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => {
    root.render(ui);
  });
  mountedRoots.push({ root, container });
  return {
    container,
    rerender(nextUi: ReactElement) {
      act(() => {
        root.render(nextUi);
      });
    },
  };
}

function cleanupMountedRoots(): void {
  while (mountedRoots.length > 0) {
    const mounted = mountedRoots.pop();
    if (!mounted) continue;
    act(() => {
      mounted.root.unmount();
    });
    mounted.container.remove();
  }
}

const SAMPLE_TRUST_ROOT_JSON = JSON.stringify(['11'.repeat(32)]);
const VALID_TRUST_ROOT_JSON = JSON.stringify(['11'.repeat(32), '22'.repeat(32)]);
const SAMPLE_PREREG_DIGEST =
  'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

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

describe('ActiveTrustRootStrip epistemic verdict origin distinction', () => {
  afterEach(() => {
    cleanupMountedRoots();
  });

  it('distinguishes_exploratory_forecast_from_signed_prereg_verdict', () => {
    // 1. Fail-closed quando verdictOrigin é omitido (undefined) -> degrada para Exploratório / Não Assinado
    const { container, rerender } = renderWithRerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    const getOriginBadge = () =>
      container.querySelector<HTMLElement>('[data-testid="epistemic-strip-verdict-origin"]');
    const getAllOriginBadges = () =>
      container.querySelectorAll<HTMLElement>('[data-testid="epistemic-strip-verdict-origin"]');

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe(
      PT_BR.trustRoots.summaryBar.exploratoryVerdictOrigin,
    );
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.textContent).not.toContain(
      PT_BR.trustRoots.summaryBar.signedPreregVerdictOrigin,
    );
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBeNull();
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 2. Origem explicitamente exploratória -> exibe Exploratório / Não Assinado
    const exploratoryOrigin: EpistemicVerdictOrigin = { kind: 'exploratory_forecast' };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={exploratoryOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 3. Fail-closed quando signatureVerified === false -> nunca exibe selo Pré-registrado Assinado
    const unverifiedPreregOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: SAMPLE_PREREG_DIGEST,
      signatureVerified: false,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={unverifiedPreregOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.textContent).not.toContain('Pré-registrado Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBeNull();
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 4. Fail-closed quando preregDigest é vazio/em branco mesmo com signatureVerified === true
    const emptyDigestOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: '   ',
      signatureVerified: true,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={emptyDigestOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 5. Veredito pré-registrado e assinado válido -> exibe selo mutuamente exclusivo Pré-registrado Assinado
    const signedPreregOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: SAMPLE_PREREG_DIGEST,
      signatureVerified: true,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={signedPreregOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe(
      PT_BR.trustRoots.summaryBar.signedPreregVerdictOrigin,
    );
    expect(getOriginBadge()?.textContent).toBe('Pré-registrado Assinado');
    expect(getOriginBadge()?.textContent).not.toContain('Exploratório');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('signed_prereg_verdict');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBe(SAMPLE_PREREG_DIGEST);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(false);

    // 6. Contrato puro resolveEpistemicVerdictOrigin permanece alinhado fail-closed
    expect(resolveEpistemicVerdictOrigin(undefined)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(null)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(exploratoryOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(unverifiedPreregOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(emptyDigestOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(signedPreregOrigin)).toBe('signed_prereg_verdict');
  });
});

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
