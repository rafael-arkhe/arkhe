import { LocaleProvider, PT_BR, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import {
  ActiveTrustRootStrip,
  type DomainParityBadgeProps,
  type EpistemicVerdictOrigin,
  type OperationalEnvelopeState,
  resolveEpistemicVerdictOrigin,
} from '../ActiveTrustRootStrip';
import { TrustRootProvider } from '../TrustRootProvider';
import type { VerifyApi } from '../verify-adapter';

let activeContainer: HTMLDivElement | null = null;
let activeRoot: Root | null = null;

function renderStrip(
  domainParity?: readonly DomainParityBadgeProps[] | DomainParityBadgeProps | null,
) {
  activeContainer = document.createElement('div');
  document.body.appendChild(activeContainer);
  activeRoot = createRoot(activeContainer);

  act(() => {
    activeRoot?.render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <ActiveTrustRootStrip
            fallbackTrustRootJson='{"keys":[]}'
            domainParity={domainParity}
            testIdPrefix="parity-strip"
          />
        </ThemeProvider>
      </LocaleProvider>,
    );
  });

  return activeContainer;
}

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

describe('ActiveTrustRootStrip — resumo de paridade humana por domínio', () => {
  afterEach(() => {
    if (activeRoot) {
      act(() => {
        activeRoot?.unmount();
      });
      activeRoot = null;
    }
    if (activeContainer) {
      activeContainer.remove();
      activeContainer = null;
    }
  });

  it('renders_domain_parity_floor_tooltip', async () => {
    const domains: readonly DomainParityBadgeProps[] = [
      {
        domain: 'Verificação criptográfica',
        parityFloor: 96,
        jaggedFrontier: false,
      },
      {
        domain: 'Triagem de contratos',
        parityFloor: 78.5,
        jaggedFrontier: true,
        jaggedFrontierNote: 'quedas abruptas em cláusulas ambíguas',
      },
    ];

    const container = renderStrip(domains);
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="parity-strip-domain-parity"]',
    );

    expect(trigger).not.toBeNull();
    expect(trigger?.tagName).toBe('BUTTON');
    expect(trigger?.getAttribute('type')).toBe('button');
    expect(trigger?.getAttribute('data-parity-status')).toBe('jagged-frontier');
    expect(trigger?.getAttribute('data-jagged-frontier')).toBe('true');
    expect(trigger?.textContent).toContain('78,5%');
    expect(trigger?.textContent).toContain('jagged frontier');

    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(trigger?.hasAttribute('title')).toBe(false);
    expect(trigger?.getAttribute('aria-describedby')).toBeNull();

    const controlsId = trigger?.getAttribute('aria-controls');
    expect(controlsId).toBeTruthy();

    const popover = container.querySelector<HTMLElement>(`#${CSS.escape(controlsId as string)}`);
    expect(popover).not.toBeNull();
    expect(popover?.getAttribute('role')).toBeNull();
    expect(popover?.hidden).toBe(true);
    expect(popover?.textContent).toContain('Resumo de paridade humana por domínio:');
    expect(popover?.textContent).toContain(
      'Verificação criptográfica: piso de 96% vs. humano competente',
    );
    expect(popover?.textContent).toContain(
      'Triagem de contratos: piso de 78,5% vs. humano competente — ATENÇÃO: jagged frontier conhecido (quedas abruptas em cláusulas ambíguas)',
    );

    // Clique alterna o disclosure (WCAG 2.2 SC 2.1.1 / SC 1.4.13)
    act(() => {
      trigger?.click();
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');
    expect(popover?.hidden).toBe(false);

    const openAxeResults = await axe.run(container);
    expect(openAxeResults.violations).toEqual([]);

    // Escape fecha o popover aberto
    act(() => {
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(popover?.hidden).toBe(true);

    // Teclado: Enter abre e Space fecha o disclosure
    act(() => {
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');
    expect(popover?.hidden).toBe(false);

    act(() => {
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true }));
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(popover?.hidden).toBe(true);

    // Clique fora fecha o popover aberto
    act(() => {
      trigger?.click();
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');
    act(() => {
      document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    });
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(popover?.hidden).toBe(true);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('sinaliza NÃO VERIFICADO (fail-closed) quando os dados de paridade estão ausentes ou inválidos', async () => {
    const missingContainer = renderStrip(undefined);
    const missingTrigger = missingContainer.querySelector<HTMLButtonElement>(
      '[data-testid="parity-strip-domain-parity"]',
    );
    expect(missingTrigger?.getAttribute('data-parity-status')).toBe('unverified');
    expect(missingTrigger?.textContent).toContain('NÃO VERIFICADO');
    expect(missingTrigger?.hasAttribute('title')).toBe(false);
    expect(missingTrigger?.getAttribute('aria-expanded')).toBe('false');

    const missingControlsId = missingTrigger?.getAttribute('aria-controls');
    expect(missingControlsId).toBeTruthy();
    const missingPopover = missingContainer.querySelector<HTMLElement>(
      `#${CSS.escape(missingControlsId as string)}`,
    );
    expect(missingPopover?.hidden).toBe(true);
    expect(missingPopover?.textContent).toContain('NÃO VERIFICADO');
    expect(missingPopover?.textContent).toContain('não inferir paridade nominal');

    const missingAxe = await axe.run(missingContainer);
    expect(missingAxe.violations).toEqual([]);

    // Limpa e testa entrada parcial com parityFloor nulo + jaggedFrontier
    act(() => {
      activeRoot?.unmount();
    });
    activeRoot = null;
    activeContainer?.remove();
    activeContainer = null;

    const invalidContainer = renderStrip([
      {
        domain: 'Auditoria de código',
        parityFloor: null,
        jaggedFrontier: true,
      },
    ]);
    const invalidTrigger = invalidContainer.querySelector<HTMLButtonElement>(
      '[data-testid="parity-strip-domain-parity"]',
    );
    expect(invalidTrigger?.getAttribute('data-parity-status')).toBe('unverified');
    expect(invalidTrigger?.getAttribute('data-jagged-frontier')).toBe('true');
    expect(invalidTrigger?.textContent).toContain('NÃO VERIFICADO');
    expect(invalidTrigger?.textContent).toContain('jagged frontier');

    const controlsId = invalidTrigger?.getAttribute('aria-controls');
    const popover = invalidContainer.querySelector<HTMLElement>(
      `#${CSS.escape(controlsId as string)}`,
    );
    expect(popover?.textContent).toContain('Auditoria de código: NÃO VERIFICADO');
    expect(popover?.textContent).toContain('ATENÇÃO: jagged frontier conhecido');
  });
});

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
