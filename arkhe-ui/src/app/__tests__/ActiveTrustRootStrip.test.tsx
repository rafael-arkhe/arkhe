import { LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import {
  ActiveTrustRootStrip,
  type DomainParityBadgeProps,
  type OperationalEnvelopeState,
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

    const tooltipId = trigger?.getAttribute('aria-describedby');
    expect(tooltipId).toBeTruthy();

    const tooltip = container.querySelector<HTMLElement>(`#${CSS.escape(tooltipId as string)}`);
    expect(tooltip).not.toBeNull();
    expect(tooltip?.getAttribute('role')).toBe('tooltip');
    expect(tooltip?.textContent).toContain('Resumo de paridade humana por domínio:');
    expect(tooltip?.textContent).toContain(
      'Verificação criptográfica: piso de 96% vs. humano competente',
    );
    expect(tooltip?.textContent).toContain(
      'Triagem de contratos: piso de 78,5% vs. humano competente — ATENÇÃO: jagged frontier conhecido (quedas abruptas em cláusulas ambíguas)',
    );
    expect(trigger?.getAttribute('title')).toBe(tooltip?.textContent);

    // Acessibilidade por teclado: Escape dispensa o tooltip visual (WCAG 2.2 SC 1.4.13)
    act(() => {
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(
      trigger
        ?.closest('.ovb-trust-root-strip__parity')
        ?.classList.contains('ovb-trust-root-strip__parity--dismissed'),
    ).toBe(true);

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
    expect(missingTrigger?.getAttribute('title')).toContain('NÃO VERIFICADO');
    expect(missingTrigger?.getAttribute('title')).toContain('não inferir paridade nominal');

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

    const tooltipId = invalidTrigger?.getAttribute('aria-describedby');
    const tooltip = invalidContainer.querySelector<HTMLElement>(
      `#${CSS.escape(tooltipId as string)}`,
    );
    expect(tooltip?.textContent).toContain('Auditoria de código: NÃO VERIFICADO');
    expect(tooltip?.textContent).toContain('ATENÇÃO: jagged frontier conhecido');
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
