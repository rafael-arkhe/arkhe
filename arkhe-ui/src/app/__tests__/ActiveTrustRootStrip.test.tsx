import { LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import axe from 'axe-core';

import { ActiveTrustRootStrip, type DomainParityBadgeProps } from '../ActiveTrustRootStrip';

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

describe('ActiveTrustRootStrip — resumo de paridade humana por domínio', () => {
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
