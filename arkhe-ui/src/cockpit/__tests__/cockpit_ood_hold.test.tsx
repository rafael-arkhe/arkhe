import axe from 'axe-core';
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  COCKPIT_OOD_OPERATIONAL_MODES,
  describeCockpitOodOperationalMode,
  EpistemicTauBadge,
  effectiveTauForOperationalMode,
  FailClosedGate,
  gateState,
  isCockpitOodOperationalMode,
  mapEpistemicStateToCanonicalTau,
  OodOperationalBanner,
  resolveCockpitOodOperationalMode,
  TauBadge,
} from '../index';

let activeRoot: Root | null = null;
let activeContainer: HTMLDivElement | null = null;

function mount(node: ReactNode, theme: 'dark' | 'light' = 'dark'): HTMLDivElement {
  document.documentElement.setAttribute('data-theme', theme);
  activeContainer = document.createElement('div');
  document.body.appendChild(activeContainer);
  activeRoot = createRoot(activeContainer);
  act(() => {
    activeRoot?.render(node);
  });
  return activeContainer;
}

function unmountActive(): void {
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
}

afterEach(() => {
  unmountActive();
});

describe('cockpit OOD-HOLD honest degradation', () => {
  it('renders_honest_ood_hold_guidance_banner', async () => {
    for (const theme of ['dark', 'light'] as const) {
      const onNominalAction = vi.fn();
      const onOodHoldAction = vi.fn();
      const onRecoveringAction = vi.fn();

      const container = mount(
        <div className="cockpit">
          <section data-testid="mode-nominal">
            <OodOperationalBanner mode="nominal" tau="CONFIRMADO" data-testid="banner-nominal" />
            <FailClosedGate
              label="Executar nominal"
              evidence={{ ok: true }}
              operationalMode="nominal"
              onAction={onNominalAction}
            />
          </section>

          <section data-testid="mode-ood-hold">
            <OodOperationalBanner mode="ood-hold" tau="CONFIRMADO" data-testid="banner-ood-hold" />
            <FailClosedGate
              label="Executar em OOD-HOLD"
              evidence={{ ok: true }}
              operationalMode="ood-hold"
              onAction={onOodHoldAction}
            />
          </section>

          <section data-testid="mode-recovering">
            <OodOperationalBanner
              mode="recovering"
              tau="CONFIRMADO"
              data-testid="banner-recovering"
            />
            <FailClosedGate
              label="Executar recuperando"
              evidence={{ ok: true }}
              operationalMode="recovering"
              onAction={onRecoveringAction}
            />
          </section>
        </div>,
        theme,
      );

      // 1. Modo Nominal: exibe Nominal e permite CONFIRMADO e ação com evidência ok
      const nominalBanner = container.querySelector('[data-testid="banner-nominal"]');
      expect(nominalBanner?.getAttribute('role')).toBe('status');
      expect(nominalBanner?.getAttribute('aria-live')).toBe('polite');
      expect(nominalBanner?.getAttribute('data-operational-mode')).toBe('nominal');
      expect(nominalBanner?.textContent).toContain('Nominal');
      expect(nominalBanner?.textContent).toContain('CONFIRMADO');
      expect(nominalBanner?.querySelectorAll('ol li').length).toBe(0);

      const nominalButton = container.querySelector<HTMLButtonElement>(
        '[data-testid="mode-nominal"] button',
      );
      expect(nominalButton?.disabled).toBe(false);
      act(() => {
        nominalButton?.click();
      });
      expect(onNominalAction).toHaveBeenCalledTimes(1);

      // 2. Modo OOD-HOLD: banner explícito em pt-BR (role="status", aria-live="polite"),
      // explica pausa de ações autônomas fora do envelope validado, lista passos de
      // verificação/recuperação, rebaixa CONFIRMADO e bloqueia FailClosedGate
      const oodHoldBanner = container.querySelector('[data-testid="banner-ood-hold"]');
      expect(oodHoldBanner?.getAttribute('role')).toBe('status');
      expect(oodHoldBanner?.getAttribute('aria-live')).toBe('polite');
      expect(oodHoldBanner?.getAttribute('data-operational-mode')).toBe('ood-hold');
      expect(oodHoldBanner?.getAttribute('data-blocks-actions')).toBe('true');
      expect(oodHoldBanner?.textContent).toContain('OOD-HOLD');
      expect(oodHoldBanner?.textContent).toMatch(/pausou ações autônomas/i);
      expect(oodHoldBanner?.textContent).toMatch(/fora do envelope validado/i);
      expect(oodHoldBanner?.textContent).not.toContain('CONFIRMADO');

      const recoverySteps = oodHoldBanner?.querySelectorAll('ol li') ?? [];
      expect(recoverySteps.length).toBeGreaterThanOrEqual(2);

      const oodHoldButton = container.querySelector<HTMLButtonElement>(
        '[data-testid="mode-ood-hold"] button',
      );
      expect(oodHoldButton?.disabled).toBe(true);
      act(() => {
        oodHoldButton?.click();
      });
      expect(onOodHoldAction).not.toHaveBeenCalled();

      const oodHoldGateStatus = container.querySelector(
        '[data-testid="mode-ood-hold"] [role="status"] code',
      );
      expect(oodHoldGateStatus?.textContent).toMatch(/OOD-HOLD/i);

      // 3. Modo Recuperando: estado intermediário distinto de Nominal, sem simular CONFIRMADO
      const recoveringBanner = container.querySelector('[data-testid="banner-recovering"]');
      expect(recoveringBanner?.getAttribute('role')).toBe('status');
      expect(recoveringBanner?.getAttribute('aria-live')).toBe('polite');
      expect(recoveringBanner?.getAttribute('data-operational-mode')).toBe('recovering');
      expect(recoveringBanner?.textContent).toContain('Recuperando');
      expect(recoveringBanner?.textContent).not.toContain('CONFIRMADO');
      expect(recoveringBanner?.textContent).not.toBe(nominalBanner?.textContent);
      expect(recoveringBanner?.textContent).not.toBe(oodHoldBanner?.textContent);

      const recoveringTauBadge = recoveringBanner?.querySelector('[data-tau]');
      expect(recoveringTauBadge?.getAttribute('data-tau')).toBe('HIPÓTESE');
      expect(recoveringTauBadge?.getAttribute('data-operational-mode')).toBe('recovering');

      const recoveringButton = container.querySelector<HTMLButtonElement>(
        '[data-testid="mode-recovering"] button',
      );
      expect(recoveringButton?.disabled).toBe(false);
      act(() => {
        recoveringButton?.click();
      });
      expect(onRecoveringAction).toHaveBeenCalledTimes(1);

      // Acessibilidade WCAG 2.2 sem violações axe-core nos temas escuro e claro
      const results = await axe.run(container);
      expect(results.violations).toEqual([]);

      unmountActive();
    }
  });

  it('enforces pure contract rules for CockpitOodOperationalMode and FailClosedGate', () => {
    expect(COCKPIT_OOD_OPERATIONAL_MODES).toEqual(['nominal', 'ood-hold', 'recovering']);
    expect(isCockpitOodOperationalMode('nominal')).toBe(true);
    expect(isCockpitOodOperationalMode('ood-hold')).toBe(true);
    expect(isCockpitOodOperationalMode('recovering')).toBe(true);
    expect(isCockpitOodOperationalMode('online')).toBe(false);

    // Mapeamento legado e fail-closed para valores desconhecidos
    expect(resolveCockpitOodOperationalMode(undefined, false)).toBe('nominal');
    expect(resolveCockpitOodOperationalMode(undefined, true)).toBe('ood-hold');
    expect(resolveCockpitOodOperationalMode('recovering', true)).toBe('recovering');
    expect(resolveCockpitOodOperationalMode('desconhecido')).toBe('ood-hold');

    // Disciplina epistêmica: nunca simula CONFIRMADO fora de nominal
    expect(effectiveTauForOperationalMode('CONFIRMADO', 'nominal')).toBe('CONFIRMADO');
    expect(effectiveTauForOperationalMode('CONFIRMADO', 'ood-hold')).toBe('HIPÓTESE');
    expect(effectiveTauForOperationalMode('CONFIRMADO', 'recovering')).toBe('HIPÓTESE');
    expect(effectiveTauForOperationalMode('DERIVADO', 'recovering')).toBe('DERIVADO');

    // Descritores puros
    expect(describeCockpitOodOperationalMode('nominal').blocksAutonomousActions).toBe(false);
    expect(describeCockpitOodOperationalMode('ood-hold').blocksAutonomousActions).toBe(true);
    expect(describeCockpitOodOperationalMode('recovering').allowsConfirmedTau).toBe(false);

    // gateState bloqueia mesmo com evidência ok em ood-hold
    const blockedGate = gateState({ ok: true }, { operationalMode: 'ood-hold' });
    expect(blockedGate.enabled).toBe(false);
    expect(blockedGate.reasonCode).toBe('ood-hold');

    const nominalGate = gateState({ ok: true }, { operationalMode: 'nominal' });
    expect(nominalGate.enabled).toBe(true);
  });

  it('distinguishes TauBadge visually across Nominal, OOD-HOLD, and Recuperando', () => {
    const container = mount(
      <div className="cockpit">
        <TauBadge tau="CONFIRMADO" operationalMode="nominal" data-testid="tau-nominal" />
        <TauBadge tau="CONFIRMADO" operationalMode="ood-hold" data-testid="tau-ood-hold" />
        <TauBadge tau="CONFIRMADO" operationalMode="recovering" data-testid="tau-recovering" />
      </div>,
    );

    const nominal = container.querySelector('[data-testid="tau-nominal"]');
    const oodHold = container.querySelector('[data-testid="tau-ood-hold"]');
    const recovering = container.querySelector('[data-testid="tau-recovering"]');

    expect(nominal?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(nominal?.getAttribute('data-operational-mode')).toBe('nominal');
    expect(nominal?.textContent).toContain('Nominal');

    expect(oodHold?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(oodHold?.getAttribute('data-operational-mode')).toBe('ood-hold');
    expect(oodHold?.textContent).toContain('OOD-HOLD');
    expect(oodHold?.textContent).not.toContain('CONFIRMADO');

    expect(recovering?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(recovering?.getAttribute('data-operational-mode')).toBe('recovering');
    expect(recovering?.textContent).toContain('Recuperando');
    expect(recovering?.textContent).not.toContain('CONFIRMADO');
  });

  it('aligns EpistemicTauBadge HOLD and INDETERMINATE with canonical pt-BR tau labels', () => {
    const container = mount(
      <div className="cockpit">
        <EpistemicTauBadge state="HOLD" data-testid="epistemic-hold" />
        <EpistemicTauBadge state="INDETERMINATE" data-testid="epistemic-indeterminate" />
      </div>,
    );

    const holdBadge = container.querySelector('[data-testid="epistemic-hold"]');
    const indetBadge = container.querySelector('[data-testid="epistemic-indeterminate"]');

    expect(holdBadge?.getAttribute('data-epistemic-tau')).toBe('HOLD');
    expect(holdBadge?.getAttribute('data-tau')).toBe(mapEpistemicStateToCanonicalTau('HOLD'));
    expect(holdBadge?.textContent).toContain('HIPÓTESE');
    expect(holdBadge?.textContent).not.toContain('HOLD');

    expect(indetBadge?.getAttribute('data-epistemic-tau')).toBe('INDETERMINATE');
    expect(indetBadge?.getAttribute('data-tau')).toBe(
      mapEpistemicStateToCanonicalTau('INDETERMINATE'),
    );
    expect(indetBadge?.textContent).toContain('HIPÓTESE');
    expect(indetBadge?.textContent).not.toContain('INDETERMINATE');
  });
});
