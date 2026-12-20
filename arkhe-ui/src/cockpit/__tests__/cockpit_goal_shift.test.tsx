import axe from 'axe-core';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { EN, LOCALE_STORAGE_KEY, LocaleProvider, PT_BR } from '../../i18n';
import {
  classifyGoalShiftParity,
  GoalShiftParityIndicator,
  type GoalShiftParityState,
  TriadGauge,
} from '../index';

let activeRoot: Root | null = null;
let activeContainer: HTMLDivElement | null = null;

function mount(node: React.ReactNode, theme: 'dark' | 'light' = 'dark'): HTMLDivElement {
  document.documentElement.setAttribute('data-theme', theme);
  activeContainer = document.createElement('div');
  document.body.appendChild(activeContainer);
  activeRoot = createRoot(activeContainer);
  act(() => {
    activeRoot?.render(node);
  });
  return activeContainer;
}

function rerender(node: React.ReactNode): void {
  act(() => {
    activeRoot?.render(node);
  });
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
  document.documentElement.removeAttribute('data-theme');
  window.localStorage.removeItem(LOCALE_STORAGE_KEY);
});

describe('cockpit goal shift parity indicator', () => {
  it('shows_frontier_regression_alert_on_goal_shift', () => {
    const container = mount(
      <LocaleProvider defaultLocale="pt-BR">
        <div className="cockpit">
          <TriadGauge
            kind="integrity"
            have={3}
            need={3}
            tau="CONFIRMADO"
            detail="Sessão operacional ativa"
            goalShiftParity={{
              baselineScore: 0.9,
              currentScore: 0.92,
              goalRevision: 1,
              previousGoalRevision: 1,
              tau: 'CONFIRMADO',
            }}
          />
        </div>
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="goal-shift-parity-alert"]')).toBeNull();
    const heldBadge = container.querySelector('[data-parity-status="PARITY_HELD"]');
    expect(heldBadge).not.toBeNull();
    expect(heldBadge?.textContent).toContain(PT_BR.cockpit.goalShiftParity.parityHeld);

    // Simula alteração dinâmica de objetivo (goalRevision 1 -> 2) com queda abaixo do baseline humano
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <div className="cockpit">
          <TriadGauge
            kind="integrity"
            have={3}
            need={3}
            tau="CONFIRMADO"
            detail="Sessão operacional após mudança de objetivo"
            goalShiftParity={{
              baselineScore: 0.9,
              currentScore: 0.62,
              goalRevision: 2,
              previousGoalRevision: 1,
              tau: 'CONFIRMADO',
            }}
          />
        </div>
      </LocaleProvider>,
    );

    const alert = container.querySelector('[data-testid="goal-shift-parity-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('status');
    expect(alert?.getAttribute('data-parity-status')).toBe('FRONTIER_REGRESSION');
    expect(alert?.getAttribute('data-goal-revision')).toBe('2');
    expect(alert?.getAttribute('data-degraded')).toBe('true');
    expect(alert?.textContent).toContain(PT_BR.cockpit.goalShiftParity.frontierRegression);
    expect(alert?.textContent).toContain('rev. 2');
    expect(alert?.textContent).toContain('0.62');
    expect(alert?.textContent).toContain('0.90');

    // Fail-closed: tau não pode permanecer CONFIRMADO sob regressão de fronteira
    const tauBadge = alert?.querySelector('[data-tau]');
    expect(tauBadge?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(tauBadge?.getAttribute('data-degraded')).toBe('true');
  });

  it('marks degraded fail-closed state when human baseline is unavailable', () => {
    const container = mount(
      <LocaleProvider defaultLocale="pt-BR">
        <div className="cockpit">
          <TriadGauge
            kind="authority"
            have={2}
            need={2}
            tau="CONFIRMADO"
            detail="Sem baseline humano registrado"
            goalShiftParity={{
              baselineScore: null,
              currentScore: 0.85,
              goalRevision: 3,
              previousGoalRevision: 2,
              tau: 'CONFIRMADO',
            }}
          />
        </div>
      </LocaleProvider>,
    );

    const alert = container.querySelector('[data-testid="goal-shift-parity-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('status');
    expect(alert?.getAttribute('data-parity-status')).toBe('BASELINE_UNAVAILABLE');
    expect(alert?.getAttribute('data-degraded')).toBe('true');
    expect(alert?.textContent).toContain(PT_BR.cockpit.goalShiftParity.baselineUnavailable);

    const tauBadge = alert?.querySelector('[data-tau]');
    expect(tauBadge?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(tauBadge?.getAttribute('data-degraded')).toBe('true');
  });

  it('respects useLocale across pt-BR and en with zero WCAG 2.2 axe violations', async () => {
    for (const theme of ['dark', 'light'] as const) {
      const container = mount(
        <LocaleProvider defaultLocale="en">
          <div className="cockpit">
            <GoalShiftParityIndicator
              parity={{
                baselineScore: 0.88,
                currentScore: 0.54,
                goalRevision: 4,
                previousGoalRevision: 3,
                tau: 'DERIVADO',
              }}
            />
          </div>
        </LocaleProvider>,
        theme,
      );

      const alert = container.querySelector('[data-testid="goal-shift-parity-alert"]');
      expect(alert).not.toBeNull();
      expect(alert?.textContent).toContain(EN.cockpit.goalShiftParity.frontierRegression);

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
      unmountActive();
    }
  });

  it('classifies GoalShiftParityState fail-closed for missing, regressed, and held states', () => {
    const unavailable: GoalShiftParityState = classifyGoalShiftParity({
      baselineScore: undefined,
      currentScore: 0.9,
      goalRevision: 2,
      tau: 'CONFIRMADO',
    });
    expect(unavailable.status).toBe('BASELINE_UNAVAILABLE');
    expect(unavailable.tau).toBe('NÃO ENCONTRADO');
    expect(unavailable.degraded).toBe(true);

    const regressed: GoalShiftParityState = classifyGoalShiftParity({
      baselineScore: 0.85,
      currentScore: 0.6,
      goalRevision: 2,
      previousGoalRevision: 1,
      tau: 'CONFIRMADO',
    });
    expect(regressed.status).toBe('FRONTIER_REGRESSION');
    expect(regressed.tau).toBe('HIPÓTESE');
    expect(regressed.degraded).toBe(true);
    expect(regressed.goalRevision).toBe(2);

    const held: GoalShiftParityState = classifyGoalShiftParity({
      baselineScore: 0.85,
      currentScore: 0.91,
      goalRevision: 2,
      previousGoalRevision: 1,
      tau: 'DERIVADO',
    });
    expect(held.status).toBe('PARITY_HELD');
    expect(held.tau).toBe('DERIVADO');
    expect(held.degraded).toBe(false);
  });
});
