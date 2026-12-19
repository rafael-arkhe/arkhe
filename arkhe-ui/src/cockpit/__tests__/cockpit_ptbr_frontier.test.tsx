import axe from 'axe-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import {
  DEFAULT_LOCALE,
  EN,
  LOCALE_STORAGE_KEY,
  LocaleProvider,
  PT_BR,
  PT_PT,
  type SupportedLocale,
  useLocale,
} from '../../i18n';
import { CalibratedAbstentionAlert, FailClosedGate, RuleShiftAlert, TauBadge } from '../index';

function FrontierCockpitHarness({ onAction }: { onAction: () => void }) {
  const { setLocale } = useLocale();
  const switchTo = (next: SupportedLocale) => () => setLocale(next);

  return (
    <main>
      <div>
        <button type="button" data-testid="locale-pt-br" onClick={switchTo('pt-BR')}>
          pt-BR
        </button>
        <button type="button" data-testid="locale-en" onClick={switchTo('en')}>
          en
        </button>
        <button type="button" data-testid="locale-pt-pt" onClick={switchTo('pt-PT')}>
          pt-PT
        </button>
      </div>
      <TauBadge tau="HIPÓTESE" degraded data-testid="frontier-tau-badge" />
      <FailClosedGate
        label="Executar transição"
        evidence={{ ok: true }}
        onAction={onAction}
        ruleShift={{ fromRule: 'POL-v1', toRule: 'POL-v2' }}
        abstention={{ reason: 'divergência de calibração fora da faixa' }}
      />
      <RuleShiftAlert active={false} fromRule="POL-v0" toRule="POL-v1" data-testid="inactive-rs" />
      <CalibratedAbstentionAlert active={false} data-testid="inactive-abs" />
    </main>
  );
}

describe('cockpit pt-BR frontier: mudança de regra em tempo real e abstenção calibrada', () => {
  afterEach(() => {
    cleanupAll();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
    document.title = PT_BR.documentTitle;
  });

  it('renders_realtime_rule_shift_and_abstention_copy_in_ptbr', async () => {
    const onAction = vi.fn();
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <FrontierCockpitHarness onAction={onAction} />
      </LocaleProvider>,
    );

    // Alertas inativos não devem ser montados
    expect(container.querySelector('[data-testid="inactive-rs"]')).toBeNull();
    expect(container.querySelector('[data-testid="inactive-abs"]')).toBeNull();

    // Fail-closed: mesmo com evidence={{ ok: true }}, transição de regra/abstenção bloqueia a ação
    const gateButton = container.querySelector<HTMLButtonElement>(
      'button:not([data-testid^="locale-"])',
    );
    expect(gateButton).not.toBeNull();
    expect(gateButton?.disabled).toBe(true);
    if (gateButton) click(gateButton);
    expect(onAction).not.toHaveBeenCalled();

    // Alerta de mudança de regra em tempo real em pt-BR
    const ruleShiftEl = container.querySelector('[data-testid="cockpit-rule-shift-alert"]');
    expect(ruleShiftEl).not.toBeNull();
    expect(ruleShiftEl?.getAttribute('role')).toBe('alert');
    expect(ruleShiftEl?.getAttribute('aria-label')).toBe(PT_BR.cockpit.ruleShift.ariaLabel);
    expect(ruleShiftEl?.textContent).toContain(PT_BR.cockpit.ruleShift.badge);
    expect(ruleShiftEl?.textContent).toContain(PT_BR.cockpit.ruleShift.title);
    expect(ruleShiftEl?.textContent).toContain(PT_BR.cockpit.ruleShift.summary('POL-v1', 'POL-v2'));
    expect(ruleShiftEl?.textContent).toContain(PT_BR.cockpit.ruleShift.holdNotice);

    // Alerta de abstenção calibrada em pt-BR
    const abstentionEl = container.querySelector('[data-testid="cockpit-abstention-alert"]');
    expect(abstentionEl).not.toBeNull();
    expect(abstentionEl?.getAttribute('role')).toBe('status');
    expect(abstentionEl?.getAttribute('aria-label')).toBe(PT_BR.cockpit.abstention.ariaLabel);
    expect(abstentionEl?.textContent).toContain(PT_BR.cockpit.abstention.badge);
    expect(abstentionEl?.textContent).toContain(PT_BR.cockpit.abstention.title);
    expect(abstentionEl?.textContent).toContain(
      PT_BR.cockpit.abstention.summary('divergência de calibração fora da faixa'),
    );
    expect(abstentionEl?.textContent).toContain(PT_BR.cockpit.abstention.epistemicNotice);

    // Prefixo .sr-only do TauBadge vem do catálogo pt-BR (sem literal solto)
    const srOnlyText =
      container.querySelector('[data-testid="frontier-tau-badge"] .sr-only')?.textContent ?? '';
    expect(srOnlyText.trim()).toBe(PT_BR.cockpit.tauSrOnlyPrefix);

    // Sem strings soltas em inglês quando em pt-BR
    const ptBrText = container.textContent ?? '';
    for (const forbiddenEnglish of [
      EN.cockpit.ruleShift.title,
      EN.cockpit.ruleShift.badge,
      EN.cockpit.ruleShift.holdNotice,
      EN.cockpit.abstention.title,
      EN.cockpit.abstention.badge,
      EN.cockpit.abstention.epistemicNotice,
      EN.cockpit.tauSrOnlyPrefix,
    ]) {
      expect(ptBrText).not.toContain(forbiddenEnglish);
    }

    // Acessibilidade WCAG 2.2 em pt-BR
    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);

    // Alternância para en comprova ausência de strings pt-BR hardcoded no componente
    const btnEn = container.querySelector<HTMLElement>('[data-testid="locale-en"]');
    expect(btnEn).not.toBeNull();
    if (btnEn) click(btnEn);

    expect(container.textContent).toContain(EN.cockpit.ruleShift.title);
    expect(container.textContent).toContain(EN.cockpit.abstention.title);
    expect(
      container.querySelector('[data-testid="frontier-tau-badge"] .sr-only')?.textContent?.trim(),
    ).toBe(EN.cockpit.tauSrOnlyPrefix);
    expect(container.textContent).not.toContain(PT_BR.cockpit.ruleShift.title);
    expect(container.textContent).not.toContain(PT_BR.cockpit.abstention.title);

    // Alternância para pt-PT comprova paridade estrutural
    const btnPtPt = container.querySelector<HTMLElement>('[data-testid="locale-pt-pt"]');
    expect(btnPtPt).not.toBeNull();
    if (btnPtPt) click(btnPtPt);

    expect(container.textContent).toContain(PT_PT.cockpit.ruleShift.title);
    expect(container.textContent).toContain(PT_PT.cockpit.abstention.title);
    expect(
      container.querySelector('[data-testid="frontier-tau-badge"] .sr-only')?.textContent?.trim(),
    ).toBe(PT_PT.cockpit.tauSrOnlyPrefix);
  });
});
