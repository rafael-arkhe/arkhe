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
import {
  CANONICAL_TAU_LABELS,
  CalibratedAbstentionAlert,
  EPISTEMIC_TAU_LABELS_PT_BR,
  EPISTEMIC_TAU_STATES,
  EpistemicTauBadge,
  FailClosedGate,
  mapEpistemicStateToCanonicalTau,
  RuleShiftAlert,
  TauBadge,
} from '../index';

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

  it('unifies_epistemic_tau_labels_with_canonical_ptbr_taxonomy_without_english_literals', async () => {
    const canonicalSet = new Set<string>(CANONICAL_TAU_LABELS);
    expect(CANONICAL_TAU_LABELS).toEqual([
      'CONFIRMADO',
      'REPORTADO',
      'DERIVADO',
      'HIPÓTESE',
      'NÃO ENCONTRADO',
    ]);

    for (const state of EPISTEMIC_TAU_STATES) {
      const label = EPISTEMIC_TAU_LABELS_PT_BR[state];
      const canonical = mapEpistemicStateToCanonicalTau(state);
      expect(label).not.toBe('HOLD');
      expect(label).not.toBe('INDETERMINATE');
      expect(label).not.toMatch(/\b(HOLD|INDETERMINATE)\b/);
      expect(canonicalSet.has(canonical)).toBe(true);
      expect(canonicalSet.has(label)).toBe(true);
      expect(label).toBe(canonical);
    }

    // Fail-closed para estado desconhecido
    expect(mapEpistemicStateToCanonicalTau('DESCONHECIDO')).toBe('HIPÓTESE');

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <main>
          <EpistemicTauBadge state="VERIFICADO" data-testid="frontier-epistemic-verificado" />
          <EpistemicTauBadge state="HOLD" data-testid="frontier-epistemic-hold" />
          <EpistemicTauBadge state="INDETERMINATE" data-testid="frontier-epistemic-indeterminate" />
          <EpistemicTauBadge
            state="NAO_DEMONSTRADO"
            data-testid="frontier-epistemic-nao-demonstrado"
          />
        </main>
      </LocaleProvider>,
    );

    const badges = [
      { testId: 'frontier-epistemic-verificado', state: 'VERIFICADO', canonical: 'CONFIRMADO' },
      { testId: 'frontier-epistemic-hold', state: 'HOLD', canonical: 'HIPÓTESE' },
      {
        testId: 'frontier-epistemic-indeterminate',
        state: 'INDETERMINATE',
        canonical: 'HIPÓTESE',
      },
      {
        testId: 'frontier-epistemic-nao-demonstrado',
        state: 'NAO_DEMONSTRADO',
        canonical: 'NÃO ENCONTRADO',
      },
    ] as const;

    for (const item of badges) {
      const el = container.querySelector(`[data-testid="${item.testId}"]`);
      expect(el?.getAttribute('data-epistemic-tau')).toBe(item.state);
      expect(el?.getAttribute('data-tau')).toBe(item.canonical);
      expect(el?.textContent).toContain(item.canonical);
      expect(el?.textContent).not.toMatch(/\b(HOLD|INDETERMINATE)\b/);
    }

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });
});
