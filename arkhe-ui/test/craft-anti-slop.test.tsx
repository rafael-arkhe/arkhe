import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import axe from 'axe-core';
import { act } from 'react';
import { describe, expect, it } from 'vitest';

import {
  ArkheLoadingSkeleton,
  Badge,
  Button,
  CRAFT_DISALLOWED_PATTERNS,
  CRAFT_ELEVATION_TOKENS,
  CRAFT_MOTION_TOKENS,
  CRAFT_REDUCED_MOTION_POLICY,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  DigestField,
  IconButton,
  Input,
  LoadingCards,
  LocaleProvider,
  ModeToggle,
  resolveCraftTransition,
  SegmentedControl,
  SegmentedControlItem,
  Select,
  StatusBadge,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  TauBadge,
  Textarea,
  ThemeProvider,
  ThemeToggle,
} from '../src';
import { cleanupAll, render } from './render';

function readSource(relPath: string): string {
  return readFileSync(fileURLToPath(new URL(relPath, import.meta.url)), 'utf8');
}

describe('contrato anti-AI-slop: tokens CSS e política de movimento', () => {
  it('resolve transições calibradas e colapsa imediatamente com prefers-reduced-motion', () => {
    const instant = resolveCraftTransition('instant', false);
    expect(instant).toEqual({
      scale: 'instant',
      durationMs: CRAFT_MOTION_TOKENS.durationInstantMs,
      easing: CRAFT_MOTION_TOKENS.easeStandard,
      pressScale: CRAFT_MOTION_TOKENS.pressScale,
      reducedMotion: false,
    });

    const fast = resolveCraftTransition('fast', false);
    expect(fast.durationMs).toBe(CRAFT_MOTION_TOKENS.durationFastMs);
    expect(fast.easing).toBe(CRAFT_MOTION_TOKENS.easeTactile);

    const reduced = resolveCraftTransition('base', true);
    expect(reduced).toEqual({
      scale: 'base',
      durationMs: CRAFT_REDUCED_MOTION_POLICY.durationMs,
      easing: 'linear',
      pressScale: CRAFT_REDUCED_MOTION_POLICY.pressScale,
      reducedMotion: true,
    });
  });

  it('declara todos os tokens --motion-* e --elevation-* e bloco prefers-reduced-motion em tokens.css', () => {
    const tokensCss = readSource('../src/tokens/tokens.css');
    for (const cssVar of Object.values(CRAFT_MOTION_TOKENS.cssVars)) {
      expect(tokensCss, `tokens.css deve declarar ${cssVar}`).toContain(`${cssVar}:`);
    }
    for (const cssVar of Object.values(CRAFT_ELEVATION_TOKENS.cssVars)) {
      expect(tokensCss, `tokens.css deve declarar ${cssVar}`).toContain(`${cssVar}:`);
    }

    expect(tokensCss).toMatch(/@media\s*\(\s*prefers-reduced-motion:\s*reduce\s*\)/);
    expect(tokensCss).toContain('--motion-duration-instant: 0.01ms;');
    expect(tokensCss).toContain('--motion-press-scale: 1;');

    const globalsCss = readSource('../src/styles/globals.css');
    expect(globalsCss).toContain('@utility arkhe-tactile');
    expect(globalsCss).toContain('@utility arkhe-tab-indicator');
    expect(globalsCss).toContain('@utility arkhe-tabular');
  });

  it('bloqueia regressão de padrões de AI slop em base.css, govtech.css e cockpit.css', () => {
    const baseCss = readSource('../src/styles/surfaces/base.css');
    const govtechCss = readSource('../src/styles/surfaces/govtech.css');
    const cockpitCss = readSource('../src/styles/surfaces/cockpit.css');

    for (const [name, css] of [
      ['base.css', baseCss],
      ['govtech.css', govtechCss],
      ['cockpit.css', cockpitCss],
    ] as const) {
      expect(
        css.toLowerCase(),
        `${name} não deve conter foco/acento roxo hardcoded ${CRAFT_DISALLOWED_PATTERNS.hardcodedPurpleFocusHex}`,
      ).not.toContain(CRAFT_DISALLOWED_PATTERNS.hardcodedPurpleFocusHex);
      expect(css, `${name} não deve conter pulsação infinita`).not.toContain(
        CRAFT_DISALLOWED_PATTERNS.infinitePulseClass,
      );
      expect(css, `${name} não deve conter shimmer infinito`).not.toContain(
        CRAFT_DISALLOWED_PATTERNS.infiniteShimmerKeyframes,
      );
      expect(css, `${name} não deve conter spinner infinito legado`).not.toContain(
        CRAFT_DISALLOWED_PATTERNS.infiniteSpinKeyframes,
      );
      expect(css, `${name} não deve conter classe de spinner legado`).not.toContain(
        CRAFT_DISALLOWED_PATTERNS.legacyLoadingSpinnerClass,
      );
    }
  });
});

describe('consumidor @arkhe/ui: micro-interações táteis, RTL, tabular-nums e carregamento estruturado', () => {
  it('aplica micro-interação tátil, indicador de aba e navegação por teclado LTR e RTL em Tabs', () => {
    const { container } = render(
      <div dir="rtl">
        <Tabs defaultValue="resumo" idPrefix="craft">
          <TabList variant="underline" aria-label="Seções de auditoria">
            <Tab value="resumo" variant="underline">
              Resumo
            </Tab>
            <Tab value="recibos" variant="underline">
              Recibos
            </Tab>
            <Tab value="telemetria" variant="underline">
              Telemetria
            </Tab>
          </TabList>
          <TabPanel value="resumo">Painel resumo</TabPanel>
          <TabPanel value="recibos">Painel recibos</TabPanel>
          <TabPanel value="telemetria">Painel telemetria</TabPanel>
        </Tabs>
      </div>,
    );

    const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    expect(tabs).toHaveLength(3);
    expect(tabs[0].className).toContain('arkhe-tab-indicator');
    expect(tabs[0].className).toContain('arkhe-tactile');
    expect(tabs[0].getAttribute('data-motion-policy')).toBe('calibrated');
    expect(tabs[0].getAttribute('data-state')).toBe('active');
    expect(tabs[1].getAttribute('data-state')).toBe('inactive');

    // Em RTL, ArrowLeft avança para a próxima aba (índice 0 -> 1)
    tabs[0].focus();
    act(() => {
      tabs[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    });
    expect(tabs[1].getAttribute('aria-selected')).toBe('true');
    expect(tabs[1].getAttribute('data-state')).toBe('active');

    // Em RTL, ArrowRight retorna para a aba anterior (índice 1 -> 0)
    act(() => {
      tabs[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    });
    expect(tabs[0].getAttribute('aria-selected')).toBe('true');
  });

  it('aplica arkhe-tactile e arkhe-tabular nos controles, badges e digests', () => {
    const { container } = render(
      <LocaleProvider initialLocale="pt-BR">
        <div>
          <Button variant="secondary">Executar 42</Button>
          <IconButton aria-label="Atualizar estado" variant="secondary" size="sm">
            <span aria-hidden="true">↻</span>
          </IconButton>
          <SegmentedControl aria-label="Filtro de janela">
            <SegmentedControlItem pressed>24h</SegmentedControlItem>
            <SegmentedControlItem>7d</SegmentedControlItem>
          </SegmentedControl>
          <Badge status="verified">99,98% verificado</Badge>
          <StatusBadge status="partial">PARCIAL 12/14</StatusBadge>
          <DigestField
            label="Raiz MMR"
            value="0123456789abcdef0123456789abcdef"
            valueTestId="craft-digest"
          />
          <ThemeToggle theme="dark" />
          <ModeToggle mode="basic" />
        </div>
      </LocaleProvider>,
    );

    const button = container.querySelector('[data-slot="button"]');
    expect(button?.className).toContain('arkhe-tactile');
    expect(button?.className).toContain('arkhe-tabular');
    expect(button?.getAttribute('data-motion-policy')).toBe('calibrated');

    const iconBtn = container.querySelector('[data-slot="icon-button"]');
    expect(iconBtn?.className).toContain('arkhe-tactile');
    expect(iconBtn?.getAttribute('data-motion-policy')).toBe('calibrated');

    const segItem = container.querySelector('[data-slot="segmented-control-item"]');
    expect(segItem?.className).toContain('arkhe-tactile');
    expect(segItem?.className).toContain('arkhe-tabular');

    const badge = container.querySelector('[data-slot="badge"]');
    expect(badge?.className).toContain('arkhe-tabular');

    const statusBadge = container.querySelector('[data-slot="status-badge"]');
    expect(statusBadge?.className).toContain('arkhe-tabular');

    const digestValue = container.querySelector('[data-testid="craft-digest"]');
    expect(digestValue?.className).toContain('arkhe-tabular');

    const themeBtn = container.querySelector('[data-testid="theme-dark"]');
    expect(themeBtn?.className).toContain('arkhe-tactile');
    expect(themeBtn?.getAttribute('data-state')).toBe('active');

    const modeBtn = container.querySelector('[data-testid="mode-basic"]');
    expect(modeBtn?.className).toContain('arkhe-tactile');
    expect(modeBtn?.getAttribute('data-state')).toBe('active');
  });

  it('renderiza estados de carregamento estruturados e sóbrios sem spinner genérico', () => {
    const { container } = render(
      <div>
        <ArkheLoadingSkeleton cards={2} />
        <LoadingCards />
      </div>,
    );

    expect(container.querySelector('.spinner')).toBeNull();
    expect(container.querySelector('.arkhe-loading-spinner')).toBeNull();
    expect(container.querySelector('.arkhe-loading-bar')).not.toBeNull();
    expect(
      container.querySelectorAll('[data-loading-mode="structured"]').length,
    ).toBeGreaterThanOrEqual(2);
    expect(container.querySelectorAll('.arkhe-skeleton-line').length).toBeGreaterThanOrEqual(6);
  });

  it('passa no axe-core com 0 violações WCAG 2.2 AA nos temas escuro e claro preservando invariantes epistêmicos', async () => {
    for (const theme of ['dark', 'light'] as const) {
      cleanupAll();
      document.documentElement.setAttribute('data-theme', theme);
      const { container } = render(
        <LocaleProvider initialLocale="pt-BR">
          <ThemeProvider defaultTheme={theme}>
            <main aria-label={`Painel de verificação (${theme})`}>
              <Card variant="panel">
                <CardHeader>
                  <CardTitle as="h1">Console de Integridade Arkhe</CardTitle>
                  <CardDescription>
                    EMPIRICAL AGI: NOT_DEMONSTRATED · RATTLE / AnTT: NOT_RUN
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-wrap items-center gap-2">
                    <TauBadge tau="DERIVED" />
                    <StatusBadge status="verified">VERIFICADO</StatusBadge>
                    <Badge status="pending">142 ms</Badge>
                  </div>
                  <div className="mt-3 grid gap-2">
                    <label htmlFor={`hash-${theme}`}>Digest de entrada</label>
                    <Input id={`hash-${theme}`} placeholder="sha256:..." />
                    <label htmlFor={`perfil-${theme}`}>Perfil de verificação</label>
                    <Select id={`perfil-${theme}`} defaultValue="estrito">
                      <option value="estrito">Estrito (fail-closed)</option>
                      <option value="auditoria">Auditoria local</option>
                    </Select>
                    <label htmlFor={`nota-${theme}`}>Observações</label>
                    <Textarea id={`nota-${theme}`} rows={2} />
                  </div>
                </CardContent>
              </Card>
            </main>
          </ThemeProvider>
        </LocaleProvider>,
      );

      expect(container.textContent).toContain('EMPIRICAL AGI: NOT_DEMONSTRATED');
      expect(container.textContent).toContain('RATTLE / AnTT: NOT_RUN');

      const results = await axe.run(container);
      expect(results.violations, `Violações axe-core no tema ${theme}`).toEqual([]);
    }
  });
});
