import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import axe from 'axe-core';
import { act } from 'react';
import { describe, expect, it } from 'vitest';

import {
  ArkheLoadingSkeleton,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  CRAFT_DISALLOWED_PATTERNS,
  CRAFT_ELEVATION_TOKENS,
  CRAFT_MOTION_TOKENS,
  CRAFT_REDUCED_MOTION_POLICY,
  computeDesignSpecHash,
  DigestField,
  evaluateSlopGate,
  evaluateSlopGates,
  evaluateSlopRatchetGate,
  IconButton,
  Input,
  LoadingCards,
  LocaleProvider,
  ModeToggle,
  measureSlopBaselineCounters,
  resolveCraftTransition,
  SegmentedControl,
  SegmentedControlItem,
  Select,
  SLOP_BASELINE,
  SLOP_DESIGN_SPEC_CONTRACT,
  SLOP_DIMENSIONS,
  SLOP_GATES,
  SLOP_INVARIANTS,
  SLOP_STRICT_TELL_SCORE_THRESHOLD,
  type SlopAuditInput,
  type SlopBaseline,
  type SlopGateId,
  type SlopInvariantId,
  StatusBadge,
  serializeSlopAuditReportYaml,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  TauBadge,
  type TellScoreFormula,
  Textarea,
  ThemeProvider,
  ThemeToggle,
  validateSlopAuditReportYaml,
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
    expect(tokensCss).toContain('--motion-duration-instant: 0ms;');
    expect(tokensCss).toContain('--motion-duration-fast: 0ms;');
    expect(tokensCss).toContain('--motion-duration-base: 0ms;');
    expect(tokensCss).toContain('--motion-press-scale: 1;');

    const globalsCss = readSource('../src/styles/globals.css');
    expect(globalsCss).toContain('animation-duration: 0ms;');
    expect(globalsCss).toContain('transition-duration: 0ms;');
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
      <LocaleProvider defaultLocale="pt-BR">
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
        <LocaleProvider defaultLocale="pt-BR">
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
                    <TauBadge tau="DERIVADO" />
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

function buildCanonicalArkheAuditInput(overrides: Partial<SlopAuditInput> = {}): SlopAuditInput {
  const tokensCss = [
    readSource('../src/tokens/tokens.css'),
    readSource('../src/tokens/arkhe-tokens.css'),
    ':root { --surface: var(--arkhe-bg); --text-primary: var(--arkhe-on-surface); --brand: var(--arkhe-primary); --focus-ring: var(--arkhe-focus-ring); }',
  ].join('\n');

  const pkg = JSON.parse(readSource('../package.json')) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  return {
    commit: '847f9396',
    buildOk: true,
    tokensCss,
    baselineRequiredTokens: SLOP_DESIGN_SPEC_CONTRACT.requiredCssTokens,
    cssFiles: [
      { path: 'src/styles/globals.css', content: readSource('../src/styles/globals.css') },
    ],
    tsxFiles: [
      {
        path: 'src/components/primitives/Button.tsx',
        content: readSource('../src/components/primitives/Button.tsx'),
      },
      {
        path: 'src/components/primitives/IconButton.tsx',
        content: readSource('../src/components/primitives/IconButton.tsx'),
      },
      {
        path: 'src/components/primitives/Tabs.tsx',
        content: readSource('../src/components/primitives/Tabs.tsx'),
      },
      {
        path: 'src/components/primitives/SegmentedControl.tsx',
        content: readSource('../src/components/primitives/SegmentedControl.tsx'),
      },
      {
        path: 'src/components/primitives/Badge.tsx',
        content: readSource('../src/components/primitives/Badge.tsx'),
      },
      {
        path: 'src/components/primitives/StatusBadge.tsx',
        content: readSource('../src/components/primitives/StatusBadge.tsx'),
      },
      {
        path: 'src/components/primitives/DigestField.tsx',
        content: readSource('../src/components/primitives/DigestField.tsx'),
      },
      {
        path: 'src/components/primitives/Recovery.tsx',
        content: readSource('../src/components/primitives/Recovery.tsx'),
      },
    ],
    typeScalePx: [13, 14, 16, 20, 24],
    contrastSamples: [
      { label: 'texto primário / canvas', ratio: 15.8, theme: 'dark' },
      { label: 'texto primário / canvas', ratio: 14.2, theme: 'light' },
      { label: 'anel de foco / canvas', ratio: 4.9, isLargeOrUi: true, theme: 'dark' },
      { label: 'anel de foco / canvas', ratio: 4.6, isLargeOrUi: true, theme: 'light' },
    ],
    darkModeHasToggle: true,
    darkModeSurfaceHex: '#09090b',
    darkModeHasNeonGlow: false,
    designMdJustifiesAiColor: false,
    surfaceRadiiBySurface: {
      core: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
      enterprise: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
      govtech: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
    },
    spacingValuesPx: [0, 8, 16, 24, 32, 48],
    ownershipRegistry: SLOP_DESIGN_SPEC_CONTRACT.canonicalComponentOwners,
    componentUsages: [
      { component: 'Button', props: ['variant', 'size', 'disabled', 'onClick'] },
      { component: 'Tabs', props: ['defaultValue', 'idPrefix', 'children'] },
      { component: 'Badge', props: ['status', 'children'] },
      { component: 'ArkheLoadingSkeleton', props: ['cards'] },
      { component: 'ThemeToggle', props: ['theme'] },
      { component: 'TauBadge', props: ['tau'] },
    ],
    doNotCreateList: SLOP_DESIGN_SPEC_CONTRACT.doNotCreatePatterns,
    dependencies: Object.keys(pkg.dependencies ?? {}),
    tellScoreThreshold: SLOP_DESIGN_SPEC_CONTRACT.defaultTellScoreThreshold,
    ...overrides,
  };
}

describe('especificação formal anti-slop: SLOP-I1..I32, SLOP-G0..G7 e slop_audit_report.yaml', () => {
  it('registra todas as 8 dimensões, 32 invariantes SLOP-I1..I32 e 8 gates SLOP-G0..G7', () => {
    expect(SLOP_DIMENSIONS).toEqual([
      'tokens',
      'typography',
      'color',
      'layout',
      'motion',
      'a11y',
      'ownership',
      'fragmentation',
    ]);

    const invariantIds = Object.keys(SLOP_INVARIANTS) as SlopInvariantId[];
    expect(invariantIds).toHaveLength(32);
    for (let i = 1; i <= 32; i += 1) {
      const id = `SLOP-I${i}` as SlopInvariantId;
      expect(SLOP_INVARIANTS[id], `${id} deve existir no contrato`).toBeDefined();
      expect(SLOP_INVARIANTS[id].rejectionCode).toMatch(/^REJECTED_/);
    }

    const expectedGates: Record<SlopGateId, string> = {
      'SLOP-G0': 'REJECTED_BUILD',
      'SLOP-G1': 'REJECTED_TOKEN_VIOLATION',
      'SLOP-G2': 'REJECTED_READABILITY',
      'SLOP-G3': 'REJECTED_STRUCTURE_SLOP',
      'SLOP-G4': 'REJECTED_MOTION_VIOLATION',
      'SLOP-G5': 'REJECTED_A11Y_BLOCKER',
      'SLOP-G6': 'REJECTED_SLOP_THRESHOLD',
      'SLOP-G7': 'REJECTED_SUBSTANCE_SLOP',
    };
    expect(Object.keys(SLOP_GATES)).toHaveLength(8);
    for (const [gateId, code] of Object.entries(expectedGates) as [SlopGateId, string][]) {
      expect(SLOP_GATES[gateId].rejectionCode).toBe(code);
    }
  });

  it('aprova a árvore real do @arkhe/ui em todos os gates SLOP-G0..G6 e gera slop_audit_report.yaml válido', () => {
    const evaluation = evaluateSlopGates(buildCanonicalArkheAuditInput());

    expect(evaluation.violations).toEqual([]);
    expect(evaluation.passed).toBe(true);
    expect(evaluation.report.verdict).toBe('PASS');
    expect(evaluation.report.tell_score).toBe(0);
    expect(evaluation.report.design_spec_hash).toBe(computeDesignSpecHash());
    expect(evaluation.report.design_spec_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(evaluation.report.dimensions).toEqual({
      tokens: 0,
      typography: 0,
      color: 0,
      layout: 0,
      motion: 0,
      a11y: 0,
      ownership: 0,
      fragmentation: 0,
    });
    for (const gateId of Object.keys(SLOP_GATES) as SlopGateId[]) {
      expect(evaluation.report.gates[gateId]).toBe('PASS');
    }

    const yaml = serializeSlopAuditReportYaml(evaluation.report);
    expect(yaml).toContain('commit: "847f9396"');
    expect(yaml).toContain(`design_spec_hash: "${evaluation.report.design_spec_hash}"`);
    expect(yaml).toContain('tell_score: 0');
    expect(yaml).toContain('tell_score_formula:');
    expect(yaml).toContain('weights: {}');
    expect(yaml).toContain('computation: "0"');
    expect(yaml).toContain('total: 0');
    expect(yaml).toContain(
      'note: "Normalizado em [0, 100] com cap em 100: tell_score = min(100, total)."',
    );
    expect(yaml).toContain('type_scale_ok: true');
    expect(yaml).toContain('type_scale_failure_reason: null');
    expect(yaml).toContain('verdict: PASS');

    const validation = validateSlopAuditReportYaml(yaml);
    expect(validation.valid).toBe(true);
    expect(validation.errors).toEqual([]);
    expect(validation.report).toEqual(evaluation.report);
  });

  it('falha fail-closed em SLOP-G0 (REJECTED_BUILD) e SLOP-G1 (REJECTED_HARDCODED_TOKEN, REJECTED_TOKEN_DRIFT, REJECTED_TOKEN_BREAKING)', () => {
    const g0 = evaluateSlopGates(buildCanonicalArkheAuditInput({ buildOk: false }));
    expect(g0.passed).toBe(false);
    expect(g0.report.gates['SLOP-G0']).toBe('REJECTED_BUILD');
    expect(g0.report.verdict).toBe('FAIL_SLOP');

    const g1Hardcoded = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        cssFiles: [{ path: 'src/styles/bad.css', content: '.x { color: #ff00aa; }' }],
      }),
    );
    expect(g1Hardcoded.report.gates['SLOP-G1']).toBe('REJECTED_TOKEN_VIOLATION');
    expect(g1Hardcoded.violations.map((v) => v.rejectionCode)).toContain(
      'REJECTED_HARDCODED_TOKEN',
    );

    const g1Drift = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        cssFiles: [{ path: 'src/styles/bad.css', content: '.x { color: var(--token-fantasma); }' }],
      }),
    );
    expect(g1Drift.report.gates['SLOP-G1']).toBe('REJECTED_TOKEN_VIOLATION');
    expect(g1Drift.violations.map((v) => v.rejectionCode)).toContain('REJECTED_TOKEN_DRIFT');

    const g1Breaking = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        baselineRequiredTokens: ['--type-floor', '--token-removido-do-baseline'],
      }),
    );
    expect(g1Breaking.report.gates['SLOP-G1']).toBe('REJECTED_TOKEN_VIOLATION');
    expect(g1Breaking.violations.map((v) => v.rejectionCode)).toContain('REJECTED_TOKEN_BREAKING');
  });

  it('falha fail-closed em SLOP-G2 (D2 Tipografia SLOP-I4..I7 e D3 Cor SLOP-I8..I11)', () => {
    const badTypoColor = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        typeScalePx: [10, 12],
        cssFiles: [
          {
            path: 'src/styles/slop.css',
            content:
              '.h { font-size: 11px; background-clip: text; } .b { color: var(--text-primary); }',
          },
        ],
        tsxFiles: [
          {
            path: 'src/components/SlopHero.tsx',
            content:
              '<h1 className="text-zinc-500 opacity-40 bg-indigo-600 bg-purple-600 bg-clip-text">Hero</h1>',
          },
        ],
        contrastSamples: [{ label: 'baixo contraste', ratio: 2.1, theme: 'dark' }],
        darkModeHasToggle: false,
        darkModeSurfaceHex: '#000000',
        darkModeHasNeonGlow: true,
      }),
    );

    expect(badTypoColor.passed).toBe(false);
    expect(badTypoColor.report.gates['SLOP-G2']).toBe('REJECTED_READABILITY');
    const codes = badTypoColor.violations.map((v) => v.rejectionCode);
    expect(codes).toContain('REJECTED_MICRO_TEXT');
    expect(codes).toContain('REJECTED_DIM_TEXT');
    expect(codes).toContain('REJECTED_TYPE_SCALE');
    expect(codes).toContain('REJECTED_GRADIENT_TEXT');
    expect(codes).toContain('REJECTED_DEFAULT_PALETTE');
    expect(codes).toContain('REJECTED_AI_DEFAULT_COLOR');
    expect(codes).toContain('REJECTED_CONTRAST');
    expect(codes).toContain('REJECTED_DARK_MODE_SLOP');
  });

  it('falha fail-closed em SLOP-G3 (D4 Layout SLOP-I12..I15) com veredito FAIL_STRUCTURE', () => {
    const badStructure = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        surfaceRadiiBySurface: {
          core: ['2px', '4px', '8px', '12px'],
        },
        spacingValuesPx: [8, 13, 16],
        tsxFiles: [
          {
            path: 'src/components/BadCard.tsx',
            content:
              'export const X = () => <Card><Card><div className="animate-pulse" /></Card></Card>;',
          },
        ],
        cssFiles: [
          {
            path: 'src/styles/bad-layout.css',
            content: '@keyframes shimmer { from { opacity: 0; } to { opacity: 1; } }',
          },
        ],
      }),
    );

    expect(badStructure.passed).toBe(false);
    expect(badStructure.report.gates['SLOP-G3']).toBe('REJECTED_STRUCTURE_SLOP');
    expect(badStructure.report.verdict).toBe('FAIL_STRUCTURE');
    const codes = badStructure.violations.map((v) => v.rejectionCode);
    expect(codes).toContain('REJECTED_SHAPE_FRAGMENTATION');
    expect(codes).toContain('REJECTED_OFF_SCALE_SPACING');
    expect(codes).toContain('REJECTED_NESTED_CARDS');
    expect(codes).toContain('REJECTED_BOILERPLATE_SKELETON');
  });

  it('falha fail-closed em SLOP-G4 (D5 Movimento SLOP-I16..I19)', () => {
    const badMotion = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        tokensCss: ':root { --motion-duration-instant: 90ms; }',
        cssFiles: [
          {
            path: 'src/styles/bad-motion.css',
            content:
              '.a { transition: all 300ms cubic-bezier(0.34, 1.56, 0.64, 1); animation: pulse 1s infinite; } .b { transition-property: width, height; }',
          },
        ],
        tsxFiles: [
          {
            path: 'src/components/Unjustified.tsx',
            content:
              'export const U = () => <button className="arkhe-tactile">Sem política</button>;',
          },
        ],
      }),
    );

    expect(badMotion.passed).toBe(false);
    expect(badMotion.report.gates['SLOP-G4']).toBe('REJECTED_MOTION_VIOLATION');
    const codes = badMotion.violations.map((v) => v.rejectionCode);
    expect(codes).toContain('REJECTED_UNJUSTIFIED_MOTION');
    expect(codes).toContain('REJECTED_MOTION_INCONSISTENT');
    expect(codes).toContain('REJECTED_MOTION_NO_REDUCE');
    expect(codes).toContain('REJECTED_LAYOUT_ANIMATION');
  });

  it('falha fail-closed em SLOP-G5 (D6 Acessibilidade P0 SLOP-I20..I23) com veredito FAIL_A11Y', () => {
    const badA11y = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        tsxFiles: [
          {
            path: 'src/components/BadA11y.tsx',
            content: [
              'export function BadA11y() {',
              '  return (',
              '    <section>',
              '      <h1>Título</h1>',
              '      <h3>Subtítulo pulado</h3>',
              '      <div onClick={() => {}}>Ação inválida</div>',
              '      <input id="sem-rotulo" placeholder="Sem label" />',
              '      <button role="tab">Aba sem aria-selected</button>',
              '    </section>',
              '  );',
              '}',
            ].join('\n'),
          },
        ],
      }),
    );

    expect(badA11y.passed).toBe(false);
    expect(badA11y.report.gates['SLOP-G5']).toBe('REJECTED_A11Y_BLOCKER');
    expect(badA11y.report.verdict).toBe('FAIL_A11Y');
    const codes = badA11y.violations.map((v) => v.rejectionCode);
    expect(codes).toContain('REJECTED_INTERACTIVE_DIV');
    expect(codes).toContain('REJECTED_HEADING_SKIP');
    expect(codes).toContain('REJECTED_UNLABELED_INPUT');
    expect(codes).toContain('REJECTED_ARIA_STATE');
  });

  it('falha fail-closed em SLOP-G6 (D7 Propriedade SLOP-I24..I26 e D8 Fragmentação/Tell Score SLOP-I27..I28)', () => {
    const badGovernance = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        componentUsages: [
          { component: 'GhostWidget', props: ['title'] },
          { component: 'Button', props: ['variant', 'magicGlowProp'] },
          { component: 'GlassCard', props: [] },
        ],
        dependencies: ['@arkhe/tokens', '@mui/material'],
        tellScoreThreshold: 10,
      }),
    );

    expect(badGovernance.passed).toBe(false);
    expect(badGovernance.report.gates['SLOP-G6']).toBe('REJECTED_SLOP_THRESHOLD');
    expect(badGovernance.report.tell_score).toBeGreaterThan(10);
    const codes = badGovernance.violations.map((v) => v.rejectionCode);
    expect(codes).toContain('REJECTED_UNOWNED_COMPONENT');
    expect(codes).toContain('REJECTED_INVENTED_PROP');
    expect(codes).toContain('REJECTED_PATTERN_DUPLICATION');
    expect(codes).toContain('REJECTED_PATTERN_FRAGMENTATION');
    expect(codes).toContain('REJECTED_SLOP_SCORE');
  });

  it('rejeita slop_audit_report.yaml malformado, incompleto ou com veredito PASS forjado', () => {
    expect(validateSlopAuditReportYaml('').valid).toBe(false);

    const forgedPassYaml = [
      'commit: "847f9396"',
      `design_spec_hash: "${computeDesignSpecHash()}"`,
      'tell_score: 42',
      'tell_score_formula:',
      '  weights:',
      '    SLOP-I1: 6',
      '  computation: "7*SLOP-I1(6) = 42 → min(100, 42) = 42"',
      '  total: 42',
      '  tell_score: 42',
      '  note: "Normalizado em [0, 100] com cap em 100: tell_score = min(100, total)."',
      'type_scale_ok: true',
      'type_scale_failure_reason: null',
      'dimensions:',
      '  tokens: 1',
      '  typography: 0',
      '  color: 0',
      '  layout: 0',
      '  motion: 0',
      '  a11y: 0',
      '  ownership: 0',
      '  fragmentation: 0',
      'verdict: PASS',
      'gates:',
      '  SLOP-G0: PASS',
      '  SLOP-G1: REJECTED_TOKEN_VIOLATION',
      '  SLOP-G2: PASS',
      '  SLOP-G3: PASS',
      '  SLOP-G4: PASS',
      '  SLOP-G5: PASS',
      '  SLOP-G6: PASS',
      '  SLOP-G7: PASS',
    ].join('\n');

    const forgedResult = validateSlopAuditReportYaml(forgedPassYaml);
    expect(forgedResult.valid).toBe(false);
    expect(forgedResult.errors.some((e) => e.includes('verdict PASS'))).toBe(true);

    const badScoreYaml = forgedPassYaml
      .replace('tell_score: 42', 'tell_score: 150')
      .replace('verdict: PASS', 'verdict: FAIL_SLOP');
    expect(validateSlopAuditReportYaml(badScoreYaml).valid).toBe(false);

    const missingTypeScaleReasonYaml = forgedPassYaml
      .replace('verdict: PASS', 'verdict: FAIL_SLOP')
      .replace('type_scale_ok: true', 'type_scale_ok: false');
    const missingReasonResult = validateSlopAuditReportYaml(missingTypeScaleReasonYaml);
    expect(missingReasonResult.valid).toBe(false);
    expect(
      missingReasonResult.errors.some((e) => e.includes('type_scale_failure_reason nomeado')),
    ).toBe(true);

    const tamperedFormulaYaml = forgedPassYaml
      .replace('verdict: PASS', 'verdict: FAIL_SLOP')
      .replace('  total: 42', '  total: 120');
    const tamperedFormulaResult = validateSlopAuditReportYaml(tamperedFormulaYaml);
    expect(tamperedFormulaResult.valid).toBe(false);
    expect(tamperedFormulaResult.errors.some((e) => e.includes('tell_score_formula'))).toBe(true);
  });

  it('modelo ratchet + baseline congelado: passa sem net-new violations, falha com novo hex hardcoded e falha em --strict se tell_score > 25', () => {
    expect(SLOP_BASELINE.commit).toBeTruthy();
    expect(SLOP_BASELINE.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(SLOP_STRICT_TELL_SCORE_THRESHOLD).toBe(25);

    const baselineInput = buildCanonicalArkheAuditInput({
      cssFiles: [
        { path: 'src/styles/globals.css', content: readSource('../src/styles/globals.css') },
        { path: 'src/styles/legacy.css', content: '.legacy-chip { color: #123456; }' },
      ],
    });
    const baselineCounters = measureSlopBaselineCounters(baselineInput);
    const frozenBaseline: SlopBaseline = {
      commit: 'bc5502f4',
      timestamp: '2026-12-20T22:00:00Z',
      counters: baselineCounters,
      hard_gates_failed: [],
      score_gates_failed: ['SLOP-G1'],
    };

    // (a) Execução sem net-new violations passa no modo ratchet
    const ratchetPass = evaluateSlopGate(baselineInput, {
      mode: 'ratchet',
      baseline: frozenBaseline,
    });
    expect(ratchetPass.passed).toBe(true);
    expect(ratchetPass.counterRegressions).toEqual([]);
    expect(ratchetPass.hardGateRegressions).toEqual([]);
    const formulaSnapshot: TellScoreFormula = ratchetPass.evaluation.report.tell_score_formula;
    expect(formulaSnapshot.tell_score).toBe(ratchetPass.evaluation.report.tell_score);

    // (b) Adição de hex hardcoded novo acima do baseline falha no modo ratchet
    const withNewHexInput = buildCanonicalArkheAuditInput({
      cssFiles: [
        { path: 'src/styles/globals.css', content: readSource('../src/styles/globals.css') },
        {
          path: 'src/styles/legacy.css',
          content: '.legacy-chip { color: #123456; border-color: #abcdef; }',
        },
      ],
    });
    const ratchetFail = evaluateSlopRatchetGate(withNewHexInput, {
      mode: 'ratchet',
      baseline: frozenBaseline,
    });
    expect(ratchetFail.passed).toBe(false);
    expect(ratchetFail.counterRegressions.map((r) => r.counter)).toContain('hardcoded');
    expect(ratchetFail.counterRegressions.map((r) => r.counter)).toContain(
      'distinct_uncontracted_hex',
    );
    expect(ratchetFail.reason).toContain('net-new');

    // (c) Modo --strict falha se tell_score > 25 (e passa se <= 25 e sem hard gate falho)
    const cleanStrictPass = evaluateSlopRatchetGate(buildCanonicalArkheAuditInput(), {
      mode: 'strict',
      baseline: frozenBaseline,
    });
    expect(cleanStrictPass.passed).toBe(true);
    expect(cleanStrictPass.evaluation.report.tell_score).toBeLessThanOrEqual(25);

    const highScoreStrictInput = buildCanonicalArkheAuditInput({
      cssFiles: [
        {
          path: 'src/styles/slop-strict.css',
          content:
            '.a { color: #111111; background: rgba(1,2,3,0.5); font-size: 10px; background-clip: text; }',
        },
      ],
      contrastSamples: [{ label: 'baixo', ratio: 2.0, theme: 'dark' }],
      darkModeHasToggle: false,
      darkModeSurfaceHex: '#000000',
    });
    const strictFail = evaluateSlopRatchetGate(highScoreStrictInput, {
      mode: 'strict',
      baseline: frozenBaseline,
    });
    expect(strictFail.evaluation.report.tell_score).toBeGreaterThan(25);
    expect(strictFail.passed).toBe(false);
    expect(strictFail.reason).toContain('limiar strict (25)');
  });

  it('garante Hard Gate G5 (zero <div onClick>) em TrustRootDrawer e OvbVerifierPanel e Shape Lock <= 3 escalas sm/md/lg nos estilos tocados', () => {
    const g5Check = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        tsxFiles: [
          {
            path: 'src/app/TrustRootDrawer.tsx',
            content: readSource('../src/app/TrustRootDrawer.tsx'),
          },
          {
            path: 'src/app/verification/OvbVerifierPanel.tsx',
            content: readSource('../src/app/verification/OvbVerifierPanel.tsx'),
          },
        ],
      }),
    );
    expect(g5Check.report.gates['SLOP-G5']).toBe('PASS');
    expect(g5Check.violations.filter((v) => v.invariantId === 'SLOP-I20')).toEqual([]);

    const tokensCss = readSource('../src/tokens/tokens.css');
    expect(tokensCss).toContain('--radius-sm:');
    expect(tokensCss).toContain('--radius-md:');
    expect(tokensCss).toContain('--radius-lg:');

    for (const rel of [
      '../src/styles/surfaces/cockpit.css',
      '../src/styles/surfaces/govtech.css',
      '../src/styles/surfaces/base.css',
    ]) {
      const css = readSource(rel);
      const hardcodedPxRadii = Array.from(css.matchAll(/border-radius:\s*(\d+)px;/g))
        .map((m) => Number(m[1]))
        .filter((px) => px > 0 && px < 999);
      expect(hardcodedPxRadii, `${rel} não deve conter border-radius em px hardcoded`).toEqual([]);
    }
  });

  it('emite type_scale_failure_reason nomeado quando type_scale_ok=false e expõe tell_score_formula auditável com cap em 100', () => {
    const badScale = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        typeScalePx: [10, 12],
        cssFiles: [{ path: 'src/styles/micro.css', content: '.tag { font-size: 11px; }' }],
      }),
    );
    expect(badScale.report.type_scale_ok).toBe(false);
    expect(badScale.report.type_scale_failure_reason).toContain('SLOP-I4 (typeScalePx)');
    expect(badScale.report.type_scale_failure_reason).toContain('SLOP-I6 (typeScalePx)');
    expect(badScale.report.type_scale_failure_reason).toContain('SLOP-I4 (src/styles/micro.css)');
    expect(badScale.report.tell_score_formula.total).toBeGreaterThan(0);
    expect(badScale.report.tell_score_formula.tell_score).toBe(
      Math.min(100, badScale.report.tell_score_formula.total),
    );
    expect(badScale.report.tell_score_formula.weights['SLOP-I4']).toBe(6);
    expect(badScale.report.tell_score_formula.weights['SLOP-I6']).toBe(4);
    expect(badScale.report.tell_score_formula.computation).toContain('→');

    const yaml = serializeSlopAuditReportYaml(badScale.report);
    const validated = validateSlopAuditReportYaml(yaml);
    expect(validated.valid).toBe(true);
    expect(validated.report?.type_scale_ok).toBe(false);
    expect(validated.report?.type_scale_failure_reason).toBe(
      badScale.report.type_scale_failure_reason,
    );
    expect(validated.report?.tell_score_formula).toEqual(badScale.report.tell_score_formula);

    // Verifica cap em 100 quando soma bruta > 100
    const capped = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        buildOk: false,
        typeScalePx: [8, 9, 10],
        contrastSamples: [
          { label: 'a', ratio: 1.5, theme: 'dark' },
          { label: 'b', ratio: 1.5, theme: 'dark' },
          { label: 'c', ratio: 1.5, theme: 'dark' },
          { label: 'd', ratio: 1.5, theme: 'dark' },
          { label: 'e', ratio: 1.5, theme: 'dark' },
          { label: 'f', ratio: 1.5, theme: 'dark' },
          { label: 'g', ratio: 1.5, theme: 'dark' },
        ],
      }),
    );
    expect(capped.report.tell_score_formula.total).toBeGreaterThan(100);
    expect(capped.report.tell_score_formula.tell_score).toBe(100);
    expect(capped.report.tell_score).toBe(100);
    expect(validateSlopAuditReportYaml(serializeSlopAuditReportYaml(capped.report)).valid).toBe(
      true,
    );
  });

  it('SLOP-I29 (REJECTED_DECORATIVE_COSPLAY): bloqueia partículas excessivas e cosplay macOS sem falso-positivo em canvas técnico', () => {
    const cosplayViolations = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        tsxFiles: [
          {
            path: 'src/components/FakeMacDesktop.tsx',
            content: [
              'export function FakeMacDesktop() {',
              '  const particleCount = 26;',
              '  return (',
              '    <section className="macos-window">',
              '      <div className="traffic-lights">',
              '        <span style={{ background: "#ff5f56" }} />',
              '        <span style={{ background: "#ffbd2e" }} />',
              '        <span style={{ background: "#27c93f" }} />',
              '      </div>',
              '      <canvas data-particles={particleCount} />',
              '    </section>',
              '  );',
              '}',
            ].join('\n'),
          },
        ],
      }),
    );

    expect(cosplayViolations.passed).toBe(false);
    expect(cosplayViolations.report.gates['SLOP-G7']).toBe('REJECTED_SUBSTANCE_SLOP');
    expect(cosplayViolations.violations.map((v) => v.rejectionCode)).toContain(
      'REJECTED_DECORATIVE_COSPLAY',
    );
    expect(cosplayViolations.report.tell_score).toBeGreaterThanOrEqual(
      SLOP_INVARIANTS['SLOP-I29'].weight,
    );

    const strictFail = evaluateSlopRatchetGate(
      buildCanonicalArkheAuditInput({
        tsxFiles: [
          {
            path: 'src/components/GlowingHero.tsx',
            content:
              'export function GlowingHero() { const particles = Array.from({ length: 26 }, (_, i) => i); return <section>{particles.map((p) => <span key={p} />)}</section>; }',
          },
        ],
      }),
      { mode: 'strict' },
    );
    expect(strictFail.passed).toBe(false);
    expect(strictFail.hardGatesFailed).toContain('SLOP-G7');
    expect(strictFail.currentCounters.decorative_cosplay).toBeGreaterThan(0);

    // Caso legítimo sem falso-positivo: gráfico técnico único com canvas sem partículas nem traffic lights
    const legitimate = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        tsxFiles: [
          {
            path: 'src/components/MerkleProofChart.tsx',
            content:
              'export function MerkleProofChart() { return <section><canvas aria-label="Gráfico de latência" /></section>; }',
          },
        ],
      }),
    );
    expect(legitimate.violations.filter((v) => v.invariantId === 'SLOP-I29')).toEqual([]);
    expect(legitimate.report.gates['SLOP-G7']).toBe('PASS');
  });

  it('SLOP-I30 (REJECTED_PROSE_BLOAT): bloqueia README maior que código executável sem cobertura de testes e aprova pacote equilibrado', () => {
    const bloatedInput = buildCanonicalArkheAuditInput({
      proseMetrics: {
        readmeLoc: 620,
        executableCodeLoc: 140,
        testLoc: 40,
      },
    });
    const bloatedEval = evaluateSlopGates(bloatedInput);
    expect(bloatedEval.passed).toBe(false);
    expect(bloatedEval.report.gates['SLOP-G7']).toBe('REJECTED_SUBSTANCE_SLOP');
    expect(bloatedEval.violations.map((v) => v.rejectionCode)).toContain('REJECTED_PROSE_BLOAT');

    const ratchetFail = evaluateSlopRatchetGate(bloatedInput, { mode: 'ratchet' });
    expect(ratchetFail.passed).toBe(false);
    expect(ratchetFail.counterRegressions.map((r) => r.counter)).toContain('prose_bloat');

    // Legado congelado no baseline não quebra ratchet, mas --strict bloqueia
    const legacyBaseline: SlopBaseline = {
      ...SLOP_BASELINE,
      counters: { ...SLOP_BASELINE.counters, prose_bloat: 1 },
      hard_gates_failed: ['SLOP-G7'],
    };
    const ratchetLegacyPass = evaluateSlopRatchetGate(bloatedInput, {
      mode: 'ratchet',
      baseline: legacyBaseline,
    });
    expect(ratchetLegacyPass.passed).toBe(true);
    const strictBlocksLegacy = evaluateSlopRatchetGate(bloatedInput, {
      mode: 'strict',
      baseline: legacyBaseline,
    });
    expect(strictBlocksLegacy.passed).toBe(false);

    // Casos legítimos: código > README ou cobertura de testes >= README
    const healthy = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        proseMetrics: { readmeLoc: 350, executableCodeLoc: 12000, testLoc: 4500 },
      }),
    );
    expect(healthy.violations.filter((v) => v.invariantId === 'SLOP-I30')).toEqual([]);

    const wellTestedUtility = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        proseMetrics: { readmeLoc: 200, executableCodeLoc: 150, testLoc: 240 },
      }),
    );
    expect(wellTestedUtility.violations.filter((v) => v.invariantId === 'SLOP-I30')).toEqual([]);
  });

  it('SLOP-I31 (REJECTED_FACADE_SURFACE): bloqueia módulos sem consumidor, listas estáticas >15 modelos e scaffolds decorativos sem falso-positivo', () => {
    const modelOptions = Array.from(
      { length: 20 },
      (_, i) => `        <option value="model-${i + 1}">Model ${i + 1}</option>`,
    ).join('\n');

    const facadeInput = buildCanonicalArkheAuditInput({
      moduleSurfaceAudits: [
        {
          path: 'src/app/CampusPortalFacade.tsx',
          hasRealConsumer: false,
          hasExecutableTest: false,
        },
      ],
      tsxFiles: [
        {
          path: 'src/components/Chat300Models.tsx',
          content: [
            'export function Chat300Models() {',
            '  return (',
            '    <select aria-label="Modelo de IA" onChange={() => {}}>',
            modelOptions,
            '    </select>',
            '  );',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/components/OneLevelThreeGame.tsx',
          content: [
            'import * as THREE from "three";',
            'export function OneLevelThreeGame() {',
            '  const scene = new THREE.Scene();',
            '  return <main data-game-scene={String(Boolean(scene))}>Jogo 3D</main>;',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/components/EightAgentTodo.tsx',
          content: [
            'const AGENTS = ["planner", "coder", "reviewer", "qa", "pm", "ops", "sec", "writer"];',
            'export function EightAgentTodo() {',
            '  return <section><h1>Lista de tarefas com 8 agentes</h1><ul>{AGENTS.map((a) => <li key={a}>{a}</li>)}</ul></section>;',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/components/PdfOnlyPaperReader.tsx',
          content: [
            'export function PdfOnlyPaperReader() {',
            '  return <section><label htmlFor="pdf">Enviar artigo científico PDF</label><input id="pdf" type="file" accept=".pdf" /></section>;',
            '}',
          ].join('\n'),
        },
      ],
    });

    const facadeEval = evaluateSlopGates(facadeInput);
    expect(facadeEval.passed).toBe(false);
    expect(facadeEval.report.gates['SLOP-G7']).toBe('REJECTED_SUBSTANCE_SLOP');
    const i31Violations = facadeEval.violations.filter((v) => v.invariantId === 'SLOP-I31');
    expect(i31Violations.length).toBeGreaterThanOrEqual(5);
    expect(i31Violations.every((v) => v.rejectionCode === 'REJECTED_FACADE_SURFACE')).toBe(true);

    // Caso legítimo: seletor enxuto com handler real e módulo com consumidor + teste
    const legitimate = evaluateSlopGates(
      buildCanonicalArkheAuditInput({
        moduleSurfaceAudits: [
          {
            path: 'src/components/ModelPicker.tsx',
            hasRealConsumer: true,
            hasExecutableTest: true,
          },
        ],
        tsxFiles: [
          {
            path: 'src/components/ModelPicker.tsx',
            content: [
              'export function ModelPicker({ onSelectModel }: { onSelectModel: (id: string) => void }) {',
              '  return (',
              '    <select aria-label="Perfil de verificação" onChange={(e) => onSelectModel(e.target.value)}>',
              '      <option value="local">Local</option>',
              '      <option value="strict">Estrito</option>',
              '    </select>',
              '  );',
              '}',
            ].join('\n'),
          },
        ],
      }),
    );
    expect(legitimate.violations.filter((v) => v.invariantId === 'SLOP-I31')).toEqual([]);
  });

  it('SLOP-I32 (REJECTED_UNVERIFIED_CLAIM): bloqueia retorno 3000% no backtest e slogans sem evidência, aprovando métricas com artefato reproduzível', () => {
    const hypeInput = buildCanonicalArkheAuditInput({
      docFiles: [
        {
          path: 'README.md',
          content: [
            '# Super UI OS',
            'Nossa biblioteca beats Tailwind e replaces your OS diretamente no navegador.',
            'Bot cripto com retorno anualizado de 3000% no backtest.',
          ].join('\n'),
        },
      ],
    });

    const hypeEval = evaluateSlopGates(hypeInput);
    expect(hypeEval.passed).toBe(false);
    expect(hypeEval.report.gates['SLOP-G7']).toBe('REJECTED_SUBSTANCE_SLOP');
    const i32Violations = hypeEval.violations.filter((v) => v.invariantId === 'SLOP-I32');
    expect(i32Violations.length).toBeGreaterThanOrEqual(2);
    expect(i32Violations.every((v) => v.rejectionCode === 'REJECTED_UNVERIFIED_CLAIM')).toBe(true);
    expect(hypeEval.report.tell_score).toBeGreaterThanOrEqual(SLOP_INVARIANTS['SLOP-I32'].weight);

    const strictFail = evaluateSlopRatchetGate(hypeInput, { mode: 'strict' });
    expect(strictFail.passed).toBe(false);
    expect(strictFail.hardGatesFailed).toContain('SLOP-G7');

    // Caso legítimo: referência neutra ao Tailwind e métrica com artefato reproduzível
    const verifiedInput = buildCanonicalArkheAuditInput({
      docFiles: [
        {
          path: 'README.md',
          content: [
            '# Arkhe UI',
            'Estilizado com Tailwind CSS v4 e tokens canônicos.',
            'Relatório reproduzível de latência (sha256:abcdef0123456789): https://github.com/rafael-arkhe/arkhe/blob/main/benchmarks/report.json',
          ].join('\n'),
        },
      ],
    });
    const verifiedEval = evaluateSlopGates(verifiedInput);
    expect(verifiedEval.violations.filter((v) => v.invariantId === 'SLOP-I32')).toEqual([]);
  });
});
