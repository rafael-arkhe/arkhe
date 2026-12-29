import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import axe from 'axe-core';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  type CockpitCopy,
  cascade,
  FailClosedGate,
  gateState,
  isTau,
  LayerStack,
  ProofStepTree,
  proofVerdict,
  TauBadge,
  TriadGauge,
  triadState,
} from '../../cockpit';
import { registerArkheElements } from '../../elements';
import {
  EN,
  LOCALE_STORAGE_KEY,
  LocaleProvider,
  PT_BR,
  PT_PT,
  type SupportedLocale,
} from '../../i18n';
import {
  getArkheSurfaces,
  isLocalhostHostname,
  resolveSurfaceFromPathname,
  resolveSurfaceUrls,
  SURFACES,
} from '../../surfaces';
import {
  ArkheErrorView,
  ArkheLoadingSkeleton,
  ArkheNotFoundView,
  Badge,
  Digest,
  Empty,
  LoadingCards,
  Notice,
  PageTitle,
  PublicMain,
} from '../primitives';
import {
  AppLauncher,
  DEFAULT_LOGOUT_ERROR_MESSAGE,
  resolveLauncherFocusIndex,
  resolveMenuKeyTransition,
  resolveTriggerKeyTransition,
  useLogoutAction,
} from './index';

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

describe('surfaces', () => {
  it('resolveSurfaceFromPathname maps core, enterprise, and govtech routes', () => {
    expect(SURFACES).toEqual(['core', 'enterprise', 'govtech']);
    expect(resolveSurfaceFromPathname('/')).toBe('core');
    expect(resolveSurfaceFromPathname('/enterprise/recibos')).toBe('enterprise');
    expect(resolveSurfaceFromPathname('/govtech/auditoria')).toBe('govtech');
  });

  it('resolveSurfaceUrls and getArkheSurfaces honor overrides and trim trailing slashes', () => {
    const urls = resolveSurfaceUrls({
      core: 'https://core.arkhe.local/',
      enterprise: 'https://ent.arkhe.local///',
    });
    expect(urls.core).toBe('https://core.arkhe.local');
    expect(urls.enterprise).toBe('https://ent.arkhe.local');
    expect(urls.govtech).toBeUndefined();
    const links = getArkheSurfaces(urls);
    expect(links).toHaveLength(2);
    expect(links.map((item) => item.id)).toEqual(['core', 'enterprise']);
  });

  it('returns no loopback defaults when surface env vars are unset', () => {
    const envKeys = [
      'NEXT_PUBLIC_ARKHE_CORE_URL',
      'NEXT_PUBLIC_ARKHE_ENTERPRISE_URL',
      'NEXT_PUBLIC_ARKHE_GOVTECH_URL',
      'VITE_ARKHE_CORE_URL',
      'VITE_ARKHE_ENTERPRISE_URL',
      'VITE_ARKHE_GOVTECH_URL',
    ] as const;
    const saved = new Map<string, string | undefined>();
    for (const key of envKeys) {
      saved.set(key, process.env[key]);
      delete process.env[key];
    }
    try {
      const urls = resolveSurfaceUrls();
      expect(urls).toEqual({});
      expect(Object.values(urls).some((value) => value?.includes('127.0.0.1'))).toBe(false);
      expect(getArkheSurfaces()).toEqual([]);

      const container = mount(<AppLauncher current="core" />);
      expect(container.querySelectorAll('a')).toHaveLength(0);
      expect(container.innerHTML).not.toContain('127.0.0.1');

      process.env.VITE_ARKHE_CORE_URL = 'https://core.example.com/';
      expect(resolveSurfaceUrls()).toEqual({ core: 'https://core.example.com' });
      expect(getArkheSurfaces().map((item) => item.id)).toEqual(['core']);
    } finally {
      for (const [key, value] of saved) {
        if (value === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = value;
        }
      }
    }
  });
});

describe('cockpit fail-closed rules', () => {
  it('validates canonical ACAL tau values, rejects legacy tokens, and cascades NÃO ENCONTRADO upward', () => {
    expect(isTau('CONFIRMADO')).toBe(true);
    expect(isTau('DERIVADO')).toBe(true);
    expect(isTau('HIPÓTESE')).toBe(true);
    expect(isTau('REPORTADO')).toBe(true);
    expect(isTau('NÃO ENCONTRADO')).toBe(true);
    expect(isTau('LEMMA')).toBe(false);
    expect(isTau('CONJECTURE')).toBe(false);
    expect(isTau('REFUTED')).toBe(false);
    expect(isTau('PENDING')).toBe(false);
    expect(isTau('UNKNOWN')).toBe(false);
    const rows = cascade({ L0: 'CONFIRMADO', L1: 'NÃO ENCONTRADO', L2: 'CONFIRMADO' });
    expect(rows[0].blockedBy).toBeNull();
    expect(rows[1].tau).toBe('NÃO ENCONTRADO');
    expect(rows[2].blockedBy).toBe('L1');
    expect(rows[9].blockedBy).toBe('L1');
  });

  it('derives proofVerdict, gateState, and triadState fail-closed', () => {
    expect(proofVerdict([])).toEqual({
      verdict: 'Incomplete',
      tau: 'HIPÓTESE',
      reason: 'Incomplete{no-steps}',
      reasonCode: 'no-steps',
      reasonParams: null,
      reasonDetail: { code: 'no-steps', stepIds: [] },
    });
    expect(
      proofVerdict([
        { id: 'sig', title: 'Assinatura', status: 'pass' },
        { id: 'mmr', title: 'MMR', status: 'fail' },
      ]),
    ).toEqual({
      verdict: 'Rejected',
      tau: 'NÃO ENCONTRADO',
      reason: 'Refuted{mmr}',
      reasonCode: 'step-failed',
      reasonParams: { stepId: 'mmr', stepTitle: 'MMR' },
      reasonDetail: { code: 'refuted', stepIds: ['mmr'] },
    });
    expect(
      proofVerdict([
        { id: 'sig', title: 'Assinatura', status: 'pass' },
        { id: 'opt', title: 'Opcional', status: 'skipped', optional: true },
      ]),
    ).toEqual({
      verdict: 'Verified',
      tau: 'CONFIRMADO',
      reason: null,
      reasonCode: null,
      reasonParams: null,
      reasonDetail: null,
    });

    expect(gateState(null)).toEqual({
      enabled: false,
      reason: 'Incomplete{evidence-missing}',
      reasonCode: 'evidence-missing',
      reasonParams: null,
      reasonDetail: { kind: 'Incomplete', detail: 'evidence-missing' },
    });
    expect(gateState({ ok: true })).toEqual({
      enabled: true,
      reason: null,
      reasonCode: null,
      reasonParams: null,
      reasonDetail: null,
    });

    expect(triadState({ have: 2, need: 3, tau: 'CONFIRMADO' })).toEqual({
      tau: 'HIPÓTESE',
      fraction: 2 / 3,
      label: '2/3',
    });
    expect(triadState({ have: -1, need: 3, tau: 'CONFIRMADO' })).toEqual({
      tau: 'NÃO ENCONTRADO',
      fraction: 0,
      label: '—',
    });
  });

  it('renders cockpit components across all 5 canonical ACAL TAU states with WCAG 2.2 ARIA semantics and zero axe violations', async () => {
    for (const theme of ['dark', 'light'] as const) {
      const onAction = vi.fn();
      const container = mount(
        <div className="cockpit">
          <TauBadge tau="CONFIRMADO" />
          <TauBadge tau="DERIVADO" degraded data-testid="degraded-tau-badge" />
          <TauBadge tau="HIPÓTESE" />
          <TauBadge tau="REPORTADO" />
          <TauBadge tau="NÃO ENCONTRADO" />
          <TriadGauge
            kind="integrity"
            have={3}
            need={3}
            tau="CONFIRMADO"
            detail="Quórum completo"
          />
          <TriadGauge kind="authority" have={1} need={2} tau="HIPÓTESE" detail="Quórum parcial" />
          <TriadGauge
            kind="availability"
            have={0}
            need={3}
            tau="NÃO ENCONTRADO"
            detail="Indisponível"
          />
          <TriadGauge
            kind="integrity"
            have={-1}
            need={3}
            tau="DERIVADO"
            detail="Aguardando"
            copy={{ triadTitles: { integrity: 'Integridade (pendente)' } }}
          />
          <LayerStack
            states={{
              L0: 'CONFIRMADO',
              L1: 'HIPÓTESE',
              L2: 'DERIVADO',
              L3: 'NÃO ENCONTRADO',
              L4: 'CONFIRMADO',
            }}
          />
          <ProofStepTree
            steps={[
              { id: 's1', title: 'Hash SHA-256', status: 'pass' },
              { id: 's2', title: 'Assinatura', status: 'fail' },
              { id: 's3', title: 'Quórum', status: 'pending' },
              { id: 's4', title: 'Auditoria', status: 'skipped', optional: true },
            ]}
          />
          <FailClosedGate
            label="Publicar"
            evidence={{ ok: false, detail: 'sem-prova' }}
            onAction={onAction}
          />
          <FailClosedGate label="Executar" evidence={{ ok: true }} onAction={onAction} />
        </div>,
        theme,
      );

      // TauBadge ACAL degradado
      const degradedBadge = container.querySelector('[data-testid="degraded-tau-badge"]');
      expect(degradedBadge?.getAttribute('data-degraded')).toBe('true');
      expect(degradedBadge?.textContent).toContain('ACAL degradado');

      // TauBadge: prefixo τ: decorativo (aria-hidden) + texto .sr-only
      const srOnlyTexts = Array.from(container.querySelectorAll('.sr-only')).map(
        (el) => el.textContent,
      );
      expect(srOnlyTexts.some((t) => t?.includes('Status epistêmico tau:'))).toBe(true);
      const hiddenPrefixes = Array.from(container.querySelectorAll('[aria-hidden="true"]')).filter(
        (el) => el.textContent?.trim() === 'τ:',
      );
      expect(hiddenPrefixes.length).toBeGreaterThanOrEqual(5);

      // TriadGauge: trilha usa stroke-ck-track (>= 3.0:1) e não stroke-ck-border
      expect(container.querySelectorAll('circle.stroke-ck-track').length).toBe(4);
      expect(container.querySelectorAll('circle.stroke-ck-border').length).toBe(0);

      // ProofStepTree: glifos ASCII ocultos de leitores de tela + rótulos .sr-only traduzidos
      for (const glyph of ['[✔]', '[✗]', '[ ]', '[–]']) {
        const hiddenGlyph = Array.from(container.querySelectorAll('[aria-hidden="true"]')).find(
          (el) => el.textContent === glyph,
        );
        expect(hiddenGlyph, `glifo ${glyph} deve ter aria-hidden="true"`).toBeTruthy();
      }
      for (const expectedLabel of ['Aprovada:', 'Reprovada:', 'Pendente:', 'Ignorada:']) {
        expect(
          srOnlyTexts.some((t) => t?.trim() === expectedLabel),
          `ProofStepTree deve expor rótulo .sr-only "${expectedLabel}"`,
        ).toBe(true);
      }

      // FailClosedGate e LayerStack: anúncios vivos role="status" aria-live="polite"
      const liveRegions = container.querySelectorAll('[role="status"][aria-live="polite"]');
      expect(liveRegions.length).toBeGreaterThanOrEqual(12);

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
      unmountActive();
    }
  });

  it('keeps blocked LayerStack rows readable without opacity-60 and exposes authority icon semantics', async () => {
    const container = mount(
      <LayerStack states={{ L0: 'CONFIRMADO', L1: 'NÃO ENCONTRADO', L2: 'CONFIRMADO' }} />,
    );
    const items = Array.from(container.querySelectorAll('li'));
    expect(items).toHaveLength(10);

    const blockedItems = items.filter((item) => item.textContent?.includes('Bloqueada por L1'));
    expect(blockedItems).toHaveLength(8);
    for (const item of blockedItems) {
      expect(item.className).not.toContain('opacity-60');
      expect(item.className).toContain('border-dashed');
      expect(item.className).toContain('border-ck-refuted/40');
      expect(item.className).toContain('bg-ck-canvas');
      const nameSpan = item.querySelectorAll('span')[1];
      expect(nameSpan?.className).toContain('text-ck-text-2');
    }

    expect(container.querySelectorAll('svg[aria-label="Camada com autoridade"]')).toHaveLength(0);
    const authorityIcons = Array.from(container.querySelectorAll('li > svg[aria-hidden="true"]'));
    expect(authorityIcons).toHaveLength(2);
    const authorityLabels = Array.from(container.querySelectorAll('li > span.sr-only')).filter(
      (el) => el.textContent === 'Camada com autoridade',
    );
    expect(authorityLabels).toHaveLength(2);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('assigns distinct valid aria-describedby IDs to FailClosedGate instances with accented or similar labels', async () => {
    const onAction = vi.fn();
    const container = mount(
      <div>
        <FailClosedGate label="Ação" evidence={null} onAction={onAction} />
        <FailClosedGate label="Acao" evidence={null} onAction={onAction} />
      </div>,
    );
    const buttons = Array.from(container.querySelectorAll('button'));
    expect(buttons).toHaveLength(2);

    const describedByIds = buttons.map((button) => button.getAttribute('aria-describedby'));
    expect(describedByIds[0]).toBeTruthy();
    expect(describedByIds[1]).toBeTruthy();
    expect(describedByIds[0]).not.toBe(describedByIds[1]);

    for (const id of describedByIds) {
      const escapedId = CSS.escape(id as string);
      const targets = container.querySelectorAll(`#${escapedId}`);
      expect(targets).toHaveLength(1);
      expect(targets[0].tagName).toBe('CODE');
      expect(targets[0].textContent).toBe(PT_BR.cockpit.gate.reasons.evidenceMissing);
    }

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders cockpit components with injected English copy and no raw DSL codes', async () => {
    const englishCopy: CockpitCopy = {
      tauPrefix: 'Status:',
      tauLabels: {
        CONFIRMADO: 'Verified',
        DERIVADO: 'Derived',
        HIPÓTESE: 'Hypothesis',
        REPORTADO: 'Reported',
        'NÃO ENCONTRADO': 'Not found',
      },
      tauDegradedLabel: 'ACAL degraded',
      triadTitles: {
        integrity: 'Integrity',
        authority: 'Authority',
        availability: 'Availability',
      },
      layerStackLabel: 'Layer stack L0 to L9',
      layerNames: {
        L0: 'Execution base and supply chain',
        L1: 'Canonical primitives',
        L2: 'Kernel (TCB)',
        L3: 'Governance',
        L4: 'Evidence',
        L5: 'Pure verification',
        L6: 'Cognition',
        L7: 'Work and orchestration',
        L8: 'Distribution',
        L9: 'Interfaces and discovery',
      },
      authorityLayerLabel: 'Authority layer',
      formatBlockedBy: (layerId) => `Blocked by ${layerId}`,
      verdictLabels: {
        Verified: 'Verified',
        Rejected: 'Rejected',
        Incomplete: 'Incomplete',
      },
      formatProofReason: (reason) => {
        if (reason.code === 'refuted') return `Failed check: ${reason.stepIds.join(', ')}`;
        if (reason.code === 'no-steps') return 'No verification steps provided';
        return `Pending steps: ${reason.stepIds.join(', ')}`;
      },
      optionalStepLabel: 'optional',
      formatGateReason: (reason) => {
        const detail = reason.detail === 'evidence-missing' ? 'missing evidence' : reason.detail;
        return `${reason.kind} evidence: ${detail}`;
      },
      evidencePresentLabel: 'evidence present',
    };

    const onAction = vi.fn();
    const container = mount(
      <div>
        <TauBadge tau="CONFIRMADO" copy={englishCopy} />
        <TriadGauge
          kind="integrity"
          have={3}
          need={3}
          tau="CONFIRMADO"
          detail="Quorum met"
          copy={englishCopy}
        />
        <LayerStack
          states={{ L0: 'CONFIRMADO', L1: 'NÃO ENCONTRADO', L2: 'CONFIRMADO' }}
          copy={englishCopy}
        />
        <ProofStepTree
          steps={[
            { id: 'sig', title: 'Signature', status: 'pass' },
            { id: 'mmr', title: 'MMR', status: 'fail' },
            { id: 'opt', title: 'Audit note', status: 'skipped', optional: true },
          ]}
          copy={englishCopy}
        />
        <FailClosedGate label="Publish" evidence={null} onAction={onAction} copy={englishCopy} />
        <FailClosedGate
          label="Approve"
          evidence={{ ok: true }}
          onAction={onAction}
          copy={englishCopy}
        />
      </div>,
    );

    const text = container.textContent ?? '';
    expect(text).toContain('Status: Verified');
    expect(text).toContain('Integrity');
    expect(text).toContain('Execution base and supply chain');
    expect(text).toContain('Blocked by L1');
    expect(text).toContain('Failed check: mmr');
    expect(text).toContain('optional');
    expect(text).toContain('Incomplete evidence: missing evidence');
    expect(text).toContain('evidence present');

    expect(text).not.toContain('Refuted{');
    expect(text).not.toContain('Incomplete{');
    expect(text).not.toContain('Integridade');
    expect(text).not.toContain('Bloqueada por');
    expect(text).not.toContain('evidência presente');
    expect(container.querySelector('ol[aria-label="Layer stack L0 to L9"]')).not.toBeNull();
    expect(container.querySelectorAll('svg[aria-label="Authority layer"]')).toHaveLength(0);
    expect(
      Array.from(container.querySelectorAll('li > span.sr-only')).filter(
        (el) => el.textContent === 'Authority layer',
      ),
    ).toHaveLength(2);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders cockpit components in en, pt-BR, and pt-PT without raw DSL codes', async () => {
    const localeCases = [
      { locale: 'en' as SupportedLocale, catalog: EN },
      { locale: 'pt-BR' as SupportedLocale, catalog: PT_BR },
      { locale: 'pt-PT' as SupportedLocale, catalog: PT_PT },
    ];
    const forbiddenTokens = [
      /\bLEMMA\b/,
      /\bCONJECTURE\b/,
      /\bREFUTED\b/,
      /\bPENDING\b/,
      /Refuted\{/,
      /Incomplete\{/,
      /Pending\{/,
    ];

    for (const theme of ['dark', 'light'] as const) {
      for (const { locale, catalog } of localeCases) {
        window.localStorage.removeItem(LOCALE_STORAGE_KEY);
        const onAction = vi.fn();
        const container = mount(
          <LocaleProvider defaultLocale={locale}>
            <div>
              <TauBadge tau="CONFIRMADO" />
              <TauBadge tau="DERIVADO" />
              <TauBadge tau="HIPÓTESE" />
              <TauBadge tau="REPORTADO" />
              <TauBadge tau="NÃO ENCONTRADO" degraded />
              <TriadGauge kind="integrity" have={3} need={3} tau="CONFIRMADO" detail="Quorum 3/3" />
              <TriadGauge kind="authority" have={1} need={2} tau="CONFIRMADO" detail="Quorum 1/2" />
              <TriadGauge kind="availability" have={0} need={3} tau="HIPÓTESE" detail="Offline" />
              <LayerStack states={{ L0: 'CONFIRMADO', L1: 'NÃO ENCONTRADO', L2: 'CONFIRMADO' }} />
              <ProofStepTree
                steps={[
                  { id: 'sig', title: 'Signature check', status: 'pass' },
                  { id: 'mmr', title: 'MMR consistency', status: 'fail' },
                  { id: 'opt', title: 'Optional check', status: 'skipped', optional: true },
                ]}
              />
              <ProofStepTree steps={[]} />
              <ProofStepTree steps={[{ id: 'q', title: 'Witness quorum', status: 'pending' }]} />
              <ProofStepTree steps={[{ id: 'ok', title: 'Digest', status: 'pass' }]} />
              <FailClosedGate label="Publish" evidence={null} onAction={onAction} />
              <FailClosedGate
                label="Approve"
                evidence={{ ok: false, kind: 'Refuted', detail: 'bad-signature' }}
                onAction={onAction}
              />
              <FailClosedGate label="Execute" evidence={{ ok: true }} onAction={onAction} />
            </div>
          </LocaleProvider>,
          theme,
        );

        const text = container.textContent ?? '';
        for (const pattern of forbiddenTokens) {
          expect(text, `${locale} (${theme}) must not expose raw token ${pattern}`).not.toMatch(
            pattern,
          );
        }

        expect(text).toContain(catalog.cockpit.tau.CONFIRMADO);
        expect(text).toContain(catalog.cockpit.tau.DERIVADO);
        expect(text).toContain(catalog.cockpit.tau.HIPÓTESE);
        expect(text).toContain(catalog.cockpit.tau.REPORTADO);
        expect(text).toContain(catalog.cockpit.tau['NÃO ENCONTRADO']);
        expect(text).toContain(catalog.cockpit.tauDegraded);
        expect(text).toContain(catalog.cockpit.triad.integrity);
        expect(text).toContain(catalog.cockpit.triad.authority);
        expect(text).toContain(catalog.cockpit.triad.availability);
        expect(text).toContain(catalog.cockpit.layers.names.L0);
        expect(text).toContain(catalog.cockpit.layers.names.L3);
        expect(text).toContain(catalog.cockpit.layers.blockedBy('L1'));
        expect(text).toContain(catalog.cockpit.proof.verdicts.Rejected);
        expect(text).toContain(catalog.cockpit.proof.verdicts.Incomplete);
        expect(text).toContain(catalog.cockpit.proof.verdicts.Verified);
        expect(text).toContain(catalog.cockpit.proof.optionalBadge);
        expect(text).toContain(catalog.cockpit.proof.reasons.stepFailed('MMR consistency'));
        expect(text).toContain(catalog.cockpit.proof.reasons.noSteps);
        expect(text).toContain(catalog.cockpit.proof.reasons.stepsMissing('Witness quorum'));
        expect(text).toContain(catalog.cockpit.gate.reasons.evidenceMissing);
        expect(text).toContain(catalog.cockpit.gate.reasons.refuted('bad-signature'));
        expect(text).toContain(catalog.cockpit.gate.evidencePresent);

        const layerList = container.querySelector('ol[aria-label]');
        expect(layerList?.getAttribute('aria-label')).toBe(catalog.cockpit.layers.listAriaLabel);
        expect(
          container.querySelectorAll(
            `svg[aria-label="${catalog.cockpit.layers.authorityAriaLabel}"]`,
          ),
        ).toHaveLength(0);
        const authorityLabels = Array.from(container.querySelectorAll('li > span.sr-only')).filter(
          (el) => el.textContent === catalog.cockpit.layers.authorityAriaLabel,
        );
        expect(authorityLabels).toHaveLength(2);

        const results = await axe.run(container);
        expect(results.violations).toEqual([]);

        unmountActive();
      }
    }
  });
});

describe('AppLauncher and surface primitives', () => {
  it('computes keyboard transitions for AppLauncher', () => {
    expect(resolveLauncherFocusIndex(0, 'ArrowDown', 3)).toBe(1);
    expect(resolveLauncherFocusIndex(0, 'ArrowUp', 3)).toBe(2);
    expect(resolveLauncherFocusIndex(1, 'Home', 3)).toBe(0);
    expect(resolveLauncherFocusIndex(1, 'End', 3)).toBe(2);
    expect(resolveTriggerKeyTransition(false, 0, 'ArrowDown', 3)?.open).toBe(true);
    expect(resolveMenuKeyTransition(1, 'Escape', 3)?.focusTarget).toBe('trigger');
  });

  it('renders shell and recovery components with zero axe violations in dark and light themes', async () => {
    for (const theme of ['dark', 'light'] as const) {
      const container = mount(
        <div>
          <PublicMain>
            <PageTitle eyebrow="GOVERNANÇA" title="Painel de evidências" />
            <Badge verdict="PASS">Verificado</Badge>
            <Digest value="0123456789abcdef0123456789abcdef" />
            <Notice>Operação local concluída.</Notice>
            <h2>Registros</h2>
            <Empty title="Sem registros" />
            <LoadingCards />
            <ArkheNotFoundView />
            <ArkheErrorView onRetry={() => undefined} />
            <ArkheLoadingSkeleton cards={2} />
          </PublicMain>
          <AppLauncher
            current="core"
            urls={{
              core: 'https://core.arkhe.example',
              enterprise: 'https://enterprise.arkhe.example',
            }}
          />
        </div>,
        theme,
      );
      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
      act(() => {
        activeRoot?.unmount();
      });
      activeRoot = null;
      activeContainer?.remove();
      activeContainer = null;
    }
  });

  it('renders AppLauncher with injected English copy, omits unconfigured surfaces, and passes axe', async () => {
    const container = mount(
      <AppLauncher
        current="core"
        urls={{
          core: 'https://core.arkhe.example/',
          govtech: 'https://govtech.arkhe.example/',
        }}
        copy={{
          triggerLabel: 'Switch application',
          menuLabel: 'Arkhe Ecosystem',
          heading: 'ARKHE ECOSYSTEM',
          surfaceDescriptions: {
            core: 'Documents and evidence core',
            govtech: 'Public compliance operations',
          },
        }}
      />,
    );

    const trigger = container.querySelector('button[aria-label="Switch application"]');
    expect(trigger).not.toBeNull();
    act(() => {
      trigger?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    });

    const menu = container.querySelector('div[role="menu"][aria-label="Arkhe Ecosystem"]');
    expect(menu).not.toBeNull();
    const headingEl = menu?.querySelector('.arkhe-launcher-heading[role="presentation"]');
    expect(headingEl).not.toBeNull();
    expect(headingEl?.id).toBeTruthy();
    const groupEl = menu?.querySelector(`div[role="group"][aria-labelledby="${headingEl?.id}"]`);
    expect(groupEl).not.toBeNull();
    expect(menu?.textContent).toContain('ARKHE ECOSYSTEM');
    expect(menu?.textContent).toContain('Documents and evidence core');
    expect(menu?.textContent).toContain('Public compliance operations');
    expect(menu?.textContent).not.toContain('ECOSSISTEMA ARKHE');

    const links = Array.from(container.querySelectorAll('a[role="menuitem"]'));
    expect(links).toHaveLength(2);
    expect(links.map((link) => link.getAttribute('href'))).toEqual([
      'https://core.arkhe.example',
      'https://govtech.arkhe.example',
    ]);
    expect(links[0]?.getAttribute('class')).toBe('arkhe-launcher-item active');
    expect(links[0]?.getAttribute('aria-current')).toBe('page');
    expect(links[1]?.getAttribute('class')).toBe('arkhe-launcher-item');
    expect(links[1]?.getAttribute('aria-current')).toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('translates AppLauncher and hides unconfigured surfaces', async () => {
    expect(isLocalhostHostname('localhost')).toBe(true);
    expect(isLocalhostHostname('127.0.0.1')).toBe(true);
    expect(isLocalhostHostname('intra.arkhe.example')).toBe(false);

    // Unconfigured env vars return empty map instead of 127.0.0.1
    const unconfigured = resolveSurfaceUrls({}, { env: {} });
    expect(unconfigured).toEqual({});
    expect(getArkheSurfaces(unconfigured, { env: {} })).toEqual([]);

    // Supports both NEXT_PUBLIC_ARKHE_*_URL and VITE_ARKHE_*_URL
    const envConfigured = resolveSurfaceUrls(
      {},
      {
        env: {
          NEXT_PUBLIC_ARKHE_CORE_URL: 'https://core.arkhe.example/',
          VITE_ARKHE_ENTERPRISE_URL: 'https://enterprise.arkhe.example///',
        },
      },
    );
    expect(envConfigured).toEqual({
      core: 'https://core.arkhe.example',
      enterprise: 'https://enterprise.arkhe.example',
    });

    // Zero configured surfaces renders no 127.0.0.1 links
    const emptyContainer = mount(<AppLauncher current="core" urls={unconfigured} />);
    expect(emptyContainer.querySelectorAll('a')).toHaveLength(0);
    expect(emptyContainer.innerHTML).not.toContain('127.0.0.1');
    unmountActive();

    const localeCases = [
      { locale: 'pt-BR' as SupportedLocale, catalog: PT_BR },
      { locale: 'pt-PT' as SupportedLocale, catalog: PT_PT },
      { locale: 'en' as SupportedLocale, catalog: EN },
    ];

    for (const theme of ['dark', 'light'] as const) {
      for (const { locale, catalog } of localeCases) {
        window.localStorage.removeItem(LOCALE_STORAGE_KEY);
        const container = mount(
          <LocaleProvider defaultLocale={locale}>
            <AppLauncher current="core" urls={envConfigured} />
          </LocaleProvider>,
          theme,
        );

        const trigger = container.querySelector<HTMLButtonElement>('button.arkhe-launcher-btn');
        expect(trigger).not.toBeNull();
        expect(trigger?.getAttribute('aria-label')).toBe(
          catalog.shell.appLauncher.triggerAriaLabel,
        );

        act(() => {
          trigger?.click();
        });

        const menu = container.querySelector<HTMLDivElement>('[role="menu"]');
        expect(menu).not.toBeNull();
        expect(menu?.getAttribute('aria-label')).toBe(catalog.shell.appLauncher.menuAriaLabel);
        expect(container.querySelector('.arkhe-launcher-heading')?.textContent).toBe(
          catalog.shell.appLauncher.menuHeading,
        );

        const links = Array.from(
          container.querySelectorAll<HTMLAnchorElement>('a[role="menuitem"]'),
        );
        expect(links).toHaveLength(2);
        expect(links.map((link) => link.getAttribute('href'))).toEqual([
          'https://core.arkhe.example',
          'https://enterprise.arkhe.example',
        ]);
        for (const link of links) {
          expect(link.getAttribute('href')).not.toContain('127.0.0.1');
        }
        expect(menu?.textContent).toContain(catalog.surfaces.core.description);
        expect(menu?.textContent).toContain(catalog.surfaces.enterprise.description);
        expect(menu?.textContent).not.toContain(catalog.surfaces.govtech.name);

        const results = await axe.run(container);
        expect(results.violations).toEqual([]);

        unmountActive();
      }
    }
  });
});

describe('framework-agnostic Custom Elements', () => {
  it('registers and renders arkhe-status-badge, arkhe-shell-bar, and arkhe-theme-toggle', () => {
    registerArkheElements();
    const container = document.createElement('div');
    container.innerHTML = `
      <arkhe-shell-bar title="Arkhe Preflight" subtitle="Verificador"></arkhe-shell-bar>
      <arkhe-status-badge status="verified">Verificado</arkhe-status-badge>
      <arkhe-theme-toggle></arkhe-theme-toggle>
    `;
    document.body.appendChild(container);
    const bar = container.querySelector('arkhe-shell-bar');
    const badge = container.querySelector('arkhe-status-badge');
    const toggle = container.querySelector('arkhe-theme-toggle');
    expect(bar?.shadowRoot?.querySelector('.title')?.textContent).toBe('Arkhe Preflight');
    expect(badge?.shadowRoot?.innerHTML).toContain('--status-verified-bg');
    const btn = toggle?.shadowRoot?.querySelector('button');
    expect(btn).not.toBeNull();
    btn?.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    container.remove();
  });

  it('preserves focus, aligns label and aria-pressed, syncs external data-theme, and passes axe', async () => {
    registerArkheElements();
    document.documentElement.setAttribute('data-theme', 'dark');
    const container = document.createElement('div');
    container.innerHTML = '<arkhe-theme-toggle></arkhe-theme-toggle>';
    document.body.appendChild(container);

    const toggle = container.querySelector('arkhe-theme-toggle');
    expect(toggle).not.toBeNull();
    const btn = toggle?.shadowRoot?.querySelector('button');
    expect(btn).not.toBeNull();
    expect(btn?.textContent).toBe('Tema claro');
    expect(btn?.hasAttribute('aria-label')).toBe(false);
    expect(btn?.getAttribute('aria-pressed')).toBe('false');

    const themeEvents: string[] = [];
    toggle?.addEventListener('arkhe-theme-change', (event) => {
      const detail = (event as CustomEvent<{ theme: string }>).detail;
      themeEvents.push(detail.theme);
    });

    btn?.focus();
    expect(toggle?.shadowRoot?.activeElement).toBe(btn);

    btn?.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(toggle?.shadowRoot?.querySelector('button')).toBe(btn);
    expect(toggle?.shadowRoot?.activeElement).toBe(btn);
    expect(btn?.textContent).toBe('Tema claro');
    expect(btn?.hasAttribute('aria-label')).toBe(false);
    expect(btn?.getAttribute('aria-pressed')).toBe('true');
    expect(themeEvents).toEqual(['light']);

    const lightResults = await axe.run(container);
    expect(lightResults.violations).toEqual([]);

    // Syncs with external data-theme mutations on documentElement
    document.documentElement.setAttribute('data-theme', 'dark');
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(btn?.getAttribute('aria-pressed')).toBe('false');
    expect(toggle?.shadowRoot?.activeElement).toBe(btn);

    const darkResults = await axe.run(container);
    expect(darkResults.violations).toEqual([]);

    // Cleans up on disconnect and re-attaches cleanly on reconnect without duplicate listeners
    const secondContainer = document.createElement('div');
    document.body.appendChild(secondContainer);
    if (toggle) {
      secondContainer.appendChild(toggle);
    }
    expect(toggle?.shadowRoot?.querySelector('button')).toBe(btn);
    btn?.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(btn?.getAttribute('aria-pressed')).toBe('true');
    expect(themeEvents).toEqual(['light', 'light']);

    container.remove();
    secondContainer.remove();
  });

  it('renders all Custom Elements without assigning ShadowRoot.innerHTML (Trusted Types fail-closed)', () => {
    registerArkheElements();
    document.documentElement.setAttribute('data-theme', 'dark');

    const originalDescriptor = Object.getOwnPropertyDescriptor(ShadowRoot.prototype, 'innerHTML');
    Object.defineProperty(ShadowRoot.prototype, 'innerHTML', {
      configurable: true,
      get() {
        return originalDescriptor?.get?.call(this) ?? '';
      },
      set() {
        throw new TypeError(
          "TrustedHTML assignment required: ShadowRoot.innerHTML is forbidden under require-trusted-types-for 'script'",
        );
      },
    });

    const container = document.createElement('div');
    try {
      const badge = document.createElement('arkhe-status-badge');
      badge.setAttribute('status', 'verified');
      badge.textContent = 'Verificado';

      const bar = document.createElement('arkhe-shell-bar');
      bar.setAttribute('title', 'Arkhe Preflight');
      bar.setAttribute('subtitle', 'Verificador');

      const toggle = document.createElement('arkhe-theme-toggle');

      container.append(bar, badge, toggle);
      document.body.appendChild(container);

      expect(badge.shadowRoot?.querySelector('style')?.textContent).toContain(
        '--status-verified-bg',
      );
      expect(badge.shadowRoot?.querySelector('slot')).not.toBeNull();
      badge.setAttribute('status', 'error');
      expect(badge.shadowRoot?.querySelector('style')?.textContent).toContain('--status-error-bg');

      expect(bar.shadowRoot?.querySelector('.title')?.textContent).toBe('Arkhe Preflight');
      expect(bar.shadowRoot?.querySelector('.subtitle')?.textContent).toBe('Verificador');
      expect(bar.shadowRoot?.querySelector('slot')).not.toBeNull();
      bar.setAttribute('title', 'Arkhe Core');
      expect(bar.shadowRoot?.querySelector('.title')?.textContent).toBe('Arkhe Core');

      const btn = toggle.shadowRoot?.querySelector('button');
      expect(btn).not.toBeNull();
      expect(btn?.textContent).toBe('Tema claro');
      btn?.click();
      expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    } finally {
      container.remove();
      if (originalDescriptor) {
        Object.defineProperty(ShadowRoot.prototype, 'innerHTML', originalDescriptor);
      } else {
        delete (ShadowRoot.prototype as { innerHTML?: unknown }).innerHTML;
      }
    }
  });
});

describe('arkhe-ui strict CSP and inline-script hygiene', () => {
  it('removes inline scripts from index.html and enforces strict CSP in index.html and vite.config.app.ts', () => {
    const uiRoot = resolve(import.meta.dirname, '../../..');
    const indexHtml = readFileSync(resolve(uiRoot, 'index.html'), 'utf8');
    const viteConfigApp = readFileSync(resolve(uiRoot, 'vite.config.app.ts'), 'utf8');

    // No executable inline <script> blocks in index.html (static application/ld+json data block allowed)
    const scriptMatches = Array.from(indexHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi));
    const executableScripts = scriptMatches.filter(
      ([, attrs]) => !/\btype=["']application\/ld\+json["']/i.test(attrs),
    );
    const jsonLdScripts = scriptMatches.filter(([, attrs]) =>
      /\btype=["']application\/ld\+json["']/i.test(attrs),
    );
    expect(executableScripts.length).toBeGreaterThanOrEqual(2);
    for (const [, attrs, body] of executableScripts) {
      expect(attrs, 'every executable <script> tag in index.html must use an external src').toMatch(
        /\bsrc=["'][^"']+["']/i,
      );
      expect(body.trim(), 'index.html must not contain inline executable script bodies').toBe('');
    }
    expect(
      jsonLdScripts.length,
      'index.html must include a static JSON-LD WebApplication block',
    ).toBe(1);
    const jsonLdData = JSON.parse(jsonLdScripts[0][2].trim());
    expect(jsonLdData['@context']).toBe('https://schema.org');
    expect(jsonLdData['@type']).toBe('WebApplication');
    expect(indexHtml).toContain('src="/bootstrap-theme.js"');
    expect(existsSync(resolve(uiRoot, 'public/bootstrap-theme.js'))).toBe(true);

    // Strict CSP meta tag in index.html
    const cspMetaMatch = indexHtml.match(
      /<meta\b[^>]*http-equiv=["']Content-Security-Policy["'][^>]*content="([^"]+)"[^>]*>/i,
    );
    expect(
      cspMetaMatch,
      'index.html must declare a Content-Security-Policy meta tag',
    ).not.toBeNull();
    const metaCsp = cspMetaMatch?.[1] ?? '';
    expect(metaCsp).toContain("default-src 'self'");
    expect(metaCsp).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(metaCsp).toContain("script-src-attr 'none'");
    expect(metaCsp).toContain("worker-src 'self'");
    expect(metaCsp).toContain("object-src 'none'");
    expect(metaCsp).toContain("base-uri 'none'");
    expect(metaCsp).toContain("form-action 'none'");
    const scriptSrcDirective = metaCsp
      .split(';')
      .map((part) => part.trim())
      .find((part) => part.startsWith('script-src '));
    expect(scriptSrcDirective).not.toContain("'unsafe-inline'");

    // Strict security headers in vite.config.app.ts (server & preview)
    expect(viteConfigApp).toContain('Content-Security-Policy');
    expect(viteConfigApp).toContain("script-src-attr 'none'");
    expect(viteConfigApp).toContain("object-src 'none'");
    expect(viteConfigApp).toContain("base-uri 'none'");
    expect(viteConfigApp).toContain("worker-src 'self'");
    expect(viteConfigApp).toContain("frame-ancestors 'none'");
    expect(viteConfigApp).toContain('X-Content-Type-Options');
    expect(viteConfigApp).toContain('nosniff');
    expect(viteConfigApp).toMatch(/preview\s*:\s*\{/);
  });
});

function LogoutHarness({
  onLogout,
  errorMessage,
}: {
  onLogout: () => Promise<void>;
  errorMessage?: string;
}) {
  const { logoutBusy, logoutError, handleLogout } = useLogoutAction({
    onLogout,
    errorMessage,
  });
  return (
    <div>
      <button
        type="button"
        aria-label="Sair da conta"
        disabled={logoutBusy}
        aria-busy={logoutBusy || undefined}
        onClick={() => void handleLogout()}
      >
        Sair
      </button>
      {logoutError ? <p role="alert">{logoutError}</p> : null}
    </div>
  );
}

describe('useLogoutAction', () => {
  it('prevents concurrent reentrancy, clears previous logoutError, sets fallback error on failure, and releases logoutBusy in finally', async () => {
    let resolveFirst: (() => void) | undefined;
    let rejectFirst: ((reason?: unknown) => void) | undefined;
    let calls = 0;

    const onLogout = vi.fn(() => {
      calls += 1;
      if (calls === 1) {
        return new Promise<void>((_resolve, reject) => {
          rejectFirst = reject;
        });
      }
      return new Promise<void>((resolve) => {
        resolveFirst = resolve;
      });
    });

    const container = mount(<LogoutHarness onLogout={onLogout} />);
    const button = container.querySelector('button') as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    expect(button.getAttribute('aria-busy')).toBeNull();

    // Dispara logout e tenta reentrância concorrente enquanto pendente
    act(() => {
      button.click();
      button.click();
    });
    expect(onLogout).toHaveBeenCalledTimes(1);
    expect(button.disabled).toBe(true);
    expect(button.getAttribute('aria-busy')).toBe('true');

    // Falha no logout: exibe erro padrão e libera logoutBusy no finally
    await act(async () => {
      rejectFirst?.(new Error('network down'));
      await Promise.resolve();
    });
    expect(button.disabled).toBe(false);
    expect(button.getAttribute('aria-busy')).toBeNull();
    expect(container.querySelector('[role="alert"]')?.textContent).toBe(
      DEFAULT_LOGOUT_ERROR_MESSAGE,
    );

    // Nova tentativa limpa logoutError imediatamente antes de resolver
    act(() => {
      button.click();
    });
    expect(onLogout).toHaveBeenCalledTimes(2);
    expect(button.disabled).toBe(true);
    expect(container.querySelector('[role="alert"]')).toBeNull();

    await act(async () => {
      resolveFirst?.();
      await Promise.resolve();
    });
    expect(button.disabled).toBe(false);
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });
});
