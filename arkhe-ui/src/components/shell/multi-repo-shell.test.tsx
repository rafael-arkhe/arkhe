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
  getArkheSurfaces,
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
  resolveLauncherFocusIndex,
  resolveMenuKeyTransition,
  resolveTriggerKeyTransition,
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
  document.documentElement.removeAttribute('data-theme');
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
  it('validates tau values and cascades refuted layers upward', () => {
    expect(isTau('LEMMA')).toBe(true);
    expect(isTau('UNKNOWN')).toBe(false);
    const rows = cascade({ L0: 'LEMMA', L1: 'REFUTED', L2: 'LEMMA' });
    expect(rows[0].blockedBy).toBeNull();
    expect(rows[1].tau).toBe('REFUTED');
    expect(rows[2].blockedBy).toBe('L1');
    expect(rows[9].blockedBy).toBe('L1');
  });

  it('derives proofVerdict, gateState, and triadState fail-closed', () => {
    expect(proofVerdict([])).toEqual({
      verdict: 'Incomplete',
      tau: 'CONJECTURE',
      reason: 'Incomplete{no-steps}',
      reasonDetail: { code: 'no-steps', stepIds: [] },
    });
    expect(
      proofVerdict([
        { id: 'sig', title: 'Assinatura', status: 'pass' },
        { id: 'mmr', title: 'MMR', status: 'fail' },
      ]),
    ).toEqual({
      verdict: 'Rejected',
      tau: 'REFUTED',
      reason: 'Refuted{mmr}',
      reasonDetail: { code: 'refuted', stepIds: ['mmr'] },
    });
    expect(
      proofVerdict([
        { id: 'sig', title: 'Assinatura', status: 'pass' },
        { id: 'opt', title: 'Opcional', status: 'skipped', optional: true },
      ]),
    ).toEqual({ verdict: 'Verified', tau: 'LEMMA', reason: null, reasonDetail: null });

    expect(gateState(null)).toEqual({
      enabled: false,
      reason: 'Incomplete{evidence-missing}',
      reasonDetail: { kind: 'Incomplete', detail: 'evidence-missing' },
    });
    expect(gateState({ ok: true })).toEqual({ enabled: true, reason: null, reasonDetail: null });

    expect(triadState({ have: 2, need: 3, tau: 'LEMMA' })).toEqual({
      tau: 'CONJECTURE',
      fraction: 2 / 3,
      label: '2/3',
    });
    expect(triadState({ have: -1, need: 3, tau: 'LEMMA' })).toEqual({
      tau: 'PENDING',
      fraction: 0,
      label: '—',
    });
  });

  it('renders cockpit components without axe violations', async () => {
    const onAction = vi.fn();
    const container = mount(
      <div>
        <TriadGauge kind="integrity" have={3} need={3} tau="LEMMA" detail="Quórum completo" />
        <LayerStack states={{ L0: 'LEMMA', L1: 'LEMMA' }} />
        <ProofStepTree steps={[{ id: 's1', title: 'Hash SHA-256', status: 'pass' }]} />
        <FailClosedGate
          label="Publicar"
          evidence={{ ok: false, detail: 'sem-prova' }}
          onAction={onAction}
        />
      </div>,
    );
    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('keeps blocked LayerStack rows readable without opacity-60 and exposes authority icon semantics', async () => {
    const container = mount(<LayerStack states={{ L0: 'LEMMA', L1: 'REFUTED', L2: 'LEMMA' }} />);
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

    const authorityIcons = Array.from(
      container.querySelectorAll('svg[aria-label="Camada com autoridade"]'),
    );
    expect(authorityIcons).toHaveLength(2);
    for (const icon of authorityIcons) {
      expect(icon.getAttribute('role')).toBe('img');
      expect(icon.getAttribute('aria-label')).toBe('Camada com autoridade');
      expect(icon.getAttribute('aria-hidden')).toBeNull();
    }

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
      expect(targets[0].textContent).toBe('Evidência incompleta: evidência ausente');
    }

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders cockpit components with injected English copy and no raw DSL codes', async () => {
    const englishCopy: CockpitCopy = {
      tauPrefix: 'Status:',
      tauLabels: {
        LEMMA: 'Verified',
        CONJECTURE: 'Conjecture',
        REFUTED: 'Refuted',
        PENDING: 'Pending',
      },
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
        <TauBadge tau="LEMMA" copy={englishCopy} />
        <TriadGauge
          kind="integrity"
          have={3}
          need={3}
          tau="LEMMA"
          detail="Quorum met"
          copy={englishCopy}
        />
        <LayerStack states={{ L0: 'LEMMA', L1: 'REFUTED', L2: 'LEMMA' }} copy={englishCopy} />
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
    expect(container.querySelectorAll('svg[aria-label="Authority layer"]')).toHaveLength(2);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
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

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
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
});
