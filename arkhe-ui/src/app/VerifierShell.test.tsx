import {
  LiveAnnouncerProvider,
  LocaleProvider,
  TabPanel,
  ThemeProvider,
  useLiveAnnouncer,
} from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import {
  BITLLM_LOCAL_HEALTH_URL,
  buildDefaultCommandPaletteActions,
  type CommandPaletteAction,
  createFailClosedEpistemicTopBarState,
  DEFAULT_WORKSPACE_ID,
  deriveOperationalProfile,
  isOperationalProfile,
  OPERATIONAL_PROFILES,
  PROBE_BITLLM_LOCAL_IPC_COMMAND,
  probeBitllmLocalSafe,
  resolveOperationalProfile,
} from './agi-shell-contract';
import { CommandPalette as EpistemicCommandPalette } from './CommandPalette';
import { canonicalizeRfc8785Jcs } from './usf-studio-model';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';
import { getFocusableElements } from './verification/shared-ui';

function LiveAnnouncementProbe() {
  const { announce } = useLiveAnnouncer();
  return (
    <button
      type="button"
      data-testid="probe-announce"
      onClick={() => announce('Verificação concluída com sucesso', 'polite')}
    >
      Anunciar
    </button>
  );
}

const SAMPLE_TABS: readonly VerifierShellTab<'ovb' | 'legacy'>[] = [
  { id: 'ovb', label: 'Verificador OVB', testId: 'nav-tab-ovb' },
  { id: 'legacy', label: 'JSON legado', testId: 'nav-tab-legacy' },
];

function CommandPaletteHarness() {
  const [open, setOpen] = useState(false);
  const actions = buildDefaultCommandPaletteActions();
  return (
    <div>
      <button type="button" data-testid="palette-outside-before">
        Fora antes
      </button>
      <button type="button" data-testid="palette-open-trigger" onClick={() => setOpen(true)}>
        Abrir Command Palette
      </button>
      <EpistemicCommandPalette
        open={open}
        actions={actions}
        workspaceId={DEFAULT_WORKSPACE_ID}
        onClose={() => setOpen(false)}
        onSelectAction={vi.fn()}
      />
      <button type="button" data-testid="palette-outside-after">
        Fora depois
      </button>
    </div>
  );
}

describe('VerifierShell', () => {
  it('renderiza o skip link apontando para <main id="ovb-main" tabIndex={-1}> e alterna abas', () => {
    const onTabChange = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={onTabChange}
            navAriaLabel="Navegação principal"
          >
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(main).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // O alvo <main> aceita foco programático via tabIndex={-1}
    act(() => {
      main?.focus();
    });
    expect(document.activeElement).toBe(main);

    const legacyTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-legacy"]');
    expect(legacyTab).not.toBeNull();
    click(legacyTab as HTMLElement);
    expect(onTabChange).toHaveBeenCalledWith('legacy');

    cleanupAll();
  });

  it('propaga anúncios em região live polite dentro do VerifierShell', () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <VerifierShell
              tabs={SAMPLE_TABS}
              activeTab="ovb"
              onTabChange={vi.fn()}
              navAriaLabel="Navegação principal"
            >
              <LiveAnnouncementProbe />
            </VerifierShell>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const button = container.querySelector<HTMLButtonElement>('[data-testid="probe-announce"]');
    expect(button).not.toBeNull();
    click(button as HTMLElement);

    const politeRegion = container.querySelector('[aria-live="polite"]');
    expect(politeRegion).not.toBeNull();
    expect(politeRegion?.textContent).toContain('Verificação concluída com sucesso');

    cleanupAll();
  });

  it('exibe EpistemicTopBar fail-closed (BitLLM: OFFLINE e Freeze Gate: NOT_AUTHORIZED) e abre CommandPalette via Ctrl+K', () => {
    const onTabChange = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={onTabChange}
            navAriaLabel="Navegação principal"
          >
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const topBar = container.querySelector<HTMLElement>('[data-testid="epistemic-topbar"]');
    expect(topBar).not.toBeNull();
    expect(topBar?.getAttribute('data-epistemic-tau')).toBe('HOLD');
    expect(topBar?.getAttribute('data-freeze-gate')).toBe('NOT_AUTHORIZED');
    expect(topBar?.getAttribute('data-bitllm-status')).toBe('OFFLINE');
    expect(topBar?.getAttribute('data-operational-profile')).toBe('DEGRADED');
    expect(topBar?.textContent).toContain('BitLLM: OFFLINE');
    expect(topBar?.textContent).toContain('Perfil: DEGRADED');
    expect(topBar?.textContent).toContain('Freeze Gate: NOT_AUTHORIZED');
    expect(topBar?.textContent).toContain('Sem autoridade de segurança');

    // Abre CommandPalette via atalho global Ctrl+K
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }),
      );
    });

    const dialog = container.querySelector<HTMLElement>('[data-testid="command-palette-dialog"]');
    const input = container.querySelector<HTMLInputElement>(
      '[data-testid="command-palette-input"]',
    );
    expect(dialog).not.toBeNull();
    expect(input).not.toBeNull();
    expect(document.activeElement).toBe(input);

    // Seleciona aba "JSON legado" pela paleta de comandos
    const legacyOption = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-item-tab-legacy"]',
    );
    expect(legacyOption).not.toBeNull();
    click(legacyOption as HTMLElement);
    expect(onTabChange).toHaveBeenCalledWith('legacy');
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();

    cleanupAll();
  });

  it('bloqueia ação mutante (requiresVerifiedTau) em modo fail-closed e fecha CommandPalette com Escape sem violações axe-core', async () => {
    const blockedSelect = vi.fn();
    const guardedActions: readonly CommandPaletteAction[] = [
      {
        id: 'promote-model',
        label: 'Promover modelo no ModelRegistry',
        description: 'Requer tau VERIFIED, Freeze Gate AUTHORIZED e BitLLM local',
        category: 'governance',
        requiresVerifiedTau: true,
        onSelect: blockedSelect,
      },
    ];

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={vi.fn()}
            navAriaLabel="Navegação principal"
            commandActions={guardedActions}
          >
            <TabPanel value="ovb">
              <h1>Verificador Web</h1>
            </TabPanel>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Abre via botão acessível da EpistemicTopBar
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-trigger"]',
    );
    expect(trigger).not.toBeNull();
    click(trigger as HTMLElement);

    const lockedOption = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-item-promote-model"]',
    );
    expect(lockedOption).not.toBeNull();
    expect(lockedOption?.getAttribute('aria-disabled')).toBe('true');

    click(lockedOption as HTMLElement);
    expect(blockedSelect).not.toHaveBeenCalled();

    const blockedAlert = container.querySelector('[data-testid="command-palette-blocked-alert"]');
    expect(blockedAlert).not.toBeNull();
    expect(blockedAlert?.textContent).toContain('BitLLM: OFFLINE');

    const openAxe = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(openAxe.violations).toEqual([]);

    // Fecha com Escape e restaura foco ao gatilho
    const dialog = container.querySelector<HTMLElement>('[data-testid="command-palette-dialog"]');
    act(() => {
      dialog?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    cleanupAll();
  });

  it('valida contrato epistemic-top-bar (probeBitllmLocalSafe fail-closed) e combobox CommandPalette sem autoridade direta', async () => {
    const probe = await probeBitllmLocalSafe();
    expect(probe.status).toBe('OFFLINE');
    expect(probe.endpoint).toBe(BITLLM_LOCAL_HEALTH_URL);

    const actions = buildDefaultCommandPaletteActions();
    const onClose = vi.fn();
    const onSelectAction = vi.fn();
    const { container } = render(
      <EpistemicCommandPalette
        open
        actions={actions}
        workspaceId={DEFAULT_WORKSPACE_ID}
        onClose={onClose}
        onSelectAction={onSelectAction}
      />,
    );

    const combobox = container.querySelector<HTMLInputElement>(
      '[data-testid="command-palette-combobox"]',
    );
    expect(combobox).not.toBeNull();
    expect(combobox?.getAttribute('role')).toBe('combobox');
    expect(combobox?.getAttribute('aria-expanded')).toBe('true');

    const options = container.querySelectorAll('[role="option"]');
    expect(options.length).toBeGreaterThanOrEqual(17);
    for (const option of options) {
      expect(option.getAttribute('data-requires-authority')).toBe('false');
    }

    act(() => {
      combobox?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    });
    expect(options[1]?.getAttribute('aria-selected')).toBe('true');

    // Tab mantém o foco preso dentro do diálogo (combobox <-> botão Fechar)
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-close"]',
    );
    expect(closeBtn).not.toBeNull();
    expect(document.activeElement).toBe(combobox);

    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(closeBtn);

    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(combobox);

    // Move foco para o botão Fechar e garante que Escape ainda fecha via useModalFocusTrap
    act(() => {
      closeBtn?.focus();
    });
    expect(document.activeElement).toBe(closeBtn);
    act(() => {
      closeBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(onClose).toHaveBeenCalledTimes(1);

    cleanupAll();
  });

  it('retém Tab/Shift+Tab, fecha com Escape no botão Fechar e restaura foco em CommandPalette', () => {
    const { container } = render(<CommandPaletteHarness />);
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="palette-open-trigger"]',
    );
    expect(trigger).not.toBeNull();

    act(() => {
      trigger?.focus();
    });
    expect(document.activeElement).toBe(trigger);

    click(trigger as HTMLElement);

    const dialog = container.querySelector<HTMLElement>('[data-testid="command-palette-dialog"]');
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-close"]',
    );
    const combobox = container.querySelector<HTMLInputElement>(
      '[data-testid="command-palette-combobox"]',
    );
    expect(dialog).not.toBeNull();
    expect(closeBtn).not.toBeNull();
    expect(combobox).not.toBeNull();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');

    const focusables = getFocusableElements(dialog as HTMLElement);
    expect(focusables[0]).toBe(closeBtn);
    expect(focusables[focusables.length - 1]).toBe(combobox);
    expect(document.activeElement).toBe(combobox);

    // Tab no último elemento focável cicla para o primeiro (sem escapar para o fundo)
    act(() => {
      combobox?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(closeBtn);

    // Shift+Tab no primeiro elemento focável cicla para o último
    act(() => {
      closeBtn?.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(combobox);

    // Escape fecha mesmo com foco no botão Fechar e restaura foco ao disparador
    act(() => {
      closeBtn?.focus();
    });
    expect(document.activeElement).toBe(closeBtn);
    act(() => {
      closeBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    cleanupAll();
  });

  it('mantém focus trap (Tab/Shift+Tab), fecha por Escape no botão Fechar e restaura foco no CommandPalette do VerifierShell', () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={vi.fn()}
            navAriaLabel="Navegação principal"
          >
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-trigger"]',
    );
    expect(trigger).not.toBeNull();

    act(() => {
      trigger?.focus();
    });
    expect(document.activeElement).toBe(trigger);

    click(trigger as HTMLElement);

    const dialog = container.querySelector<HTMLElement>('[data-testid="command-palette-dialog"]');
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-close"]',
    );
    const input = container.querySelector<HTMLInputElement>(
      '[data-testid="command-palette-input"]',
    );
    expect(dialog).not.toBeNull();
    expect(closeBtn).not.toBeNull();
    expect(input).not.toBeNull();
    expect(document.activeElement).toBe(input);

    const focusables = getFocusableElements(dialog as HTMLElement);
    expect(focusables.length).toBeGreaterThanOrEqual(2);
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    expect(first).toBe(closeBtn);

    // Tab no último elemento focável cicla para o primeiro (sem escapar do diálogo modal)
    act(() => {
      last?.focus();
    });
    expect(document.activeElement).toBe(last);
    act(() => {
      last?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(first);
    expect(dialog?.contains(document.activeElement)).toBe(true);

    // Shift+Tab no primeiro elemento focável cicla para o último
    act(() => {
      first?.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(last);

    // Escape no botão Fechar fecha o diálogo e restaura o foco ao disparador
    act(() => {
      closeBtn?.focus();
    });
    expect(document.activeElement).toBe(closeBtn);
    act(() => {
      closeBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    cleanupAll();
  });

  it('consolida os 5 Perfis Operacionais com serialização JCS canônica idêntica e disciplina fail-closed na Top Bar', () => {
    expect(canonicalizeRfc8785Jcs(OPERATIONAL_PROFILES)).toBe(
      '["LOCAL_ONLINE","LOCAL_OFFLINE","DISTRIBUTED_CONNECTED","DEGRADED","RECOVERY"]',
    );
    for (const profile of OPERATIONAL_PROFILES) {
      expect(isOperationalProfile(profile)).toBe(true);
    }
    expect(isOperationalProfile('UNKNOWN_PROFILE')).toBe(false);

    expect(resolveOperationalProfile({ tau: 'VERIFIED' })).toBe('LOCAL_ONLINE');
    expect(resolveOperationalProfile({ tau: 'VERIFIED', offline: true })).toBe('LOCAL_OFFLINE');
    expect(resolveOperationalProfile({ tau: 'VERIFIED', p2pConnected: true })).toBe(
      'DISTRIBUTED_CONNECTED',
    );
    expect(resolveOperationalProfile({ tau: 'HOLD' })).toBe('DEGRADED');
    expect(resolveOperationalProfile({ tau: 'VERIFIED', quarantineActive: true })).toBe('RECOVERY');

    const degradedState = createFailClosedEpistemicTopBarState();
    expect(degradedState.operationalProfile).toBe('DEGRADED');
    expect(degradedState.mutatingActionsLocked).toBe(true);
  });

  it('valida as 5 transições determinísticas de deriveOperationalProfile, bloqueio de mutações em RECOVERY e sonda Tauri probe_bitllm_local', async () => {
    // 1. LOCAL_ONLINE: tau VERIFIED + BitLLM ONLINE + sem P2P + sem recoveryMode
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'ONLINE',
        p2pConnected: false,
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        recoveryMode: false,
      }),
    ).toBe('LOCAL_ONLINE');

    // 2. LOCAL_OFFLINE: tau VERIFIED + BitLLM OFFLINE + sem P2P (fallback air-gapped fail-closed)
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'OFFLINE',
        p2pConnected: false,
        tau: 'VERIFIED',
        freezeGate: 'NOT_AUTHORIZED',
        recoveryMode: false,
      }),
    ).toBe('LOCAL_OFFLINE');

    // 3. DISTRIBUTED_CONNECTED: tau VERIFIED + malha P2P ativa
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'ONLINE',
        p2pConnected: true,
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        recoveryMode: false,
      }),
    ).toBe('DISTRIBUTED_CONNECTED');

    // 4. DEGRADED: tau != VERIFIED, BitLLM DEGRADED ou Freeze Gate FROZEN
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'ONLINE',
        p2pConnected: true,
        tau: 'HOLD',
        freezeGate: 'AUTHORIZED',
        recoveryMode: false,
      }),
    ).toBe('DEGRADED');
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'DEGRADED',
        p2pConnected: false,
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        recoveryMode: false,
      }),
    ).toBe('DEGRADED');
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'ONLINE',
        p2pConnected: false,
        tau: 'VERIFIED',
        freezeGate: 'FROZEN',
        recoveryMode: false,
      }),
    ).toBe('DEGRADED');

    // 5. RECOVERY: precedência máxima mesmo com tau VERIFIED, BitLLM ONLINE e P2P ativo
    expect(
      deriveOperationalProfile({
        bitllmHealth: 'ONLINE',
        p2pConnected: true,
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        recoveryMode: true,
      }),
    ).toBe('RECOVERY');

    // Integração na EpistemicTopBar + CommandPalette: RECOVERY bloqueia mutações mesmo com tau VERIFIED
    const recoverySelect = vi.fn();
    const recoveryState = createFailClosedEpistemicTopBarState({
      tau: 'VERIFIED',
      freezeGate: 'AUTHORIZED',
      bitLlmStatus: 'ONLINE',
      p2pConnected: true,
      recoveryMode: true,
    });
    expect(recoveryState.operationalProfile).toBe('RECOVERY');
    expect(recoveryState.mutatingActionsLocked).toBe(true);

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={vi.fn()}
            navAriaLabel="Navegação principal"
            epistemicState={recoveryState}
            commandActions={[
              {
                id: 'dispatch-recovery-blocked',
                label: 'Despachar mutação bloqueada em RECOVERY',
                category: 'governance',
                requiresVerifiedTau: true,
                onSelect: recoverySelect,
              },
            ]}
          >
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const topBar = container.querySelector<HTMLElement>('[data-testid="epistemic-topbar"]');
    expect(topBar?.getAttribute('data-operational-profile')).toBe('RECOVERY');
    const profilePill = container.querySelector<HTMLElement>(
      '[data-testid="epistemic-operational-profile"]',
    );
    expect(profilePill?.textContent).toContain('Perfil: RECOVERY');

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-trigger"]',
    );
    click(trigger as HTMLElement);

    const recoveryOption = container.querySelector<HTMLButtonElement>(
      '[data-testid="command-palette-item-dispatch-recovery-blocked"]',
    );
    expect(recoveryOption?.getAttribute('aria-disabled')).toBe('true');
    click(recoveryOption as HTMLElement);
    expect(recoverySelect).not.toHaveBeenCalled();
    cleanupAll();

    // Sonda Tauri real (`probe_bitllm_local`) via __TAURI_INTERNALS__
    const tauriWindow = window as unknown as {
      __TAURI_INTERNALS__?: { invoke?: (cmd: string) => Promise<unknown> };
    };
    const previousInternals = tauriWindow.__TAURI_INTERNALS__;
    const invokeSpy = vi.fn(async (cmd: string) => {
      if (cmd === PROBE_BITLLM_LOCAL_IPC_COMMAND) {
        return {
          status: 'ONLINE',
          endpoint: BITLLM_LOCAL_HEALTH_URL,
          http_status: 200,
          detail: 'BitLLM local operacional.',
        };
      }
      return {
        status: 'OFFLINE',
        endpoint: BITLLM_LOCAL_HEALTH_URL,
        http_status: null,
        detail: '',
      };
    });
    tauriWindow.__TAURI_INTERNALS__ = { invoke: invokeSpy };
    try {
      const onlineProbe = await probeBitllmLocalSafe();
      expect(invokeSpy).toHaveBeenCalledWith(PROBE_BITLLM_LOCAL_IPC_COMMAND);
      expect(onlineProbe.status).toBe('ONLINE');
      expect(onlineProbe.http_status).toBe(200);
    } finally {
      if (previousInternals === undefined) {
        delete tauriWindow.__TAURI_INTERNALS__;
      } else {
        tauriWindow.__TAURI_INTERNALS__ = previousInternals;
      }
    }
  });
});
