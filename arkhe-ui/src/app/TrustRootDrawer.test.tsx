import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { SupportedLocale } from '../i18n/types';
import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useTrustRoots } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID, TRUST_ROOT_STORAGE_KEY } from './trust-root-store';
import { VerifierShell } from './VerifierShell';
import { getFocusableElements } from './verification/shared-ui';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

function createMockVerifyApi(
  validateImpl: (json: string) => Promise<TrustRootValidation>,
): VerifyApi {
  return {
    verifyAttestation: vi.fn(),
    verifyOvbBundle: vi.fn(),
    tamperOvbReceiptByte: vi.fn(),
    validateTrustRoot: vi.fn(validateImpl),
    dispose: vi.fn(),
  };
}

function FocusRestoreHarness() {
  const [open, setOpen] = useState(false);
  return (
    <LocaleProvider defaultLocale="en">
      <TrustRootProvider>
        <button type="button" data-testid="outside-before">
          Outside before
        </button>
        <button type="button" data-testid="custom-trigger" onClick={() => setOpen(true)}>
          Manage profiles
        </button>
        <button type="button" data-testid="outside-after">
          Outside after
        </button>
        <TrustRootDrawer open={open} onClose={() => setOpen(false)} verifyApi={null} />
      </TrustRootProvider>
    </LocaleProvider>
  );
}

function ProfileSwitchTrigger() {
  const { createSessionProfile } = useTrustRoots();
  return (
    <button
      type="button"
      data-testid="activate-empty-session-profile"
      onClick={() => createSessionProfile('Empty Root', '[]', true)}
    >
      Activate empty
    </button>
  );
}

function SessionDrawerHarness({
  verifyApi,
  keyA,
  keyB,
}: {
  verifyApi: VerifyApi;
  keyA: string;
  keyB: string;
}) {
  const { activeProfile, createSessionProfile, selectProfile, sessionProfiles } = useTrustRoots();
  return (
    <>
      <button
        type="button"
        data-testid="select-dev-local"
        onClick={() => selectProfile(DEV_LOCAL_PRESET_ID)}
      >
        Use dev local
      </button>
      <button
        type="button"
        data-testid="create-session-1"
        onClick={() => createSessionProfile('Dropped Root', JSON.stringify([keyA]), true)}
      >
        Create session 1
      </button>
      <button
        type="button"
        data-testid="create-session-2"
        onClick={() => createSessionProfile('Promote Root', JSON.stringify([keyB]), true)}
      >
        Create session 2
      </button>
      <output data-testid="active-profile-id">{activeProfile.id}</output>
      <output data-testid="active-profile-name">{activeProfile.name}</output>
      <output data-testid="active-profile-json">{activeProfile.trustRootJson}</output>
      <output data-testid="session-count">{sessionProfiles.length}</output>
      <TrustRootDrawer open={true} onClose={vi.fn()} verifyApi={verifyApi} />
    </>
  );
}

function ValidationSyncHarness({ verifyApi }: { verifyApi: VerifyApi }) {
  const [mode, setMode] = useState<'loading' | 'ready' | 'unavailable'>('loading');
  const activeApi = mode === 'ready' ? verifyApi : null;
  const wasmLoading = mode === 'loading';
  return (
    <LocaleProvider defaultLocale="en">
      <ThemeProvider>
        <TrustRootProvider verifyApi={activeApi} wasmLoading={wasmLoading}>
          <ActiveTrustRootStrip testIdPrefix="sync-strip" />
          <TrustRootDrawer open={true} onClose={vi.fn()} verifyApi={activeApi} />
          <ProfileSwitchTrigger />
          <button type="button" data-testid="set-wasm-ready" onClick={() => setMode('ready')}>
            Set ready
          </button>
          <button
            type="button"
            data-testid="set-wasm-unavailable"
            onClick={() => setMode('unavailable')}
          >
            Set unavailable
          </button>
        </TrustRootProvider>
      </ThemeProvider>
    </LocaleProvider>
  );
}

function DrawerAriaControlsHarness() {
  const [open, setOpen] = useState(false);
  return (
    <LocaleProvider defaultLocale="en">
      <ThemeProvider>
        <TrustRootProvider>
          <VerifierShell
            tabs={[{ id: 'ovb', label: 'OVB' }]}
            activeTab="ovb"
            onTabChange={vi.fn()}
            navAriaLabel="Primary navigation"
            trustRootDrawerOpen={open}
            onOpenTrustRoots={() => setOpen(true)}
          >
            <h1>Verifier</h1>
          </VerifierShell>
          <TrustRootDrawer open={open} onClose={() => setOpen(false)} verifyApi={null} />
        </TrustRootProvider>
      </ThemeProvider>
    </LocaleProvider>
  );
}

describe('TrustRootDrawer consolidation, read-only presets, and DiagnosticText formatting', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('displays read-only JSON viewer for built-in presets with readOnly attribute and duplicates into an editable custom profile', async () => {
    const verifyApi = createMockVerifyApi(async () => ({
      ok: true,
      keyCount: 4,
      fingerprints: ['43a7…fd3c'],
      error: null,
    }));

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <TrustRootProvider>
            <TrustRootDrawer open={true} onClose={vi.fn()} verifyApi={verifyApi} />
          </TrustRootProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    // Active built-in preset shows read-only JSON viewer immediately
    const readonlyTextarea = container.querySelector<HTMLTextAreaElement>(
      `[data-testid="trust-root-readonly-json-${DEFAULT_PRESET_ID}"]`,
    );
    expect(readonlyTextarea).not.toBeNull();
    expect(readonlyTextarea?.readOnly).toBe(true);
    expect(readonlyTextarea?.getAttribute('aria-readonly')).toBe('true');

    // Lock notice and Duplicate as custom profile button are visible
    const viewer = container.querySelector(
      `[data-testid="trust-root-readonly-viewer-${DEFAULT_PRESET_ID}"]`,
    );
    expect(viewer?.textContent).toContain(EN.trustRoots.drawer.readOnlyNotice);

    const duplicateBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-duplicate-${DEFAULT_PRESET_ID}"]`,
    );
    expect(duplicateBtn).not.toBeNull();
    expect(duplicateBtn?.textContent).toContain(EN.trustRoots.drawer.duplicateAsCustomButton);

    // Can also inspect inactive built-in preset
    const inspectDevBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-inspect-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(inspectDevBtn).not.toBeNull();
    click(inspectDevBtn as HTMLButtonElement);
    await flushMicrotasks();
    const devReadonly = container.querySelector<HTMLTextAreaElement>(
      `[data-testid="trust-root-readonly-json-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(devReadonly?.readOnly).toBe(true);

    // Click Duplicate as custom profile -> creates editable custom copy and opens editor
    const duplicateDevBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-duplicate-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(duplicateDevBtn).not.toBeNull();
    click(duplicateDevBtn as HTMLButtonElement);
    await flushMicrotasks();

    const editor = container.querySelector('[data-testid="trust-root-drawer-editor"]');
    expect(editor).not.toBeNull();
    expect(editor?.textContent).toContain(
      EN.trustRoots.drawer.duplicateProfileName(EN.trustRoots.presets.devLocalName),
    );
    const editorTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-drawer-editor-json"]',
    );
    expect(editorTextarea).not.toBeNull();
    expect(editorTextarea?.readOnly).toBe(false);
  });

  it.each<[SupportedLocale, string]>([
    ['en', EN.app.desktop.trustRootUi.invalidError('__SLOT__').split('__SLOT__')[0]],
    ['pt-BR', PT_BR.app.desktop.trustRootUi.invalidError('__SLOT__').split('__SLOT__')[0]],
    ['pt-PT', PT_PT.app.desktop.trustRootUi.invalidError('__SLOT__').split('__SLOT__')[0]],
  ])(
    'formats WASM validation errors through DiagnosticText with localized framing in %s',
    async (locale, expectedPrefix) => {
      const rawWasmError = 'Expected 64-char Ed25519 or ML-DSA-65 hex key at index 0';
      const verifyApi = createMockVerifyApi(async (json) => {
        if (json.includes('invalid')) {
          return {
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error: rawWasmError,
          };
        }
        return { ok: true, keyCount: 1, fingerprints: ['aaaa…aaaa'], error: null };
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <ThemeProvider>
            <TrustRootProvider>
              <TrustRootDrawer open={true} onClose={vi.fn()} verifyApi={verifyApi} />
            </TrustRootProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      await flushMicrotasks();

      click(container.querySelector('[data-testid="trust-root-drawer-new-btn"]') as HTMLElement);
      await flushMicrotasks();

      const nameInput = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-root-drawer-editor-name"]',
      );
      const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
        '[data-testid="trust-root-drawer-editor-json"]',
      );
      expect(nameInput).not.toBeNull();
      expect(jsonTextarea).not.toBeNull();

      const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      act(() => {
        if (nameInput) {
          inputSetter?.call(nameInput, 'Audit Team Keys');
          nameInput.dispatchEvent(new Event('input', { bubbles: true }));
          nameInput.dispatchEvent(new Event('change', { bubbles: true }));
        }
      });

      setTextareaValue(jsonTextarea as HTMLTextAreaElement, '["invalid"]');

      // Wait past debounce for live DiagnosticText error
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 300));
      });
      await flushMicrotasks();

      const liveError = container.querySelector(
        '[data-testid="trust-root-drawer-editor-validation-error"]',
      );
      expect(liveError).not.toBeNull();
      expect(liveError?.textContent).toContain(expectedPrefix.trim());
      expect(liveError?.textContent).toContain(rawWasmError);
      if (locale !== 'en') {
        const liveLangSpan = liveError?.querySelector('[lang="en"]');
        expect(liveLangSpan).not.toBeNull();
        expect(liveLangSpan?.textContent).toContain(rawWasmError);
      }

      // Click Save -> save-time error also renders via DiagnosticText
      click(
        container.querySelector('[data-testid="trust-root-drawer-editor-save"]') as HTMLElement,
      );
      await flushMicrotasks();

      const saveError = container.querySelector('[data-testid="trust-root-drawer-editor-error"]');
      expect(saveError).not.toBeNull();
      expect(saveError?.textContent).toContain(expectedPrefix.trim());
      expect(saveError?.textContent).toContain(rawWasmError);
      if (locale !== 'en') {
        expect(saveError?.querySelector('[lang="en"]')?.textContent).toContain(rawWasmError);
      }
    },
  );

  it('replaces gguf-trust-root-json with ActiveTrustRootStrip in GgufWorkbenchView and opens TrustRootDrawer', async () => {
    const onOpenTrustRoots = vi.fn();
    const model: GgufSessionModel = {
      id: '/models/demo.gguf',
      inspection: {
        path: '/models/demo.gguf',
        bytes: 1024,
        digest_hex: 'a'.repeat(64),
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 1024,
          version: 3,
          tensor_count: 4,
          metadata_kv_count: 1,
          error: null,
        },
        metadata_entries: [
          { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
        ],
        metadata_truncated: false,
        metadata_error: null,
      },
      attestationReport: null,
      attestationError: null,
      attestationJson: '{}',
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <GgufWorkbenchView
              models={[model]}
              selectedModelId={model.id}
              onAddOrUpdateModel={vi.fn()}
              onSelectModel={vi.fn()}
              defaultTrustRootJson="[]"
              onOpenTrustRoots={onOpenTrustRoots}
              isNativeAvailable={true}
            />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    // Switch to Attestation detail tab inside GgufWorkbenchView
    const attTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-tab-attestation"]',
    );
    expect(attTab).not.toBeNull();
    click(attTab as HTMLButtonElement);
    await flushMicrotasks();

    // Standalone gguf-trust-root-json textarea is gone; compact strip is rendered
    expect(container.querySelector('[data-testid="gguf-trust-root-json"]')).toBeNull();
    const strip = container.querySelector('[data-testid="gguf-active-trust-root-strip"]');
    expect(strip).not.toBeNull();
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-name"]')?.textContent,
    ).toBe(EN.trustRoots.presets.officialName);

    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-active-trust-root-manage-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLButtonElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
  });

  it('restores focus to the triggering element when TrustRootDrawer closes', async () => {
    const { container } = render(<FocusRestoreHarness />);

    const trigger = container.querySelector<HTMLButtonElement>('[data-testid="custom-trigger"]');
    expect(trigger).not.toBeNull();
    trigger?.focus();
    expect(document.activeElement).toBe(trigger);

    click(trigger as HTMLButtonElement);
    await flushMicrotasks();

    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-close"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    click(closeBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(document.activeElement).toBe(trigger);
  });

  it('traps_tab_and_shift_tab_inside_drawer_and_closes_on_escape', async () => {
    const { container } = render(<FocusRestoreHarness />);

    const outsideBefore = container.querySelector<HTMLButtonElement>(
      '[data-testid="outside-before"]',
    );
    const trigger = container.querySelector<HTMLButtonElement>('[data-testid="custom-trigger"]');
    const outsideAfter = container.querySelector<HTMLButtonElement>(
      '[data-testid="outside-after"]',
    );
    expect(outsideBefore).not.toBeNull();
    expect(trigger).not.toBeNull();
    expect(outsideAfter).not.toBeNull();

    trigger?.focus();
    expect(document.activeElement).toBe(trigger);

    click(trigger as HTMLButtonElement);
    await flushMicrotasks();

    const drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');

    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-close"]',
    );
    expect(closeBtn).not.toBeNull();
    expect(document.activeElement).toBe(closeBtn);

    const focusables = getFocusableElements(drawer as HTMLElement);
    expect(focusables.length).toBeGreaterThanOrEqual(2);
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    expect(first).toBe(closeBtn);
    expect(last).not.toBe(first);
    expect(drawer?.contains(last as Node)).toBe(true);
    expect(focusables).not.toContain(outsideBefore);
    expect(focusables).not.toContain(trigger);
    expect(focusables).not.toContain(outsideAfter);

    // Shift+Tab on first focusable element wraps around to last focusable inside the drawer.
    const shiftTabEvent = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      document.dispatchEvent(shiftTabEvent);
    });
    expect(shiftTabEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(last);
    expect(drawer?.contains(document.activeElement)).toBe(true);

    // Tab on last focusable element wraps back to first focusable inside the drawer.
    const tabEvent = new KeyboardEvent('keydown', {
      key: 'Tab',
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      document.dispatchEvent(tabEvent);
    });
    expect(tabEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(first);
    expect(drawer?.contains(document.activeElement)).toBe(true);

    // If focus is pushed outside the open dialog, Tab / Shift+Tab immediately recaptures it inside.
    outsideBefore?.focus();
    expect(document.activeElement).toBe(outsideBefore);
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(first);
    expect(drawer?.contains(document.activeElement)).toBe(true);

    outsideAfter?.focus();
    expect(document.activeElement).toBe(outsideAfter);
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
    expect(document.activeElement).toBe(last);
    expect(drawer?.contains(document.activeElement)).toBe(true);

    // Escape closes the drawer and restores focus to the triggering element.
    const escapeEvent = new KeyboardEvent('keydown', {
      key: 'Escape',
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      document.dispatchEvent(escapeEvent);
    });
    await flushMicrotasks();

    expect(escapeEvent.defaultPrevented).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('enforces_visible_unobscured_focus_indicators_for_drawer_and_modal_controls', () => {
    const verifierCss = readFileSync(resolve(process.cwd(), 'src/app/verifier.css'), 'utf8');

    // WCAG 2.2 SC 2.4.7: explicit :focus-visible outline and offset on drawer/modal controls.
    expect(verifierCss).toMatch(
      /\.ovb-drawer__close-btn:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus-ring\);[^}]*outline-offset:\s*2px;/s,
    );
    expect(verifierCss).toMatch(
      /\.ovb-drawer-card__link-btn:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus-ring\);[^}]*outline-offset:\s*2px;/s,
    );
    expect(verifierCss).toMatch(
      /\.ovb-recovery-modal__close:focus-visible,\s*\.ovb-btn:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus-ring\);[^}]*outline-offset:\s*2px;/s,
    );

    // WCAG 2.2 SC 2.4.11: drawer and modal sit in top stacking contexts with non-overlapping flex layout.
    expect(verifierCss).toMatch(
      /\.ovb-drawer-root\s*\{[^}]*position:\s*fixed;[^}]*z-index:\s*60;/s,
    );
    expect(verifierCss).toMatch(
      /\.ovb-drawer\s*\{[^}]*display:\s*flex;[^}]*flex-direction:\s*column;/s,
    );
    expect(verifierCss).toMatch(/\.ovb-drawer__body\s*\{[^}]*flex:\s*1;[^}]*overflow-y:\s*auto;/s);
  });

  it('synchronizes TrustRootDrawer and ActiveTrustRootStrip with TrustRootProvider activeValidation state transitions', async () => {
    const pendingResolvers: Array<(value: TrustRootValidation) => void> = [];
    const validateTrustRoot = vi.fn(
      () =>
        new Promise<TrustRootValidation>((resolve) => {
          pendingResolvers.push(resolve);
        }),
    );
    const verifyApi: VerifyApi = {
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot,
      dispose: vi.fn(),
    };

    // 1. wasmLoading = true -> both strip and drawer show loading (pending)
    const { container } = render(<ValidationSyncHarness verifyApi={verifyApi} />);
    const getStripStatus = () =>
      container.querySelector<HTMLElement>('[data-testid="sync-strip-status"]');
    const getDrawerStatus = () =>
      container.querySelector<HTMLElement>('[data-testid="trust-root-drawer-active-status"]');

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    expect(getStripStatus()?.className).toContain('ovb-pill--pending');
    expect(getDrawerStatus()?.textContent).toContain(EN.trustRoots.drawer.activeValidating);
    expect(getDrawerStatus()?.className).toContain('ovb-pill--pending');
    expect(validateTrustRoot).toHaveBeenCalledTimes(0);

    // 2. verifyApi arrives -> single provider-level validation runs while both stay in loading
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="set-wasm-ready"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    expect(validateTrustRoot).toHaveBeenCalledTimes(1);
    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    expect(getDrawerStatus()?.textContent).toContain(EN.trustRoots.drawer.activeValidating);

    // 3. Resolve with valid keys -> both transition to valid (verified)
    await act(async () => {
      pendingResolvers.shift()?.({
        ok: true,
        keyCount: 2,
        fingerprints: ['aaaa…1111', 'bbbb…2222'],
        error: null,
      });
      await Promise.resolve();
    });
    await flushMicrotasks();

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(2));
    expect(getStripStatus()?.className).toContain('ovb-pill--verified');
    expect(getDrawerStatus()?.textContent).toContain(EN.trustRoots.drawer.activeWithKeys(2));
    expect(getDrawerStatus()?.className).toContain('ovb-pill--verified');

    // 4. Switch active profile to empty [] -> provider validates once and marks both invalid (error)
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="activate-empty-session-profile"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    expect(validateTrustRoot).toHaveBeenCalledTimes(2);

    await act(async () => {
      pendingResolvers.shift()?.({
        ok: true,
        keyCount: 0,
        fingerprints: [],
        error: null,
      });
      await Promise.resolve();
    });
    await flushMicrotasks();

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);
    expect(getStripStatus()?.className).toContain('ovb-pill--error');
    expect(getDrawerStatus()?.textContent).toContain(EN.trustRoots.drawer.activeInvalid);
    expect(getDrawerStatus()?.className).toContain('ovb-pill--error');

    // 5. verifyApi becomes null -> both transition to unverified (warning)
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="set-wasm-unavailable"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    expect(getStripStatus()?.className).toContain('ovb-pill--warning');
    expect(getDrawerStatus()?.textContent).toContain(EN.trustRoots.summaryBar.unverified);
    expect(getDrawerStatus()?.className).toContain('ovb-pill--warning');
  });

  it('announces_trust_root_validation_transitions_via_aria_live', async () => {
    const pendingResolvers: Array<(value: TrustRootValidation) => void> = [];
    const validateTrustRoot = vi.fn(
      () =>
        new Promise<TrustRootValidation>((resolve) => {
          pendingResolvers.push(resolve);
        }),
    );
    const verifyApi: VerifyApi = {
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot,
      dispose: vi.fn(),
    };

    const { container } = render(<ValidationSyncHarness verifyApi={verifyApi} />);
    const getStripStatus = () =>
      container.querySelector<HTMLElement>('[data-testid="sync-strip-status"]');

    // 1. loading (validating) -> role="status", aria-live="polite", aria-atomic="true"
    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    expect(getStripStatus()?.getAttribute('role')).toBe('status');
    expect(getStripStatus()?.getAttribute('aria-live')).toBe('polite');
    expect(getStripStatus()?.getAttribute('aria-atomic')).toBe('true');

    // 2. valid -> role="status", aria-live="polite", aria-atomic="true"
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="set-wasm-ready"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    await act(async () => {
      pendingResolvers.shift()?.({
        ok: true,
        keyCount: 2,
        fingerprints: ['aaaa…1111', 'bbbb…2222'],
        error: null,
      });
      await Promise.resolve();
    });
    await flushMicrotasks();

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(2));
    expect(getStripStatus()?.getAttribute('role')).toBe('status');
    expect(getStripStatus()?.getAttribute('aria-live')).toBe('polite');
    expect(getStripStatus()?.getAttribute('aria-atomic')).toBe('true');

    // 3. invalid -> role="alert", aria-live="assertive", aria-atomic="true"
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="activate-empty-session-profile"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    await act(async () => {
      pendingResolvers.shift()?.({
        ok: true,
        keyCount: 0,
        fingerprints: [],
        error: null,
      });
      await Promise.resolve();
    });
    await flushMicrotasks();

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);
    expect(getStripStatus()?.getAttribute('role')).toBe('alert');
    expect(getStripStatus()?.getAttribute('aria-live')).toBe('assertive');
    expect(getStripStatus()?.getAttribute('aria-atomic')).toBe('true');

    // 4. unverified -> role="status", aria-live="polite", aria-atomic="true"
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="set-wasm-unavailable"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(getStripStatus()?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    expect(getStripStatus()?.getAttribute('role')).toBe('status');
    expect(getStripStatus()?.getAttribute('aria-live')).toBe('polite');
    expect(getStripStatus()?.getAttribute('aria-atomic')).toBe('true');
  });

  it('renders active session profile in drawer and supports edit, rename, promote, and delete', async () => {
    const KEY_A = '11'.repeat(32);
    const KEY_B = '22'.repeat(32);
    const KEY_C = '33'.repeat(32);

    const verifyApi = createMockVerifyApi(async (json) => {
      const parsed = JSON.parse(json) as string[];
      return {
        ok: true,
        keyCount: parsed.length,
        fingerprints: parsed.map((k) => `${k.slice(0, 4)}…${k.slice(-4)}`),
        error: null,
      };
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <TrustRootProvider verifyApi={verifyApi}>
            <SessionDrawerHarness verifyApi={verifyApi} keyA={KEY_A} keyB={KEY_B} />
          </TrustRootProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Switch to dev-local preset first so previousProfileId is DEV_LOCAL_PRESET_ID.
    click(container.querySelector('[data-testid="select-dev-local"]') as HTMLButtonElement);
    await flushMicrotasks();
    window.localStorage.clear();

    // Create active session profile -> must appear in Session Profiles section without writing localStorage.
    click(container.querySelector('[data-testid="create-session-1"]') as HTMLButtonElement);
    await flushMicrotasks();

    const sessionId =
      container.querySelector('[data-testid="active-profile-id"]')?.textContent ?? '';
    expect(sessionId.startsWith('session-')).toBe(true);
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    const sessionSection = container.querySelector(
      '[data-testid="trust-root-drawer-session-section"]',
    );
    expect(sessionSection).not.toBeNull();
    expect(sessionSection?.textContent).toContain(EN.trustRoots.drawer.sessionSectionTitle);
    expect(
      container.querySelector(`[data-testid="trust-root-session-badge-${sessionId}"]`)?.textContent,
    ).toBe(EN.trustRoots.summaryBar.sessionOnlyBadge);
    expect(
      container.querySelector('[data-testid="trust-root-drawer-active-status"]')?.textContent,
    ).toContain(EN.trustRoots.drawer.activeWithKeys(1));

    // Edit JSON in drawer -> mutates session profile in memory, never writes localStorage.
    click(
      container.querySelector(`[data-testid="trust-root-edit-${sessionId}"]`) as HTMLButtonElement,
    );
    await flushMicrotasks();
    const editorJson = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-drawer-editor-json"]',
    );
    expect(editorJson).not.toBeNull();
    setTextareaValue(editorJson as HTMLTextAreaElement, JSON.stringify([KEY_A, KEY_C]));
    click(
      container.querySelector('[data-testid="trust-root-drawer-editor-save"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(
      JSON.parse(container.querySelector('[data-testid="active-profile-json"]')?.textContent ?? ''),
    ).toEqual([KEY_A, KEY_C]);
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Rename in drawer -> mutates session profile in memory, never writes localStorage.
    click(
      container.querySelector(
        `[data-testid="trust-root-rename-${sessionId}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    const renameInput = container.querySelector<HTMLInputElement>(
      `[data-testid="trust-root-rename-input-${sessionId}"]`,
    );
    expect(renameInput).not.toBeNull();
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      inputSetter?.call(renameInput, 'Renamed Session Root');
      renameInput?.dispatchEvent(new Event('input', { bubbles: true }));
      renameInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    click(
      container.querySelector(
        `[data-testid="trust-root-rename-save-${sessionId}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="active-profile-name"]')?.textContent).toBe(
      'Renamed Session Root',
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Delete active session profile -> requires confirmation modal, then restores previousProfileId (DEV_LOCAL_PRESET_ID).
    click(
      container.querySelector(
        `[data-testid="trust-root-delete-${sessionId}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('1');
    click(
      container.querySelector(
        '[data-testid="trust-root-delete-dialog-confirm"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('0');
    expect(container.querySelector('[data-testid="trust-root-drawer-session-section"]')).toBeNull();
    expect(container.querySelector('[data-testid="active-profile-id"]')?.textContent).toBe(
      DEV_LOCAL_PRESET_ID,
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Create a second session profile and promote it -> moves to customProfiles and persists to storage.
    click(container.querySelector('[data-testid="create-session-2"]') as HTMLButtonElement);
    await flushMicrotasks();
    const session2Id =
      container.querySelector('[data-testid="active-profile-id"]')?.textContent ?? '';
    expect(session2Id.startsWith('session-')).toBe(true);

    click(
      container.querySelector(
        `[data-testid="trust-root-promote-${session2Id}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('0');
    const promotedId =
      container.querySelector('[data-testid="active-profile-id"]')?.textContent ?? '';
    expect(promotedId.startsWith('custom-')).toBe(true);
    const persistedRaw = window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY);
    expect(persistedRaw).not.toBeNull();
    const persisted = JSON.parse(persistedRaw ?? '{}') as {
      activeProfileId: string;
      customProfiles: Array<{ id: string; name: string }>;
    };
    expect(persisted.activeProfileId).toBe(promotedId);
    expect(persisted.customProfiles.map((p) => p.name)).toContain('Promote Root');
  });

  it('gates custom profile deletion behind an accessible confirmation dialog that cancels on Cancel or Escape without closing the drawer and restores focus', async () => {
    const customKey = 'aa'.repeat(32);
    const verifyApi = createMockVerifyApi(async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    }));
    const onCloseDrawer = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <TrustRootProvider verifyApi={verifyApi}>
            <TrustRootDrawer open={true} onClose={onCloseDrawer} verifyApi={verifyApi} />
          </TrustRootProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Create a custom profile via the drawer editor.
    click(container.querySelector('[data-testid="trust-root-drawer-new-btn"]') as HTMLElement);
    await flushMicrotasks();

    const nameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-drawer-editor-name"]',
    );
    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-drawer-editor-json"]',
    );
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      inputSetter?.call(nameInput, 'Critical Audit Root');
      nameInput?.dispatchEvent(new Event('input', { bubbles: true }));
      nameInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    setTextareaValue(jsonTextarea as HTMLTextAreaElement, JSON.stringify([customKey]));
    click(container.querySelector('[data-testid="trust-root-drawer-editor-save"]') as HTMLElement);
    await flushMicrotasks();

    const deleteBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid^="trust-root-delete-custom-"]',
    );
    expect(deleteBtn).not.toBeNull();
    const deleteTestId = deleteBtn?.getAttribute('data-testid') ?? '';
    const profileId = deleteTestId.replace('trust-root-delete-', '');

    // 1. Clicking Delete opens confirmation modal without deleting the profile.
    act(() => {
      deleteBtn?.focus();
    });
    click(deleteBtn as HTMLButtonElement);
    await flushMicrotasks();

    const dialogBackdrop = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-delete-dialog-backdrop"]',
    );
    expect(dialogBackdrop).not.toBeNull();
    expect(dialogBackdrop?.getAttribute('role')).toBe('dialog');
    expect(dialogBackdrop?.getAttribute('aria-modal')).toBe('true');
    expect(
      container.querySelector('[data-testid="trust-root-delete-dialog-name"]')?.textContent,
    ).toBe('Critical Audit Root');
    expect(dialogBackdrop?.textContent).toContain('Critical Audit Root');
    expect(container.querySelector(`[data-testid="trust-root-card-${profileId}"]`)).not.toBeNull();

    // Cancel button receives initial focus inside the modal.
    const cancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-dialog-cancel"]',
    );
    expect(document.activeElement).toBe(cancelBtn);

    // 2. Clicking Cancel closes the dialog, keeps profile intact, keeps drawer open, and restores focus.
    click(cancelBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(container.querySelector(`[data-testid="trust-root-card-${profileId}"]`)).not.toBeNull();
    expect(onCloseDrawer).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(deleteBtn);

    // 3. Re-open and press Escape -> cancels modal only, keeps drawer open, and restores focus.
    click(deleteBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).not.toBeNull();

    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(container.querySelector(`[data-testid="trust-root-card-${profileId}"]`)).not.toBeNull();
    expect(onCloseDrawer).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(deleteBtn);

    // 4. Re-open and click Confirm -> deletes the profile.
    click(deleteBtn as HTMLButtonElement);
    await flushMicrotasks();
    click(
      container.querySelector(
        '[data-testid="trust-root-delete-dialog-confirm"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(container.querySelector(`[data-testid="trust-root-card-${profileId}"]`)).toBeNull();
    expect(onCloseDrawer).not.toHaveBeenCalled();
  });

  it('binds aria-controls to matching dialog and readonly viewer ids for VerifierShell trigger and preset inspect buttons (WCAG 2.2 SC 4.1.2 / 1.3.1)', async () => {
    const { container } = render(<DrawerAriaControlsHarness />);
    await flushMicrotasks();

    const topbarTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(topbarTrigger?.hasAttribute('aria-controls')).toBe(false);
    expect(container.querySelector('#trust-root-drawer')).toBeNull();

    // Open drawer via top-bar trigger -> aria-controls resolves to dialog id
    click(topbarTrigger as HTMLButtonElement);
    await flushMicrotasks();

    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('true');
    expect(topbarTrigger?.getAttribute('aria-controls')).toBe('trust-root-drawer');
    const drawerDialog = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    expect(drawerDialog).not.toBeNull();
    expect(drawerDialog?.getAttribute('role')).toBe('dialog');
    expect(drawerDialog?.getAttribute('id')).toBe('trust-root-drawer');
    expect(document.getElementById(topbarTrigger?.getAttribute('aria-controls') ?? '')).toBe(
      drawerDialog,
    );

    // Active built-in preset starts inspected -> inspect button aria-controls matches readonly viewer id
    const inspectDefaultBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-inspect-${DEFAULT_PRESET_ID}"]`,
    );
    const defaultViewerId = `trust-root-readonly-viewer-${DEFAULT_PRESET_ID}`;
    expect(inspectDefaultBtn?.getAttribute('aria-expanded')).toBe('true');
    expect(inspectDefaultBtn?.getAttribute('aria-controls')).toBe(defaultViewerId);
    const defaultViewer = container.querySelector<HTMLElement>(
      `[data-testid="${defaultViewerId}"]`,
    );
    expect(defaultViewer?.getAttribute('id')).toBe(defaultViewerId);

    // Inactive built-in preset starts collapsed -> no dangling aria-controls until expanded
    const inspectDevBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-inspect-${DEV_LOCAL_PRESET_ID}"]`,
    );
    const devViewerId = `trust-root-readonly-viewer-${DEV_LOCAL_PRESET_ID}`;
    expect(inspectDevBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(inspectDevBtn?.hasAttribute('aria-controls')).toBe(false);

    click(inspectDevBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(inspectDevBtn?.getAttribute('aria-expanded')).toBe('true');
    expect(inspectDevBtn?.getAttribute('aria-controls')).toBe(devViewerId);
    const devViewer = container.querySelector<HTMLElement>(`[data-testid="${devViewerId}"]`);
    expect(devViewer?.getAttribute('id')).toBe(devViewerId);
    expect(inspectDefaultBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(inspectDefaultBtn?.hasAttribute('aria-controls')).toBe(false);

    // Collapsing again removes aria-controls when panel unmounts
    click(inspectDevBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(inspectDevBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(inspectDevBtn?.hasAttribute('aria-controls')).toBe(false);
    expect(container.querySelector(`#${devViewerId}`)).toBeNull();
  });

  it('revokes Blob URL asynchronously when exporting a trust root profile', () => {
    vi.useFakeTimers();
    const createObjectURL = vi.fn(() => 'blob:trust-root-drawer-export');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL,
      revokeObjectURL,
    });
    const downloads: string[] = [];
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function (this: HTMLAnchorElement) {
        downloads.push(this.download);
      });

    try {
      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <TrustRootProvider>
            <ProfileSwitchTrigger />
            <TrustRootDrawer open={true} onClose={vi.fn()} verifyApi={null} />
          </TrustRootProvider>
        </LocaleProvider>,
      );

      const createBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="activate-empty-session-profile"]',
      );
      expect(createBtn).not.toBeNull();
      click(createBtn as HTMLButtonElement);

      const exportBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid^="trust-root-export-"]',
      );
      expect(exportBtn).not.toBeNull();

      click(exportBtn as HTMLButtonElement);

      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(downloads[0]).toMatch(/\.json$/);
      // A revogação não deve ocorrer de forma síncrona no mesmo tick do clique
      expect(revokeObjectURL).not.toHaveBeenCalled();

      vi.runAllTimers();
      expect(revokeObjectURL).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:trust-root-drawer-export');
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });
});
