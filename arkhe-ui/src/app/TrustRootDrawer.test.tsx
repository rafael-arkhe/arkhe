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
import { TrustRootsView } from './TrustRootsView';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID } from './trust-root-store';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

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
        <button type="button" data-testid="custom-trigger" onClick={() => setOpen(true)}>
          Manage profiles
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

function SessionHarness({ verifyApi, sessionJson }: { verifyApi: VerifyApi; sessionJson: string }) {
  const { activeProfile, sessionProfiles, customProfiles, createSessionProfile, selectProfile } =
    useTrustRoots();
  const [drawerOpen, setDrawerOpen] = useState(false);

  return (
    <>
      <div data-testid="active-profile-id">{activeProfile.id}</div>
      <div data-testid="active-profile-readonly">{String(activeProfile.readonly)}</div>
      <div data-testid="session-count">{sessionProfiles.length}</div>
      <div data-testid="custom-count">{customProfiles.length}</div>
      <button
        type="button"
        data-testid="select-dev-preset"
        onClick={() => selectProfile(DEV_LOCAL_PRESET_ID)}
      >
        Select dev
      </button>
      <button
        type="button"
        data-testid="create-session-1"
        onClick={() => createSessionProfile('Dropped Session Root', sessionJson, true)}
      >
        Create session 1
      </button>
      <button
        type="button"
        data-testid="create-session-2"
        onClick={() => createSessionProfile('Promotable Session Root', sessionJson, true)}
      >
        Create session 2
      </button>
      <button type="button" data-testid="open-drawer" onClick={() => setDrawerOpen(true)}>
        Open drawer
      </button>
      <TrustRootDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        verifyApi={verifyApi}
      />
      <TrustRootsView verifyApi={verifyApi} />
    </>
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

  it('displays read-only session profile in drawer with inspect, promote, and dismiss actions', async () => {
    const SESSION_KEY = '11'.repeat(32);
    const SESSION_JSON = JSON.stringify([SESSION_KEY]);
    const verifyApi = createMockVerifyApi(async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: ['1111…1111'],
      error: null,
    }));

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <TrustRootProvider verifyApi={verifyApi}>
            <SessionHarness verifyApi={verifyApi} sessionJson={SESSION_JSON} />
          </TrustRootProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Switch to dev-local first so we can verify previousProfileId restoration on dismiss
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="select-dev-preset"]',
      ) as HTMLButtonElement,
    );
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="create-session-1"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    const sessionId1 =
      container.querySelector('[data-testid="active-profile-id"]')?.textContent ?? '';
    expect(sessionId1.startsWith('session-')).toBe(true);
    expect(container.querySelector('[data-testid="active-profile-readonly"]')?.textContent).toBe(
      'true',
    );
    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('1');

    // Verify TrustRootSelector includes active session profile and disables Rename
    const profileSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(profileSelect).not.toBeNull();
    expect(profileSelect?.value).toBe(sessionId1);
    const optionValues = Array.from(profileSelect?.options ?? []).map((opt) => opt.value);
    expect(optionValues).toContain(sessionId1);
    const selectorRenameBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-rename-btn"]',
    );
    expect(selectorRenameBtn?.disabled).toBe(true);

    // Verify TrustRootsView renders session textarea as readOnly with session banner and duplicate action
    const viewTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-manager-json"]',
    );
    expect(viewTextarea?.readOnly).toBe(true);
    expect(
      container.querySelector('[data-testid="trust-root-readonly-banner"]')?.textContent,
    ).toContain(EN.trustRoots.view.sessionReadOnlyNotice);
    expect(container.querySelector('[data-testid="trust-root-duplicate-btn"]')).not.toBeNull();

    // Open drawer and verify Session Profiles section with inspect, export, promote, duplicate, and dismiss
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="open-drawer"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    const sessionSection = container.querySelector('[data-testid="trust-root-session-section"]');
    expect(sessionSection).not.toBeNull();
    expect(sessionSection?.textContent).toContain(EN.trustRoots.drawer.sessionSectionTitle);

    const readonlyTextarea = container.querySelector<HTMLTextAreaElement>(
      `[data-testid="trust-root-readonly-json-${sessionId1}"]`,
    );
    expect(readonlyTextarea).not.toBeNull();
    expect(readonlyTextarea?.readOnly).toBe(true);
    expect(readonlyTextarea?.getAttribute('aria-readonly')).toBe('true');

    expect(
      container.querySelector(`[data-testid="trust-root-readonly-viewer-${sessionId1}"]`)
        ?.textContent,
    ).toContain(EN.trustRoots.drawer.sessionReadOnlyNotice);
    expect(
      container.querySelector(`[data-testid="trust-root-duplicate-${sessionId1}"]`),
    ).not.toBeNull();
    expect(
      container.querySelector(`[data-testid="trust-root-export-${sessionId1}"]`),
    ).not.toBeNull();
    expect(
      container.querySelector(`[data-testid="trust-root-promote-${sessionId1}"]`),
    ).not.toBeNull();
    expect(
      container.querySelector(`[data-testid="trust-root-dismiss-${sessionId1}"]`),
    ).not.toBeNull();
    // No broken edit or rename controls on session profiles
    expect(container.querySelector(`[data-testid="trust-root-edit-${sessionId1}"]`)).toBeNull();
    expect(container.querySelector(`[data-testid="trust-root-rename-${sessionId1}"]`)).toBeNull();

    // Dismiss removes session profile from sessionProfiles and restores previousProfileId
    click(
      container.querySelector<HTMLButtonElement>(
        `[data-testid="trust-root-dismiss-${sessionId1}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('0');
    expect(container.querySelector('[data-testid="trust-root-session-section"]')).toBeNull();
    expect(container.querySelector('[data-testid="active-profile-id"]')?.textContent).toBe(
      DEV_LOCAL_PRESET_ID,
    );

    // Create a second session profile and promote it to a permanent custom profile
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="create-session-2"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    const sessionId2 =
      container.querySelector('[data-testid="active-profile-id"]')?.textContent ?? '';
    expect(sessionId2.startsWith('session-')).toBe(true);

    click(
      container.querySelector<HTMLButtonElement>(
        `[data-testid="trust-root-promote-${sessionId2}"]`,
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="session-count"]')?.textContent).toBe('0');
    expect(container.querySelector('[data-testid="custom-count"]')?.textContent).toBe('1');
    expect(container.querySelector('[data-testid="active-profile-readonly"]')?.textContent).toBe(
      'false',
    );
  });
});
