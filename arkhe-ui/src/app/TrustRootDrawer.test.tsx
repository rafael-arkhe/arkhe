import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { SupportedLocale } from '../i18n/types';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider } from './TrustRootProvider';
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
      trustRootJson: '[]',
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
});
