import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { GgufSessionModel } from './GgufWorkbenchView';
import { DEV_LOCAL_PRESET_ID, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type {
  AttestationReport,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from './verify-adapter';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  validateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  verifyAttestation: vi.fn<(att: string, tr: string) => Promise<AttestationReport>>(),
  verifyOvbBundle: vi.fn<() => Promise<OvbVerificationReport>>(),
  verifyModelAttestation: vi.fn(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => true,
    subscribeGgufFileDrop: () => () => {},
    verifyModelAttestation: (...args: unknown[]) => mocks.verifyModelAttestation(...args),
  };
});

vi.mock('./updater-adapter', async () => {
  const actual = await vi.importActual<typeof import('./updater-adapter')>('./updater-adapter');
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
  };
});

import { App } from './App';
import { DesktopApp } from './DesktopApp';
import { GgufWorkbenchView } from './GgufWorkbenchView';
import { TrustRootProvider } from './TrustRootProvider';
import { TrustRootsView } from './TrustRootsView';

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function makeMockApi(): VerifyApi {
  return {
    verifyAttestation: (att, tr) => mocks.verifyAttestation(att, tr),
    verifyOvbBundle: () => mocks.verifyOvbBundle(),
    tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
    validateTrustRoot: (json) => mocks.validateTrustRoot(json),
    dispose: vi.fn(),
  };
}

describe('Trust Roots tab standardization and TrustRootDrawer retirement', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    mocks.validateTrustRoot.mockImplementation(async (json: string) => {
      if (json.includes('invalid')) {
        return {
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: 'invalid hex key at index 0',
        };
      }
      return {
        ok: true,
        keyCount: 4,
        fingerprints: ['43a7…fd3c'],
        error: null,
      };
    });
    mocks.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    mocks.verifyOvbBundle.mockResolvedValue({
      ok: true,
      verdictKind: 'verified',
      passedPhases: 10,
      totalPhases: 10,
      passedChecks: 44,
      totalChecks: 44,
      phases: [],
      receipts: [],
      metadata: {
        bundleId: 'demo-bundle',
        formatVersion: 1,
        algorithm: 'ML-DSA-65',
        mmrRoot: '00'.repeat(32),
        computedMmrRoot: '00'.repeat(32),
        wasmDigest: '11'.repeat(32),
        policyDigest: '22'.repeat(32),
        receiptCount: 1,
        archiveBytes: 512,
      },
      error: null,
    });
    mocks.loadVerify.mockResolvedValue(makeMockApi());
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('routes Web App top-bar pill and Legacy summary strip to Trust Roots tab without a drawer or duplicate #trust-root textarea', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Top-bar pill does not announce dialog popup and switches directly to Trust Roots tab
    const topbarPill = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarPill).not.toBeNull();
    expect(topbarPill?.getAttribute('aria-haspopup')).toBeNull();
    expect(topbarPill?.getAttribute('aria-expanded')).toBeNull();

    click(topbarPill as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="nav-tab-trust-roots"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="trust-roots-view"]')).not.toBeNull();

    // Switch to Legacy JSON tab: compact summary strip is rendered and raw #trust-root textarea is hidden
    click(container.querySelector('[data-testid="nav-tab-legacy-json"]') as HTMLElement);
    await flushMicrotasks();

    expect(container.querySelector('#trust-root')).toBeNull();
    const legacyStrip = container.querySelector('[data-testid="legacy-active-trust-root-strip"]');
    expect(legacyStrip).not.toBeNull();
    expect(legacyStrip?.textContent).toContain(EN.trustRoots.presets.officialName);

    // Clicking Manage profiles in Legacy JSON navigates to Trust Roots tab
    const legacyManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="legacy-active-trust-root-manage-btn"]',
    );
    expect(legacyManageBtn).not.toBeNull();
    click(legacyManageBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(
      container.querySelector('[data-testid="nav-tab-trust-roots"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
  });

  it('routes DesktopApp top-bar pill and Legacy summary strip to Trust Roots tab and hides duplicate #trust-root textarea', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const topbarPill = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarPill).not.toBeNull();
    expect(topbarPill?.getAttribute('aria-haspopup')).toBeNull();

    click(topbarPill as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="nav-tab-trust-roots"]')?.getAttribute('aria-selected'),
    ).toBe('true');

    // Switch to Legacy JSON tab -> manual editor is open by default, yet #trust-root is absent
    click(container.querySelector('[data-testid="nav-tab-legacy-json"]') as HTMLElement);
    await flushMicrotasks();

    expect(container.querySelector('#attestation')).not.toBeNull();
    expect(container.querySelector('#trust-root')).toBeNull();
    expect(
      container.querySelector('[data-testid="legacy-active-trust-root-strip"]'),
    ).not.toBeNull();
  });

  it.each([
    ['en', EN],
    ['pt-BR', PT_BR],
    ['pt-PT', PT_PT],
  ] as const)(
    'locks #trust-root-manager-json on built-in presets, duplicates via createProfile, and formats errors via DiagnosticText (%s)',
    async (locale, catalog) => {
      const api = makeMockApi();
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <ThemeProvider>
            <TrustRootProvider>
              <TrustRootsView verifyApi={api} />
            </TrustRootProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );
      await flushMicrotasks();

      const textarea = container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json');
      expect(textarea).not.toBeNull();
      expect(textarea?.readOnly).toBe(true);

      const banner = container.querySelector('[data-testid="trust-root-readonly-banner"]');
      expect(banner).not.toBeNull();
      expect(banner?.textContent).toContain(catalog.trustRoots.view.readOnlyNotice);

      const duplicateBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-duplicate-btn"]',
      );
      expect(duplicateBtn?.textContent).toContain(catalog.trustRoots.view.duplicateButton);

      // Attempting to edit while read-only does not mutate the value
      const originalValue = textarea?.value;
      setTextareaValue(textarea as HTMLTextAreaElement, '{invalid');
      expect(textarea?.value).toBe(originalValue);

      // Accessibility check in read-only preset state
      const readOnlyAxe = await axe.run(container);
      expect(readOnlyAxe.violations).toEqual([]);

      // Clicking Duplicate as custom profile creates, activates, and unlocks the editor
      click(duplicateBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(container.querySelector('[data-testid="trust-root-readonly-banner"]')).toBeNull();
      expect(textarea?.readOnly).toBe(false);
      expect(textarea?.value).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

      const select = container.querySelector<HTMLSelectElement>(
        '[data-testid="trust-root-profile-select"]',
      );
      const selectedOption = select?.selectedOptions[0];
      expect(selectedOption?.textContent).toBe(
        catalog.trustRoots.view.duplicateProfileName(catalog.trustRoots.presets.officialName),
      );

      // Typing invalid JSON now triggers debounced WASM validation rendered via DiagnosticText
      setTextareaValue(textarea as HTMLTextAreaElement, '{invalid');
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 300));
      });
      await flushMicrotasks();

      const errorEl = container.querySelector('#trust-root-manager-json-error');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.getAttribute('role')).toBe('alert');
      expect(errorEl?.textContent).toBe(
        catalog.app.desktop.trustRootUi.invalidError('invalid hex key at index 0'),
      );
      if (locale !== 'en') {
        const langSpan = errorEl?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(langSpan?.textContent).toBe('invalid hex key at index 0');
      }
    },
  );

  it('replaces GgufWorkbenchView trust root textarea with compact summary strip bound to active profile', async () => {
    const onOpenTrustRoots = vi.fn();
    mocks.verifyModelAttestation.mockResolvedValue({
      kind: 'verified',
      report: {
        ok: true,
        binding_mode: 'full_payload',
        model_digest_matches: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      },
    });

    const sampleModel: GgufSessionModel = {
      id: '/models/demo.gguf',
      inspection: {
        path: '/models/demo.gguf',
        bytes: 4096,
        digest_hex: 'a'.repeat(64),
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 4096,
          version: 3,
          tensor_count: 12,
          metadata_kv_count: 4,
          error: null,
        },
        metadata_entries: [],
        metadata_truncated: false,
        metadata_error: null,
      },
      attestationReport: null,
      attestationError: null,
      attestationJson: '{"payload":"ok"}',
      trustRootJson: '[]',
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <GgufWorkbenchView
                models={[sampleModel]}
                selectedModelId={sampleModel.id}
                onAddOrUpdateModel={vi.fn()}
                onSelectModel={vi.fn()}
                defaultTrustRootJson={OFFICIAL_RELEASE_TRUST_ROOT_JSON}
                verifyApi={makeMockApi()}
                onOpenTrustRoots={onOpenTrustRoots}
                isNativeAvailable={true}
              />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Open Attestation tab inside GGUF workbench
    const attestationTab = Array.from(
      container.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
    ).find((btn) => btn.textContent?.includes(EN.app.ggufWorkbench.tabAttestation));
    expect(attestationTab).toBeDefined();
    click(attestationTab as HTMLButtonElement);
    await flushMicrotasks();

    // Duplicate standalone textarea is gone; compact summary strip is rendered
    expect(container.querySelector('[data-testid="gguf-trust-root-json"]')).toBeNull();
    const strip = container.querySelector('[data-testid="gguf-active-trust-root-strip"]');
    expect(strip).not.toBeNull();
    expect(strip?.textContent).toContain(EN.trustRoots.presets.officialName);

    // Manage profiles button invokes onOpenTrustRoots
    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-active-trust-root-manage-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLButtonElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);

    // Submitting model attestation verification passes the active profile trustRootJson
    const form = container.querySelector<HTMLFormElement>('.gguf-attestation__form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect(mocks.verifyModelAttestation).toHaveBeenCalledWith(
      '/models/demo.gguf',
      '{"payload":"ok"}',
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
      expect.anything(),
    );
  });

  it('preserves OvbVerifierPanel DOM state via keepMounted when switching to Trust Roots and returning', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const dropzoneBefore = container.querySelector('[data-testid="ovb-dropzone"]');
    expect(dropzoneBefore).not.toBeNull();

    // Switch to Trust Roots tab via topbar pill
    click(container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement);
    await flushMicrotasks();

    // OVB panel remains mounted in the DOM (hidden) so loaded files are preserved
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).toBe(dropzoneBefore);

    // Switch back to Verifier tab -> exact same DOM node is still mounted
    click(container.querySelector('[data-testid="nav-tab-ovb"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).toBe(dropzoneBefore);
  });

  it('allows switching back to dev-local preset from a duplicated custom profile', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <TrustRootProvider>
            <TrustRootsView verifyApi={makeMockApi()} />
          </TrustRootProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    click(container.querySelector('[data-testid="trust-root-duplicate-btn"]') as HTMLElement);
    await flushMicrotasks();

    const textarea = container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json');
    expect(textarea?.readOnly).toBe(false);

    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    act(() => {
      if (select) {
        select.value = DEV_LOCAL_PRESET_ID;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await flushMicrotasks();

    expect(textarea?.readOnly).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-readonly-banner"]')).not.toBeNull();
  });
});
