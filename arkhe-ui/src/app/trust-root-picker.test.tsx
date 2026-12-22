import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { LocaleProvider } from '../i18n';
import { PT_BR } from '../i18n/pt-BR';
import { TrustRootSelector } from './TrustRootSelector';
import {
  BUILT_IN_TRUST_ROOT_PRESETS,
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
  TRUST_ROOT_STORAGE_KEY,
} from './trust-root-store';
import type {
  AttestationReport,
  OvbVerificationReport,
  TrustRootValidation,
} from './verify-protocol';

const mockValidateTrustRoot = vi.fn<(json: string) => Promise<TrustRootValidation>>();
const mockVerifyAttestation = vi.fn<(att: string, tr: string) => Promise<AttestationReport>>();

function defaultMockValidateTrustRoot(json: string): Promise<TrustRootValidation> {
  try {
    const parsed: unknown = JSON.parse(json);
    if (
      !Array.isArray(parsed) ||
      !parsed.every((k) => typeof k === 'string' && /^[0-9a-fA-F]{64}$/.test(k))
    ) {
      return Promise.resolve({
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: 'Chave Ed25519 inválida (esperados 32 bytes em hex).',
      });
    }
    return Promise.resolve({
      ok: true,
      keyCount: parsed.length,
      fingerprints: parsed.map((hex: string) => `${hex.slice(0, 4)}…${hex.slice(-4)}`),
      error: null,
    });
  } catch {
    return Promise.resolve({
      ok: false,
      keyCount: 0,
      fingerprints: [],
      error: 'JSON inválido na raiz de confiança.',
    });
  }
}

const dummyOvbReport: OvbVerificationReport = {
  ok: true,
  verdictKind: 'verified',
  passedPhases: 10,
  totalPhases: 10,
  passedChecks: 44,
  totalChecks: 44,
  phases: [],
  metadata: {
    formatVersion: 2,
    bundleId: 'aaaa1111bbbb2222',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: 'cccc3333dddd4444',
    computedMmrRoot: 'cccc3333dddd4444',
    wasmDigest: null,
    policyDigest: null,
    receiptCount: 12,
    archiveBytes: 1024,
  },
  receipts: [],
  error: null,
};

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(async () => ({
    verifyAttestation: (att: string, tr: string) => mockVerifyAttestation(att, tr),
    validateTrustRoot: (json: string) => mockValidateTrustRoot(json),
    verifyOvbBundle: async () => dummyOvbReport,
    tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
    dispose: () => undefined,
  })),
}));

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function setInputValue(el: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function selectOption(select: HTMLSelectElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function openLegacyMode(): Promise<HTMLElement> {
  const { container } = render(<App />);
  await waitForCondition(
    () =>
      container
        .querySelector('[data-testid="wasm-status-badge"]')
        ?.textContent?.includes('pronto') ?? false,
  );
  const toggleBtn = container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]');
  expect(toggleBtn).not.toBeNull();
  click(toggleBtn as HTMLElement);
  await waitForCondition(
    () => container.querySelector('[data-testid="trust-root-selector"]') !== null,
  );
  return container;
}

describe('Inline TrustRootSelector in legacy verifier form', () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockValidateTrustRoot.mockReset();
    mockValidateTrustRoot.mockImplementation(defaultMockValidateTrustRoot);
    mockVerifyAttestation.mockReset();
    mockVerifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
  });

  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('defaults to Arkhe Official preset, validates keys via WASM, and disables rename/delete', async () => {
    const container = await openLegacyMode();

    await waitForCondition(() =>
      (
        container.querySelector('[data-testid="trust-root-validation-badge"]')?.textContent ?? ''
      ).includes('3 chaves válidas'),
    );

    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select?.value).toBe(DEFAULT_PRESET_ID);
    expect(container.querySelector('[data-testid="trust-root-fingerprints"]')?.textContent).toBe(
      '43a7…fd3c · 66be…473a · 0b51…9f2d',
    );
    expect(container.querySelector('[data-testid="trust-root-kind-badge"]')?.textContent).toBe(
      PT_BR.trustRoots.picker.builtInBadge,
    );

    const renameBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-rename-btn"]',
    );
    const deleteBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-btn"]',
    );
    expect(renameBtn?.disabled).toBe(true);
    expect(deleteBtn?.disabled).toBe(true);

    // Manual JSON editor starts collapsed
    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    const panel = container.querySelector<HTMLElement>('[data-testid="trust-root-manual-panel"]');
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hidden).toBe(true);

    // Expanding shows raw JSON textarea with official keys
    click(toggle as HTMLElement);
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hidden).toBe(false);
    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(textarea?.value).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
  });

  it('switches profiles, re-runs validateTrustRoot, and persists active selection across reload', async () => {
    const container = await openLegacyMode();
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select).not.toBeNull();

    selectOption(select as HTMLSelectElement, DEV_LOCAL_PRESET_ID);

    await waitForCondition(() =>
      (
        container.querySelector('[data-testid="trust-root-fingerprints"]')?.textContent ?? ''
      ).includes('8a88…6f5c'),
    );

    await waitForCondition(() => mockValidateTrustRoot.mock.calls.length > 0);
    expect(mockValidateTrustRoot).toHaveBeenCalled();

    // Simulate reload by unmounting and mounting a fresh App
    cleanupAll();
    const reloaded = await openLegacyMode();
    const reloadedSelect = reloaded.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(reloadedSelect?.value).toBe(DEV_LOCAL_PRESET_ID);
  });

  it('imports a valid .json file, saves a custom profile, supports rename/update/export/delete, and persists across reload', async () => {
    const container = await openLegacyMode();
    const customKey = 'a'.repeat(64);
    const customJson = JSON.stringify([customKey]);
    const file = new File([customJson], 'equipa-auditoria.json', { type: 'application/json' });

    const importInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    );
    expect(importInput).not.toBeNull();

    await act(async () => {
      Object.defineProperty(importInput, 'files', { value: [file], configurable: true });
      importInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-save-form"]') !== null,
    );

    const nameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-name-input"]',
    );
    expect(nameInput?.value).toBe('equipa-auditoria');

    const confirmSaveBtn = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-confirm-save-btn"]',
    );
    click(confirmSaveBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-save-form"]') === null,
    );

    // Custom profile is active and enables Rename & Delete
    const renameBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-rename-btn"]',
    );
    const deleteBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-btn"]',
    );
    expect(renameBtn?.disabled).toBe(false);
    expect(deleteBtn?.disabled).toBe(false);
    expect(container.querySelector('[data-testid="trust-root-fingerprints"]')?.textContent).toBe(
      'aaaa…aaaa',
    );

    // Rename custom profile
    click(renameBtn as HTMLElement);
    const renameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-name-input"]',
    );
    setInputValue(renameInput as HTMLInputElement, 'Auditoria Prod');
    const confirmRenameBtn = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-confirm-rename-btn"]',
    );
    click(confirmRenameBtn as HTMLElement);

    // Verify export triggers download with sanitized filename
    const createObjectUrlSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-url');
    const revokeObjectUrlSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const exportBtn = container.querySelector<HTMLElement>('[data-testid="trust-root-export-btn"]');
    click(exportBtn as HTMLElement);
    expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectUrlSpy).toHaveBeenCalledWith('blob:mock-url');

    // Manual edit + Update profile
    click(
      container.querySelector<HTMLElement>(
        '[data-testid="trust-root-manual-toggle"]',
      ) as HTMLElement,
    );
    const updatedKey = 'b'.repeat(64);
    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    setInputValue(textarea as HTMLTextAreaElement, JSON.stringify([customKey, updatedKey]));
    const updateBtn = container.querySelector<HTMLElement>('[data-testid="trust-root-update-btn"]');
    expect(updateBtn).not.toBeNull();
    click(updateBtn as HTMLElement);

    // Reload and confirm renamed & updated custom profile persists
    cleanupAll();
    const reloaded = await openLegacyMode();
    const reloadedSelect = reloaded.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    const selectedText = reloadedSelect?.selectedOptions[0]?.textContent;
    expect(selectedText).toBe('Auditoria Prod');

    await waitForCondition(() =>
      (
        reloaded.querySelector('[data-testid="trust-root-fingerprints"]')?.textContent ?? ''
      ).includes('bbbb…bbbb'),
    );

    // Delete custom profile requires explicit 2-step inline confirmation
    const activeCustomId = reloadedSelect?.value;
    expect(activeCustomId).not.toBe(DEFAULT_PRESET_ID);

    const reloadedDeleteBtn = reloaded.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-btn"]',
    );
    click(reloadedDeleteBtn as HTMLElement);

    // 1st click does NOT delete the profile; displays inline confirmation with profile name
    expect(
      reloaded.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')?.value,
    ).toBe(activeCustomId);
    const deleteConfirm = reloaded.querySelector<HTMLElement>(
      '[data-testid="trust-root-delete-confirm"]',
    );
    expect(deleteConfirm).not.toBeNull();
    expect(deleteConfirm?.textContent).toContain('Auditoria Prod');

    // Cancelling via button preserves the profile and dismisses confirmation
    const cancelDeleteBtn = reloaded.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-cancel-delete-btn"]',
    );
    expect(cancelDeleteBtn).not.toBeNull();
    click(cancelDeleteBtn as HTMLElement);
    expect(reloaded.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
    expect(
      reloaded.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')?.value,
    ).toBe(activeCustomId);

    // Pressing Escape also cancels and preserves the profile
    click(reloadedDeleteBtn as HTMLElement);
    const deleteConfirmForEscape = reloaded.querySelector<HTMLElement>(
      '[data-testid="trust-root-delete-confirm"]',
    );
    expect(deleteConfirmForEscape).not.toBeNull();
    act(() => {
      deleteConfirmForEscape?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(reloaded.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
    expect(
      reloaded.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')?.value,
    ).toBe(activeCustomId);

    // Only clicking trust-root-confirm-delete-btn removes the profile and falls back to default preset
    click(reloadedDeleteBtn as HTMLElement);
    const confirmDeleteBtn = reloaded.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-confirm-delete-btn"]',
    );
    expect(confirmDeleteBtn).not.toBeNull();
    click(confirmDeleteBtn as HTMLElement);
    expect(reloaded.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
    expect(
      reloaded.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')?.value,
    ).toBe(DEFAULT_PRESET_ID);
  });

  it('rejects an invalid imported .json file via validateTrustRoot and surfaces inline error', async () => {
    const container = await openLegacyMode();
    const badFile = new File(['["not-a-hex-key"]'], 'broken.json', { type: 'application/json' });
    const importInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    );

    await act(async () => {
      Object.defineProperty(importInput, 'files', { value: [badFile], configurable: true });
      importInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-inline-error"]') !== null,
    );
    expect(container.querySelector('[data-testid="trust-root-save-form"]')).toBeNull();
    expect(
      container.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')
        ?.value,
    ).toBe(DEFAULT_PRESET_ID);
  });

  it('offers one-click Save as profile when a trust root file is loaded via FileDropzone', async () => {
    const container = await openLegacyMode();
    const droppedKey = 'c'.repeat(64);
    const file = new File([JSON.stringify([droppedKey])], 'team-root.json', {
      type: 'application/json',
    });

    const dropzoneInput = container.querySelector<HTMLInputElement>('input[type="file"][multiple]');
    expect(dropzoneInput).not.toBeNull();

    await act(async () => {
      Object.defineProperty(dropzoneInput, 'files', { value: [file], configurable: true });
      dropzoneInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-dropzone-save-btn"]') !== null,
    );

    click(
      container.querySelector<HTMLElement>(
        '[data-testid="trust-root-dropzone-save-btn"]',
      ) as HTMLElement,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-dropzone-save-btn"]') === null,
    );

    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select?.selectedOptions[0]?.textContent).toBe('team-root');
  });

  it('surfaces localized notice when localStorage is corrupted and still allows verification', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrupted json');
    const container = await openLegacyMode();

    const notice = container.querySelector('[data-testid="trust-root-storage-notice"]');
    expect(notice?.textContent).toBe(PT_BR.trustRoots.notices.corruptedReset);

    // Verification still works normally
    const form = container.querySelector<HTMLFormElement>('main form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );
    expect(mockVerifyAttestation).toHaveBeenCalledTimes(1);
  });

  it('surfaces localized notice when localStorage is blocked and falls back to default preset', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });

    const container = await openLegacyMode();

    const notice = container.querySelector('[data-testid="trust-root-storage-notice"]');
    expect(notice?.textContent).toBe(PT_BR.trustRoots.notices.storageBlocked);
    expect(
      container.querySelector<HTMLSelectElement>('[data-testid="trust-root-profile-select"]')
        ?.value,
    ).toBe(DEFAULT_PRESET_ID);
  });
});

interface DeleteConfirmTestHarnessProps {
  readonly customProfile: (typeof BUILT_IN_TRUST_ROOT_PRESETS)[number];
  readonly onDeleteProfile: (profileId: string) => void;
  readonly onRegisterSetter: (
    setter: (profile: (typeof BUILT_IN_TRUST_ROOT_PRESETS)[number]) => void,
  ) => void;
}

function DeleteConfirmTestHarness({
  customProfile,
  onDeleteProfile,
  onRegisterSetter,
}: DeleteConfirmTestHarnessProps) {
  const [activeProfile, setActiveProfile] = useState(customProfile);
  onRegisterSetter(setActiveProfile);
  return (
    <LocaleProvider defaultLocale="pt-BR">
      <TrustRootSelector
        builtInPresets={BUILT_IN_TRUST_ROOT_PRESETS}
        customProfiles={[customProfile]}
        activeProfile={activeProfile}
        trustRootJson={activeProfile.trustRootJson}
        trustRootInputId="test-delete-confirm-input"
        validation={{ ok: true, keyCount: 1, fingerprints: ['aaaa…aaaa'], error: null }}
        validating={false}
        storageNotice={null}
        pendingDropzoneProfile={null}
        onSelectProfile={vi.fn()}
        onTrustRootJsonChange={vi.fn()}
        onCreateProfile={vi.fn()}
        onRenameProfile={vi.fn()}
        onUpdateProfileJson={vi.fn()}
        onDeleteProfile={onDeleteProfile}
        onSaveDropzoneProfile={vi.fn()}
      />
    </LocaleProvider>
  );
}

describe('TrustRootSelector hidden file input focus exclusion', () => {
  it('excludes the hidden JSON import input from the keyboard tab order and passes axe-core', async () => {
    const activeProfile = BUILT_IN_TRUST_ROOT_PRESETS[0];
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <TrustRootSelector
          builtInPresets={BUILT_IN_TRUST_ROOT_PRESETS}
          customProfiles={[]}
          activeProfile={activeProfile}
          trustRootJson={activeProfile.trustRootJson}
          trustRootInputId="test-trust-root-input"
          validation={{ ok: true, keyCount: 1, fingerprints: ['abcd…1234'], error: null }}
          validating={false}
          storageNotice={null}
          pendingDropzoneProfile={null}
          onSelectProfile={vi.fn()}
          onTrustRootJsonChange={vi.fn()}
          onCreateProfile={vi.fn()}
          onRenameProfile={vi.fn()}
          onUpdateProfileJson={vi.fn()}
          onDeleteProfile={vi.fn()}
          onSaveDropzoneProfile={vi.fn()}
        />
      </LocaleProvider>,
    );

    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    );
    expect(fileInput).not.toBeNull();
    expect(fileInput?.tabIndex).toBe(-1);
    expect(fileInput?.getAttribute('aria-hidden')).toBe('true');
    expect(fileInput?.className).toContain('hidden');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('requires inline confirmation before calling onDeleteProfile, supports Escape/focus restore, resets on profile change, and passes axe-core', async () => {
    const customProfile = {
      id: 'custom-audit-1',
      name: 'Equipe Auditoria',
      description: 'Perfil customizado de teste',
      trustRootJson: JSON.stringify(['a'.repeat(64)]),
      readonly: false,
    };
    const otherProfile = BUILT_IN_TRUST_ROOT_PRESETS[0];
    const onDeleteProfile = vi.fn();

    let setActiveProfileExternally: ((profile: typeof customProfile) => void) | null = null;
    const { container } = render(
      <DeleteConfirmTestHarness
        customProfile={customProfile}
        onDeleteProfile={onDeleteProfile}
        onRegisterSetter={(setter) => {
          setActiveProfileExternally = setter;
        }}
      />,
    );

    const deleteBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-btn"]',
    );
    expect(deleteBtn).not.toBeNull();
    click(deleteBtn as HTMLElement);

    // Does not call onDeleteProfile on 1st click
    expect(onDeleteProfile).not.toHaveBeenCalled();

    const confirmPanel = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-delete-confirm"]',
    );
    expect(confirmPanel).not.toBeNull();
    expect(confirmPanel?.getAttribute('role')).toBe('alertdialog');
    expect(confirmPanel?.textContent).toContain(
      PT_BR.trustRoots.picker.deleteConfirmPrompt(customProfile.name),
    );

    // Focus moves into the inline confirmation (cancel button) and axe-core passes
    const cancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-cancel-delete-btn"]',
    );
    expect(document.activeElement).toBe(cancelBtn);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    // Escape closes confirmation and restores focus to delete trigger
    act(() => {
      confirmPanel?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
    expect(document.activeElement).toBe(deleteBtn);
    expect(onDeleteProfile).not.toHaveBeenCalled();

    // Switching activeProfile.id automatically resets confirmation state
    click(deleteBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-delete-confirm"]')).not.toBeNull();
    act(() => {
      setActiveProfileExternally?.(otherProfile);
    });
    expect(container.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
    act(() => {
      setActiveProfileExternally?.(customProfile);
    });
    expect(container.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();

    // Explicit confirmation invokes onDeleteProfile with active profile id
    click(deleteBtn as HTMLElement);
    const confirmBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-confirm-delete-btn"]',
    );
    expect(confirmBtn).not.toBeNull();
    click(confirmBtn as HTMLElement);
    expect(onDeleteProfile).toHaveBeenCalledTimes(1);
    expect(onDeleteProfile).toHaveBeenCalledWith(customProfile.id);
    expect(container.querySelector('[data-testid="trust-root-delete-confirm"]')).toBeNull();
  });
});

describe('TrustRootSelector debouncing, AbortSignal cancellation, and validation caching', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
  });

  it('debounces K rapid keystrokes into 1 validateTrustRoot call after 250 ms, aborts in-flight signals on new input/unmount, and caches repeated profiles', async () => {
    vi.useFakeTimers();

    const signals: AbortSignal[] = [];
    const deferreds: Array<{
      resolve: (value: TrustRootValidation) => void;
      reject: (error: unknown) => void;
    }> = [];

    const validateTrustRoot = vi.fn((_json: string, options?: { signal?: AbortSignal }) => {
      if (options?.signal) {
        signals.push(options.signal);
      }
      return new Promise<TrustRootValidation>((resolve, reject) => {
        deferreds.push({ resolve, reject });
      });
    });

    const verifyApi = {
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot,
      dispose: vi.fn(),
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <TrustRootSelector verifyApi={verifyApi} />
      </LocaleProvider>,
    );

    // Initial validation fires after 250 ms debounce
    expect(validateTrustRoot).toHaveBeenCalledTimes(0);
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(validateTrustRoot).toHaveBeenCalledTimes(1);
    await act(async () => {
      deferreds[0].resolve({
        ok: true,
        keyCount: 1,
        fingerprints: ['43a7…fd3c'],
        error: null,
      });
      await Promise.resolve();
    });

    // Open manual JSON editor
    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    expect(toggle).not.toBeNull();
    click(toggle as HTMLElement);

    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(textarea).not.toBeNull();

    // K = 10 rapid keystrokes spaced 20 ms apart (< 250 ms)
    const K = 10;
    for (let i = 1; i <= K; i++) {
      setInputValue(textarea as HTMLTextAreaElement, `["${'a'.repeat(i)}"]`);
      act(() => {
        vi.advanceTimersByTime(20);
      });
    }
    expect(validateTrustRoot).toHaveBeenCalledTimes(1);

    // After 250 ms pause -> exactly 1 debounced call
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(validateTrustRoot).toHaveBeenCalledTimes(2);
    expect(validateTrustRoot).toHaveBeenLastCalledWith(`["${'a'.repeat(K)}"]`, {
      signal: expect.any(AbortSignal),
    });
    expect(signals[1].aborted).toBe(false);

    // Editing while call #2 is in-flight aborts its signal
    setInputValue(textarea as HTMLTextAreaElement, `["${'b'.repeat(64)}"]`);
    expect(signals[1].aborted).toBe(true);

    // Rejecting aborted call with AbortError does not flash an invalid badge
    const abortError = new Error('Aborted');
    abortError.name = 'AbortError';
    await act(async () => {
      deferreds[1].reject(abortError);
      await Promise.resolve();
    });
    expect(
      container.querySelector('[data-testid="trust-root-validation-badge"]')?.textContent,
    ).not.toContain(PT_BR.trustRoots.picker.invalidTrustRoot);

    // Advance 250 ms for call #3 and resolve it
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(validateTrustRoot).toHaveBeenCalledTimes(3);
    await act(async () => {
      deferreds[2].resolve({
        ok: true,
        keyCount: 1,
        fingerprints: ['bbbb…bbbb'],
        error: null,
      });
      await Promise.resolve();
    });

    // Switching back to the already-validated default JSON hits the cache (0 additional calls)
    setInputValue(textarea as HTMLTextAreaElement, OFFICIAL_RELEASE_TRUST_ROOT_JSON);
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(validateTrustRoot).toHaveBeenCalledTimes(3);

    // Triggering a new call and unmounting aborts its signal cleanly
    setInputValue(textarea as HTMLTextAreaElement, `["${'c'.repeat(64)}"]`);
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(validateTrustRoot).toHaveBeenCalledTimes(4);
    expect(signals[3].aborted).toBe(false);
    cleanupAll();
    expect(signals[3].aborted).toBe(true);
  });
});
