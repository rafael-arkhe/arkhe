import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useCallback, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import type { GgufAttestationReport } from './gguf-adapter';
import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import { TrustRootProvider, useTrustRoots } from './TrustRootProvider';
import { TrustRootsView } from './TrustRootsView';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID, TRUST_ROOT_STORAGE_KEY } from './trust-root-store';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import type { AttestationReport, VerifyApi } from './verify-adapter';

const ggufMocks = vi.hoisted(() => ({
  inspectGgufModel: vi.fn(),
  pickGgufModelFile: vi.fn(),
  verifyModelAttestation: vi.fn(),
}));

vi.mock('./gguf-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./gguf-adapter')>();
  return {
    ...actual,
    inspectGgufModel: ggufMocks.inspectGgufModel,
    pickGgufModelFile: ggufMocks.pickGgufModelFile,
    verifyModelAttestation: ggufMocks.verifyModelAttestation,
  };
});

const SAMPLE_DIGEST = 'a'.repeat(64);
const OVERRIDE_TRUST_ROOT_JSON = JSON.stringify(['01'.repeat(32), '02'.repeat(32)]);
const PARTNER_TRUST_ROOT_JSON = JSON.stringify([
  '1111111111111111111111111111111111111111111111111111111111111111',
  '2222222222222222222222222222222222222222222222222222222222222222',
]);
const ATTESTATION_JSON_V1 = JSON.stringify({
  payload_sha256_hex: SAMPLE_DIGEST,
  merkle_root_hex: 'c'.repeat(64),
  signature_hex: 'd'.repeat(128),
});
const ATTESTATION_JSON_V2 = JSON.stringify({
  payload_sha256_hex: 'b'.repeat(64),
  merkle_root_hex: 'e'.repeat(64),
  signature_hex: 'f'.repeat(128),
});

const VALID_REPORT: GgufAttestationReport = {
  ok: true,
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 4096,
    version: 3,
    tensor_count: 12,
    metadata_kv_count: 4,
    error: null,
  },
  model_digest_hex: SAMPLE_DIGEST,
  declared_payload_digest_hex: SAMPLE_DIGEST,
  link: {
    ok: true,
    expected_hex: SAMPLE_DIGEST,
    computed_hex: SAMPLE_DIGEST,
    error: null,
  },
  payload_is_model: true,
  binding_mode: 'full_payload',
  attestation: {
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  },
  error: null,
};

function makeModel(id: string, overrides: Partial<GgufSessionModel> = {}): GgufSessionModel {
  const handle = `gguf-handle-${id}`;
  return {
    id,
    handle,
    inspection: {
      handle,
      path: `/models/${id}`,
      bytes: 4096,
      digest_hex: SAMPLE_DIGEST,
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
    attestationJson: ATTESTATION_JSON_V1,
    trustRootJson: '',
    trustRootOverrideJson: null,
    trustRootOverrideSource: null,
    verifiedSnapshot: null,
    ...overrides,
  };
}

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

function createJsonFile(name: string, content: string): File {
  const file = new File([content], name, { type: 'application/json' });
  Object.defineProperty(file, 'text', {
    configurable: true,
    value: async () => content,
  });
  return file;
}

function dropFilesOnInput(container: HTMLElement, files: File[]): void {
  const input = container.querySelector<HTMLInputElement>(
    '[data-slot="file-dropzone-root"] input[type="file"]',
  );
  if (!input) {
    throw new Error('Expected FileDropZone file input');
  }
  const fileList = {
    length: files.length,
    item: (index: number) => files[index] ?? null,
    [Symbol.iterator]: function* () {
      for (const f of files) yield f;
    },
  } as unknown as FileList;
  for (let i = 0; i < files.length; i++) {
    Object.defineProperty(fileList, i, { value: files[i], enumerable: true });
  }
  Object.defineProperty(input, 'files', {
    configurable: true,
    value: fileList,
  });
  act(() => {
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function createMockVerifyApi(): VerifyApi {
  return {
    verifyAttestation: vi.fn(),
    verifyOvbBundle: vi.fn(),
    tamperOvbReceiptByte: vi.fn(),
    validateTrustRoot: vi.fn(async (json: string) => {
      try {
        const parsed = JSON.parse(json) as unknown;
        const count = Array.isArray(parsed) ? parsed.length : 1;
        return { ok: true, keyCount: count, fingerprints: ['0101…0101'], error: null };
      } catch {
        return { ok: false, keyCount: 0, fingerprints: [], error: 'invalid JSON' };
      }
    }),
    dispose: vi.fn(),
  };
}

function TrustRootsSessionHarness() {
  const { activeProfile, createSessionProfile } = useTrustRoots();
  return (
    <>
      <button
        type="button"
        data-testid="spawn-session-profile"
        onClick={() => createSessionProfile('Temp Audit Root', PARTNER_TRUST_ROOT_JSON, true)}
      >
        Spawn session
      </button>
      <output data-testid="view-active-id">{activeProfile.id}</output>
      <output data-testid="view-active-name">{activeProfile.name}</output>
      <output data-testid="view-active-json">{activeProfile.trustRootJson}</output>
      <TrustRootsView verifyApi={null} />
    </>
  );
}

interface HarnessProps {
  initialModels: GgufSessionModel[];
  initialSelectedId?: string | null;
  verifyApi?: VerifyApi | null;
}

function WorkbenchHarness({ initialModels, initialSelectedId, verifyApi = null }: HarnessProps) {
  const trustRoots = useTrustRoots();
  const [models, setModels] = useState<GgufSessionModel[]>(initialModels);
  const [selectedId, setSelectedId] = useState<string | null>(
    initialSelectedId !== undefined ? initialSelectedId : (initialModels[0]?.id ?? null),
  );

  const handleAddOrUpdate = useCallback((model: GgufSessionModel) => {
    setModels((prev) => {
      const idx = prev.findIndex((m) => m.id === model.id);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = model;
        return next;
      }
      return [...prev, model];
    });
    setSelectedId(model.id);
  }, []);

  const handleRemove = useCallback((id: string) => {
    setModels((prev) => {
      const idx = prev.findIndex((m) => m.id === id);
      if (idx < 0) return prev;
      const next = prev.filter((m) => m.id !== id);
      setSelectedId((curr) => {
        if (curr !== id) return curr;
        const fallback = next[idx] ?? next[idx - 1] ?? null;
        return fallback ? fallback.id : null;
      });
      return next;
    });
  }, []);

  const handleClear = useCallback(() => {
    setModels([]);
    setSelectedId(null);
  }, []);

  return (
    <div>
      <div
        data-testid="trust-root-probe"
        data-active-id={trustRoots.activeProfile.id}
        data-active-name={trustRoots.activeProfile.name}
        data-profile-count={String(trustRoots.presets.length + trustRoots.customProfiles.length)}
      />
      <button
        type="button"
        data-testid="switch-to-dev-profile"
        onClick={() => trustRoots.selectProfile(DEV_LOCAL_PRESET_ID)}
      >
        Switch to dev profile
      </button>
      <GgufWorkbenchView
        models={models}
        selectedModelId={selectedId}
        onAddOrUpdateModel={handleAddOrUpdate}
        onSelectModel={setSelectedId}
        onRemoveModel={handleRemove}
        onClearModels={handleClear}
        defaultTrustRootJson={trustRoots.activeProfile.trustRootJson}
        isNativeAvailable
        verifyApi={verifyApi}
      />
    </div>
  );
}

function renderHarness(props: HarnessProps) {
  return render(
    <LocaleProvider defaultLocale="en">
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <WorkbenchHarness {...props} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>,
  );
}

function SessionProfileStripHarness() {
  const trustRoots = useTrustRoots();
  return (
    <div>
      <button
        type="button"
        data-testid="create-session-profile-btn"
        onClick={() =>
          trustRoots.createSessionProfile('partner-roots.json', OVERRIDE_TRUST_ROOT_JSON, true)
        }
      >
        Create session profile
      </button>
      <ActiveTrustRootStrip testIdPrefix="session-strip" />
    </div>
  );
}

describe('GGUF Workbench trust root overrides, staleness detection, and session controls', () => {
  beforeEach(() => {
    window.localStorage.clear();
    ggufMocks.inspectGgufModel.mockReset();
    ggufMocks.pickGgufModelFile.mockReset();
    ggufMocks.verifyModelAttestation.mockReset();
    ggufMocks.verifyModelAttestation.mockResolvedValue({
      kind: 'verified',
      report: VALID_REPORT,
    });
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('keeps dropped trust root files as a per-model override without mutating TrustRootProvider and passes the override to verifyModelAttestation', async () => {
    const verifyApi = createMockVerifyApi();
    const { container } = renderHarness({
      initialModels: [makeModel('llama-3.gguf')],
      verifyApi,
    });

    // Switch to Attestation tab
    const attestationTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-tab-attestation"]',
    );
    expect(attestationTab).not.toBeNull();
    click(attestationTab as HTMLButtonElement);
    await flushMicrotasks();

    const probeBefore = container.querySelector('[data-testid="trust-root-probe"]');
    const initialCount = probeBefore?.getAttribute('data-profile-count');
    expect(probeBefore?.getAttribute('data-active-id')).toBe(DEFAULT_PRESET_ID);

    // Drop a standalone trust root JSON file
    dropFilesOnInput(container, [
      createJsonFile('custom-signing-root.json', OVERRIDE_TRUST_ROOT_JSON),
    ]);
    await flushMicrotasks();

    // Override strip appears with filename and key count
    const overrideStrip = container.querySelector('[data-testid="gguf-trust-root-override-strip"]');
    expect(overrideStrip).not.toBeNull();
    expect(overrideStrip?.textContent).toContain('custom-signing-root.json');
    expect(overrideStrip?.textContent).toContain('2 valid keys');

    // Global ActiveTrustRootStrip is muted / marked overridden
    const globalStrip = container.querySelector('[data-testid="gguf-active-trust-root-strip"]');
    expect(globalStrip?.getAttribute('data-overridden')).toBe('true');
    expect(globalStrip?.textContent).toContain(EN.app.ggufWorkbench.overrideGlobalMutedLabel);

    // TrustRootProvider active profile was NOT mutated
    const probeAfter = container.querySelector('[data-testid="trust-root-probe"]');
    expect(probeAfter?.getAttribute('data-active-id')).toBe(DEFAULT_PRESET_ID);
    expect(probeAfter?.getAttribute('data-profile-count')).toBe(initialCount);

    // Running verification passes the per-model override JSON, not the global profile JSON
    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-gguf-attestation"]',
    );
    expect(verifyBtn).not.toBeNull();
    click(verifyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(ggufMocks.verifyModelAttestation).toHaveBeenCalledTimes(1);
    expect(ggufMocks.verifyModelAttestation).toHaveBeenCalledWith(
      'gguf-handle-llama-3.gguf',
      ATTESTATION_JSON_V1,
      OVERRIDE_TRUST_ROOT_JSON,
      EN,
    );

    // Dropping a combined attestation + trust-root bundle also sets a per-model override without mutating TrustRootProvider
    const combinedBundle = JSON.stringify({
      attestation: JSON.parse(ATTESTATION_JSON_V2),
      trust_root: ['03'.repeat(32)],
    });
    dropFilesOnInput(container, [createJsonFile('combined-bundle.json', combinedBundle)]);
    await flushMicrotasks();

    const bundleOverrideStrip = container.querySelector(
      '[data-testid="gguf-trust-root-override-strip"]',
    );
    expect(bundleOverrideStrip?.textContent).toContain('combined-bundle.json');
    expect(bundleOverrideStrip?.textContent).toContain('1 valid key');
    expect(
      container.querySelector('[data-testid="trust-root-probe"]')?.getAttribute('data-active-id'),
    ).toBe(DEFAULT_PRESET_ID);
    expect(
      container
        .querySelector('[data-testid="trust-root-probe"]')
        ?.getAttribute('data-profile-count'),
    ).toBe(initialCount);
  });

  it('saves a per-model override to TrustRootProvider when Save to Trust Roots is clicked and clears the override strip', async () => {
    const verifyApi = createMockVerifyApi();
    const { container } = renderHarness({
      initialModels: [makeModel('llama-save.gguf')],
      verifyApi,
    });

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushMicrotasks();

    const initialCount = Number(
      container
        .querySelector('[data-testid="trust-root-probe"]')
        ?.getAttribute('data-profile-count'),
    );

    dropFilesOnInput(container, [
      createJsonFile('release-signing-root.json', OVERRIDE_TRUST_ROOT_JSON),
    ]);
    await flushMicrotasks();

    const saveBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-override-save-btn"]',
    );
    expect(saveBtn).not.toBeNull();
    click(saveBtn as HTMLButtonElement);
    await flushMicrotasks();

    // Override strip is cleared and a new profile is created and activated in TrustRootProvider
    expect(container.querySelector('[data-testid="gguf-trust-root-override-strip"]')).toBeNull();
    const probe = container.querySelector('[data-testid="trust-root-probe"]');
    expect(Number(probe?.getAttribute('data-profile-count'))).toBe(initialCount + 1);
    expect(probe?.getAttribute('data-active-name')).toBe('release-signing-root');
    expect(probe?.getAttribute('data-active-id')).not.toBe(DEFAULT_PRESET_ID);
  });

  it('marks a verdict stale when reverting an override, editing attestation JSON, or switching the global trust root profile, and clears staleness on Re-verify now', async () => {
    const verifyApi = createMockVerifyApi();
    const { container } = renderHarness({
      initialModels: [makeModel('llama-stale.gguf')],
      verifyApi,
    });

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushMicrotasks();

    // 1. Drop override and verify -> fresh verdict (not stale)
    dropFilesOnInput(container, [createJsonFile('override-root.json', OVERRIDE_TRUST_ROOT_JSON)]);
    await flushMicrotasks();

    click(
      container.querySelector('[data-testid="btn-verify-gguf-attestation"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    const verdictBefore = container.querySelector('[data-testid="gguf-attestation-verdict"]');
    expect(verdictBefore).not.toBeNull();
    expect(verdictBefore?.getAttribute('data-stale')).toBeNull();
    expect(
      container.querySelector('[data-testid="gguf-binding-badge"]')?.getAttribute('data-stale'),
    ).toBeNull();

    // 2. Revert to active profile -> clears override and marks verdict stale across all 3 surfaces
    click(container.querySelector('[data-testid="gguf-override-revert-btn"]') as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="gguf-trust-root-override-strip"]')).toBeNull();
    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');
    expect(
      container.querySelector('[data-testid="gguf-binding-badge"]')?.getAttribute('data-stale'),
    ).toBe('true');
    expect(container.querySelector('.gguf-model-item [data-stale="true"]')).not.toBeNull();

    // Re-verify now clears stale state
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-gguf-attestation"]',
    );
    expect(reverifyBtn).not.toBeNull();
    click(reverifyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(ggufMocks.verifyModelAttestation).toHaveBeenCalledTimes(2);
    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    // 3. Editing attestationJson marks verdict stale
    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-attestation-json"]',
    );
    expect(textarea).not.toBeNull();
    setTextareaValue(textarea as HTMLTextAreaElement, ATTESTATION_JSON_V2);
    await flushMicrotasks();

    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');

    // Re-verify clears stale again
    click(
      container.querySelector('[data-testid="btn-reverify-gguf-attestation"]') as HTMLButtonElement,
    );
    await flushMicrotasks();
    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    // 4. Switching global trust root profile marks verdict stale
    click(container.querySelector('[data-testid="switch-to-dev-profile"]') as HTMLButtonElement);
    await flushMicrotasks();

    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');
    expect(
      container.querySelector('[data-testid="gguf-binding-badge"]')?.getAttribute('data-stale'),
    ).toBe('true');
  });

  it('removes individual session models with next-model fallback, clears all models, and passes axe-core with zero violations', async () => {
    const verifyApi = createMockVerifyApi();
    const { container } = renderHarness({
      initialModels: [
        makeModel('alpha.gguf'),
        makeModel('beta.gguf', {
          attestationReport: VALID_REPORT,
          trustRootOverrideJson: OVERRIDE_TRUST_ROOT_JSON,
          trustRootOverrideSource: 'beta-root.json',
          verifiedSnapshot: {
            attestationJson: ATTESTATION_JSON_V2, // mismatched -> stale
            trustRootJson: OVERRIDE_TRUST_ROOT_JSON,
          },
        }),
        makeModel('gamma.gguf'),
      ],
      initialSelectedId: 'beta.gguf',
      verifyApi,
    });

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushMicrotasks();

    // Audit accessibility with sidebar remove/clear buttons, override strip, and stale verdict visible
    const axeResults = await axe.run(container, {
      rules: {
        // jsdom does not compute color contrast reliably without canvas
        'color-contrast': { enabled: false },
      },
    });
    expect(axeResults.violations).toEqual([]);

    // Remove currently selected model (beta.gguf) -> selects next remaining model (gamma.gguf)
    const removeBeta = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-remove-model-beta.gguf"]',
    );
    expect(removeBeta).not.toBeNull();
    // Ensure remove button is NOT nested inside the model selection button
    expect(removeBeta?.closest('.gguf-model-item')).toBeNull();
    click(removeBeta as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelectorAll('.gguf-sidebar__item-row')).toHaveLength(2);
    expect(container.querySelector('.gguf-model-item--active')?.textContent).toContain(
      'gamma.gguf',
    );

    // Remove last model (gamma.gguf) -> falls back to previous model (alpha.gguf)
    click(
      container.querySelector('[data-testid="gguf-remove-model-gamma.gguf"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelectorAll('.gguf-sidebar__item-row')).toHaveLength(1);
    expect(container.querySelector('.gguf-model-item--active')?.textContent).toContain(
      'alpha.gguf',
    );

    // Clear all session models
    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-gguf-models"]',
    );
    expect(clearBtn).not.toBeNull();
    click(clearBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelectorAll('.gguf-sidebar__item-row')).toHaveLength(0);
    expect(container.querySelector('[data-testid="btn-clear-gguf-models"]')).toBeNull();
  });

  it('marks LegacyAttestationPanel verdicts stale via shared useVerdictStaleness on edit', async () => {
    const legacyReport: AttestationReport = {
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    };
    const mockVerifyApi: VerifyApi = {
      verifyAttestation: vi.fn().mockResolvedValue(legacyReport),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot: vi.fn(),
      dispose: vi.fn(),
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <LegacyAttestationPanel
              wasm={{ kind: 'ready', api: mockVerifyApi }}
              initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
              initialTrustRootJson={VALID_SAMPLE_TRUST_ROOT_JSON}
              defaultManualEditorOpen
            />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const legacySubmit = container.querySelector<HTMLButtonElement>(
      '.ovb-legacy button[type="submit"]',
    );
    expect(legacySubmit).not.toBeNull();
    click(legacySubmit as HTMLButtonElement);
    await flushMicrotasks();

    expect(
      container
        .querySelector('[data-testid="legacy-attestation-report"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    const legacyTextarea = container.querySelector<HTMLTextAreaElement>('#attestation');
    expect(legacyTextarea).not.toBeNull();
    setTextareaValue(legacyTextarea as HTMLTextAreaElement, '{"legacyEdited":true}');
    await flushMicrotasks();

    expect(
      container
        .querySelector('[data-testid="legacy-attestation-report"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');
  });

  it('supports ephemeral session profiles in ActiveTrustRootStrip and persists only on Save permanently', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <SessionProfileStripHarness />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    click(container.querySelector('[data-testid="create-session-profile-btn"]') as HTMLElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="session-strip-name"]')?.textContent).toBe(
      'partner-roots.json',
    );
    expect(
      container.querySelector('[data-testid="session-strip-session-badge"]')?.textContent,
    ).toBe('Session only');
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    click(
      container.querySelector('[data-testid="session-strip-promote-btn"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    const storedRaw = window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY);
    expect(storedRaw).not.toBeNull();
    const stored = JSON.parse(storedRaw as string) as {
      customProfiles: Array<{ name: string; trustRootJson: string }>;
    };
    expect(stored.customProfiles).toHaveLength(1);
    expect(stored.customProfiles[0]?.name).toBe('partner-roots.json');
    expect(container.querySelector('[data-testid="session-strip-session-badge"]')).toBeNull();
  });

  it('displays active session profile in TrustRootSelector and TrustRootsView and supports in-memory edit, rename, delete, and promote', async () => {
    const UPDATED_KEY = '33'.repeat(32);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider>
          <TrustRootsSessionHarness />
        </TrustRootProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Activate temporary session profile
    click(container.querySelector('[data-testid="spawn-session-profile"]') as HTMLButtonElement);
    await flushMicrotasks();

    const sessionId = container.querySelector('[data-testid="view-active-id"]')?.textContent ?? '';
    expect(sessionId.startsWith('session-')).toBe(true);
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // TrustRootSelector renders active session profile as selected option
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select?.value).toBe(sessionId);
    expect(
      Array.from(select?.options ?? []).some(
        (opt) => opt.value === sessionId && opt.textContent === 'Temp Audit Root',
      ),
    ).toBe(true);

    // TrustRootsView shows session-only banner and allows live in-memory JSON editing
    expect(container.querySelector('[data-testid="trust-root-session-banner"]')).not.toBeNull();
    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-manager-json"]',
    );
    expect(jsonTextarea?.readOnly).toBe(false);
    setTextareaValue(jsonTextarea as HTMLTextAreaElement, JSON.stringify([UPDATED_KEY]));
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="view-active-json"]')?.textContent).toBe(
      JSON.stringify([UPDATED_KEY]),
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Rename session profile via TrustRootSelector
    click(container.querySelector('[data-testid="trust-root-rename-btn"]') as HTMLButtonElement);
    const nameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-name-input"]',
    );
    expect(nameInput).not.toBeNull();
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      inputSetter?.call(nameInput, 'Temp Audit Renamed');
      nameInput?.dispatchEvent(new Event('input', { bubbles: true }));
      nameInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    click(
      container.querySelector('[data-testid="trust-root-confirm-rename-btn"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="view-active-name"]')?.textContent).toBe(
      'Temp Audit Renamed',
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Delete session profile via TrustRootSelector -> requires confirmation modal, then falls back to DEFAULT_PRESET_ID without persisting
    click(container.querySelector('[data-testid="trust-root-delete-btn"]') as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="view-active-id"]')?.textContent).toBe(sessionId);
    click(
      container.querySelector(
        '[data-testid="trust-root-delete-dialog-confirm"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(container.querySelector('[data-testid="view-active-id"]')?.textContent).toBe(
      DEFAULT_PRESET_ID,
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Spawn again and promote via TrustRootsView banner -> persists to localStorage
    click(container.querySelector('[data-testid="spawn-session-profile"]') as HTMLButtonElement);
    await flushMicrotasks();
    click(container.querySelector('[data-testid="trust-root-promote-btn"]') as HTMLButtonElement);
    await flushMicrotasks();

    const promotedId = container.querySelector('[data-testid="view-active-id"]')?.textContent ?? '';
    expect(promotedId.startsWith('custom-')).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-session-banner"]')).toBeNull();
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).not.toBeNull();
  });
});
