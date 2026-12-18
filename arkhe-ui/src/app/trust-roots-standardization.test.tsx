import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import type { GgufAttestationReport, ModelInspection } from './gguf-adapter';
import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import { DEFAULT_PRESET_ID, TRUST_ROOT_STORAGE_KEY } from './trust-root-store';
import type { AttestationReport, VerifyApi } from './verify-adapter';

const mocks = vi.hoisted(() => ({
  verifyModelAttestation: vi.fn(),
  pickGgufModelFile: vi.fn(),
  inspectGgufModel: vi.fn(),
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => true,
    subscribeGgufFileDrop: () => () => {},
    pickGgufModelFile: (...args: unknown[]) => mocks.pickGgufModelFile(...args),
    inspectGgufModel: (...args: unknown[]) => mocks.inspectGgufModel(...args),
    verifyModelAttestation: (...args: unknown[]) => mocks.verifyModelAttestation(...args),
  };
});

import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { TrustRootProvider, useTrustRoots } from './TrustRootProvider';
import { TrustRootsView } from './TrustRootsView';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';

const PARTNER_TRUST_ROOT_JSON = JSON.stringify([
  '1111111111111111111111111111111111111111111111111111111111111111',
  '2222222222222222222222222222222222222222222222222222222222222222',
]);

function makeInspection(path: string): ModelInspection {
  return {
    path,
    bytes: 4_680_000_000,
    digest_hex: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    header: {
      ok: true,
      magic_ok: true,
      available_bytes: 4_680_000_000,
      version: 3,
      tensor_count: 291,
      metadata_kv_count: 1,
      error: null,
    },
    metadata_entries: [
      { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
    ],
    metadata_truncated: false,
    metadata_error: null,
  };
}

function makeModel(path = '/models/llama-3-8b-q4.gguf'): GgufSessionModel {
  return {
    id: path,
    inspection: makeInspection(path),
    attestationReport: null,
    attestationError: null,
    attestationJson: VALID_SAMPLE_ATTESTATION_JSON,
    verifiedInputsSnapshot: null,
  };
}

function makeGgufReport(ok = true): GgufAttestationReport {
  return {
    ok,
    header: makeInspection('/models/llama-3-8b-q4.gguf').header,
    model_digest_hex: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    declared_payload_digest_hex: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    link: {
      ok,
      expected_hex: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      computed_hex: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      error: null,
    },
    payload_is_model: false,
    binding_mode: 'streaming_digest',
    attestation: {
      ok,
      sha256: ok,
      signature: ok,
      inclusion: ok,
      quorum: ok,
      error: null,
    },
    error: null,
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

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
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

function GgufHarness({ initialModels }: { initialModels: GgufSessionModel[] }) {
  const { activeProfile } = useTrustRoots();
  const [models, setModels] = useState<GgufSessionModel[]>(initialModels);
  const [selectedId, setSelectedId] = useState<string | null>(initialModels[0]?.id ?? null);

  return (
    <GgufWorkbenchView
      models={models}
      selectedModelId={selectedId}
      onAddOrUpdateModel={(updated) => {
        setModels((prev) => {
          const idx = prev.findIndex((item) => item.id === updated.id);
          if (idx === -1) return [updated, ...prev];
          const next = [...prev];
          next[idx] = updated;
          return next;
        });
        setSelectedId(updated.id);
      }}
      onSelectModel={setSelectedId}
      onRemoveModel={(id) => {
        setModels((prev) => {
          const next = prev.filter((item) => item.id !== id);
          setSelectedId((curr) => (curr === id ? (next[0]?.id ?? null) : curr));
          return next;
        });
      }}
      onClearModels={() => {
        setModels([]);
        setSelectedId(null);
      }}
      defaultTrustRootJson={activeProfile.trustRootJson}
      isNativeAvailable={true}
    />
  );
}

describe('Session trust roots, shared verdict staleness, and GGUF sidebar controls', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('promotes a dropped trust root file to an ephemeral session profile without writing localStorage and passes it to verifyModelAttestation', async () => {
    mocks.verifyModelAttestation.mockResolvedValue({
      kind: 'verified',
      report: makeGgufReport(true),
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <GgufHarness initialModels={[makeModel()]} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushAsync();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();

    const trustRootFile = new File([PARTNER_TRUST_ROOT_JSON], 'partner-roots.json', {
      type: 'application/json',
    });
    Object.defineProperty(trustRootFile, 'text', {
      value: () => Promise.resolve(PARTNER_TRUST_ROOT_JSON),
    });

    await act(async () => {
      Object.defineProperty(fileInput, 'files', {
        value: [trustRootFile],
        configurable: true,
      });
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    // ActiveTrustRootStrip reflects the new ephemeral session profile
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-name"]')?.textContent,
    ).toBe('partner-roots.json');
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-session-badge"]')?.textContent,
    ).toBe('Session only');
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-promote-btn"]'),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-switch-back-btn"]'),
    ).not.toBeNull();

    // Session profile must NOT be written to localStorage
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Verify model attestation uses the session profile JSON (not shadowed by preset)
    click(container.querySelector('[data-testid="btn-verify-gguf-attestation"]') as HTMLElement);
    await flushAsync();

    expect(mocks.verifyModelAttestation).toHaveBeenCalledTimes(1);
    expect(mocks.verifyModelAttestation.mock.calls[0]?.[2]).toBe(PARTNER_TRUST_ROOT_JSON);

    const verdictCard = container.querySelector('[data-testid="gguf-attestation-verdict"]');
    expect(verdictCard).not.toBeNull();
    expect(verdictCard?.getAttribute('data-stale')).toBeNull();

    // Clicking Switch back restores previous profile and marks the verdict stale
    click(
      container.querySelector(
        '[data-testid="gguf-active-trust-root-switch-back-btn"]',
      ) as HTMLButtonElement,
    );
    await flushAsync();

    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-session-badge"]'),
    ).toBeNull();
    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');
    expect(
      container.querySelector('[data-testid="gguf-binding-badge"]')?.getAttribute('data-stale'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="gguf-stale-banner"]')).not.toBeNull();
  });

  it('persists a session profile to localStorage only after clicking Save permanently', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <GgufHarness initialModels={[makeModel()]} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushAsync();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    const trustRootFile = new File([PARTNER_TRUST_ROOT_JSON], 'partner-roots.json', {
      type: 'application/json',
    });
    Object.defineProperty(trustRootFile, 'text', {
      value: () => Promise.resolve(PARTNER_TRUST_ROOT_JSON),
    });

    await act(async () => {
      Object.defineProperty(fileInput, 'files', {
        value: [trustRootFile],
        configurable: true,
      });
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    click(
      container.querySelector(
        '[data-testid="gguf-active-trust-root-promote-btn"]',
      ) as HTMLButtonElement,
    );
    await flushAsync();

    const storedRaw = window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY);
    expect(storedRaw).not.toBeNull();
    const stored = JSON.parse(storedRaw as string) as {
      customProfiles: Array<{ name: string; trustRootJson: string }>;
    };
    expect(stored.customProfiles).toHaveLength(1);
    expect(stored.customProfiles[0]?.name).toBe('partner-roots.json');
    expect(stored.customProfiles[0]?.trustRootJson).toBe(PARTNER_TRUST_ROOT_JSON);
    expect(
      container.querySelector('[data-testid="gguf-active-trust-root-session-badge"]'),
    ).toBeNull();
  });

  it('marks GgufWorkbenchView and LegacyAttestationPanel verdicts stale via shared useVerdictStaleness on edit', async () => {
    mocks.verifyModelAttestation.mockResolvedValue({
      kind: 'verified',
      report: makeGgufReport(true),
    });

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
            <GgufHarness initialModels={[makeModel()]} />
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

    // 1. Verify GGUF attestation then edit textarea
    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    await flushAsync();
    click(container.querySelector('[data-testid="btn-verify-gguf-attestation"]') as HTMLElement);
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    const ggufTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-attestation-json"]',
    );
    expect(ggufTextarea).not.toBeNull();
    setTextareaValue(ggufTextarea as HTMLTextAreaElement, '{"edited":true}');
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');

    // Re-verify via inline banner clears staleness
    click(
      container.querySelector('[data-testid="btn-reverify-gguf-attestation"]') as HTMLButtonElement,
    );
    await flushAsync();
    expect(
      container
        .querySelector('[data-testid="gguf-attestation-verdict"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    // 2. Verify LegacyAttestationPanel then edit attestation textarea
    const legacySubmit = container.querySelector<HTMLButtonElement>(
      '.ovb-legacy button[type="submit"]',
    );
    expect(legacySubmit).not.toBeNull();
    click(legacySubmit as HTMLButtonElement);
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="legacy-attestation-report"]')
        ?.getAttribute('data-stale'),
    ).toBeNull();

    const legacyTextarea = container.querySelector<HTMLTextAreaElement>('#attestation');
    expect(legacyTextarea).not.toBeNull();
    setTextareaValue(legacyTextarea as HTMLTextAreaElement, '{"legacyEdited":true}');
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="legacy-attestation-report"]')
        ?.getAttribute('data-stale'),
    ).toBe('true');
  });

  it('removes individual models and clears the GGUF sidebar without nested button accessibility violations', async () => {
    const modelA = makeModel('/models/llama-3-8b-q4.gguf');
    const modelB = makeModel('/models/qwen-2.5-7b-q5.gguf');

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <GgufHarness initialModels={[modelA, modelB]} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    // Ensure no nested buttons exist inside model selection buttons
    const selectBtn = container.querySelector(
      '[data-testid="gguf-session-item-llama-3-8b-q4.gguf"]',
    );
    expect(selectBtn).not.toBeNull();
    expect(selectBtn?.querySelector('button')).toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    // Remove first model
    click(
      container.querySelector(
        '[data-testid="btn-remove-gguf-model-llama-3-8b-q4.gguf"]',
      ) as HTMLButtonElement,
    );
    await flushAsync();

    expect(container.querySelector('[data-testid="gguf-session-count"]')?.textContent).toBe('1');
    expect(
      container.querySelector('[data-testid="gguf-session-item-llama-3-8b-q4.gguf"]'),
    ).toBeNull();
    expect(
      container.querySelector('[data-testid="gguf-session-item-qwen-2.5-7b-q5.gguf"]'),
    ).not.toBeNull();

    // Clear remaining models
    click(container.querySelector('[data-testid="btn-clear-gguf-models"]') as HTMLButtonElement);
    await flushAsync();

    expect(container.querySelector('[data-testid="gguf-session-count"]')?.textContent).toBe('0');
    expect(container.querySelector('[data-testid="btn-clear-gguf-models"]')).toBeNull();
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
    await flushAsync();

    // Activate temporary session profile
    click(container.querySelector('[data-testid="spawn-session-profile"]') as HTMLButtonElement);
    await flushAsync();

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
    await flushAsync();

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
    await flushAsync();

    expect(container.querySelector('[data-testid="view-active-name"]')?.textContent).toBe(
      'Temp Audit Renamed',
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Delete session profile via TrustRootSelector -> falls back to DEFAULT_PRESET_ID without persisting
    click(container.querySelector('[data-testid="trust-root-delete-btn"]') as HTMLButtonElement);
    await flushAsync();

    expect(container.querySelector('[data-testid="view-active-id"]')?.textContent).toBe(
      DEFAULT_PRESET_ID,
    );
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Spawn again and promote via TrustRootsView banner -> persists to localStorage
    click(container.querySelector('[data-testid="spawn-session-profile"]') as HTMLButtonElement);
    await flushAsync();
    click(container.querySelector('[data-testid="trust-root-promote-btn"]') as HTMLButtonElement);
    await flushAsync();

    const promotedId = container.querySelector('[data-testid="view-active-id"]')?.textContent ?? '';
    expect(promotedId.startsWith('custom-')).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-session-banner"]')).toBeNull();
    expect(window.localStorage.getItem(TRUST_ROOT_STORAGE_KEY)).not.toBeNull();
  });
});
