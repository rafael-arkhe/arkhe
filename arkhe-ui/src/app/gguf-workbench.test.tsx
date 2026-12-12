import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';

const adapterMocks = vi.hoisted(() => ({
  nativeInspectionAvailable: vi.fn<() => boolean>(),
  pickGgufModelFile: vi.fn(),
  inspectGgufModel: vi.fn(),
  subscribeGgufFileDrop: vi.fn(() => () => {}),
  verifyModelAttestation: vi.fn(),
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: adapterMocks.nativeInspectionAvailable,
    pickGgufModelFile: adapterMocks.pickGgufModelFile,
    inspectGgufModel: adapterMocks.inspectGgufModel,
    subscribeGgufFileDrop: adapterMocks.subscribeGgufFileDrop,
    verifyModelAttestation: adapterMocks.verifyModelAttestation,
  };
});

import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import type { GgufAttestationReport, ModelInspection } from './gguf-adapter';

const MODEL_SMALL: ModelInspection = {
  path: '/models/arkhe-small-q4.gguf',
  bytes: 64 * 1024 * 1024,
  digest_hex: '11'.repeat(32),
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 64 * 1024 * 1024,
    version: 3,
    tensor_count: 142,
    metadata_kv_count: 3,
    error: null,
  },
  metadata_entries: [
    { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
    { key: 'llama.context_length', value_type: 'uint32', value: '8192', truncated: false },
    { key: 'tokenizer.ggml.model', value_type: 'string', value: 'gpt2', truncated: false },
  ],
  metadata_truncated: false,
  metadata_error: null,
};

const MODEL_LARGE: ModelInspection = {
  path: '/models/llama-3-8b-q4_k_m.gguf',
  bytes: 4_800_000_000,
  digest_hex: '22'.repeat(32),
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 4_800_000_000,
    version: 3,
    tensor_count: 291,
    metadata_kv_count: 1200,
    error: null,
  },
  metadata_entries: [
    { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
    { key: 'general.name', value_type: 'string', value: 'Llama-3-8B-Instruct', truncated: false },
    { key: 'general.description', value_type: 'string', value: 'Long text…', truncated: true },
  ],
  metadata_truncated: true,
  metadata_error: null,
};

const STREAMING_REPORT: GgufAttestationReport = {
  ok: true,
  header: MODEL_LARGE.header,
  model_digest_hex: MODEL_LARGE.digest_hex,
  declared_payload_digest_hex: MODEL_LARGE.digest_hex,
  link: {
    ok: true,
    expected_hex: MODEL_LARGE.digest_hex,
    computed_hex: MODEL_LARGE.digest_hex,
    error: null,
  },
  payload_is_model: false,
  binding_mode: 'streaming_digest',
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

function Harness({
  initialModels = [],
  isNativeAvailable = true,
  locale = 'en',
}: {
  initialModels?: GgufSessionModel[];
  isNativeAvailable?: boolean;
  locale?: 'pt-BR' | 'pt-PT' | 'en';
}) {
  const [models, setModels] = useState<GgufSessionModel[]>(initialModels);
  const [selectedId, setSelectedId] = useState<string | null>(initialModels[0]?.id ?? null);

  return (
    <LocaleProvider defaultLocale={locale}>
      <LiveAnnouncerProvider>
        <GgufWorkbenchView
          models={models}
          selectedModelId={selectedId}
          onAddOrUpdateModel={(next) => {
            setModels((prev) => {
              const idx = prev.findIndex((item) => item.id === next.id);
              if (idx >= 0) {
                const copy = [...prev];
                copy[idx] = next;
                return copy;
              }
              return [next, ...prev];
            });
          }}
          onSelectModel={setSelectedId}
          defaultTrustRootJson='["aa"]'
          isNativeAvailable={isNativeAvailable}
        />
      </LiveAnnouncerProvider>
    </LocaleProvider>
  );
}

function byTestId(container: HTMLElement, id: string): HTMLElement {
  const el = container.querySelector<HTMLElement>(`[data-testid="${id}"]`);
  if (!el) throw new Error(`Element with data-testid="${id}" not found`);
  return el;
}

function setInputValue(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

let unmountCurrent: (() => void) | null = null;

beforeEach(() => {
  vi.clearAllMocks();
  adapterMocks.nativeInspectionAvailable.mockReturnValue(true);
});

afterEach(() => {
  unmountCurrent?.();
  unmountCurrent = null;
});

describe('GgufWorkbenchView', () => {
  it('renders graceful desktop-required fallback in browser mode', () => {
    const view = render(<Harness isNativeAvailable={false} />);
    unmountCurrent = view.unmount;

    expect(byTestId(view.container, 'gguf-browser-fallback')).toBeTruthy();
    const inspectBtn = byTestId(view.container, 'btn-inspect-gguf') as HTMLButtonElement;
    expect(inspectBtn.disabled).toBe(true);
  });

  it('supports inspecting multiple models, switching session items, and searching metadata KV', async () => {
    adapterMocks.pickGgufModelFile
      .mockResolvedValueOnce({ kind: 'selected', path: MODEL_SMALL.path })
      .mockResolvedValueOnce({ kind: 'selected', path: MODEL_LARGE.path });
    adapterMocks.inspectGgufModel
      .mockResolvedValueOnce({ kind: 'inspected', inspection: MODEL_SMALL })
      .mockResolvedValueOnce({ kind: 'inspected', inspection: MODEL_LARGE });

    const view = render(<Harness />);
    unmountCurrent = view.unmount;

    expect(byTestId(view.container, 'gguf-empty-state')).toBeTruthy();

    click(byTestId(view.container, 'btn-inspect-gguf'));
    await flushMicrotasks();
    expect(byTestId(view.container, 'gguf-active-model-name').textContent).toContain(
      'arkhe-small-q4.gguf',
    );

    click(byTestId(view.container, 'btn-inspect-gguf'));
    await flushMicrotasks();
    expect(byTestId(view.container, 'gguf-active-model-name').textContent).toContain(
      'llama-3-8b-q4_k_m.gguf',
    );
    expect(byTestId(view.container, 'gguf-session-count').textContent).toBe('2');

    // Open Metadata KV tab and verify truncation notice + search filtering
    click(byTestId(view.container, 'gguf-tab-metadata'));
    const tableWrap = view.container.querySelector<HTMLElement>('.gguf-table-wrap');
    expect(tableWrap).not.toBeNull();
    expect(tableWrap?.tabIndex).toBe(0);
    expect(tableWrap?.getAttribute('role')).toBe('region');
    expect(tableWrap?.getAttribute('aria-label')).toBeTruthy();

    expect(byTestId(view.container, 'gguf-kv-truncated-notice')).toBeTruthy();
    expect(byTestId(view.container, 'gguf-kv-count-summary').textContent).toContain(
      'Showing 3 of 3 entries',
    );

    setInputValue(byTestId(view.container, 'gguf-kv-search') as HTMLInputElement, 'Instruct');
    expect(byTestId(view.container, 'gguf-kv-count-summary').textContent).toContain(
      'Showing 1 of 3 entries',
    );

    // Switch back to first model in session sidebar
    click(byTestId(view.container, 'gguf-session-item-arkhe-small-q4.gguf'));
    expect(byTestId(view.container, 'gguf-active-model-name').textContent).toContain(
      'arkhe-small-q4.gguf',
    );
    expect(view.container.querySelector('[data-testid="gguf-kv-truncated-notice"]')).toBeNull();
  });

  it('verifies streaming_digest attestation for >256 MiB models and displays binding mode badge', async () => {
    adapterMocks.verifyModelAttestation.mockResolvedValueOnce({
      kind: 'verified',
      report: STREAMING_REPORT,
    });

    const view = render(
      <Harness
        initialModels={[
          {
            id: MODEL_LARGE.path,
            inspection: MODEL_LARGE,
            attestationReport: null,
            attestationError: null,
            attestationJson: '{"payload_sha256_hex":"22"}',
            trustRootJson: '["aa"]',
          },
        ]}
      />,
    );
    unmountCurrent = view.unmount;

    click(byTestId(view.container, 'gguf-tab-attestation'));
    click(byTestId(view.container, 'btn-verify-gguf-attestation'));
    await flushMicrotasks();

    expect(byTestId(view.container, 'gguf-attestation-verdict')).toBeTruthy();
    expect(byTestId(view.container, 'gguf-binding-badge').textContent).toContain(
      'Streaming digest binding',
    );
    expect(byTestId(view.container, 'gguf-verdict-binding-mode').textContent).toContain(
      'Streaming digest (over 256 MiB)',
    );
  });

  it('supports shared Tabs ARIA links, roving tabIndex, arrow-key navigation, and LiveAnnouncerProvider attestation verdict announcements', async () => {
    adapterMocks.verifyModelAttestation.mockResolvedValueOnce({
      kind: 'verified',
      report: STREAMING_REPORT,
    });

    const view = render(
      <Harness
        initialModels={[
          {
            id: MODEL_LARGE.path,
            inspection: MODEL_LARGE,
            attestationReport: null,
            attestationError: null,
            attestationJson: '{"payload_sha256_hex":"22"}',
            trustRootJson: '["aa"]',
          },
        ]}
      />,
    );
    unmountCurrent = view.unmount;

    const tabOverview = byTestId(view.container, 'gguf-tab-overview') as HTMLButtonElement;
    const tabMetadata = byTestId(view.container, 'gguf-tab-metadata') as HTMLButtonElement;
    const tabAttestation = byTestId(view.container, 'gguf-tab-attestation') as HTMLButtonElement;

    expect(tabOverview.id).toBe('gguf-tab-overview');
    expect(tabOverview.getAttribute('aria-controls')).toBe('gguf-panel-overview');
    expect(tabOverview.tabIndex).toBe(0);
    expect(tabMetadata.tabIndex).toBe(-1);
    expect(tabAttestation.tabIndex).toBe(-1);

    const overviewPanel = view.container.querySelector<HTMLDivElement>('#gguf-panel-overview');
    expect(overviewPanel?.getAttribute('role')).toBe('tabpanel');
    expect(overviewPanel?.getAttribute('aria-labelledby')).toBe('gguf-tab-overview');

    // Keyboard navigation: ArrowRight -> metadata, End -> attestation, Home -> overview
    tabOverview.focus();
    act(() => {
      tabOverview.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(tabMetadata);
    expect(tabMetadata.getAttribute('aria-selected')).toBe('true');
    expect(tabMetadata.tabIndex).toBe(0);

    act(() => {
      tabMetadata.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(tabAttestation);
    expect(tabAttestation.getAttribute('aria-selected')).toBe('true');

    // Submit attestation and verify polite announcement without moving focus
    const verifyBtn = byTestId(view.container, 'btn-verify-gguf-attestation') as HTMLButtonElement;
    verifyBtn.focus();
    click(verifyBtn);
    await flushMicrotasks();

    expect(document.activeElement).toBe(verifyBtn);
    const polite = view.container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('Model and attestation verified');
  });
});
