import { LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { MessageCatalog } from '../i18n/types';
import type {
  FilePickResult,
  GgufAttestationReport,
  GgufFileDropHandlers,
  InspectGgufOptions,
  InspectionResult,
  ModelAttestationResult,
  ModelInspection,
} from './gguf-adapter';
import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import type { VerifyApi } from './verify-adapter';

const mocks = vi.hoisted(() => ({
  nativeInspectionAvailable: vi.fn<() => boolean>(),
  pickGgufModelFile: vi.fn<() => Promise<FilePickResult>>(),
  subscribeGgufFileDrop: vi.fn<(handlers: GgufFileDropHandlers) => () => void>(),
  inspectGgufModel:
    vi.fn<(path: string, options?: InspectGgufOptions) => Promise<InspectionResult>>(),
  verifyModelAttestation:
    vi.fn<
      (
        path: string,
        attestationJson: string,
        trustRootJson: string,
        catalog?: MessageCatalog,
      ) => Promise<ModelAttestationResult>
    >(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  copyTextToClipboard: vi.fn<(text: string) => Promise<boolean>>(),
}));

vi.mock('./gguf-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./gguf-adapter')>();
  return {
    ...actual,
    nativeInspectionAvailable: () => mocks.nativeInspectionAvailable(),
    pickGgufModelFile: () => mocks.pickGgufModelFile(),
    subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) =>
      mocks.subscribeGgufFileDrop(handlers),
    inspectGgufModel: (path: string, options?: InspectGgufOptions) =>
      mocks.inspectGgufModel(path, options),
    verifyModelAttestation: (
      path: string,
      attestationJson: string,
      trustRootJson: string,
      catalog?: MessageCatalog,
    ) => mocks.verifyModelAttestation(path, attestationJson, trustRootJson, catalog),
  };
});

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./ovb-report-export', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./ovb-report-export')>();
  return {
    ...actual,
    copyTextToClipboard: (text: string) => mocks.copyTextToClipboard(text),
  };
});

import { App } from './App';
import { GgufInspectionView, MAX_VERIFY_MODEL_BYTES } from './GgufInspectionView';

const SAMPLE_DIGEST = '8f4e2a91c0d3b7e6543210fedcba9876543210fedcba9876543210ffa194f02b';

const SAMPLE_INSPECTION: ModelInspection = {
  path: '/models/llama-3.2-3b-instruct-q4_k_m.gguf',
  bytes: 128 * 1024 * 1024,
  digest_hex: SAMPLE_DIGEST,
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 128 * 1024 * 1024,
    version: 3,
    tensor_count: 254,
    metadata_kv_count: 28,
    error: null,
  },
};

const SAMPLE_ATTESTATION_REPORT: GgufAttestationReport = {
  ok: true,
  header: SAMPLE_INSPECTION.header,
  model_digest_hex: SAMPLE_DIGEST,
  declared_payload_digest_hex: SAMPLE_DIGEST,
  link: {
    ok: true,
    expected_hex: SAMPLE_DIGEST,
    computed_hex: SAMPLE_DIGEST,
    error: null,
  },
  payload_is_model: true,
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

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  act(() => {
    setter?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function submitForm(form: HTMLFormElement): void {
  act(() => {
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
}

describe('App GGUF navigation mode & GgufInspectionView', () => {
  let unlistenMock: ReturnType<typeof vi.fn>;
  let capturedDropHandlers: GgufFileDropHandlers | null;

  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    unlistenMock = vi.fn();
    capturedDropHandlers = null;

    mocks.nativeInspectionAvailable.mockReturnValue(true);
    mocks.subscribeGgufFileDrop.mockImplementation((handlers) => {
      capturedDropHandlers = handlers;
      return unlistenMock;
    });
    mocks.loadVerify.mockReturnValue(new Promise<VerifyApi>(() => {}));
    mocks.copyTextToClipboard.mockResolvedValue(true);
  });

  afterEach(() => {
    cleanupAll();
  });

  it('switches to GGUF Model tab from top nav, sets aria-current="page", and unsubscribes file drops on exit', () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <App />
      </LocaleProvider>,
    );

    const ovbNav = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const ggufNav = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    const legacyNav = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );

    expect(ovbNav).not.toBeNull();
    expect(ggufNav).not.toBeNull();
    expect(legacyNav).not.toBeNull();
    expect(ggufNav?.textContent).toBe(PT_BR.app.workflows.gguf.navLabel);
    expect(ggufNav?.getAttribute('aria-current')).toBeNull();
    expect(mocks.subscribeGgufFileDrop).not.toHaveBeenCalled();

    click(ggufNav as HTMLButtonElement);

    expect(ggufNav?.getAttribute('aria-current')).toBe('page');
    expect(container.querySelector('h1')?.textContent).toBe(PT_BR.app.workflows.gguf.title);
    expect(container.querySelector('[data-testid="gguf-inspection-view"]')).not.toBeNull();
    expect(mocks.subscribeGgufFileDrop).toHaveBeenCalledTimes(1);
    expect(unlistenMock).not.toHaveBeenCalled();

    // Leaving GGUF tab must unsubscribe native file drop handler
    click(ovbNav as HTMLButtonElement);
    expect(unlistenMock).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="gguf-inspection-view"]')).toBeNull();
  });

  it('inspects a local .gguf file via native file picker and copies full SHA-256 digest', async () => {
    mocks.pickGgufModelFile.mockResolvedValue({
      kind: 'selected',
      path: SAMPLE_INSPECTION.path,
    });
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'inspected',
      inspection: SAMPLE_INSPECTION,
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    const chooseBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-choose-gguf"]');
    expect(chooseBtn).not.toBeNull();
    click(chooseBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mocks.pickGgufModelFile).toHaveBeenCalledTimes(1);
    expect(mocks.inspectGgufModel).toHaveBeenCalledWith(
      SAMPLE_INSPECTION.path,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    expect(
      container.querySelector('[data-testid="gguf-header-status-badge"]')?.textContent,
    ).toContain(EN.app.inspectionCard.headerValidBadge);
    expect(container.querySelector('[data-testid="gguf-fact-digest"]')?.textContent).toBe(
      SAMPLE_DIGEST,
    );
    expect(container.querySelector('[data-testid="gguf-fact-bytes"]')?.textContent).toContain(
      '128.00 MiB',
    );
    expect(container.querySelector('[data-testid="gguf-fact-magic"]')?.textContent).toBe(
      `GGUF (${EN.app.inspectionCard.facts.magicValid})`,
    );
    expect(container.querySelector('[data-testid="gguf-fact-version"]')?.textContent).toBe('3');
    expect(container.querySelector('[data-testid="gguf-fact-tensors"]')?.textContent).toBe('254');
    expect(container.querySelector('[data-testid="gguf-fact-metadata-kv"]')?.textContent).toBe(
      '28',
    );

    const copyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-copy-gguf-digest"]',
    );
    expect(copyBtn).not.toBeNull();
    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(mocks.copyTextToClipboard).toHaveBeenCalledWith(SAMPLE_DIGEST);
  });

  it('supports native Tauri drag-and-drop and manual path submission', async () => {
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'inspected',
      inspection: SAMPLE_INSPECTION,
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    expect(capturedDropHandlers).not.toBeNull();

    // Drag enter highlights dropzone, drop triggers inspectGgufModel
    act(() => {
      capturedDropHandlers?.onEnter?.();
    });
    expect(
      container
        .querySelector('[data-testid="gguf-dropzone-bar"]')
        ?.classList.contains('app-gguf-dropzone--dragging'),
    ).toBe(true);

    act(() => {
      capturedDropHandlers?.onDrop(SAMPLE_INSPECTION.path);
    });
    await flushMicrotasks();

    expect(mocks.inspectGgufModel).toHaveBeenCalledWith(SAMPLE_INSPECTION.path, expect.any(Object));
    expect(container.querySelector('[data-testid="gguf-inspection-report"]')).not.toBeNull();

    // Manual path submission
    const manualPath = '/models/custom.gguf';
    mocks.inspectGgufModel.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: { ...SAMPLE_INSPECTION, path: manualPath },
    });

    const pathInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-path-input"]');
    expect(pathInput).not.toBeNull();
    setInputValue(pathInput as HTMLInputElement, manualPath);

    const form = pathInput?.closest('form') as HTMLFormElement;
    submitForm(form);
    await flushMicrotasks();

    expect(mocks.inspectGgufModel).toHaveBeenCalledWith(manualPath, expect.any(Object));
  });

  it('discards stale inspection results when a newer inspection is started', async () => {
    const first = createDeferred<InspectionResult>();
    const second = createDeferred<InspectionResult>();

    mocks.inspectGgufModel.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    act(() => {
      capturedDropHandlers?.onDrop('/models/first.gguf');
    });
    act(() => {
      capturedDropHandlers?.onDrop('/models/second.gguf');
    });

    second.resolve({
      kind: 'inspected',
      inspection: {
        ...SAMPLE_INSPECTION,
        path: '/models/second.gguf',
        digest_hex: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      },
    });
    await flushMicrotasks();

    first.resolve({
      kind: 'inspected',
      inspection: {
        ...SAMPLE_INSPECTION,
        path: '/models/first.gguf',
        digest_hex: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
    });
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="gguf-fact-digest"]')?.textContent).toBe(
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    );
  });

  it('maps [ARKHE_GGUF_FILE_NOT_FOUND] to localized summary, hint, and collapsible technical details', async () => {
    const rawError = '[ARKHE_GGUF_FILE_NOT_FOUND] não foi possível ler /missing.gguf: ENOENT';
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'failed',
      message: rawError,
    });

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    const pathInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-path-input"]');
    setInputValue(pathInput as HTMLInputElement, '/missing.gguf');
    submitForm(pathInput?.closest('form') as HTMLFormElement);
    await flushMicrotasks();

    expect(
      container.querySelector('[data-testid="gguf-inspection-error-summary"]')?.textContent,
    ).toBe(PT_BR.errors.gguf.fileNotFound.summary);
    expect(container.querySelector('[data-testid="gguf-inspection-error-hint"]')?.textContent).toBe(
      PT_BR.errors.gguf.fileNotFound.hint,
    );

    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-inspection-error-details-toggle"]',
    );
    const panel = container.querySelector<HTMLElement>(
      '[data-testid="gguf-inspection-error-details-panel"]',
    );
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hidden).toBe(true);

    click(toggle as HTMLButtonElement);
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hidden).toBe(false);
    expect(panel?.textContent).toContain(rawError);
  });

  it('verifies bound model attestation and displays verdict, 4 stages, header, link, and payload_is_model', async () => {
    mocks.verifyModelAttestation.mockResolvedValue({
      kind: 'verified',
      report: SAMPLE_ATTESTATION_REPORT,
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    const pathInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-path-input"]');
    setInputValue(pathInput as HTMLInputElement, SAMPLE_INSPECTION.path);

    const attInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-attestation-json"]',
    );
    const trInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-trust-root-json"]',
    );
    setInputValue(attInput as HTMLTextAreaElement, VALID_SAMPLE_ATTESTATION_JSON);
    setInputValue(trInput as HTMLTextAreaElement, VALID_SAMPLE_TRUST_ROOT_JSON);

    submitForm(attInput?.closest('form') as HTMLFormElement);
    await flushMicrotasks();

    expect(mocks.verifyModelAttestation).toHaveBeenCalledWith(
      SAMPLE_INSPECTION.path,
      VALID_SAMPLE_ATTESTATION_JSON,
      VALID_SAMPLE_TRUST_ROOT_JSON,
      EN,
    );

    expect(
      container.querySelector('[data-testid="gguf-attestation-verdict"]')?.textContent,
    ).toContain(EN.app.reportCard.verdicts.verified);
    for (const stage of ['sha256', 'signature', 'inclusion', 'quorum']) {
      expect(container.querySelector(`[data-testid="gguf-stage-${stage}"]`)?.textContent).toContain(
        EN.app.reportCard.stagePassed,
      );
    }
    expect(container.querySelector('[data-testid="gguf-binding-header"]')?.textContent).toBe(
      EN.app.inspectionCard.headerValidBadge,
    );
    expect(container.querySelector('[data-testid="gguf-binding-link"]')?.textContent).toBe(
      EN.app.ggufAttestation.linkMatches,
    );
    expect(
      container.querySelector('[data-testid="gguf-binding-payload-is-model"]')?.textContent,
    ).toBe(EN.app.ggufAttestation.yesLabel);

    // Reset allows verifying another attestation
    const resetBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reset-gguf-attestation"]',
    );
    click(resetBtn as HTMLButtonElement);
    expect(container.querySelector('[data-testid="gguf-attestation-report"]')).toBeNull();
    expect(container.querySelector('[data-testid="gguf-attestation-json"]')).not.toBeNull();
  });

  it('enforces the 256 MiB cap before calling verifyModelAttestation and maps [ARKHE_GGUF_FILE_TOO_LARGE]', async () => {
    const oversizedBytes = MAX_VERIFY_MODEL_BYTES + 1024;
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'inspected',
      inspection: {
        ...SAMPLE_INSPECTION,
        bytes: oversizedBytes,
        header: { ...SAMPLE_INSPECTION.header, available_bytes: oversizedBytes },
      },
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    act(() => {
      capturedDropHandlers?.onDrop(SAMPLE_INSPECTION.path);
    });
    await flushMicrotasks();

    // Streaming inspection succeeds while warning about 256 MiB cap
    expect(container.querySelector('[data-testid="gguf-inspection-report"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="gguf-size-cap-warning"]')).not.toBeNull();

    const attInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-attestation-json"]',
    );
    const trInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="gguf-trust-root-json"]',
    );
    setInputValue(attInput as HTMLTextAreaElement, VALID_SAMPLE_ATTESTATION_JSON);
    setInputValue(trInput as HTMLTextAreaElement, VALID_SAMPLE_TRUST_ROOT_JSON);

    submitForm(attInput?.closest('form') as HTMLFormElement);
    await flushMicrotasks();

    // Never invokes verifyModelAttestation when inspected size exceeds 256 MiB
    expect(mocks.verifyModelAttestation).not.toHaveBeenCalled();
    expect(
      container.querySelector('[data-testid="gguf-attestation-error-summary"]')?.textContent,
    ).toBe(EN.errors.gguf.fileTooLarge.summary);
    expect(
      container.querySelector('[data-testid="gguf-attestation-error-hint"]')?.textContent,
    ).toBe(EN.errors.gguf.fileTooLarge.hint);
  });

  it('renders localized unavailable card in browser mode and never invokes Tauri IPC', () => {
    mocks.nativeInspectionAvailable.mockReturnValue(false);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-PT">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="gguf-unavailable-card"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="gguf-unavailable-card"]')?.textContent).toContain(
      PT_PT.app.inspectionCard.unavailableTitle,
    );
    expect(container.querySelector('[data-testid="gguf-desktop-required-note"]')?.textContent).toBe(
      PT_PT.app.ggufForm.desktopRequiredNote,
    );
    expect(
      container.querySelector<HTMLButtonElement>('[data-testid="btn-choose-gguf"]')?.disabled,
    ).toBe(true);
    expect(
      container.querySelector<HTMLButtonElement>('[data-testid="btn-inspect-gguf"]')?.disabled,
    ).toBe(true);
    expect(mocks.subscribeGgufFileDrop).not.toHaveBeenCalled();
    expect(mocks.pickGgufModelFile).not.toHaveBeenCalled();
    expect(mocks.inspectGgufModel).not.toHaveBeenCalled();
    expect(mocks.verifyModelAttestation).not.toHaveBeenCalled();
  });

  it('makes <pre className="app-failure__detail"> keyboard-focusable with region role, aria-label, and zero axe violations', async () => {
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'failed',
      message: '[ARKHE_GGUF_FILE_NOT_FOUND] /missing.gguf: ENOENT',
    });

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <GgufInspectionView />
      </LocaleProvider>,
    );

    const pathInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-path-input"]');
    setInputValue(pathInput as HTMLInputElement, '/missing.gguf');
    submitForm(pathInput?.closest('form') as HTMLFormElement);
    await flushMicrotasks();

    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-inspection-error-details-toggle"]',
    );
    expect(toggle).not.toBeNull();
    click(toggle as HTMLButtonElement);

    const pre = container.querySelector<HTMLPreElement>(
      '[data-testid="gguf-inspection-error-details-panel"] pre.app-failure__detail',
    );
    expect(pre).not.toBeNull();
    expect(pre?.tabIndex).toBe(0);
    expect(pre?.getAttribute('role')).toBe('region');
    expect(pre?.getAttribute('aria-label')).toBe(PT_BR.app.inspectionCard.failedDetailsAriaLabel);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
