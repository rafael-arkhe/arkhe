import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  GgufFileDropHandlers,
  InspectionResult,
  PickModelResult,
} from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const ggufMocks = vi.hoisted(() => ({
  nativeAvailable: true,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  pickGgufModelFile: vi.fn<() => Promise<PickModelResult>>(),
  subscribeGgufFileDrop: vi.fn<(handlers: GgufFileDropHandlers) => () => void>(),
  lastDropHandlers: null as GgufFileDropHandlers | null,
  unlistenDrop: vi.fn(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () =>
    Promise.resolve({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      }),
      validateTrustRoot: async () => ({
        ok: true,
        keyCount: 3,
        fingerprints: ['43a7…fd3c'],
        error: null,
      }),
      verifyOvbBundle: async () => ({
        ok: true,
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 10,
        totalChecks: 10,
        metadata: {
          bundleId: 'sample',
          algorithm: 'ML-DSA-65',
          mmrRoot: 'abcd',
          receiptCount: 1,
        },
        phases: [],
        receipts: [],
      }),
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: vi.fn(),
    } as unknown as VerifyApi),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => ggufMocks.nativeAvailable,
  inspectGgufModel: (path: string) => ggufMocks.inspectGgufModel(path),
  pickGgufModelFile: () => ggufMocks.pickGgufModelFile(),
  subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) => {
    ggufMocks.lastDropHandlers = handlers;
    return ggufMocks.subscribeGgufFileDrop(handlers);
  },
  verifyModelAttestation: vi.fn(),
}));

vi.mock('../src/app/updater-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/app/updater-adapter')>();
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
    checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  };
});

import { App } from '../src/app/App';

function must<T>(value: T | null | undefined): T {
  if (value == null) {
    throw new Error('Expected non-null value in test');
  }
  return value;
}

const VALID_INSPECTION: InspectionResult = {
  kind: 'inspected',
  inspection: {
    path: 'C:\\modelos\\Llama-3.1-8B-Instruct-Q4_K_M.gguf',
    bytes: 4096,
    digest_hex: 'a'.repeat(64),
    header: {
      ok: true,
      magic_ok: true,
      available_bytes: 4096,
      version: 3,
      tensor_count: 291,
      metadata_kv_count: 24,
      error: null,
    },
  },
};

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App — diálogo nativo GGUF e zona de drag-and-drop', () => {
  beforeEach(() => {
    ggufMocks.nativeAvailable = true;
    ggufMocks.lastDropHandlers = null;
    ggufMocks.inspectGgufModel.mockReset();
    ggufMocks.pickGgufModelFile.mockReset();
    ggufMocks.unlistenDrop.mockReset();
    ggufMocks.subscribeGgufFileDrop.mockReset();
    ggufMocks.subscribeGgufFileDrop.mockReturnValue(ggufMocks.unlistenDrop);
  });

  it('clicar em "Escolher arquivo…" preenche o caminho, mostra o strip e inicia inspeção automaticamente', async () => {
    const pickedPath = 'C:\\modelos\\Llama-3.1-8B-Instruct-Q4_K_M.gguf';
    ggufMocks.pickGgufModelFile.mockResolvedValueOnce({ kind: 'selected', path: pickedPath });
    ggufMocks.inspectGgufModel.mockResolvedValueOnce(VALID_INSPECTION);

    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="nav-gguf"]')));

    const browseButton = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-gguf-browse"]',
    ) as HTMLButtonElement;
    expect(browseButton).not.toBeNull();
    expect(browseButton.disabled).toBe(false);

    click(browseButton);
    await flushAsync();

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe(pickedPath);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledWith(pickedPath);

    const selectedStrip = container.querySelector('[data-slot="gguf-selected-file"]');
    expect(selectedStrip).not.toBeNull();
    expect(selectedStrip?.textContent).toContain('Llama-3.1-8B-Instruct-Q4_K_M.gguf');
    expect(container.textContent).toContain('cabeçalho GGUF válido');
  });

  it('cancelar o diálogo preserva o caminho existente e o relatório anterior sem mostrar erro', async () => {
    const pickedPath = 'C:\\modelos\\Llama-3.1-8B-Instruct-Q4_K_M.gguf';
    ggufMocks.pickGgufModelFile
      .mockResolvedValueOnce({ kind: 'selected', path: pickedPath })
      .mockResolvedValueOnce({ kind: 'cancelled' });
    ggufMocks.inspectGgufModel.mockResolvedValueOnce(VALID_INSPECTION);

    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="nav-gguf"]')));

    const browseButton = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-gguf-browse"]',
    ) as HTMLButtonElement;

    click(browseButton);
    await flushAsync();

    click(browseButton);
    await flushAsync();

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe(pickedPath);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain('cabeçalho GGUF válido');
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('arrastar sobre a janela ativa destaque visual e soltar preenche o caminho e inspeciona', async () => {
    const droppedPath = '/modelos/qwen-2.5.gguf';
    ggufMocks.inspectGgufModel.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: {
        ...VALID_INSPECTION.inspection,
        path: droppedPath,
      },
    });

    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="nav-gguf"]')));

    const dropzone = must(container.querySelector('[data-slot="gguf-dropzone"]'));
    expect(dropzone.getAttribute('data-dragging')).toBe('false');
    expect(ggufMocks.lastDropHandlers).not.toBeNull();

    act(() => {
      ggufMocks.lastDropHandlers?.onEnter?.();
    });
    expect(dropzone.getAttribute('data-dragging')).toBe('true');
    expect(dropzone.textContent).toContain('Solte o arquivo .gguf');

    act(() => {
      ggufMocks.lastDropHandlers?.onLeave?.();
      ggufMocks.lastDropHandlers?.onDrop(droppedPath);
    });
    await flushAsync();

    expect(dropzone.getAttribute('data-dragging')).toBe('false');
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe(droppedPath);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledWith(droppedPath);
  });

  it('fora do Tauri oculta a aba GGUF sem subscrever eventos nativos nem exibir controles desktop quebrados', async () => {
    ggufMocks.nativeAvailable = false;

    const { container } = render(<App />);
    await flushAsync();

    const navGguf = container.querySelector('[data-testid="nav-gguf"]');
    expect(navGguf).not.toBeNull();
    click(navGguf!);

    expect(container.querySelector('[data-slot="gguf-dropzone"]')).toBeNull();
    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();
    expect(container.textContent).not.toContain('npm run tauri:dev');
  });
});
