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
    Promise.resolve<VerifyApi>({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    }),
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

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => false,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
}));

import { DesktopApp } from '../src/app/DesktopApp';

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

  it('clicar em "Escolher ficheiro…" preenche o caminho, mostra o strip e inicia inspecção automaticamente', async () => {
    const pickedPath = 'C:\\modelos\\Llama-3.1-8B-Instruct-Q4_K_M.gguf';
    ggufMocks.pickGgufModelFile.mockResolvedValueOnce({ kind: 'selected', path: pickedPath });
    ggufMocks.inspectGgufModel.mockResolvedValueOnce(VALID_INSPECTION);

    const { container } = render(<DesktopApp />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="nav-gguf"]')));

    const browseButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Selecionar arquivo…'),
    ) as HTMLButtonElement;
    expect(browseButton).toBeDefined();
    expect(browseButton.disabled).toBe(false);

    click(browseButton);
    await flushAsync();

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe(pickedPath);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(pickedPath);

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

    const { container } = render(<DesktopApp />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="nav-gguf"]')));

    const browseButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Selecionar arquivo…'),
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

  it('arrastar sobre a janela activa destaque visual e largar preenche o caminho e inspecciona', async () => {
    const droppedPath = '/modelos/qwen-2.5.gguf';
    ggufMocks.inspectGgufModel.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: {
        ...VALID_INSPECTION.inspection,
        path: droppedPath,
      },
    });

    const { container } = render(<DesktopApp />);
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
    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(droppedPath);
  });

  it('fora do Tauri oculta o fluxo GGUF sem subscrever eventos nativos e mostra nota concisa', async () => {
    ggufMocks.nativeAvailable = false;

    const { container } = render(<DesktopApp />);
    await flushAsync();

    expect(container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
    expect(container.querySelector('[data-slot="gguf-dropzone"]')).toBeNull();
    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();
    expect(container.querySelector('p.app__capability-note[role="note"]')).not.toBeNull();
    expect(container.textContent).not.toContain('npm run tauri:dev');
  });
});
