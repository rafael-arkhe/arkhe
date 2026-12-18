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
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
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
    const pickedSelection = {
      handle: 'gguf-handle-llama',
      display_name: 'Llama-3.1-8B-Instruct-Q4_K_M.gguf',
    };
    ggufMocks.pickGgufModelFile.mockResolvedValueOnce({
      kind: 'selected',
      selection: pickedSelection,
    });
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
    expect(modelInput.value).toBe(pickedSelection.display_name);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(pickedSelection.handle);

    const selectedStrip = container.querySelector('[data-slot="gguf-selected-file"]');
    expect(selectedStrip).not.toBeNull();
    expect(selectedStrip?.textContent).toContain('Llama-3.1-8B-Instruct-Q4_K_M.gguf');
    expect(container.textContent).toContain('cabeçalho GGUF válido');
  });

  it('cancelar o diálogo preserva o caminho existente e o relatório anterior sem mostrar erro', async () => {
    const pickedSelection = {
      handle: 'gguf-handle-llama',
      display_name: 'Llama-3.1-8B-Instruct-Q4_K_M.gguf',
    };
    ggufMocks.pickGgufModelFile
      .mockResolvedValueOnce({ kind: 'selected', selection: pickedSelection })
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
    expect(modelInput.value).toBe(pickedSelection.display_name);
    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain('cabeçalho GGUF válido');
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('arrastar sobre a janela activa destaque visual e largar preenche o caminho e inspecciona', async () => {
    const droppedSelection = {
      handle: 'gguf-handle-qwen',
      display_name: 'qwen-2.5.gguf',
    };
    ggufMocks.inspectGgufModel.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: {
        ...VALID_INSPECTION.inspection,
        handle: droppedSelection.handle,
        path: droppedSelection.display_name,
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
      ggufMocks.lastDropHandlers?.onDrop(droppedSelection);
    });
    await flushAsync();

    expect(dropzone.getAttribute('data-dragging')).toBe('false');
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe(droppedSelection.display_name);
    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(droppedSelection.handle);
  });

  it('fora do Tauri oculta o fluxo GGUF sem subscrever eventos nativos e mostra nota concisa', async () => {
    ggufMocks.nativeAvailable = false;

    const { container } = render(<DesktopApp />);
    await flushAsync();

    expect(container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
    expect(container.querySelector('[data-slot="gguf-dropzone"]')).toBeNull();
    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();

    const updatesTab = container.querySelector<HTMLElement>('[data-testid="nav-tab-updates"]');
    if (updatesTab) {
      click(updatesTab);
      for (let i = 0; i < 40; i++) {
        if (container.querySelector('p.app__capability-note[role="note"]')) break;
        await act(async () => {
          await new Promise((resolve) => setTimeout(resolve, 10));
        });
      }
    }

    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();
    expect(container.querySelector('p.app__capability-note[role="note"]')).not.toBeNull();
    expect(container.textContent).not.toContain('npm run tauri:dev');
  });
});
