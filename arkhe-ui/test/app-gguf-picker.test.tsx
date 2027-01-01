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

async function activateTabAndWait(
  container: HTMLElement,
  tabTestId: string,
  readySelector: string,
): Promise<void> {
  click(must(container.querySelector(`[data-testid="${tabTestId}"]`)));
  for (let i = 0; i < 40; i++) {
    if (container.querySelector(readySelector)) break;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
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

  it('clicar em inspecionar GGUF abre o diálogo nativo, inicia inspeção e exibe o modelo na bancada', async () => {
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
    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="btn-inspect-gguf"]');

    const browseButton = must(
      container.querySelector<HTMLButtonElement>('[data-testid="btn-inspect-gguf"]'),
    );
    expect(browseButton.disabled).toBe(false);

    click(browseButton);
    await flushAsync();

    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(pickedSelection.handle);

    const activeName = container.querySelector('[data-testid="gguf-active-model-name"]');
    expect(activeName?.textContent).toContain('Llama-3.1-8B-Instruct-Q4_K_M.gguf');
  });

  it('cancelar o diálogo preserva o modelo existente e o relatório anterior sem mostrar erro', async () => {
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
    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="btn-inspect-gguf"]');

    const browseButton = must(
      container.querySelector<HTMLButtonElement>('[data-testid="btn-inspect-gguf"]'),
    );

    click(browseButton);
    await flushAsync();

    click(browseButton);
    await flushAsync();

    expect(ggufMocks.inspectGgufModel).toHaveBeenCalledTimes(1);
    expect(
      container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent,
    ).toContain('Llama-3.1-8B-Instruct-Q4_K_M.gguf');
    expect(
      container.querySelector('[data-testid="gguf-workbench-view"] [role="alert"]'),
    ).toBeNull();
  });

  it('arrastar sobre a janela activa subscrição nativa e largar inspecciona o modelo GGUF', async () => {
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
    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="gguf-workbench"]');

    expect(ggufMocks.lastDropHandlers).not.toBeNull();

    act(() => {
      ggufMocks.lastDropHandlers?.onEnter?.();
    });
    act(() => {
      ggufMocks.lastDropHandlers?.onLeave?.();
      ggufMocks.lastDropHandlers?.onDrop(droppedSelection);
    });
    await flushAsync();

    expect(ggufMocks.inspectGgufModel.mock.calls[0]?.[0]).toBe(droppedSelection.handle);
    expect(
      container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent,
    ).toContain('qwen-2.5.gguf');
  });

  it('fora do Tauri não subscreve eventos nativos e mostra nota concisa em Atualizações', async () => {
    ggufMocks.nativeAvailable = false;

    const { container } = render(<DesktopApp />);
    await flushAsync();

    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();

    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="gguf-workbench"]');
    expect(ggufMocks.subscribeGgufFileDrop).not.toHaveBeenCalled();

    await activateTabAndWait(container, 'nav-tab-updates', 'p.app__capability-note[role="note"]');
    expect(container.querySelector('p.app__capability-note[role="note"]')).not.toBeNull();
    expect(container.textContent).not.toContain('npm run tauri:dev');
  });
});
