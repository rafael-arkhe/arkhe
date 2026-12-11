import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { GgufModelAttestationResult, InspectionResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  verifyAttestation: vi.fn<(a: string, t: string) => Promise<AttestationReport>>(),
  nativeAvailable: true,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  verifyGgufAttestation:
    vi.fn<
      (
        path: string,
        attestationJson: string,
        trustRootJson: string,
      ) => Promise<GgufModelAttestationResult>
    >(),
  updaterAvailable: true,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => mocks.nativeAvailable,
  inspectGgufModel: (path: string) => mocks.inspectGgufModel(path),
  pickGgufModelFile: () => Promise.resolve({ kind: 'unavailable' }),
  subscribeGgufFileDrop: () => () => {},
  verifyModelAttestation: () => Promise.resolve({ kind: 'unavailable' }),
  verifyGgufAttestation: (path: string, attestationJson: string, trustRootJson: string) =>
    mocks.verifyGgufAttestation(path, attestationJson, trustRootJson),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => mocks.updaterAvailable,
  checkForUpdate: () => mocks.checkForUpdate(),
}));

import { App } from '../src/app/App';

const MODEL_DIGEST = '8f4e2c1a9b7d6e5f4a3c2b1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f';
const OTHER_DIGEST = '3b9d7e4f1a2c8d6e5b4a3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f';

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(input, value);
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

describe('App — fluxo unificado Modelo GGUF + Atestação e cópia de digest', () => {
  const writeTextMock = vi.fn<(text: string) => Promise<void>>();

  beforeEach(() => {
    mocks.loadVerify.mockReset();
    mocks.verifyAttestation.mockReset();
    mocks.inspectGgufModel.mockReset();
    mocks.verifyGgufAttestation.mockReset();
    mocks.checkForUpdate.mockReset();
    mocks.nativeAvailable = true;
    mocks.updaterAvailable = true;

    mocks.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => mocks.verifyAttestation(a, t),
      dispose: vi.fn(),
    });

    writeTextMock.mockReset();
    writeTextMock.mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    });
  });

  it('verifica modelo GGUF + atestação num único passo e copia o digest SHA-256 com feedback acessível', async () => {
    mocks.verifyGgufAttestation.mockResolvedValueOnce({
      kind: 'verified',
      report: {
        path: '/modelos/arkhe-q4.gguf',
        bytes: 211456,
        ok: true,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 211456,
          version: 3,
          tensor_count: 12,
          metadata_kv_count: 28,
          error: null,
        },
        model_digest_hex: MODEL_DIGEST,
        declared_payload_digest_hex: MODEL_DIGEST,
        link: {
          ok: true,
          expected_hex: MODEL_DIGEST,
          computed_hex: MODEL_DIGEST,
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
      },
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    const modelTab = container.querySelector('#tab-model-attestation') as HTMLButtonElement;
    expect(modelTab.disabled).toBe(false);
    click(modelTab);
    expect(modelTab.getAttribute('aria-selected')).toBe('true');

    const pathInput = container.querySelector('#attestation-model-path') as HTMLInputElement;
    const attestationInput = container.querySelector('#attestation') as HTMLInputElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLInputElement;
    setInputValue(pathInput, '/modelos/arkhe-q4.gguf');
    setInputValue(attestationInput, '{"payload_b64":"R0dVRg=="}');
    setInputValue(trustRootInput, '["abcd"]');

    const form = attestationInput.closest('form') as HTMLFormElement;
    await act(async () => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    expect(mocks.verifyGgufAttestation).toHaveBeenCalledWith(
      '/modelos/arkhe-q4.gguf',
      '{"payload_b64":"R0dVRg=="}',
      '["abcd"]',
    );

    expect(container.textContent).toContain('Verificação do modelo e atestação');
    expect(container.textContent).toContain('Verificada');
    expect(container.textContent).toContain('Cabeçalho GGUF');
    expect(container.textContent).toContain('Ligação modelo ↔ atestação');
    expect(container.textContent).toContain('Pipeline da atestação');
    expect(container.textContent).toContain(MODEL_DIGEST);

    // Clicar em Copiar copia o digest exacto de 64 hex e anuncia na região de estado
    const copyButton = container.querySelector(
      'button[aria-label="Copiar Digest SHA-256 do modelo"]',
    ) as HTMLButtonElement;
    expect(copyButton).not.toBeNull();

    await act(async () => {
      copyButton.click();
      await Promise.resolve();
    });

    expect(writeTextMock).toHaveBeenCalledWith(MODEL_DIGEST);
    expect(copyButton.textContent).toContain('Copiado');
    const copyStatus = copyButton.parentElement?.querySelector(
      '.app-copy__status[role="status"][aria-live="polite"]',
    );
    expect(copyStatus?.textContent).toContain('copiado');

    // Hierarquia de cabeçalhos e landmarks válidas (h1 -> h2 -> h3)
    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one', 'landmark-one-main'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('mostra digest declarado divergente com botão Copiar, e cobre estados failed e unavailable', async () => {
    mocks.verifyGgufAttestation
      .mockResolvedValueOnce({
        kind: 'verified',
        report: {
          path: '/modelos/adulterado.gguf',
          bytes: 28,
          ok: false,
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 28,
            version: 3,
            tensor_count: 1,
            metadata_kv_count: 2,
            error: null,
          },
          model_digest_hex: MODEL_DIGEST,
          declared_payload_digest_hex: OTHER_DIGEST,
          link: {
            ok: false,
            expected_hex: OTHER_DIGEST,
            computed_hex: MODEL_DIGEST,
            error: 'digest não confere',
          },
          payload_is_model: false,
          attestation: {
            ok: true,
            sha256: true,
            signature: true,
            inclusion: true,
            quorum: true,
            error: null,
          },
          error: 'link: o modelo não tem o digest que a atestação declara',
        },
      })
      .mockResolvedValueOnce({
        kind: 'failed',
        message: 'ficheiro acima do limite de 67108864 bytes',
      })
      .mockResolvedValueOnce({ kind: 'unavailable' });

    const { container } = render(<App />);
    await flushMicrotasks();

    click(container.querySelector('#tab-model-attestation') as HTMLButtonElement);
    setInputValue(
      container.querySelector('#attestation-model-path') as HTMLInputElement,
      '/modelos/adulterado.gguf',
    );
    setInputValue(container.querySelector('#attestation') as HTMLInputElement, '{}');
    setInputValue(container.querySelector('#trust-root') as HTMLInputElement, '[]');

    const form = container.querySelector('#attestation')!.closest('form') as HTMLFormElement;
    await act(async () => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    expect(container.textContent).toContain('Parcial');
    expect(container.textContent).toContain(OTHER_DIGEST);
    const copyDeclared = container.querySelector(
      'button[aria-label="Copiar Digest declarado na atestação"]',
    ) as HTMLButtonElement;
    expect(copyDeclared).not.toBeNull();
    await act(async () => {
      copyDeclared.click();
      await Promise.resolve();
    });
    expect(writeTextMock).toHaveBeenCalledWith(OTHER_DIGEST);

    // Estado failed
    await act(async () => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Verificação não produziu resultado');
    expect(container.textContent).toContain('acima do limite');

    // Estado unavailable
    await act(async () => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Verificação de modelo indisponível');
  });

  it('oferece botão Copiar acessível também na inspecção autónoma (InspectionReportCard)', async () => {
    mocks.inspectGgufModel.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: {
        path: '/modelos/grande.gguf',
        bytes: 99999999,
        digest_hex: MODEL_DIGEST,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 99999999,
          version: 3,
          tensor_count: 64,
          metadata_kv_count: 16,
          error: null,
        },
      },
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    const inspectInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(inspectInput, '/modelos/grande.gguf');
    const inspectForm = inspectInput.closest('form') as HTMLFormElement;
    await act(async () => {
      inspectForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    const copyButton = container.querySelector(
      'button[aria-label="Copiar Digest SHA-256 do modelo"]',
    ) as HTMLButtonElement;
    expect(copyButton).not.toBeNull();
    await act(async () => {
      copyButton.click();
      await Promise.resolve();
    });
    expect(writeTextMock).toHaveBeenCalledWith(MODEL_DIGEST);
  });

  it('no navegador (sem Tauri), desactiva o separador unificado com aviso explícito e mantém WASM funcional', async () => {
    mocks.nativeAvailable = false;
    mocks.verifyAttestation.mockResolvedValueOnce({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    const attestationTab = container.querySelector('#tab-attestation') as HTMLButtonElement;
    const modelTab = container.querySelector('#tab-model-attestation') as HTMLButtonElement;

    expect(attestationTab.getAttribute('aria-selected')).toBe('true');
    expect(modelTab.disabled).toBe(true);
    expect(container.querySelector('#model-attestation-unavailable-note')?.textContent).toContain(
      'indisponível fora do Tauri',
    );

    // Fluxo WASM continua a funcionar normalmente
    setInputValue(container.querySelector('#attestation') as HTMLTextAreaElement, '{"ok":true}');
    const form = container.querySelector('#attestation')!.closest('form') as HTMLFormElement;
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();
    expect(mocks.verifyAttestation).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain('Verificada');
  });
});
