import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult, ModelAttestationResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  verifyAttestation: vi.fn<(a: string, t: string) => AttestationReport>(),
  nativeAvailable: true,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  pickGgufModelFile: vi.fn(),
  verifyGgufAttestation:
    vi.fn<
      (
        path: string,
        attestationJson: string,
        trustRootJson: string,
      ) => Promise<ModelAttestationResult>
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
  verifyModelAttestation: (path: string, attestationJson: string, trustRootJson: string) =>
    mocks.verifyGgufAttestation(path, attestationJson, trustRootJson),
  pickGgufModelFile: () => mocks.pickGgufModelFile(),
  subscribeGgufFileDrop: () => () => {},
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => mocks.updaterAvailable,
  checkForUpdate: () => mocks.checkForUpdate(),
}));

import { DesktopApp } from '../src/app/DesktopApp';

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

async function activateTabAndWait(
  container: HTMLElement,
  tabTestId: string,
  readySelector: string,
): Promise<void> {
  const tab = container.querySelector<HTMLElement>(`[data-testid="${tabTestId}"]`);
  expect(tab).not.toBeNull();
  if (tab) {
    click(tab);
  }
  for (let i = 0; i < 40; i++) {
    if (container.querySelector(readySelector)) break;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
}

async function inspectNativeModel(container: HTMLElement, name = 'arkhe-q4.gguf'): Promise<void> {
  mocks.pickGgufModelFile.mockResolvedValueOnce({
    kind: 'selected',
    selection: { handle: `handle-${name}`, display_name: name },
  });
  mocks.inspectGgufModel.mockResolvedValueOnce({
    kind: 'inspected',
    inspection: {
      path: `/modelos/${name}`,
      bytes: 211456,
      digest_hex: MODEL_DIGEST,
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 211456,
        version: 3,
        tensor_count: 12,
        metadata_kv_count: 28,
        error: null,
      },
    },
  });
  await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="btn-inspect-gguf"]');
  click(container.querySelector('[data-testid="btn-inspect-gguf"]') as HTMLButtonElement);
  await flushMicrotasks();
}

describe('App — fluxo unificado Modelo GGUF + Atestação e cópia de digest', () => {
  const writeTextMock = vi.fn<(text: string) => Promise<void>>();

  beforeEach(() => {
    window.localStorage.clear();
    mocks.loadVerify.mockReset();
    mocks.verifyAttestation.mockReset();
    mocks.inspectGgufModel.mockReset();
    mocks.pickGgufModelFile.mockReset();
    mocks.pickGgufModelFile.mockResolvedValue({ kind: 'cancelled' });
    mocks.verifyGgufAttestation.mockReset();
    mocks.checkForUpdate.mockReset();
    mocks.nativeAvailable = true;
    mocks.updaterAvailable = true;

    mocks.loadVerify.mockResolvedValue({
      verifyAttestation: async (a, t) => mocks.verifyAttestation(a, t),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });

    writeTextMock.mockReset();
    writeTextMock.mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    });
  });

  it('verifica modelo GGUF + atestação na bancada GGUF e preserva hierarquia de cabeçalhos e landmarks', async () => {
    mocks.verifyGgufAttestation.mockResolvedValueOnce({
      kind: 'verified',
      report: {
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

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await inspectNativeModel(container, 'arkhe-q4.gguf');

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    const attestationInput = container.querySelector(
      '[data-testid="gguf-attestation-json"]',
    ) as HTMLTextAreaElement;
    expect(attestationInput).not.toBeNull();
    setInputValue(attestationInput, '{"payload_b64":"R0dVRg=="}');

    const verifyButton = container.querySelector(
      '[data-testid="btn-verify-gguf-attestation"]',
    ) as HTMLButtonElement;
    click(verifyButton);
    await flushMicrotasks();

    expect(mocks.verifyGgufAttestation).toHaveBeenCalledTimes(1);
    expect(mocks.verifyGgufAttestation.mock.calls[0]?.[0]).toBe('handle-arkhe-q4.gguf');
    expect(mocks.verifyGgufAttestation.mock.calls[0]?.[1]).toBe('{"payload_b64":"R0dVRg=="}');

    const verdict = container.querySelector('[data-testid="gguf-attestation-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.textContent).toContain('Modelo e atestação verificados');
    expect(verdict?.textContent).toContain('Resumo do modelo confere com a atestação');
    const activeDigest = container.querySelector('[data-testid="gguf-active-digest"]');
    expect(activeDigest?.getAttribute('title') ?? activeDigest?.textContent).toContain(
      MODEL_DIGEST,
    );

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one', 'landmark-one-main'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('cobre digest divergente, estado failed e estado unavailable na aba de atestação GGUF', async () => {
    mocks.verifyGgufAttestation
      .mockResolvedValueOnce({
        kind: 'verified',
        report: {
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
        message: 'arquivo acima do limite de 67108864 bytes',
      })
      .mockResolvedValueOnce({ kind: 'unavailable' });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await inspectNativeModel(container, 'adulterado.gguf');

    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
    const attestationInput = container.querySelector(
      '[data-testid="gguf-attestation-json"]',
    ) as HTMLTextAreaElement;
    setInputValue(attestationInput, '{}');

    const verifyButton = container.querySelector(
      '[data-testid="btn-verify-gguf-attestation"]',
    ) as HTMLButtonElement;

    click(verifyButton);
    await flushMicrotasks();
    const mismatchVerdict = container.querySelector('[data-testid="gguf-attestation-verdict"]');
    expect(mismatchVerdict?.textContent).toContain('Verificação da atestação falhou');
    expect(mismatchVerdict?.textContent).toContain('Resumo do modelo diverge da atestação');
    expect(mismatchVerdict?.textContent).toContain(
      'o modelo não tem o digest que a atestação declara',
    );

    // Estado failed
    click(verifyButton);
    await flushMicrotasks();
    expect(
      container.querySelector('[data-testid="gguf-attestation-error"]')?.textContent,
    ).toContain('acima do limite');

    // Estado unavailable
    click(verifyButton);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="gguf-attestation-error"]')).not.toBeNull();
  });

  it('oferece botão Copiar acessível para o digest SHA-256 na visão geral GGUF', async () => {
    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await inspectNativeModel(container, 'grande.gguf');

    const copyButton = container.querySelector(
      '[data-testid="btn-copy-gguf-digest"]',
    ) as HTMLButtonElement;
    expect(copyButton).not.toBeNull();
    await act(async () => {
      copyButton.click();
      await Promise.resolve();
    });
    expect(writeTextMock).toHaveBeenCalledWith(`sha256:${MODEL_DIGEST}`);
  });

  it('no navegador (sem Tauri), mantém o fluxo WASM em nav-tab-legacy-json funcional', async () => {
    mocks.nativeAvailable = false;
    mocks.verifyAttestation.mockReturnValueOnce({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');

    const legacyTab = container.querySelector(
      '[data-testid="nav-tab-legacy-json"]',
    ) as HTMLButtonElement;
    expect(legacyTab.getAttribute('aria-selected')).toBe('true');

    setInputValue(container.querySelector('#attestation') as HTMLTextAreaElement, '{"ok":true}');
    const form = container.querySelector('#attestation')?.closest('form') as HTMLFormElement;
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();
    expect(mocks.verifyAttestation).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain('Verificada');
  });
});
