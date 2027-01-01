import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  InspectionResult,
  ModelAttestationResult,
  PickModelResult,
} from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  verifyAttestation: vi.fn<(a: string, t: string) => AttestationReport>(),
  nativeAvailable: true,
  pickGgufModelFile: vi.fn<() => Promise<PickModelResult>>(),
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  verifyGgufAttestation:
    vi.fn<
      (
        path: string | null,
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
  verifyModelAttestation: (path: string | null, attestationJson: string, trustRootJson: string) =>
    mocks.verifyGgufAttestation(path, attestationJson, trustRootJson),
  pickGgufModelFile: () => mocks.pickGgufModelFile(),
  subscribeGgufFileDrop: () => () => {},
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => mocks.updaterAvailable,
  checkForUpdate: () => mocks.checkForUpdate(),
}));

import { DesktopApp } from '../src/app/DesktopApp';
import { OFFICIAL_RELEASE_TRUST_ROOT_JSON } from '../src/app/trust-root-store';

const MODEL_DIGEST = '8f4e2c1a9b7d6e5f4a3c2b1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f';
const OTHER_DIGEST = '3b9d7e4f1a2c8d6e5b4a3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f';
const PICKED_HANDLE = 'gguf-handle-arkhe-q4';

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

async function waitForSelector<T extends Element>(
  container: HTMLElement,
  selector: string,
): Promise<T> {
  for (let i = 0; i < 40; i++) {
    const found = container.querySelector<T>(selector);
    if (found) return found;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
  throw new Error(`Selector not found: ${selector}`);
}

async function loadModelInGgufTab(container: HTMLElement): Promise<void> {
  click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-gguf"]'));
  const inspectBtn = await waitForSelector<HTMLButtonElement>(
    container,
    '[data-testid="btn-inspect-gguf"]',
  );
  click(inspectBtn);
  await waitForSelector<HTMLElement>(container, '[data-testid="gguf-active-model-name"]');
}

describe('App — fluxo integrado Modelo GGUF + Atestação em VerifierShell', () => {
  const writeTextMock = vi.fn<(text: string) => Promise<void>>();

  beforeEach(() => {
    window.localStorage.clear();
    mocks.loadVerify.mockReset();
    mocks.verifyAttestation.mockReset();
    mocks.pickGgufModelFile.mockReset();
    mocks.inspectGgufModel.mockReset();
    mocks.verifyGgufAttestation.mockReset();
    mocks.checkForUpdate.mockReset();
    mocks.nativeAvailable = true;
    mocks.updaterAvailable = true;

    mocks.pickGgufModelFile.mockResolvedValue({
      kind: 'selected',
      selection: { handle: PICKED_HANDLE, display_name: 'arkhe-q4.gguf' },
    });
    mocks.inspectGgufModel.mockResolvedValue({
      kind: 'inspected',
      inspection: {
        handle: PICKED_HANDLE,
        path: '/modelos/arkhe-q4.gguf',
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

  it('verifica modelo GGUF + atestação em nav-tab-gguf, copia digest SHA-256 e mantém landmarks válidos', async () => {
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
    await loadModelInGgufTab(container);

    // Copiar digest SHA-256 na aba Visão geral
    const copyButton = await waitForSelector<HTMLButtonElement>(
      container,
      '[data-testid="btn-copy-gguf-digest"]',
    );
    await act(async () => {
      copyButton.click();
      await Promise.resolve();
    });
    expect(writeTextMock).toHaveBeenCalledWith(`sha256:${MODEL_DIGEST}`);

    // Alternar para aba Atestação e verificar modelo + atestação
    click(await waitForSelector<HTMLElement>(container, '[data-testid="gguf-tab-attestation"]'));
    const attestationInput = await waitForSelector<HTMLTextAreaElement>(
      container,
      '[data-testid="gguf-attestation-json"]',
    );
    setInputValue(attestationInput, '{"payload_b64":"R0dVRg=="}');

    click(
      await waitForSelector<HTMLButtonElement>(
        container,
        '[data-testid="btn-verify-gguf-attestation"]',
      ),
    );
    await flushMicrotasks();

    expect(mocks.verifyGgufAttestation).toHaveBeenCalledWith(
      PICKED_HANDLE,
      '{"payload_b64":"R0dVRg=="}',
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );
    expect(
      await waitForSelector<HTMLElement>(container, '[data-testid="gguf-attestation-verdict"]'),
    ).not.toBeNull();

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one', 'landmark-one-main'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('cobre digest divergente e estados failed e unavailable em nav-tab-gguf', async () => {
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
    await loadModelInGgufTab(container);

    click(await waitForSelector<HTMLElement>(container, '[data-testid="gguf-tab-attestation"]'));
    const attestationInput = await waitForSelector<HTMLTextAreaElement>(
      container,
      '[data-testid="gguf-attestation-json"]',
    );
    setInputValue(attestationInput, '{}');

    const verifyBtn = await waitForSelector<HTMLButtonElement>(
      container,
      '[data-testid="btn-verify-gguf-attestation"]',
    );

    // 1. Digest divergente
    click(verifyBtn);
    await flushMicrotasks();
    const verdict = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="gguf-attestation-verdict"]',
    );
    expect(verdict.textContent).not.toBe('');
    expect(container.textContent).toContain(
      'link: o modelo não tem o digest que a atestação declara',
    );

    // 2. Estado failed
    click(verifyBtn);
    await flushMicrotasks();
    const failedBanner = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="gguf-attestation-error"]',
    );
    expect(failedBanner.textContent).toContain('acima do limite');

    // 3. Estado unavailable
    click(verifyBtn);
    await flushMicrotasks();
    const unavailableBanner = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="gguf-attestation-error"]',
    );
    expect(unavailableBanner).not.toBeNull();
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

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-legacy-json"]'));
    const attestationInput = await waitForSelector<HTMLTextAreaElement>(container, '#attestation');
    setInputValue(attestationInput, '{"ok":true}');

    const form = attestationInput.closest('form') as HTMLFormElement;
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect(mocks.verifyAttestation).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain('Verificada');
  });
});
