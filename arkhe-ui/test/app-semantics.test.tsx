import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  GgufFileDropHandlers,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const verifyState = vi.hoisted(() => ({
  verifyAttestation: vi.fn<(a: string, t: string) => Promise<AttestationReport>>(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

const ggufState = vi.hoisted(() => ({
  nativeAvailable: false,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  pickGgufModelFile: vi.fn<() => Promise<FilePickResult>>(),
  subscribeGgufFileDrop: vi.fn<(handlers: GgufFileDropHandlers) => () => void>(),
  verifyModelAttestation:
    vi.fn<(path: string, att: string, tr: string) => Promise<ModelAttestationResult>>(),
}));

const updaterState = vi.hoisted(() => ({
  updaterAvailable: false,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => verifyState.loadVerify(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => ggufState.nativeAvailable,
  inspectGgufModel: (path: string) => ggufState.inspectGgufModel(path),
  pickGgufModelFile: () => ggufState.pickGgufModelFile(),
  subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) =>
    ggufState.subscribeGgufFileDrop(handlers),
  verifyModelAttestation: (path: string, att: string, tr: string) =>
    ggufState.verifyModelAttestation(path, att, tr),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterState.updaterAvailable,
  checkForUpdate: () => updaterState.checkForUpdate(),
}));

import { DesktopApp } from '../src/app/DesktopApp';
import {
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from '../src/app/sample-fixtures';

function must<T>(value: T | null | undefined): T {
  if (value == null) {
    throw new Error('Expected non-null value in test');
  }
  return value;
}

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
    await Promise.resolve();
  });
}

const HEADING_AND_LANDMARK_RULES = [
  'heading-order',
  'empty-heading',
  'page-has-heading-one',
  'landmark-one-main',
  'landmark-banner-is-top-level',
  'landmark-no-duplicate-banner',
  'landmark-no-duplicate-main',
  'landmark-unique',
  'region',
];

async function openLegacyJsonTab(container: HTMLElement): Promise<void> {
  const legacyTab = must(
    container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]'),
  );
  click(legacyTab);
  for (let i = 0; i < 40; i++) {
    if (container.querySelector('#attestation')) break;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
}

describe('App semantics — exemplo válido, adulteração e hierarquia de cabeçalhos em nav-tab-legacy-json', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });

    ggufState.nativeAvailable = false;
    ggufState.inspectGgufModel.mockReset();
    ggufState.pickGgufModelFile.mockReset();
    ggufState.subscribeGgufFileDrop.mockReset();
    ggufState.subscribeGgufFileDrop.mockReturnValue(() => {});

    updaterState.updaterAvailable = false;
    updaterState.checkForUpdate.mockReset();
  });

  it('carrega exemplo válido e simula adulteração actualizando inputs, ReportCard, cabeçalhos e landmarks', async () => {
    verifyState.verifyAttestation
      .mockResolvedValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      })
      .mockResolvedValueOnce({
        ok: false,
        sha256: true,
        signature: true,
        inclusion: false,
        quorum: true,
        consistency: null,
        set: null,
        error: 'merkle inclusion proof invalid',
      });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await openLegacyJsonTab(container);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const loadSampleButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Carregar exemplo válido',
    ) as HTMLButtonElement;
    const tamperButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Simular adulteração',
    ) as HTMLButtonElement;

    expect(loadSampleButton).toBeDefined();
    expect(tamperButton).toBeDefined();
    expect(tamperButton.disabled).toBe(false);

    // 1. Carregar exemplo válido
    click(loadSampleButton);
    await flushMicrotasks();

    expect(attestationInput.value).toBe(VALID_SAMPLE_ATTESTATION_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Verificada');

    // 2. Simular adulteração sobre o exemplo carregado
    const expectedTampered = tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    click(tamperButton);
    await flushMicrotasks();

    expect(attestationInput.value).toBe(expectedTampered);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Parcial');

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('trata casos-limite dos botões de exemplo e adulteração (loading, JSON malformado e limpeza de falha)', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    verifyState.loadVerify.mockReturnValueOnce(
      new Promise<VerifyApi>((resolve) => {
        resolveWasm = resolve;
      }),
    );

    const { container } = render(<DesktopApp />);
    await openLegacyJsonTab(container);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const verifyButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    const loadSampleButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Carregar exemplo válido',
    ) as HTMLButtonElement;
    const tamperButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Simular adulteração',
    ) as HTMLButtonElement;

    // Enquanto WASM carrega: Simular adulteração desactivado; Carregar exemplo válido preenche o campo sem lançar
    expect(tamperButton.disabled).toBe(true);
    click(loadSampleButton);
    expect(attestationInput.value).toBe(VALID_SAMPLE_ATTESTATION_JSON);
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();

    // Quando WASM fica pronto, Verificar e Simular adulteração ficam activos
    await act(async () => {
      resolveWasm({
        verifyAttestation: (a: string, t: string) => verifyState.verifyAttestation(a, t),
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
      } as unknown as VerifyApi);
      await Promise.resolve();
    });
    expect(verifyButton.disabled).toBe(false);
    expect(tamperButton.disabled).toBe(false);

    // Simular uma falha prévia e depois recuperar com JSON malformado + Simular adulteração
    verifyState.verifyAttestation.mockRejectedValueOnce(new Error('falha inesperada'));
    const verifyForm = must(attestationInput.closest('form'));
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();
    expect(container.textContent).toContain('Não foi possível verificar a atestação');

    setInputValue(attestationInput, '{json malformado');
    verifyState.verifyAttestation.mockResolvedValueOnce({
      ok: false,
      sha256: true,
      signature: true,
      inclusion: false,
      quorum: true,
      consistency: null,
      set: null,
      error: 'merkle inclusion proof invalid',
    });

    click(tamperButton);
    await flushMicrotasks();

    const expectedTampered = tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    expect(attestationInput.value).toBe(expectedTampered);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).not.toContain('Não foi possível verificar a atestação');
    expect(container.textContent).toContain('Resultado');
  });
});
