import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const verifyState = vi.hoisted(() => ({
  verifyAttestation: vi.fn<(a: string, t: string) => AttestationReport>(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

const ggufState = vi.hoisted(() => ({
  nativeAvailable: false,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
  pickGgufModelFile: vi.fn<() => Promise<FilePickResult>>(),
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
  subscribeGgufFileDrop: () => () => {},
  verifyModelAttestation: (path: string, att: string, tr: string) =>
    ggufState.verifyModelAttestation(path, att, tr),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterState.updaterAvailable,
  checkForUpdate: () => updaterState.checkForUpdate(),
}));

import { App } from '../src/app/App';
import {
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from '../src/app/sample-fixtures';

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

describe('App semantics — landmarks e hierarquia de cabeçalhos', () => {
  beforeEach(() => {
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: () => ({
        ok: true,
        keyCount: 3,
        fingerprints: ['43a7…fd3c', '66be…473a', '0b51…9f2d'],
        error: null,
      }),
    });

    ggufState.nativeAvailable = false;
    ggufState.inspectGgufModel.mockReset();

    updaterState.updaterAvailable = false;
    updaterState.checkForUpdate.mockReset();
  });

  it('expõe <header class="app__header"> como irmão de <main class="app__main"> dentro de <div class="app">', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const wrapper = container.querySelector('div.app');
    const header = container.querySelector('header.app__header');
    const main = container.querySelector('main.app__main');

    expect(wrapper).not.toBeNull();
    expect(header).not.toBeNull();
    expect(main).not.toBeNull();

    expect(header!.parentElement).toBe(wrapper);
    expect(main!.parentElement).toBe(wrapper);
    expect(main!.contains(header)).toBe(false);
    expect(header!.nextElementSibling).toBe(main);
  });

  it('expõe um <h1> e títulos de cartão em <h2> sem níveis saltados no estado inicial', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const h1s = [...container.querySelectorAll('h1')];
    const h2s = [...container.querySelectorAll('h2')];
    const skipped = [...container.querySelectorAll('h3, h4, h5, h6')];

    expect(h1s).toHaveLength(1);
    expect(h2s.map((el) => el.textContent)).toEqual([
      'Atestação e raiz de confiança',
      'Inspecção de modelo GGUF',
      'Actualizações da aplicação',
    ]);
    expect(skipped).toHaveLength(0);

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('mantém <h2> em todos os cartões condicionais de resultado, inspecção e actualização', async () => {
    ggufState.nativeAvailable = true;
    updaterState.updaterAvailable = true;

    verifyState.verifyAttestation.mockReturnValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    ggufState.inspectGgufModel.mockResolvedValue({
      kind: 'inspected',
      inspection: {
        path: '/tmp/model.gguf',
        digest_hex: 'a'.repeat(64),
        bytes: 128,
        header: {
          ok: true,
          magic_ok: true,
          version: 3,
          tensor_count: 4,
          metadata_kv_count: 2,
          available_bytes: 128,
          error: null,
        },
      },
    });
    updaterState.checkForUpdate.mockResolvedValue({
      kind: 'available',
      update: {
        updateAvailable: true,
        currentVersion: '0.1.0',
        version: '0.2.0',
        assetName: 'arkhe-0.2.0.tar.gz',
        assetKind: 'archive',
        publishedAt: '2026-12-01T00:00:00Z',
        notes: null,
      },
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    // 1. Trigger ReportCard
    setInputValue(container.querySelector('#attestation') as HTMLInputElement, '{}');
    const verifyForm = container.querySelector('#attestation')!.closest('form')!;
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    // 2. Trigger InspectionReportCard
    setInputValue(container.querySelector('#model-path') as HTMLInputElement, '/tmp/model.gguf');
    const inspectForm = container.querySelector('#model-path')!.closest('form')!;
    act(() => {
      inspectForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    // 3. Trigger UpdateResultCard (available)
    const updateButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Procurar actualizações',
    )!;
    click(updateButton);
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Atestação e raiz de confiança',
      'Resultado',
      'Inspecção de modelo GGUF',
      'Inspecção do modelo',
      'Actualizações da aplicação',
      'Actualização disponível',
    ]);
    expect(container.querySelectorAll('h3, h4, h5, h6')).toHaveLength(0);

    // 4. Trigger verification failure, inspection unavailable & failed, and remaining updater states
    verifyState.verifyAttestation.mockImplementation(() => {
      throw new Error('erro de parse');
    });
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
      'Não foi possível verificar a atestação',
    );

    for (const [result, expectedHeading] of [
      [{ kind: 'unavailable' } as InspectionResult, 'Inspecção indisponível no navegador'],
      [
        { kind: 'failed', message: 'ENOENT' } as InspectionResult,
        'Não foi possível inspeccionar o modelo',
      ],
    ] as const) {
      ggufState.inspectGgufModel.mockResolvedValueOnce(result);
      act(() => {
        inspectForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      });
      await flushMicrotasks();
      expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
        expectedHeading,
      );
    }

    for (const [result, expectedHeading] of [
      [
        { kind: 'failed', message: 'timeout' } as UpdateCheck,
        'Não foi possível verificar actualizações',
      ],
      [{ kind: 'unavailable' } as UpdateCheck, 'Consulta indisponível no navegador'],
      [{ kind: 'no-release' } as UpdateCheck, 'Nenhuma versão publicada'],
    ] as const) {
      updaterState.checkForUpdate.mockResolvedValueOnce(result);
      click(updateButton);
      await flushMicrotasks();
      expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
        expectedHeading,
      );
    }

    expect(container.querySelectorAll('h3, h4, h5, h6')).toHaveLength(0);

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('carrega exemplo válido e simula adulteração actualizando inputs, ReportCard, cabeçalhos e landmarks', async () => {
    verifyState.verifyAttestation
      .mockReturnValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      })
      .mockReturnValueOnce({
        ok: false,
        sha256: true,
        signature: true,
        inclusion: false,
        quorum: true,
        error: 'merkle inclusion proof invalid',
      });

    const { container } = render(<App />);
    await flushMicrotasks();

    const attestationInput = container.querySelector('#attestation') as HTMLInputElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLInputElement;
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

    expect(attestationInput.value).toBe(VALID_SAMPLE_ATTESTATION_JSON);
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Verificada');

    // 2. Simular adulteração sobre o exemplo carregado
    const expectedTampered = tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    click(tamperButton);

    expect(attestationInput.value).toBe(expectedTampered);
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Parcial');

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Atestação e raiz de confiança',
      'Resultado',
      'Inspecção de modelo GGUF',
      'Actualizações da aplicação',
    ]);
    expect(container.querySelectorAll('h3, h4, h5, h6')).toHaveLength(0);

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

    const { container } = render(<App />);

    const attestationInput = container.querySelector('#attestation') as HTMLInputElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLInputElement;
    const verifyButton = container.querySelector('button[type="submit"]') as HTMLButtonElement;
    const loadSampleButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Carregar exemplo válido',
    ) as HTMLButtonElement;
    const tamperButton = [...container.querySelectorAll('button')].find(
      (btn) => btn.textContent === 'Simular adulteração',
    ) as HTMLButtonElement;

    // Enquanto WASM carrega: Simular adulteração desactivado; Carregar exemplo válido preenche os campos sem lançar
    expect(tamperButton.disabled).toBe(true);
    click(loadSampleButton);
    expect(attestationInput.value).toBe(VALID_SAMPLE_ATTESTATION_JSON);
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();

    // Quando WASM fica pronto, Verificar e Simular adulteração ficam activos
    await act(async () => {
      resolveWasm({
        verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
        validateTrustRoot: () => ({
          ok: true,
          keyCount: 3,
          fingerprints: ['8a88…6f5c', '8139…b394', 'ed49…37d1'],
          error: null,
        }),
      });
      await Promise.resolve();
    });
    expect(verifyButton.disabled).toBe(false);
    expect(tamperButton.disabled).toBe(false);

    // Simular uma falha prévia e depois recuperar com JSON malformado + Simular adulteração
    verifyState.verifyAttestation.mockImplementationOnce(() => {
      throw new Error('falha inesperada');
    });
    const verifyForm = attestationInput.closest('form')!;
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect(container.textContent).toContain('Não foi possível verificar a atestação');

    setInputValue(attestationInput, '{json malformado');
    setInputValue(trustRootInput, 'invalido');
    verifyState.verifyAttestation.mockReturnValueOnce({
      ok: false,
      sha256: true,
      signature: true,
      inclusion: false,
      quorum: true,
      error: 'merkle inclusion proof invalid',
    });

    click(tamperButton);

    const expectedTampered = tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    expect(attestationInput.value).toBe(expectedTampered);
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).not.toContain('Não foi possível verificar a atestação');
    expect(container.textContent).toContain('Resultado');
  });
});
