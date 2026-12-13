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

describe('App semantics — landmarks, navegação shell e hierarquia de cabeçalhos', () => {
  beforeEach(() => {
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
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
    });

    ggufState.nativeAvailable = false;
    ggufState.inspectGgufModel.mockReset();
    ggufState.pickGgufModelFile.mockReset();
    ggufState.subscribeGgufFileDrop.mockReset();
    ggufState.subscribeGgufFileDrop.mockReturnValue(() => {});

    updaterState.updaterAvailable = false;
    updaterState.checkForUpdate.mockReset();
  });

  it('expõe TopNav (banner), SideNav (navigation) e <main> único dentro de .app-shell', async () => {
    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    const shell = container.querySelector('div.app-shell');
    const topNav = container.querySelector('header[data-slot="top-nav"]');
    const sideNav = container.querySelector('nav[data-slot="side-nav"]');
    const main = container.querySelector('main.app__main');

    expect(shell).not.toBeNull();
    expect(topNav).not.toBeNull();
    expect(sideNav).not.toBeNull();
    expect(main).not.toBeNull();
    expect(container.querySelectorAll('main')).toHaveLength(1);
    expect(main?.contains(topNav)).toBe(false);
    expect(main?.contains(sideNav)).toBe(false);

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('em modo navegador mostra apenas o fluxo de verificação, sem cartões nativos nem npm run tauri:dev', async () => {
    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="nav-verify"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
    expect(container.querySelector('[data-testid="nav-updates"]')).toBeNull();

    const h1s = [...container.querySelectorAll('h1')];
    const h2s = [...container.querySelectorAll('h2')];
    const skipped = [...container.querySelectorAll('h3, h4, h5, h6')];

    expect(h1s.map((el) => el.textContent)).toEqual(['Verificação de atestações']);
    expect(h2s.map((el) => el.textContent)).toEqual(['Atestação e raiz de confiança']);
    expect(skipped).toHaveLength(0);

    expect(container.textContent).not.toContain('npm run tauri:dev');
    expect(container.querySelector('#model-path')).toBeNull();
    expect(container.querySelector('p.app__capability-note[role="note"]')).not.toBeNull();

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('em modo desktop alterna entre Verificação, Modelo GGUF e Actualizações mantendo <h1>/<h2> e landmarks válidos', async () => {
    ggufState.nativeAvailable = true;
    updaterState.updaterAvailable = true;

    verifyState.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: null,
      set: null,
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

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    const navVerify = container.querySelector('[data-testid="nav-verify"]') as HTMLButtonElement;
    const navGguf = container.querySelector('[data-testid="nav-gguf"]') as HTMLButtonElement;
    const navTrustRoots = container.querySelector(
      '[data-testid="nav-trust-roots"]',
    ) as HTMLButtonElement;
    const navUpdates = container.querySelector('[data-testid="nav-updates"]') as HTMLButtonElement;

    // 1. Trigger ReportCard
    setInputValue(container.querySelector('#attestation') as HTMLTextAreaElement, '{}');
    setInputValue(container.querySelector('#trust-root') as HTMLTextAreaElement, '[]');
    const verifyForm = must(container.querySelector('#attestation')?.closest('form'));
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Atestação e raiz de confiança',
      'Resultado',
    ]);

    verifyState.verifyAttestation.mockRejectedValueOnce(new Error('erro de parse'));
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();
    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
      'Não foi possível verificar a atestação',
    );

    const verifyAxe = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(verifyAxe.violations).toEqual([]);

    // 2. Alternar para Modelo GGUF: apenas o fluxo GGUF é renderizado em <main>
    click(navGguf);
    expect(navGguf.getAttribute('aria-current')).toBe('page');
    expect(container.querySelector('#attestation')).toBeNull();
    expect(container.querySelectorAll('main')).toHaveLength(1);
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Modelo GGUF',
    ]);

    setInputValue(container.querySelector('#model-path') as HTMLInputElement, '/tmp/model.gguf');
    const inspectForm = must(container.querySelector('#model-path')?.closest('form'));
    act(() => {
      inspectForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Inspeção de modelo GGUF',
      'Inspeção do modelo',
    ]);

    for (const [result, expectedHeading] of [
      [{ kind: 'unavailable' } as InspectionResult, 'Inspeção indisponível no navegador'],
      [
        { kind: 'failed', message: 'ENOENT' } as InspectionResult,
        'Não foi possível inspecionar o modelo',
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

    const ggufAxe = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(ggufAxe.violations).toEqual([]);

    // 3. Alternar para Raízes de Confiança
    click(navTrustRoots);
    expect(navTrustRoots.getAttribute('aria-current')).toBe('page');
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Raízes de Confiança',
    ]);

    // 4. Alternar para Atualizações
    click(navUpdates);
    expect(navUpdates.getAttribute('aria-current')).toBe('page');
    expect(container.querySelector('#model-path')).toBeNull();
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Atualizações',
    ]);

    const updateButton = must(
      [...container.querySelectorAll('button')].find((btn) =>
        btn.textContent?.includes('Procurar atualizações'),
      ),
    );
    click(updateButton);
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Atualizações do aplicativo',
      'Atualização disponível',
    ]);

    for (const [result, expectedHeading] of [
      [
        { kind: 'failed', message: 'timeout' } as UpdateCheck,
        'Não foi possível verificar atualizações',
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

    const updatesAxe = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(updatesAxe.violations).toEqual([]);

    // 4. Voltar para Verificação preserva estado do formulário
    click(navVerify);
    expect((container.querySelector('#attestation') as HTMLTextAreaElement).value).toBe('{}');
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

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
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
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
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
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Parcial');

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toEqual([
      'Atestação e raiz de confiança',
      'Resultado',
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

    const { container } = render(<DesktopApp />);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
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
    setInputValue(trustRootInput, 'invalido');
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
    expect(trustRootInput.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(verifyState.verifyAttestation).toHaveBeenLastCalledWith(
      expectedTampered,
      VALID_SAMPLE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).not.toContain('Não foi possível verificar a atestação');
    expect(container.textContent).toContain('Resultado');
  });
});
