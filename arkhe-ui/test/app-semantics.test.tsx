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

  it('expõe TopNav (banner), abas WAI-ARIA e <main id="ovb-main"> único dentro de VerifierShell', async () => {
    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    const shell = container.querySelector('[data-testid="desktop-app"]');
    const topNav = container.querySelector('header[data-slot="top-nav"]');
    const tabList = topNav?.querySelector('[role="tablist"]');
    const main = container.querySelector('main#ovb-main');

    expect(shell).not.toBeNull();
    expect(topNav).not.toBeNull();
    expect(tabList).not.toBeNull();
    expect(main).not.toBeNull();
    expect(container.querySelectorAll('main')).toHaveLength(1);
    expect(main?.contains(topNav)).toBe(false);

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('em modo navegador expõe as abas do VerifierShell sem npm run tauri:dev e exibe nota de capacidade em Atualizações', async () => {
    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();
    expect(container.textContent).not.toContain('npm run tauri:dev');

    await activateTabAndWait(container, 'nav-tab-updates', 'p.app__capability-note[role="note"]');
    expect(container.querySelector('p.app__capability-note[role="note"]')).not.toBeNull();
    expect(container.textContent).not.toContain('npm run tauri:dev');

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(results.violations).toEqual([]);
  });

  it('em modo desktop alterna entre Verificação, Modelo GGUF, Raízes de Confiança e Atualizações mantendo <h1>/<h2> e landmarks válidos', async () => {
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

    const navLegacy = must(
      container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-legacy-json"]'),
    );
    const navGguf = must(
      container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]'),
    );
    const navTrustRoots = must(
      container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-trust-roots"]'),
    );
    const navUpdates = must(
      container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-updates"]'),
    );

    // 1. Alternar para Verificação legada e disparar ReportCard
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');
    expect(navLegacy.getAttribute('aria-selected')).toBe('true');

    setInputValue(container.querySelector('#attestation') as HTMLTextAreaElement, '{}');
    const verifyForm = must(container.querySelector('#attestation')?.closest('form'));
    act(() => {
      verifyForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
      'Resultado',
    );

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

    // 2. Alternar para Modelo GGUF
    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="gguf-workbench"]');
    expect(navGguf.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelectorAll('main')).toHaveLength(1);
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Modelo GGUF',
    ]);

    const ggufAxe = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(ggufAxe.violations).toEqual([]);

    // 3. Alternar para Raízes de Confiança
    await activateTabAndWait(container, 'nav-tab-trust-roots', '[data-testid="trust-roots-view"]');
    expect(navTrustRoots.getAttribute('aria-selected')).toBe('true');
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Raízes de Confiança',
    ]);

    // 4. Alternar para Atualizações
    await activateTabAndWait(container, 'nav-tab-updates', '[data-testid="btn-check-updates"]');
    expect(navUpdates.getAttribute('aria-selected')).toBe('true');
    expect([...container.querySelectorAll('h1')].map((el) => el.textContent)).toEqual([
      'Atualizações',
    ]);

    const updateButton = must(
      container.querySelector<HTMLButtonElement>('[data-testid="btn-check-updates"]'),
    );
    click(updateButton);
    await flushMicrotasks();

    expect([...container.querySelectorAll('h2')].map((el) => el.textContent)).toContain(
      'Atualização disponível',
    );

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

    const updatesAxe = await axe.run(container, {
      runOnly: { type: 'rule', values: HEADING_AND_LANDMARK_RULES },
    });
    expect(updatesAxe.violations).toEqual([]);

    // 5. Voltar para Verificação preserva estado do formulário
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');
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
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');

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
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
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
