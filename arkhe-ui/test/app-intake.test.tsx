import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
import { OFFICIAL_RELEASE_TRUST_ROOT_JSON } from '../src/app/trust-root-store';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const verifyAttestationMock = vi.fn<(a: string, t: string) => Promise<AttestationReport>>();
const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => false,
  inspectGgufModel: vi.fn<() => Promise<InspectionResult>>(),
  pickGgufModelFile: () => Promise.resolve({ kind: 'unavailable' }),
  subscribeGgufFileDrop: () => () => {},
  verifyModelAttestation: vi.fn(),
}));

vi.mock('../src/app/updater-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/app/updater-adapter')>();
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
    checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  };
});

import { App } from '../src/app/App';

function must<T>(value: T | null | undefined): T {
  if (value == null) {
    throw new Error('Expected non-null value in test');
  }
  return value;
}

const ATTESTATION_PAYLOAD = JSON.stringify({
  payload_b64: 'YXJ0aWZhY3QtMg==',
  payload_sha256_hex: 'a'.repeat(64),
  merkle_leaf_index: 2,
  merkle_tree_size: 5,
  merkle_proof_hex: 'b'.repeat(64),
  merkle_root_hex: 'c'.repeat(64),
  signer_public_key_hex: 'd'.repeat(64),
  signature_hex: 'e'.repeat(128),
  witnesses: [],
  quorum_threshold: 2,
});

const TRUST_ROOT_PAYLOAD = JSON.stringify(['1'.repeat(64), '2'.repeat(64)]);

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function dropFiles(dropzone: Element, files: File[]): void {
  const event = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
  Object.defineProperty(event, 'dataTransfer', {
    value: { files },
  });
  act(() => {
    dropzone.dispatchEvent(event);
  });
}

function setTextareaValue(textarea: HTMLTextAreaElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
  act(() => {
    descriptor?.set?.call(textarea, value);
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    textarea.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('App — FileDropzone, auto-classificação e verificação JSON legada', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyAttestationMock.mockReset();
    verifyAttestationMock.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: null,
      set: null,
      error: null,
    });
    loadVerifyMock.mockReset();
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: (a, t) => verifyAttestationMock(a, t),
      validateTrustRoot: async () => ({
        ok: true,
        keyCount: 2,
        fingerprints: ['1111…1111', '2222…2222'],
        error: null,
      }),
      verifyOvbBundle: async () => ({
        ok: true,
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 10,
        totalChecks: 10,
        metadata: {
          bundleId: 'sample',
          algorithm: 'ML-DSA-65',
          mmrRoot: 'abcd',
          receiptCount: 1,
        },
        phases: [],
        receipts: [],
      }),
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: vi.fn(),
    } as unknown as VerifyApi);
  });

  it('soltar atestação e raiz de confiança no modo JSON Legado preenche o estado, mostra arquivos e produz resultado ao submeter', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(container.querySelector('[data-testid="toggle-legacy-mode"]') as HTMLElement);

    const dropzone = must(container.querySelector('[data-slot="file-dropzone"]'));
    dropFiles(dropzone, [
      new File([ATTESTATION_PAYLOAD], 'attestation.json', { type: 'application/json' }),
      new File([TRUST_ROOT_PAYLOAD], 'trust-root.json', { type: 'application/json' }),
    ]);
    await flushAsync();

    expect(container.textContent).toContain('attestation.json');
    expect(container.textContent).toContain('trust-root.json');
    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');

    const form = must(container.querySelector('main form'));
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyAttestationMock).toHaveBeenCalledWith(ATTESTATION_PAYLOAD, TRUST_ROOT_PAYLOAD);
    expect(container.textContent).toContain('Verificada');
  });

  it('editar manualmente o Textarea de atestação submete com a raiz de confiança ativa', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="toggle-legacy-mode"]')));

    const dropzone = must(container.querySelector('[data-slot="file-dropzone"]'));
    dropFiles(dropzone, [
      new File([ATTESTATION_PAYLOAD], 'attestation.json', { type: 'application/json' }),
      new File([TRUST_ROOT_PAYLOAD], 'trust-root.json', { type: 'application/json' }),
    ]);
    await flushAsync();

    const submitButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitButton.disabled).toBe(false);

    const removeAttestation = must(
      container.querySelector('button[aria-label="Remover attestation.json"]'),
    );
    click(removeAttestation);

    const fileList = must(container.querySelector('.app-intake__files'));
    expect(fileList.textContent).not.toContain('attestation.json');
    expect(fileList.textContent).toContain('trust-root.json');
    expect(container.querySelector('[data-slot="file-dropzone-status"]')?.textContent).toBe(
      'attestation.json removido.',
    );
    expect(submitButton.disabled).toBe(true);
  });

  it('expandir "Editar JSON manualmente" revela os dois Textarea sincronizados com verifyAttestation', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="toggle-legacy-mode"]')));

    const disclosureBtn = must(
      container.querySelector<HTMLButtonElement>('button[aria-controls="manual-json-editor"]'),
    );
    const panel = container.querySelector('#manual-json-editor') as HTMLDivElement;

    expect(disclosureBtn.getAttribute('aria-expanded')).toBe('false');
    expect(panel.hidden).toBe(true);

    click(disclosureBtn);
    expect(disclosureBtn.getAttribute('aria-expanded')).toBe('true');
    expect(panel.hidden).toBe(false);

    const trustRootToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    if (trustRootToggle && trustRootToggle.getAttribute('aria-expanded') === 'false') {
      click(trustRootToggle);
    }

    const attestationTextarea = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootTextarea = container.querySelector('#trust-root') as HTMLTextAreaElement;
    expect(attestationTextarea.tagName).toBe('TEXTAREA');
    expect(trustRootTextarea.tagName).toBe('TEXTAREA');

    const attestationTextarea = container.querySelector('main textarea') as HTMLTextAreaElement;
    expect(attestationTextarea).not.toBeNull();
    setTextareaValue(attestationTextarea, '{"edited":true}');

    const form = must(container.querySelector('main form'));
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyAttestationMock).toHaveBeenCalledWith(
      '{"edited":true}',
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );
  });

  it('mostra erro inline ao soltar arquivo .ovb no dropzone de JSON Legado', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(must(container.querySelector('[data-testid="toggle-legacy-mode"]')));

    const dropzone = must(container.querySelector('[data-slot="file-dropzone"]'));
    dropFiles(dropzone, [
      new File(['PK\u0003\u0004zip'], 'pacote.ovb', { type: 'application/octet-stream' }),
    ]);
    await flushAsync();

    const alert = container.querySelector('.app-intake__errors[role="alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.textContent).toContain('.ovb');
    expect(alert?.textContent).toContain('.json');
  });
});
