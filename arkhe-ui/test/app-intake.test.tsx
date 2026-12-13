import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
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

describe('App — FileDropzone, auto-classificação e editor manual de JSON', () => {
  beforeEach(() => {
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
  });

  it('soltar atestação e trust root preenche o estado, mostra chips e produz ReportCard ao submeter', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    const submitButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitButton.disabled).toBe(true);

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
    expect(submitButton.disabled).toBe(false);

    const form = must(container.querySelector('main form'));
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyAttestationMock).toHaveBeenCalledWith(ATTESTATION_PAYLOAD, TRUST_ROOT_PAYLOAD);
    expect(container.textContent).toContain('Verificada');
  });

  it('remover o chip da atestação limpa o JSON correspondente e volta a desactivar Verificar', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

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
    const { container } = render(<DesktopApp />);
    await flushAsync();

    const disclosureBtn = must(
      Array.from(container.querySelectorAll('button')).find((b) =>
        b.textContent?.includes('Editar JSON manualmente'),
      ),
    );
    const panel = container.querySelector('#manual-json-editor') as HTMLDivElement;

    expect(disclosureBtn.getAttribute('aria-expanded')).toBe('false');
    expect(panel.hidden).toBe(true);

    click(disclosureBtn);
    expect(disclosureBtn.getAttribute('aria-expanded')).toBe('true');
    expect(panel.hidden).toBe(false);

    const attestationTextarea = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootTextarea = container.querySelector('#trust-root') as HTMLTextAreaElement;
    expect(attestationTextarea.tagName).toBe('TEXTAREA');
    expect(trustRootTextarea.tagName).toBe('TEXTAREA');

    setTextareaValue(attestationTextarea, '{"edited":true}');
    setTextareaValue(trustRootTextarea, '["abcd"]');

    const form = must(container.querySelector('main form'));
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyAttestationMock).toHaveBeenCalledWith('{"edited":true}', '["abcd"]');
  });

  it('mostra erro inline em português europeu ao soltar ficheiro .ovb ou JSON malformado', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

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
