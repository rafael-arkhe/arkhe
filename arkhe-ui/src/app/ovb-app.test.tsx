import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root_json,
  verify_attestation,
  verify_ovb_bundle,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm';

import { click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { loadVerify, type VerifyApi } from './verify-adapter';
import { parseOvbReport, parseReport, parseTrustRootValidation } from './verify-protocol';

let wasmInitPromise: Promise<unknown> | null = null;

function ensureWasmReady(): Promise<unknown> {
  if (!wasmInitPromise) {
    const dir = dirname(fileURLToPath(import.meta.url));
    const wasmPath = resolve(
      dir,
      '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm_bg.wasm',
    );
    wasmInitPromise = initWasm({ module_or_path: readFileSync(wasmPath) });
  }
  return wasmInitPromise;
}

async function createRealVerifyApi(): Promise<VerifyApi> {
  await ensureWasmReady();
  return {
    verifyAttestation: async (attestationJson: string, trustRootJson: string) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: async (trustRootJson: string) =>
      parseTrustRootValidation(validate_trust_root_json(trustRootJson)),
    verifyOvbBundle: async (bundleBytes: Uint8Array) =>
      parseOvbReport(verify_ovb_bundle(bundleBytes)),
    tamperOvbReceiptByte: async (bundleBytes: Uint8Array, receiptIndex: number) =>
      tamper_ovb_receipt_byte(bundleBytes, receiptIndex),
    dispose: () => undefined,
  };
}

vi.mock('./verify-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./verify-adapter')>();
  return {
    ...actual,
    loadVerify: vi.fn(() => createRealVerifyApi()),
  };
});

import { App } from './App';

function selectFilesOnInput(input: HTMLInputElement, files: File[]): void {
  Object.defineProperty(input, 'files', {
    configurable: true,
    value: files,
  });
  act(() => {
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('App .ovb verifier workflow (real WASM)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('auto-verifies demo.ovb (10/10 phases, 44/44 checks) and detects 1-byte tamper on receipt #04', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      'Integridade de ficheiros',
    );
    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain('12/12');
    expect(container.querySelector('[data-testid="ovb-phase-9"]')?.textContent).toContain(
      'Prova de consistência MMR',
    );
    expect(container.querySelector('[data-testid="ovb-phase-10"]')?.textContent).toContain(
      'Veredito final',
    );

    // Trigger 1-byte tamper in memory
    const tamperBtn = container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Adulteração detectada · 6/10 fases') ?? false;
    });

    expect(container.querySelector('[data-testid="tamper-hash-preview"]')?.textContent).toContain(
      '1 byte alterado',
    );
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain('falhou');
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      'receipts/04.cbor',
    );
    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain('11/12');
    expect(container.querySelector('[data-testid="ovb-phase-9"]')?.textContent).toContain('falhou');
    expect(container.querySelector('[data-testid="ovb-phase-10"]')?.textContent).toContain(
      'rejeitado',
    );

    // Restore original bundle
    const restoreBtn = container.querySelector<HTMLElement>('[data-testid="btn-restore-ovb"]');
    expect(restoreBtn).not.toBeNull();
    click(restoreBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });
  });

  it('preserves secondary legacy JSON attestation tab', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(tab).not.toBeNull();
    click(tab as HTMLElement);

    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');
  });

  it('renders 10 skeleton checklist placeholders with aria-busy while WASM is loading', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    const deferred = new Promise<VerifyApi>((resolve) => {
      resolveWasm = resolve;
    });
    vi.mocked(loadVerify).mockImplementationOnce(() => deferred);

    const { container } = render(<App />);

    const phasesList = container.querySelector('[data-testid="ovb-phases-list"]');
    expect(phasesList?.getAttribute('aria-busy')).toBe('true');
    expect(container.querySelectorAll('[data-testid^="ovb-phase-skeleton-"]')).toHaveLength(10);

    const realApi = await createRealVerifyApi();
    await act(async () => {
      resolveWasm(realApi);
      await deferred;
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    expect(
      container.querySelector('[data-testid="ovb-phases-list"]')?.getAttribute('aria-busy'),
    ).toBeNull();
    expect(container.querySelectorAll('[data-testid^="ovb-phase-skeleton-"]')).toHaveLength(0);
    expect(container.querySelector('[data-testid="ovb-phase-10"]')).not.toBeNull();
  });

  it('maps OVB verification errors with summary, hint, collapsible details, and checklist recovery panel', async () => {
    const realApi = await createRealVerifyApi();
    let callCount = 0;
    const rawError = 'ERR_OVB_SIGNATURE_MISMATCH: signature verification failed at receipt[4]';
    vi.mocked(loadVerify).mockImplementationOnce(async () => ({
      ...realApi,
      verifyOvbBundle: async (bundleBytes: Uint8Array) => {
        callCount += 1;
        if (callCount === 1) {
          throw new Error(rawError);
        }
        return realApi.verifyOvbBundle(bundleBytes);
      },
    }));

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-error-banner"]') !== null;
    });

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain(PT_BR.errors.verification.invalidSignature.summary);
    expect(banner?.textContent).toContain(PT_BR.errors.verification.invalidSignature.hint);

    const toggle = container.querySelector<HTMLElement>('[data-testid="ovb-error-details-toggle"]');
    const panel = container.querySelector<HTMLElement>('[data-testid="ovb-error-details-panel"]');
    expect(toggle).not.toBeNull();
    expect(panel).not.toBeNull();
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hidden).toBe(true);

    click(toggle as HTMLElement);
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hidden).toBe(false);
    expect(panel?.textContent).toContain(rawError);

    const recovery = container.querySelector('[data-testid="ovb-phases-recovery"]');
    expect(recovery?.textContent).toContain(PT_BR.app.ovb.checklistUnavailableTitle);
    expect(recovery?.textContent).toContain(PT_BR.app.ovb.checklistUnavailableDescription);

    const retryBtn = container.querySelector<HTMLElement>('[data-testid="btn-retry-ovb"]');
    expect(retryBtn).not.toBeNull();
    click(retryBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-phases-recovery"]')).toBeNull();
  });

  it('keeps localized OVB size validation and empty tamper errors without raw technical details', async () => {
    const realApi = await createRealVerifyApi();
    vi.mocked(loadVerify).mockImplementationOnce(async () => ({
      ...realApi,
      tamperOvbReceiptByte: async () => new Uint8Array(0),
    }));

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const ovbInput = container.querySelector<HTMLInputElement>(
      'input[type="file"][accept=".ovb,.zip,application/zip"]',
    );
    expect(ovbInput).not.toBeNull();
    const emptyFile = new File([], 'empty.ovb', { type: 'application/octet-stream' });
    selectFilesOnInput(ovbInput as HTMLInputElement, [emptyFile]);

    await waitForCondition(() => {
      return (
        container
          .querySelector('[data-testid="ovb-error-banner"]')
          ?.textContent?.includes(PT_BR.app.ovb.invalidFileError) ?? false
      );
    });
    expect(container.querySelector('[data-testid="ovb-error-details-toggle"]')).toBeNull();

    const tamperBtn = container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container
          .querySelector('[data-testid="ovb-error-banner"]')
          ?.textContent?.includes(PT_BR.app.ovb.tamperFailedError) ?? false
      );
    });
    expect(container.querySelector('[data-testid="ovb-error-details-toggle"]')).toBeNull();
  });

  it('surfaces legacy file rejections, handles mixed drops, clears errors on valid upload, and announces file removal', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    click(tab as HTMLElement);

    const dropzoneInput = container.querySelector<HTMLInputElement>(
      '[data-slot="file-dropzone-input"]',
    );
    expect(dropzoneInput).not.toBeNull();

    // 1. Multi-file rejection
    const invalidJsonFile = new File(['{not-json'], 'broken.json', { type: 'application/json' });
    const unsupportedOvbFile = new File(['abc'], 'bundle.ovb', {
      type: 'application/octet-stream',
    });
    selectFilesOnInput(dropzoneInput as HTMLInputElement, [invalidJsonFile, unsupportedOvbFile]);

    await waitForCondition(() => {
      return container.querySelector('[data-slot="file-dropzone-error"]') !== null;
    });

    const dropzoneError = container.querySelector('[data-slot="file-dropzone-error"]');
    expect(dropzoneError?.getAttribute('role')).toBe('alert');
    expect(dropzoneError?.textContent).toContain('broken.json');
    expect(dropzoneError?.textContent).toContain('bundle.ovb');

    const multiErrors = container.querySelectorAll(
      '[data-testid="legacy-intake-errors"] .app-intake__error-item',
    );
    expect(multiErrors).toHaveLength(2);

    // 2. Mixed valid + invalid drop attaches valid file while keeping error for rejected file
    const validTrustRoot = new File(['["aabbcc"]'], 'trust-root.json', {
      type: 'application/json',
    });
    selectFilesOnInput(dropzoneInput as HTMLInputElement, [validTrustRoot, invalidJsonFile]);

    await waitForCondition(() => {
      return container.querySelectorAll('.app-intake__file-row').length === 1;
    });
    expect(container.querySelector('.app-intake__file-name')?.textContent).toBe('trust-root.json');
    expect(container.querySelector('[data-slot="file-dropzone-error"]')?.textContent).toContain(
      'broken.json',
    );

    // 3. Valid-only drop clears intakeErrors
    const validAttestation = new File(['{"payload_b64":"AA=="}'], 'attestation.json', {
      type: 'application/json',
    });
    selectFilesOnInput(dropzoneInput as HTMLInputElement, [validAttestation]);

    await waitForCondition(() => {
      return container.querySelector('[data-slot="file-dropzone-error"]') === null;
    });
    expect(container.querySelector('[data-testid="legacy-intake-errors"]')).toBeNull();
    expect(container.querySelector('.app-intake__file-name')?.textContent).toBe('attestation.json');

    // 4. Remove attached file and announce removal
    const removeBtn = container.querySelector<HTMLElement>(
      `button[aria-label="${PT_BR.app.attestationForm.removeFileAriaLabel('attestation.json')}"]`,
    );
    expect(removeBtn).not.toBeNull();
    click(removeBtn as HTMLElement);

    expect(container.querySelectorAll('.app-intake__file-row')).toHaveLength(0);
    expect(container.querySelector('[data-slot="file-dropzone-status"]')?.textContent).toBe(
      PT_BR.app.attestationForm.fileRemovedAnnouncement('attestation.json'),
    );
  });

  it('renders legacyFailure.hint below legacyFailure.summary when legacy verification throws', async () => {
    const realApi = await createRealVerifyApi();
    vi.mocked(loadVerify).mockImplementationOnce(async () => ({
      ...realApi,
      verifyAttestation: async () => {
        throw new Error('unexpected token in JSON at position 0');
      },
    }));

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    click(tab as HTMLElement);

    const form = container.querySelector<HTMLFormElement>('form.app-chamber__form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    await waitForCondition(() => {
      const alert = container.querySelector('.ovb-legacy .ovb-card--error[role="alert"]');
      return alert !== null;
    });

    const failureCard = container.querySelector('.ovb-legacy .ovb-card--error[role="alert"]');
    expect(failureCard?.textContent).toContain(PT_BR.errors.verification.malformedJson.summary);
    expect(failureCard?.textContent).toContain(PT_BR.errors.verification.malformedJson.hint);
  });
});
