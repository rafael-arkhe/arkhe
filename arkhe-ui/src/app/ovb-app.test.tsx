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

vi.mock('./verify-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./verify-adapter')>();
  return {
    ...actual,
    loadVerify: vi.fn(async () => {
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
    }),
  };
});

import { App } from './App';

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

  it('shows multi-file drop notice, structured .ovb error details, and restores demo bundle', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();

    const emptyOvb = new File([], 'empty.ovb', { type: 'application/zip' });
    const extra1 = new File([new Uint8Array([1, 2, 3])], 'extra1.ovb', { type: 'application/zip' });
    const extra2 = new File([new Uint8Array([4, 5, 6])], 'extra2.ovb', { type: 'application/zip' });

    act(() => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [emptyOvb, extra1, extra2] },
      });
      dropzone?.dispatchEvent(dropEvent);
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-error-card"]') !== null;
    });

    const notice = container.querySelector('[data-testid="ovb-multifile-notice"]');
    expect(notice?.textContent).toContain('empty.ovb');
    expect(notice?.textContent).toContain('2');

    const errorCard = container.querySelector('[data-testid="ovb-error-card"]');
    expect(errorCard?.textContent).toContain('vazio');
    expect(errorCard?.querySelector('.app-error-hint')?.textContent).toBeTruthy();

    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    expect(detailsPanel?.hidden).toBe(true);

    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-toggle"]',
    );
    expect(detailsToggle).not.toBeNull();
    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('Empty file: empty.ovb (0 bytes)');

    const restoreDemoBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-restore-demo-ovb"]',
    );
    expect(restoreDemoBtn).not.toBeNull();
    click(restoreDemoBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-error-card"]') === null &&
        container.querySelector('[data-testid="ovb-multifile-notice"]') === null &&
        (container
          .querySelector('[data-testid="ovb-overall-verdict"]')
          ?.textContent?.includes('Verificada · 10/10 fases') ??
          false)
      );
    });
  });

  it('surfaces legacy intakeErrors and clears them on sample load', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    click(tab as HTMLElement);

    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-slot="file-dropzone-input"]',
    );
    expect(fileInput).not.toBeNull();

    const badJson = new File(['{not valid json'], 'broken.json', { type: 'application/json' });
    Object.defineProperty(fileInput, 'files', {
      value: [badJson],
      configurable: true,
    });
    act(() => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="legacy-intake-errors"]') !== null;
    });

    expect(container.querySelector('[data-slot="file-dropzone-error"]')?.textContent).toContain(
      'broken.json',
    );
    expect(container.querySelector('.app-intake__error-item')?.textContent).toContain(
      'broken.json',
    );

    const loadSampleBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.includes('Carregar exemplo válido'),
    );
    expect(loadSampleBtn).toBeDefined();
    click(loadSampleBtn as HTMLElement);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="legacy-intake-errors"]') === null;
    });
  });
});
