import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root_json,
  verify_attestation,
  verify_ovb_bundle,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm';

import { cleanupAll, click, render } from '../../test/render';
import {
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
} from './verify-protocol';

let wasmInitPromise: Promise<unknown> | null = null;
let verifyOvbOverride: ((bundleBytes: Uint8Array) => Promise<OvbVerificationReport>) | null = null;
let tamperOvbOverride:
  | ((bundleBytes: Uint8Array, receiptIndex: number) => Promise<Uint8Array>)
  | null = null;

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
          verifyOvbOverride
            ? verifyOvbOverride(bundleBytes)
            : parseOvbReport(verify_ovb_bundle(bundleBytes)),
        tamperOvbReceiptByte: async (bundleBytes: Uint8Array, receiptIndex: number) =>
          tamperOvbOverride
            ? tamperOvbOverride(bundleBytes, receiptIndex)
            : tamper_ovb_receipt_byte(bundleBytes, receiptIndex),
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

function selectValue(selectEl: HTMLSelectElement, value: string): void {
  act(() => {
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
    setter?.call(selectEl, value);
    selectEl.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function uploadOvbFile(container: HTMLElement, file: File): Promise<void> {
  const input = container.querySelector<HTMLInputElement>('input[type="file"]');
  expect(input).not.toBeNull();
  await act(async () => {
    Object.defineProperty(input, 'files', {
      value: [file],
      configurable: true,
    });
    input?.dispatchEvent(new Event('change', { bubbles: true }));
    await Promise.resolve();
  });
}

function buildSyntheticReport(
  receipts: OvbVerificationReport['receipts'],
  ok = true,
): OvbVerificationReport {
  return {
    ok,
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 20 : 16,
    totalChecks: 20,
    phases: [
      {
        number: 1,
        key: 'container_magic',
        label: '1. Container Magic',
        ok: true,
        passedChecks: 2,
        totalChecks: 2,
        checks: [],
        error: null,
      },
      {
        number: 8,
        key: 'afir_receipts',
        label: '8. AFiR Receipts',
        ok,
        passedChecks: ok ? receipts.length : Math.max(0, receipts.length - 1),
        totalChecks: receipts.length,
        checks: [],
        error: ok ? null : 'receipt digest mismatch',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: '8f4a1234567890abcdef29c1',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '7d2e1234567890abcdef91b0',
      computedMmrRoot: '7d2e1234567890abcdef91b0',
      wasmDigest: null,
      policyDigest: null,
      receiptCount: receipts.length,
      archiveBytes: 2048,
    },
    receipts,
    error: null,
  };
}

describe('App .ovb verifier workflow (real WASM)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    verifyOvbOverride = null;
    tamperOvbOverride = null;
  });

  afterEach(() => {
    cleanupAll();
  });

  it('starts in an empty upload-first state and loads demo.ovb explicitly with sample badge and collapsed tamper sandbox', async () => {
    const { container } = render(<App />);

    // Wait for WASM verifier to be ready
    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    // Empty upload-first state: no unmarked demo.ovb result on mount
    expect(container.querySelector('[data-testid="ovb-empty-title"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-results-grid"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).toBeNull();

    // Explicitly click "Try sample bundle"
    const sampleBtn = container.querySelector<HTMLElement>('[data-testid="btn-try-sample-ovb"]');
    expect(sampleBtn).not.toBeNull();
    click(sampleBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    // Sample bundle badge visible beside demo.ovb summary
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')?.textContent).toContain(
      'demo.ovb',
    );
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')?.textContent).toContain(
      'Pacote de exemplo',
    );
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

    // Cryptographic Metadata appears above collapsed Tamper Test in the right column
    const sideColumn = container.querySelector('[data-testid="ovb-side-column"]');
    const sideChildren = Array.from(sideColumn?.children ?? []);
    expect(sideChildren[0]?.getAttribute('data-testid')).toBe('ovb-metadata-card');
    expect(sideChildren[1]?.getAttribute('data-testid')).toBe('ovb-tamper-card');

    const tamperToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="tamper-disclosure-toggle"]',
    );
    const tamperPanel = container.querySelector<HTMLElement>(
      '[data-testid="tamper-disclosure-panel"]',
    );
    expect(tamperToggle?.getAttribute('aria-expanded')).toBe('false');
    expect(tamperPanel?.hidden).toBe(true);

    // Expand Tamper Test disclosure
    click(tamperToggle as HTMLElement);
    expect(tamperToggle?.getAttribute('aria-expanded')).toBe('true');
    expect(tamperPanel?.hidden).toBe(false);

    // Select receipt #04 (index 3) and trigger 1-byte tamper in memory
    const receiptSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="tamper-receipt-select"]',
    );
    expect(receiptSelect).not.toBeNull();
    expect(receiptSelect?.options.length).toBe(12);
    selectValue(receiptSelect as HTMLSelectElement, '3');
    expect(container.querySelector('[data-testid="tamper-description"]')?.textContent).toContain(
      '#04',
    );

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

  it('previews and tampers the exact selected receipt on a 2-receipt custom bundle without mentioning #04', async () => {
    const twoReceipts: OvbVerificationReport['receipts'] = [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'r-01',
        blake3Hex: 'aaaa11112222333344445555',
        expectedBlake3Hex: 'aaaa11112222333344445555',
        ok: true,
        error: null,
      },
      {
        index: 1,
        path: 'receipts/02.cbor',
        receiptId: 'r-02',
        blake3Hex: 'bbbb11112222333344445555',
        expectedBlake3Hex: 'bbbb11112222333344445555',
        ok: true,
        error: null,
      },
    ];

    const tamperSpy = vi.fn(async (bytes: Uint8Array, _idx: number) => {
      const copy = new Uint8Array(bytes);
      copy[0] ^= 0xff;
      return copy;
    });
    let verifyCount = 0;
    verifyOvbOverride = async () => {
      verifyCount += 1;
      return buildSyntheticReport(twoReceipts, verifyCount === 1);
    };
    tamperOvbOverride = tamperSpy;

    const { container } = render(<App />);

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const customFile = new File([new Uint8Array([1, 2, 3, 4])], 'short-audit.ovb', {
      type: 'application/octet-stream',
    });
    await uploadOvbFile(container, customFile);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    // Custom upload must not show the Sample bundle badge
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')?.textContent).toContain(
      'short-audit.ovb',
    );

    // Expand Tamper Test
    const tamperToggle = container.querySelector<HTMLElement>(
      '[data-testid="tamper-disclosure-toggle"]',
    );
    click(tamperToggle as HTMLElement);

    const receiptSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="tamper-receipt-select"]',
    );
    expect(receiptSelect?.options.length).toBe(2);

    // Default selection is receipt #01, never #04
    expect(container.querySelector('[data-testid="tamper-description"]')?.textContent).toContain(
      '#01',
    );
    expect(
      container.querySelector('[data-testid="tamper-description"]')?.textContent,
    ).not.toContain('#04');

    // Select receipt #02 (index 1) and run tamper
    selectValue(receiptSelect as HTMLSelectElement, '1');
    expect(container.querySelector('[data-testid="tamper-description"]')?.textContent).toContain(
      '#02',
    );
    expect(container.querySelector('[data-testid="tamper-hash-preview"]')?.textContent).toContain(
      'recibo #02',
    );

    const tamperBtn = container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]');
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => tamperSpy.mock.calls.length === 1);
    expect(tamperSpy).toHaveBeenCalledWith(expect.any(Uint8Array), 1);
  });

  it('disables tamper simulation and shows an inline notice on a 0-receipt bundle', async () => {
    const tamperSpy = vi.fn(async () => new Uint8Array());
    verifyOvbOverride = async () => buildSyntheticReport([], true);
    tamperOvbOverride = tamperSpy;

    const { container } = render(<App />);

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const emptyReceiptsFile = new File([new Uint8Array([9, 8, 7])], 'zero-receipts.ovb', {
      type: 'application/octet-stream',
    });
    await uploadOvbFile(container, emptyReceiptsFile);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tamperToggle = container.querySelector<HTMLElement>(
      '[data-testid="tamper-disclosure-toggle"]',
    );
    click(tamperToggle as HTMLElement);

    const notice = container.querySelector('[data-testid="tamper-empty-notice"]');
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain('não contém recibos AFiR');
    expect(tamperBtn?.disabled).toBe(true);
    expect(container.querySelector('[data-testid="tamper-receipt-select"]')).toBeNull();
    expect(tamperSpy).not.toHaveBeenCalled();
  });

  it('preserves secondary legacy JSON attestation tab', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(tab).not.toBeNull();
    click(tab as HTMLElement);

    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');
  });
});
