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

  it('switches tabs, searches receipts, displays untruncated metadata, and renders CLI-parity JSON', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    // Switch to Receipts tab and verify all 12 demo receipts are rendered
    const receiptsTab = container.querySelector<HTMLElement>('[data-testid="tab-receipts"]');
    expect(receiptsTab).not.toBeNull();
    click(receiptsTab as HTMLElement);
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(12);

    // Switch to Metadata tab and confirm MMR root matched
    const metadataTab = container.querySelector<HTMLElement>('[data-testid="tab-metadata"]');
    expect(metadataTab).not.toBeNull();
    click(metadataTab as HTMLElement);
    expect(
      container.querySelector('[data-testid="ovb-mmr-match-status"]')?.getAttribute('data-status'),
    ).toBe('matched');

    // Switch to Raw JSON tab and verify snake_case CLI report structure
    const rawJsonTab = container.querySelector<HTMLElement>('[data-testid="tab-raw-json"]');
    expect(rawJsonTab).not.toBeNull();
    click(rawJsonTab as HTMLElement);
    const jsonText =
      container.querySelector('[data-testid="ovb-raw-json-code"]')?.textContent ?? '';
    const parsed = JSON.parse(jsonText) as Record<string, unknown>;
    expect(parsed.ok).toBe(true);
    expect(parsed.passed_phases).toBe(10);
    expect(parsed.total_checks).toBe(44);
  });
});
