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

  it('provides deterministic top navigation tabs, removes duplicate toggle, and exposes Docs/CLI links', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    // No duplicate mode toggle below the page header
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();

    // Top bar external documentation and CLI links
    const docsLink = container.querySelector<HTMLAnchorElement>('[data-testid="topbar-docs-link"]');
    const cliLink = container.querySelector<HTMLAnchorElement>('[data-testid="topbar-cli-link"]');
    expect(docsLink).not.toBeNull();
    expect(docsLink?.getAttribute('href')).toBe(
      'https://github.com/rafael-arkhe/arkhe/blob/HEAD/docs/INDEX.md',
    );
    expect(docsLink?.getAttribute('target')).toBe('_blank');
    expect(docsLink?.getAttribute('rel')).toBe('noopener noreferrer');

    expect(cliLink).not.toBeNull();
    expect(cliLink?.getAttribute('href')).toBe(
      'https://github.com/rafael-arkhe/arkhe/blob/HEAD/arkhe-ui/README.md',
    );
    expect(cliLink?.getAttribute('target')).toBe('_blank');
    expect(cliLink?.getAttribute('rel')).toBe('noopener noreferrer');

    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(ovbTab).not.toBeNull();
    expect(legacyTab).not.toBeNull();
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
    expect(legacyTab?.getAttribute('aria-current')).toBeNull();

    // Clicking the legacy tab switches to legacy-json mode
    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-current')).toBe('page');
    expect(ovbTab?.getAttribute('aria-current')).toBeNull();
    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');

    // Repeated clicks on the already-active legacy tab stay in legacy-json mode
    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-current')).toBe('page');
    expect(ovbTab?.getAttribute('aria-current')).toBeNull();
    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');

    // Clicking the OVB tab switches back to ovb mode
    click(ovbTab as HTMLElement);
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
    expect(legacyTab?.getAttribute('aria-current')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).not.toBeNull();
  });
});
