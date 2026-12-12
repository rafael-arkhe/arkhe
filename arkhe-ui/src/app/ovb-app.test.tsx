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

import { LocaleProvider } from '../i18n/LocaleProvider';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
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
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
  });

  it('auto-verifies demo.ovb (10/10 phases, 44/44 checks) and detects 1-byte tamper on receipt #04', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    const wasmBadge = container.querySelector('[data-testid="wasm-status-badge"]');
    expect(wasmBadge?.textContent).toContain('Verificador local: pronto');
    expect(wasmBadge?.textContent).not.toMatch(/WASM|Web Worker/i);

    const verifiedBanner = container.querySelector('[data-testid="ovb-verdict-banner"]');
    expect(verifiedBanner?.getAttribute('data-verdict-kind')).toBe('verified');
    expect(verifiedBanner?.textContent).toContain('Pacote verificado');

    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      'Integridade de arquivos',
    );
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).not.toContain(
      'ficheiros',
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

    const tamperBanner = container.querySelector('[data-testid="ovb-verdict-banner"]');
    expect(tamperBanner?.getAttribute('data-verdict-kind')).toBe('integrity_violation');
    expect(tamperBanner?.className).toContain('ovb-verdict-banner--error');
    expect(tamperBanner?.textContent).toContain('Adulteração detectada');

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

  it('renders an amber invalid_format verdict banner for malformed non-ZIP files in pt-BR and en', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const badFile = new File([new Uint8Array([0x50, 0x4b, 0x00, 0x00])], 'corrupted-export.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(fileInput, 'files', {
      value: [badFile],
      configurable: true,
    });
    act(() => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(() => {
      const banner = container.querySelector('[data-testid="ovb-verdict-banner"]');
      return banner?.getAttribute('data-verdict-kind') === 'invalid_format';
    });

    const ptBanner = container.querySelector('[data-testid="ovb-verdict-banner"]');
    expect(ptBanner?.className).toContain('ovb-verdict-banner--warning');
    expect(ptBanner?.textContent).toContain('Formato de arquivo inválido (não é adulteração)');
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.textContent).toContain(
      'Formato de arquivo inválido',
    );

    // Switch locale to English and verify all 10 phase labels + amber banner translate cleanly
    const localeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="locale-selector"]',
    );
    expect(localeSelect).not.toBeNull();
    act(() => {
      if (localeSelect) {
        localeSelect.value = 'en';
        localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });

    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      'Local verifier: ready',
    );
    expect(container.querySelector('[data-testid="ovb-verdict-banner"]')?.textContent).toContain(
      'Invalid file format (not tampering)',
    );
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.textContent).toContain(
      'Invalid file format',
    );

    const expectedEnglishPhases = [
      '1. ZIP archive parsing',
      '2. CBOR manifest',
      '3. ML-DSA-65 signature',
      '4. Bundle ID (BLAKE3)',
      '5. File integrity',
      '6. Pinned runtime digest',
      '7. Execution policy',
      '8. AFiR Receipts',
      '9. MMR consistency proof',
      '10. Final verdict',
    ];
    expectedEnglishPhases.forEach((expectedLabel, idx) => {
      const phaseEl = container.querySelector(`[data-testid="ovb-phase-${idx + 1}"]`);
      expect(phaseEl?.textContent).toContain(expectedLabel);
    });

    // Zero Portuguese phase titles or WASM/Web Worker jargon in English mode
    const phaseLabelsText = Array.from(container.querySelectorAll('.ovb-phase__label'))
      .map((el) => el.textContent ?? '')
      .join(' ');
    expect(phaseLabelsText).not.toMatch(
      /Integridade|Manifesto|Assinatura|Veredito|Recibos|Política|ficheiros|arquivos/i,
    );
    expect(container.textContent).not.toMatch(/WASM verifier|verificador WASM|Web Worker/i);
  });

  it('preserves secondary legacy JSON attestation tab', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(tab).not.toBeNull();
    click(tab as HTMLElement);

    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');
  });
});
