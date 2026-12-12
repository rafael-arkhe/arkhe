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
import { EN } from '../i18n/en';
import { LocaleProvider } from '../i18n/LocaleProvider';
import { PT_BR } from '../i18n/pt-BR';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import {
  classifyOvbFailure,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
} from './verify-protocol';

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
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
  });

  it('auto-verifies demo.ovb (10/10 phases, 44/44 checks) and detects 1-byte tamper on receipt #04', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      'Verificador local: pronto',
    );
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      '5. Integridade de arquivos',
    );
    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain('12/12');
    expect(container.querySelector('[data-testid="ovb-phase-9"]')?.textContent).toContain(
      '9. Prova de consistência MMR',
    );
    expect(container.querySelector('[data-testid="ovb-phase-10"]')?.textContent).toContain(
      '10. Veredito final',
    );

    // Trigger 1-byte tamper in memory
    const tamperBtn = container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Adulteração detectada · 6/10 fases') ?? false;
    });

    const tamperVerdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(tamperVerdict?.className).toContain('ovb-pill--error');
    expect(tamperVerdict?.getAttribute('data-verdict')).toBe('tampering');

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

  it('localizes all 10 phases and header status when switching between pt-BR and en', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases') ?? false;
    });

    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      PT_BR.app.ovb.wasmReady,
    );
    expect(container.querySelector('[data-testid="ovb-phase-1"]')?.textContent).toContain(
      PT_BR.app.ovb.phases.zip_parse,
    );
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      '5. Integridade de arquivos',
    );
    expect(container.querySelector('[data-testid="ovb-phase-6"]')?.textContent).toContain(
      PT_BR.app.ovb.phases.wasm_digest,
    );
    expect(container.textContent).not.toMatch(/\b(?:WASM|WebAssembly|Web Worker)\b/i);

    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();
    act(() => {
      if (!select) return;
      select.value = 'en';
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });

    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      EN.app.ovb.wasmReady,
    );
    expect(container.querySelector('[data-testid="ovb-phase-1"]')?.textContent).toContain(
      EN.app.ovb.phases.zip_parse,
    );
    expect(container.querySelector('[data-testid="ovb-phase-2"]')?.textContent).toContain(
      EN.app.ovb.phases.manifest_cbor,
    );
    expect(container.querySelector('[data-testid="ovb-phase-3"]')?.textContent).toContain(
      EN.app.ovb.phases.mldsa65_signature,
    );
    expect(container.querySelector('[data-testid="ovb-phase-4"]')?.textContent).toContain(
      EN.app.ovb.phases.bundle_id,
    );
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).toContain(
      '5. File integrity',
    );
    expect(container.querySelector('[data-testid="ovb-phase-6"]')?.textContent).toContain(
      EN.app.ovb.phases.wasm_digest,
    );
    expect(container.querySelector('[data-testid="ovb-phase-7"]')?.textContent).toContain(
      EN.app.ovb.phases.execution_policy,
    );
    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain(
      '8. AFiR Receipts (12)',
    );
    expect(container.querySelector('[data-testid="ovb-phase-9"]')?.textContent).toContain(
      EN.app.ovb.phases.mmr_consistency,
    );
    expect(container.querySelector('[data-testid="ovb-phase-10"]')?.textContent).toContain(
      EN.app.ovb.phases.final_verdict,
    );
    expect(container.textContent).not.toMatch(/\b(?:WASM|WebAssembly|Web Worker)\b/i);
  });

  it('shows amber invalid format pill instead of tampering alert for corrupted ZIP uploads', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const input = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(input).not.toBeNull();
    const corruptFile = new File([new Uint8Array([0x50, 0x4b, 0x00, 0xff])], 'corrupted.ovb', {
      type: 'application/zip',
    });
    if (input) {
      Object.defineProperty(input, 'files', {
        value: [corruptFile],
        configurable: true,
      });
      act(() => {
        input.dispatchEvent(new Event('change', { bubbles: true }));
      });
    }

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.getAttribute('data-verdict') === 'invalid_format';
    });

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict?.className).toContain('ovb-pill--warning');
    expect(verdict?.className).not.toContain('ovb-pill--error');
    expect(verdict?.textContent).toContain('Formato inválido');
    expect(verdict?.textContent).not.toContain('Adulteração');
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
});

describe('classifyOvbFailure', () => {
  function makeReport(failedKeys: string[], ok = failedKeys.length === 0): OvbVerificationReport {
    const keys = [
      'zip_parse',
      'manifest_cbor',
      'mldsa65_signature',
      'bundle_id',
      'file_integrity',
      'wasm_digest',
      'execution_policy',
      'afir_receipts',
      'mmr_consistency',
      'final_verdict',
    ];
    return {
      ok,
      passedPhases: ok ? 10 : 10 - failedKeys.length,
      totalPhases: 10,
      passedChecks: ok ? 44 : 10,
      totalChecks: 44,
      phases: keys.map((key, index) => ({
        number: index + 1,
        key,
        label: `${index + 1}. ${key}`,
        ok: !failedKeys.includes(key),
        passedChecks: failedKeys.includes(key) ? 0 : 1,
        totalChecks: 1,
        checks: [],
        error: failedKeys.includes(key) ? 'failed' : null,
      })),
      metadata: {
        formatVersion: 2,
        bundleId: null,
        algorithm: null,
        mmrRoot: null,
        computedMmrRoot: null,
        wasmDigest: null,
        policyDigest: null,
        receiptCount: 0,
        archiveBytes: 0,
      },
      receipts: [],
      error: ok ? null : 'failed',
    };
  }

  it('returns null for verified reports', () => {
    expect(classifyOvbFailure(makeReport([]))).toBeNull();
  });

  it('classifies zip_parse and manifest_cbor as invalid_format', () => {
    expect(classifyOvbFailure(makeReport(['zip_parse', 'final_verdict']))).toBe('invalid_format');
    expect(classifyOvbFailure(makeReport(['manifest_cbor', 'final_verdict']))).toBe(
      'invalid_format',
    );
  });

  it('classifies wasm_digest and execution_policy as policy_failure', () => {
    expect(classifyOvbFailure(makeReport(['wasm_digest', 'final_verdict']))).toBe('policy_failure');
    expect(classifyOvbFailure(makeReport(['execution_policy', 'final_verdict']))).toBe(
      'policy_failure',
    );
  });

  it('classifies cryptographic phase failures and fallback as tampering', () => {
    expect(classifyOvbFailure(makeReport(['mldsa65_signature', 'final_verdict']))).toBe(
      'tampering',
    );
    expect(classifyOvbFailure(makeReport(['bundle_id', 'final_verdict']))).toBe('tampering');
    expect(
      classifyOvbFailure(makeReport(['file_integrity', 'afir_receipts', 'final_verdict'])),
    ).toBe('tampering');
    expect(classifyOvbFailure(makeReport(['afir_receipts', 'final_verdict']))).toBe('tampering');
    expect(classifyOvbFailure(makeReport(['mmr_consistency', 'final_verdict']))).toBe('tampering');
    expect(classifyOvbFailure(makeReport(['final_verdict']))).toBe('tampering');
  });
});
