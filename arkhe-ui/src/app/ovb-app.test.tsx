import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm';

import { click, render } from '../../test/render';
import { getDemoOvbBytes } from './ovb-demo-fixture';
import {
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
} from './verify-protocol';

let wasmInitPromise: Promise<unknown> | null = null;
let overrideVerifyOvbBundle: ((bundleBytes: Uint8Array) => Promise<OvbVerificationReport>) | null =
  null;
let overrideTamperOvbReceiptByte:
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
          parseTrustRootValidation(validate_trust_root(trustRootJson)),
        verifyOvbBundle: async (bundleBytes: Uint8Array) =>
          overrideVerifyOvbBundle
            ? overrideVerifyOvbBundle(bundleBytes)
            : parseOvbReport(verify_ovb_bundle(bundleBytes)),
        tamperOvbReceiptByte: async (bundleBytes: Uint8Array, receiptIndex: number) =>
          overrideTamperOvbReceiptByte
            ? overrideTamperOvbReceiptByte(bundleBytes, receiptIndex)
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

function setSelectValue(select: HTMLSelectElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function makeSyntheticReport(receiptCount: number): OvbVerificationReport {
  return {
    ok: true,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 32 + receiptCount,
    totalChecks: 32 + receiptCount,
    phases: [
      {
        number: 1,
        key: 'container_magic',
        label: '1. Container Magic & Version',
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
        ok: true,
        passedChecks: receiptCount,
        totalChecks: receiptCount,
        checks: [],
        error: null,
      },
      {
        number: 10,
        key: 'final_verdict',
        label: '10. Final Verdict',
        ok: true,
        passedChecks: 2,
        totalChecks: 2,
        checks: [],
        error: null,
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcdef0123456789abcdef0123456789',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '1234567890abcdef1234567890abcdef',
      computedMmrRoot: '1234567890abcdef1234567890abcdef',
      wasmDigest: null,
      policyDigest: null,
      receiptCount,
      archiveBytes: 2048,
    },
    receipts: Array.from({ length: receiptCount }, (_, index) => ({
      index,
      path: `receipts/${String(index + 1).padStart(2, '0')}.cbor`,
      receiptId: `rcpt-${index + 1}`,
      blake3Hex: `${String(index + 1).repeat(6)}000000000000${String(index + 1).repeat(4)}`,
      expectedBlake3Hex: null,
      ok: true,
      error: null,
    })),
    error: null,
  };
}

describe('App .ovb verifier workflow (real WASM)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    overrideVerifyOvbBundle = null;
    overrideTamperOvbReceiptByte = null;
  });

  it('auto-verifies demo.ovb with sample banner, keeps Offline Verifier free of tamper buttons, and detects 1-byte tamper on selected receipt in Tamper Lab', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    // Startup demo.ovb shows sample banner and sample badge
    expect(container.querySelector('[data-testid="ovb-sample-banner"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')?.textContent).toContain(
      'Pacote de exemplo',
    );

    // Offline Verifier results view contains zero tamper simulation buttons
    expect(container.querySelector('[data-testid="btn-tamper-ovb"]')).toBeNull();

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

    // Switch to Tamper Lab tab
    const tamperTab = container.querySelector<HTMLElement>('[data-testid="nav-tab-tamper-lab"]');
    expect(tamperTab).not.toBeNull();
    click(tamperTab as HTMLElement);

    // Select receipt #04 (index 3) from receipt selector
    const receiptSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="tamper-receipt-select"]',
    );
    expect(receiptSelect).not.toBeNull();
    setSelectValue(receiptSelect as HTMLSelectElement, '3');

    expect(container.querySelector('[data-testid="tamper-description"]')?.textContent).toContain(
      '#04',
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

    // Returning to Offline Verifier automatically resets tampered memory bytes
    const verifierTab = container.querySelector<HTMLElement>('[data-testid="nav-tab-ovb"]');
    expect(verifierTab).not.toBeNull();
    click(verifierTab as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });
  });

  it('clears the sample badge and banner when a custom .ovb file is uploaded', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    expect(container.querySelector('[data-testid="ovb-sample-banner"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).not.toBeNull();

    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    expect(fileInput).not.toBeNull();

    const demoBytes = getDemoOvbBytes();
    const customFile = new File([demoBytes], 'production-audit.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(customFile, 'arrayBuffer', {
      value: async () => demoBytes.buffer.slice(0),
    });
    Object.defineProperty(fileInput, 'files', {
      value: [customFile],
      configurable: true,
    });

    act(() => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(() => {
      const summary = container.querySelector('[data-testid="ovb-bundle-summary"]');
      return summary?.textContent?.includes('production-audit.ovb') ?? false;
    });

    expect(container.querySelector('[data-testid="ovb-sample-banner"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).toBeNull();
  });

  it('previews and tampers the chosen receipt on short bundles (2 receipts) without referencing #04', async () => {
    const tamperSpy = vi.fn(async (bytes: Uint8Array, _receiptIndex: number) => bytes);
    overrideVerifyOvbBundle = async () => makeSyntheticReport(2);
    overrideTamperOvbReceiptByte = tamperSpy;

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="nav-tab-tamper-lab"]') as HTMLElement,
    );

    const receiptSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="tamper-receipt-select"]',
    );
    expect(receiptSelect?.options.length).toBe(2);
    expect(container.textContent).not.toContain('#04');

    setSelectValue(receiptSelect as HTMLSelectElement, '1');
    expect(container.querySelector('[data-testid="tamper-description"]')?.textContent).toContain(
      '#02',
    );
    expect(container.querySelector('[data-testid="tamper-hash-preview"]')?.textContent).toContain(
      '#02',
    );

    click(container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]') as HTMLElement);

    await waitForCondition(() => tamperSpy.mock.calls.length === 1);
    expect(tamperSpy.mock.calls[0]?.[1]).toBe(1);
  });

  it('disables simulation and displays an inline explanation when bundle has 0 receipts', async () => {
    overrideVerifyOvbBundle = async () => makeSyntheticReport(0);

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="nav-tab-tamper-lab"]') as HTMLElement,
    );

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn?.disabled).toBe(true);
    expect(container.querySelector('[data-testid="tamper-empty-receipts"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="tamper-receipt-select"]')).toBeNull();
  });

  it('preserves secondary legacy JSON attestation tab', async () => {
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
