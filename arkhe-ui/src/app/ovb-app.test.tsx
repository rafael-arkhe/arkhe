import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle,
} from '@arkhe/verify-wasm';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { getDemoOvbBytes } from './ovb-demo-fixture';
import { loadVerify, type VerifyApi } from './verify-adapter';
import {
  classifyOvbFailure,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
} from './verify-protocol';

const require = createRequire(import.meta.url);
let wasmInitPromise: Promise<unknown> | null = null;
let overrideVerifyOvbBundle: ((bundleBytes: Uint8Array) => Promise<OvbVerificationReport>) | null =
  null;
let overrideTamperOvbReceiptByte:
  | ((bundleBytes: Uint8Array, receiptIndex: number) => Promise<Uint8Array>)
  | null = null;

function ensureWasmReady(): Promise<unknown> {
  if (!wasmInitPromise) {
    const wasmPath = require.resolve('@arkhe/verify-wasm/arkhe_verify_wasm_bg.wasm');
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
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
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

import { LocaleProvider } from '../i18n/LocaleProvider';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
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
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    overrideVerifyOvbBundle = null;
    overrideTamperOvbReceiptByte = null;
  });

  it('auto-verifies demo.ovb with sample banner, keeps Offline Verifier free of tamper buttons, and detects 1-byte tamper on selected receipt in Tamper Lab', async () => {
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
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.textContent).not.toContain(
      'ficheiros',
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

    const tamperBanner = container.querySelector('[data-testid="ovb-verdict-banner"]');
    expect(tamperBanner?.getAttribute('data-verdict-kind')).toBe('integrity_violation');
    expect(tamperBanner?.className).toContain('ovb-verdict-banner--error');
    expect(tamperBanner?.textContent).toContain('Adulteração detectada');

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
    Object.defineProperty(badFile, 'arrayBuffer', {
      value: async () => new Uint8Array([0x50, 0x4b, 0x00, 0x00]).buffer,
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

  it('clears the sample badge and banner when a custom .ovb file is uploaded', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    expect(container.querySelector('[data-testid="ovb-sample-banner"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).not.toBeNull();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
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

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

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

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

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
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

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
