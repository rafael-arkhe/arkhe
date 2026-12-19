import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle_with_trust_root,
} from '@arkhe/verify-wasm';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { loadDemoOvbBytes } from './ovb-demo-fixture';
import { loadVerify, type VerifyApi } from './verify-adapter';
import {
  classifyOvbFailure,
  type OvbBundleInput,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  readOvbBundleBytes,
} from './verify-protocol';

const require = createRequire(import.meta.url);
let wasmInitPromise: Promise<unknown> | null = null;
let overrideVerifyOvbBundle:
  | ((bundleBytes: Uint8Array, trustRootJson: string) => Promise<OvbVerificationReport>)
  | null = null;
let overrideTamperOvbReceiptByte:
  | ((bundleBytes: Uint8Array, receiptIndex: number) => Promise<Uint8Array>)
  | null = null;

function ensureWasmReady(): Promise<unknown> {
  if (!wasmInitPromise) {
    const wasmPath = require.resolve('@arkhe/verify-wasm/arkhe_verify_wasm_bg.wasm');
    wasmInitPromise = initWasm({ module_or_path: readFileSync(wasmPath) });
  }
  return wasmInitPromise as Promise<unknown>;
}

async function createRealVerifyApi(): Promise<VerifyApi> {
  await ensureWasmReady();
  return {
    verifyAttestation: async (attestationJson: string, trustRootJson: string) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: async (trustRootJson: string) =>
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
    verifyOvbBundle: async (bundleInput: OvbBundleInput, trustRootJson = '') => {
      const bundleBytes = await readOvbBundleBytes(bundleInput);
      return parseOvbReport(verify_ovb_bundle_with_trust_root(bundleBytes, trustRootJson));
    },
    tamperOvbReceiptByte: async (bundleInput: OvbBundleInput, receiptIndex: number) => {
      const bundleBytes = await readOvbBundleBytes(bundleInput);
      return tamper_ovb_receipt_byte(bundleBytes, receiptIndex);
    },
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
        verifyOvbBundle: async (bundleInput: OvbBundleInput, trustRootJson = '') => {
          const bundleBytes = await readOvbBundleBytes(bundleInput);
          return overrideVerifyOvbBundle
            ? overrideVerifyOvbBundle(bundleBytes, trustRootJson)
            : parseOvbReport(verify_ovb_bundle_with_trust_root(bundleBytes, trustRootJson));
        },
        tamperOvbReceiptByte: async (bundleInput: OvbBundleInput, receiptIndex: number) => {
          const bundleBytes = await readOvbBundleBytes(bundleInput);
          return overrideTamperOvbReceiptByte
            ? overrideTamperOvbReceiptByte(bundleBytes, receiptIndex)
            : tamper_ovb_receipt_byte(bundleBytes, receiptIndex);
        },
        dispose: () => undefined,
      };
    }),
  };
});

import { LocaleProvider } from '../i18n/LocaleProvider';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import { App } from './App';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';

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

async function uploadOvbFile(container: HTMLElement, file: File): Promise<void> {
  const input = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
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

function makeSyntheticReport(receiptCount: number, ok = true): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 32 + receiptCount : 32 + Math.max(0, receiptCount - 1),
    totalChecks: 32 + receiptCount,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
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
        ok,
        passedChecks: ok ? receiptCount : Math.max(0, receiptCount - 1),
        totalChecks: receiptCount,
        checks: [],
        error: ok ? null : 'receipt digest mismatch',
      },
      {
        number: 10,
        key: 'final_verdict',
        label: '10. Final Verdict',
        ok,
        passedChecks: ok ? 2 : 0,
        totalChecks: 2,
        checks: [],
        error: ok ? null : 'verification failed',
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
    error: ok ? null : 'verification failed',
  };
}

describe('App .ovb verifier workflow (real WASM)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    overrideVerifyOvbBundle = null;
    overrideTamperOvbReceiptByte = null;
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

    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain('12/12');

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
    setSelectValue(receiptSelect as HTMLSelectElement, '3');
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

    // Restore original bundle cleanly
    const restoreBtn = container.querySelector<HTMLElement>('[data-testid="btn-restore-ovb"]');
    expect(restoreBtn).not.toBeNull();
    click(restoreBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });
  });

  it('clears the sample badge when a custom .ovb file is uploaded', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="btn-try-sample-ovb"]') as HTMLElement,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).not.toBeNull();

    const demoBytes = await loadDemoOvbBytes();
    const customFile = new File([demoBytes.slice()], 'production-audit.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(customFile, 'arrayBuffer', {
      value: async () => demoBytes.buffer.slice(0),
    });
    await uploadOvbFile(container, customFile);

    await waitForCondition(() => {
      const summary = container.querySelector('[data-testid="ovb-bundle-summary"]');
      return summary?.textContent?.includes('production-audit.ovb') ?? false;
    });

    expect(container.querySelector('[data-testid="ovb-sample-badge"]')).toBeNull();
  });

  it('previews and tampers the exact selected receipt on a 2-receipt custom bundle without mentioning #04', async () => {
    const tamperSpy = vi.fn(async (bytes: Uint8Array, _idx: number) => {
      const copy = new Uint8Array(bytes);
      copy[0] ^= 0xff;
      return copy;
    });
    let verifyCount = 0;
    overrideVerifyOvbBundle = async () => {
      verifyCount += 1;
      return makeSyntheticReport(2, verifyCount === 1);
    };
    overrideTamperOvbReceiptByte = tamperSpy;

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const customBytes = new Uint8Array([1, 2, 3, 4]);
    const customFile = new File([customBytes], 'short-audit.ovb', {
      type: 'application/octet-stream',
    });
    Object.defineProperty(customFile, 'arrayBuffer', {
      value: async () => customBytes.buffer.slice(0),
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
    setSelectValue(receiptSelect as HTMLSelectElement, '1');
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
    overrideVerifyOvbBundle = async () => makeSyntheticReport(0, true);
    overrideTamperOvbReceiptByte = tamperSpy;

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const emptyReceiptsBytes = new Uint8Array([9, 8, 7]);
    const emptyReceiptsFile = new File([emptyReceiptsBytes], 'zero-receipts.ovb', {
      type: 'application/octet-stream',
    });
    Object.defineProperty(emptyReceiptsFile, 'arrayBuffer', {
      value: async () => emptyReceiptsBytes.buffer.slice(0),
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
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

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

    // Clicking the OVB tab switches back to ovb mode
    click(ovbTab as HTMLElement);
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
    expect(legacyTab?.getAttribute('aria-current')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-empty-title"]')).not.toBeNull();
  });

  it('renders 10 skeleton checklist placeholders with aria-busy while WASM is loading', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    const deferred = new Promise<VerifyApi>((resolve) => {
      resolveWasm = resolve;
    });
    vi.mocked(loadVerify).mockImplementationOnce(() => deferred);

    const { container } = render(<App />);

    // Load sample bundle while WASM is still initializing
    click(
      container.querySelector<HTMLElement>('[data-testid="btn-try-sample-ovb"]') as HTMLElement,
    );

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
      verifyOvbBundle: async (bundleBytes: Uint8Array, trustRootJson: string) => {
        callCount += 1;
        if (callCount === 1) {
          throw new Error(rawError);
        }
        return realApi.verifyOvbBundle(bundleBytes, trustRootJson);
      },
    }));

    const { container } = render(<App />);

    await waitForCondition(() => {
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="btn-try-sample-ovb"]') as HTMLElement,
    );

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
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="btn-try-sample-ovb"]') as HTMLElement,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const ovbInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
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

    // Expand Tamper Test and trigger empty tamper
    click(
      container.querySelector<HTMLElement>(
        '[data-testid="tamper-disclosure-toggle"]',
      ) as HTMLElement,
    );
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
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]');
    click(tab as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-slot="file-dropzone-input"]') !== null,
    );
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
      const status = container.querySelector('[data-testid="wasm-status-badge"]');
      return status?.textContent?.includes('pronto') ?? false;
    });

    const tab = container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]');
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

    const tab = container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]');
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
      verdictKind: ok ? 'verified' : 'integrity_violation',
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

    // Switch to Raw JSON tab and verify VerifiableDiagnosticBundle structure
    const rawJsonTab = container.querySelector<HTMLElement>('[data-testid="tab-raw-json"]');
    expect(rawJsonTab).not.toBeNull();
    click(rawJsonTab as HTMLElement);
    const jsonText =
      container.querySelector('[data-testid="ovb-raw-json-code"]')?.textContent ?? '';
    const parsed = JSON.parse(jsonText) as Record<string, unknown>;
    const ovbPayload = parsed.ovb_payload as Record<string, unknown>;
    const epistemicState = parsed.epistemic_state as Record<string, unknown>;
    expect(parsed.bundle_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(epistemicState.tau).toBe('CONFIRMADO');
    expect(epistemicState.degraded).toBe(false);
    expect(ovbPayload.ok).toBe(true);
    expect(ovbPayload.passed_phases).toBe(10);
    expect(ovbPayload.total_checks).toBe(44);
  });

  it('loads demo.ovb asynchronously without blocking initial OvbVerifierPanel render', async () => {
    const trustRootStoreSource = readFileSync(
      resolve(import.meta.dirname, './trust-root-store.ts'),
      'utf8',
    );
    const ovbPanelSource = readFileSync(
      resolve(import.meta.dirname, './verification/OvbVerifierPanel.tsx'),
      'utf8',
    );

    // Static graph check: trust-root-store.ts must not import ovb-demo-fixture.ts
    // and OvbVerifierPanel.tsx must load ovb-demo-fixture dynamically.
    expect(trustRootStoreSource).not.toMatch(/ovb-demo-fixture/);
    expect(ovbPanelSource).not.toMatch(/^\s*import\s+[^;]*ovb-demo-fixture/m);
    expect(ovbPanelSource).toMatch(/import\(\s*['"]\.\.\/ovb-demo-fixture['"]\s*\)/);

    let resolveDemoBytes!: (bytes: Uint8Array) => void;
    const deferredLoadDemo = vi.fn(
      () =>
        new Promise<Uint8Array>((resolve) => {
          resolveDemoBytes = resolve;
        }),
    );

    const mockVerifyOvbBundle = vi.fn(async () => makeSyntheticReport(12, true));
    const readyWasm = {
      kind: 'ready' as const,
      api: {
        verifyAttestation: vi.fn(),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: ['aaaa…aaaa'],
          error: null,
        })),
        verifyOvbBundle: mockVerifyOvbBundle,
        tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
        dispose: vi.fn(),
      } as unknown as VerifyApi,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <OvbVerifierPanel wasm={readyWasm} loadDemoOvbBytes={deferredLoadDemo} />
      </LocaleProvider>,
    );

    // Initial render is unblocked before demo.ovb finishes loading asynchronously.
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();
    expect(deferredLoadDemo).toHaveBeenCalledTimes(1);
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(0);

    const demoBytes = await loadDemoOvbBytes();
    await act(async () => {
      resolveDemoBytes(demoBytes);
      await Promise.resolve();
      await Promise.resolve();
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent).toBe(
      'demo.ovb',
    );
  });
});
