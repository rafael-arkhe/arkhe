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
import { VERIFIER_A11Y_TEST_IDS, VERIFIER_SHELL_TAB_TEST_IDS } from './verification/shared-ui';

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

function makeSyntheticReport(
  receiptCount: number,
  ok = true,
  tamperedReceiptIndex: number | null = null,
): OvbVerificationReport {
  const tamperedPath =
    tamperedReceiptIndex !== null
      ? `receipts/${String(tamperedReceiptIndex + 1).padStart(2, '0')}.cbor`
      : null;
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
        number: 5,
        key: 'file_integrity',
        label: '5. File Integrity',
        ok,
        passedChecks: ok ? receiptCount : Math.max(0, receiptCount - 1),
        totalChecks: receiptCount,
        checks: [],
        error: ok ? null : `BLAKE3 digest mismatch on ${tamperedPath ?? 'receipts/04.cbor'}`,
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
        number: 9,
        key: 'mmr_consistency',
        label: '9. MMR Consistency',
        ok,
        passedChecks: ok ? 2 : 0,
        totalChecks: 2,
        checks: [],
        error: ok ? null : 'MMR root mismatch',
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
      computedMmrRoot: ok ? '1234567890abcdef1234567890abcdef' : 'fedcba0987654321fedcba0987654321',
      wasmDigest: null,
      policyDigest: null,
      receiptCount,
      archiveBytes: 2048,
    },
    receipts: Array.from({ length: receiptCount }, (_, index) => {
      const isTampered = !ok && tamperedReceiptIndex === index;
      const baseHex = `${String(index + 1).repeat(6)}000000000000${String(index + 1).repeat(4)}`;
      return {
        index,
        path: `receipts/${String(index + 1).padStart(2, '0')}.cbor`,
        receiptId: `rcpt-${index + 1}`,
        blake3Hex: isTampered ? `ffff${baseHex.slice(4)}` : baseHex,
        expectedBlake3Hex: baseHex,
        ok: !isTampered,
        error: isTampered ? 'receipt digest mismatch' : null,
      };
    }),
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

  it('auto-loads demo.ovb in the batch workspace and supports 1-byte tamper simulation and restore', async () => {
    let tamperedIndex: number | null = null;
    const demoBytes = await loadDemoOvbBytes();
    overrideVerifyOvbBundle = async (bundleBytes: Uint8Array) => {
      const isOriginal =
        bundleBytes.length === demoBytes.length &&
        bundleBytes.every((byte, idx) => byte === demoBytes[idx]);
      return isOriginal
        ? makeSyntheticReport(12, true)
        : makeSyntheticReport(12, false, tamperedIndex ?? 3);
    };
    overrideTamperOvbReceiptByte = async (bundleBytes: Uint8Array, receiptIndex: number) => {
      tamperedIndex = receiptIndex;
      await ensureWasmReady();
      return tamper_ovb_receipt_byte(bundleBytes, receiptIndex);
    };

    const { container } = render(<App />);

    // Split triage workspace and audit console render immediately on mount
    expect(
      container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbBatchWorkspace}"]`),
    ).not.toBeNull();
    expect(
      container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbAuditConsole}"]`),
    ).not.toBeNull();

    // Auto-loaded demo.ovb finishes verification
    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    expect(container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent).toBe(
      'demo.ovb',
    );
    expect(container.querySelector('[data-testid="ovb-phase-8"]')?.textContent).toContain('12/12');

    // Trigger 1-byte tamper directly from the audit console verdict bar (defaults to receipt #04)
    const tamperBtn = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbTamperButton}"]`,
    );
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Adulteração detectada · 6/10 fases') ?? false;
    });

    const tamperCallout = container.querySelector('[data-testid="ovb-verdict-callout"]');
    expect(tamperCallout?.getAttribute('data-verdict-kind')).toBe('integrity_violation');
    expect(tamperCallout?.className).toContain('ovb-verdict-callout--error');
    expect(tamperCallout?.textContent).toContain('Adulteração detectada');

    const tamperVerdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(tamperVerdict?.className).toContain('ovb-pill--error');
    expect(tamperVerdict?.getAttribute('data-verdict-kind')).toBe('integrity_violation');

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
    const restoreBtn = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbRestoreButton}"]`,
    );
    expect(restoreBtn).not.toBeNull();
    click(restoreBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });
  });

  it('selects a custom .ovb file in the batch workspace when uploaded', async () => {
    overrideVerifyOvbBundle = async () => makeSyntheticReport(12, true);
    const { container } = render(<App />);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent ===
        'demo.ovb'
      );
    });

    const demoBytes = await loadDemoOvbBytes();
    const customFile = new File([demoBytes.slice()], 'production-audit.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(customFile, 'arrayBuffer', {
      value: async () => demoBytes.buffer.slice(0),
    });
    await uploadOvbFile(container, customFile);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent ===
        'production-audit.ovb'
      );
    });

    expect(container.querySelector('[data-testid="ovb-history-table"]')?.textContent).toContain(
      'production-audit.ovb',
    );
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
      return makeSyntheticReport(2, verifyCount <= 2, verifyCount > 2 ? 1 : null);
    };
    overrideTamperOvbReceiptByte = tamperSpy;

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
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
      return (
        container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent ===
        'short-audit.ovb'
      );
    });

    // Switch to Receipts tab to inspect and tamper receipt #02 (index 1)
    const receiptsTab = container.querySelector<HTMLElement>('[data-testid="tab-receipts"]');
    expect(receiptsTab).not.toBeNull();
    click(receiptsTab as HTMLElement);

    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(2);
    expect(
      container.querySelector('[data-testid="ovb-receipts-tbody"]')?.textContent,
    ).not.toContain('#04');
    const tamperReceipt1Btn = container.querySelector<HTMLElement>(
      '[data-testid="btn-tamper-receipt-1"]',
    );
    expect(tamperReceipt1Btn).not.toBeNull();
    click(tamperReceipt1Btn as HTMLElement);

    await waitForCondition(() => tamperSpy.mock.calls.length === 1);
    expect(tamperSpy).toHaveBeenCalledWith(expect.any(Uint8Array), 1);

    await waitForCondition(() => {
      const chip = container.querySelector('[data-testid="tamper-hash-preview"]');
      return chip?.textContent?.includes('recibo #02') ?? false;
    });
    expect(
      container.querySelector('[data-testid="tamper-hash-preview"]')?.textContent,
    ).not.toContain('#04');
  });

  it('disables tamper simulation and shows an empty receipts state on a 0-receipt bundle', async () => {
    const tamperSpy = vi.fn(async () => new Uint8Array());
    overrideVerifyOvbBundle = async () => makeSyntheticReport(0, true);
    overrideTamperOvbReceiptByte = tamperSpy;

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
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
      return (
        container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent ===
        'zero-receipts.ovb'
      );
    });

    const tamperBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbTamperButton}"]`,
    );
    expect(tamperBtn).not.toBeNull();
    expect(tamperBtn?.disabled).toBe(true);

    const receiptsTab = container.querySelector<HTMLElement>('[data-testid="tab-receipts"]');
    expect(receiptsTab).not.toBeNull();
    click(receiptsTab as HTMLElement);
    expect(container.querySelector('[data-testid="receipts-empty-state"]')).not.toBeNull();
    expect(container.querySelectorAll('[data-testid^="btn-tamper-receipt-"]')).toHaveLength(0);
    expect(tamperSpy).not.toHaveBeenCalled();
  });

  it('preserves secondary legacy JSON attestation tab', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    await waitForCondition(() => {
      return (
        container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbBatchWorkspace}"]`) !==
        null
      );
    });

    const ovbTab = container.querySelector<HTMLButtonElement>(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS.ovb}"]`,
    );
    const legacyTab = container.querySelector<HTMLButtonElement>(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
    );
    expect(ovbTab).not.toBeNull();
    expect(legacyTab).not.toBeNull();
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');

    // Clicking the legacy tab switches to legacy-json mode
    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('false');
    await waitForCondition(() => container.textContent?.includes('Atestação') ?? false);
    expect(container.textContent).toContain('Atestação');
    expect(container.textContent).toContain('Raiz de confiança');

    // Clicking the OVB tab switches back to ovb mode
    click(ovbTab as HTMLElement);
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');
    expect(
      container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbBatchWorkspace}"]`),
    ).not.toBeNull();
  });

  it('shows verifying state while WASM is loading and renders phases once ready', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    const deferred = new Promise<VerifyApi>((resolve) => {
      resolveWasm = resolve;
    });
    vi.mocked(loadVerify).mockImplementationOnce(() => deferred);

    const { container } = render(<App />);

    // While WASM is initializing, demo.ovb is queued and audit actions are disabled
    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-verifying-badge"]') !== null;
    });
    expect(
      container.querySelector<HTMLButtonElement>(
        `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbTamperButton}"]`,
      )?.disabled,
    ).toBe(true);

    const realApi = await createRealVerifyApi();
    await act(async () => {
      resolveWasm({
        ...realApi,
        verifyOvbBundle: async () => makeSyntheticReport(12, true),
      });
      await deferred;
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    expect(container.querySelector('[data-testid="ovb-verifying-badge"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-phase-10"]')).not.toBeNull();
  });

  it('maps OVB verification errors into the alert banner and recovers on reverify', async () => {
    const realApi = await createRealVerifyApi();
    let callCount = 0;
    const rawError = 'Invalid .ovb archive: central directory corrupt';
    vi.mocked(loadVerify).mockImplementationOnce(async () => ({
      ...realApi,
      verifyOvbBundle: async () => {
        callCount += 1;
        if (callCount === 1) {
          throw new Error(rawError);
        }
        return makeSyntheticReport(12, true);
      },
    }));

    const { container } = render(<App />);

    await waitForCondition(() => {
      return (
        container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`) !== null
      );
    });

    const banner = container.querySelector(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`,
    );
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.invalidArchive.summary);
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.invalidArchive.hint);

    const retryBtn = container.querySelector<HTMLElement>('[data-testid="btn-reverify-ovb"]');
    expect(retryBtn).not.toBeNull();
    click(retryBtn as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('Verificada · 10/10 fases (44/44 passos)') ?? false;
    });

    expect(
      container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`),
    ).toBeNull();
  });

  it('keeps localized OVB size validation and empty tamper errors without raw technical details', async () => {
    const realApi = await createRealVerifyApi();
    vi.mocked(loadVerify).mockImplementationOnce(async () => ({
      ...realApi,
      verifyOvbBundle: async () => makeSyntheticReport(12, true),
      tamperOvbReceiptByte: async () => new Uint8Array(0),
    }));

    const { container } = render(<App />);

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
          .querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`)
          ?.textContent?.includes(PT_BR.errors.ovb.fileEmpty.summary) ?? false
      );
    });
    expect(container.querySelector('[data-testid="ovb-error-details-toggle"]')).toBeNull();

    // Select demo.ovb back from the batch queue and trigger empty tamper
    const demoRow = Array.from(
      container.querySelectorAll<HTMLButtonElement>('[data-testid="ovb-history-table"] button'),
    ).find((btn) => btn.textContent?.includes('demo.ovb'));
    expect(demoRow).toBeDefined();
    click(demoRow as HTMLElement);

    const tamperBtn = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbTamperButton}"]`,
    );
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container
          .querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`)
          ?.textContent?.includes(PT_BR.errors.ovb.tamperFailed.summary) ?? false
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

  it('enqueues multi-file drops, surfaces empty-file error banner, and returns to demo bundle', async () => {
    overrideVerifyOvbBundle = async () => makeSyntheticReport(12, true);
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
      return (
        container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`) !== null
      );
    });

    const errorBanner = container.querySelector(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`,
    );
    expect(errorBanner?.getAttribute('role')).toBe('alert');
    expect(errorBanner?.textContent).toContain('vazio');
    expect(errorBanner?.querySelector('.ovb-error-banner__hint')?.textContent).toBeTruthy();

    const historyText = container.querySelector('[data-testid="ovb-history-table"]')?.textContent;
    expect(historyText).toContain('empty.ovb');
    expect(historyText).toContain('extra1.ovb');
    expect(historyText).toContain('extra2.ovb');

    const dismissBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-dismiss-ovb-error"]',
    );
    expect(dismissBtn).not.toBeNull();
    click(dismissBtn as HTMLElement);
    expect(
      container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`),
    ).toBeNull();

    const demoRow = Array.from(
      container.querySelectorAll<HTMLButtonElement>('[data-testid="ovb-history-table"] button'),
    ).find((btn) => btn.textContent?.includes('demo.ovb'));
    expect(demoRow).toBeDefined();
    click(demoRow as HTMLElement);

    await waitForCondition(() => {
      return (
        container
          .querySelector('[data-testid="ovb-overall-verdict"]')
          ?.textContent?.includes('Verificada · 10/10 fases') ?? false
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
    overrideVerifyOvbBundle = async () => makeSyntheticReport(12, true);
    try {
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
        container
          .querySelector('[data-testid="ovb-mmr-match-status"]')
          ?.getAttribute('data-status'),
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
    } finally {
      overrideVerifyOvbBundle = null;
      cleanupAll();
    }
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
