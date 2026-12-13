import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../../test/render';
import { LocaleProvider, PT_BR } from '../../i18n';
import { createWorkerVerifyApi, type VerifyApi, type VerifyCallOptions } from '../verify-adapter';
import {
  type OvbPhaseReport,
  type OvbReceiptSummary,
  type OvbVerificationReport,
  parseOvbReport,
  VerifyWorkerError,
} from '../verify-protocol';
import { OvbVerifierPanel } from './OvbVerifierPanel';
import type { WasmState } from './shared-ui';

const FULL_BUNDLE_ID = '9f3c84d10e2a7b55c901f44e81a29f3c84d10e2a7b55c901f44e81a2deadbeef';
const FULL_MMR_ROOT = '8a4f12c9b04d7e31a8f50c22d91b44e9108a4f12c9b04d7e31a8f50c22d91b44';
const FULL_TAMPERED_MMR_ROOT = '3c19a0e4f82b1d99c703e51a44f8927b043c19a0e4f82b1d99c703e51a44f892';
const FULL_WASM_DIGEST = '4d2e88a1c3f09b72e114d55a8c32f090ab4d2e88a1c3f09b72e114d55a8c32f0';
const FULL_POLICY_DIGEST = '11c890a4e2d7b318f092c44a1e88d34f2011c890a4e2d7b318f092c44a1e88d3';
const EXPECTED_RECEIPT_04 = '04a1b2c3d4e5f60718293a4b5c6d7e8f9004a1b2c3d4e5f60718293a4b5c6d7e';
const ACTUAL_RECEIPT_04 = '2b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e519f0c3';

function makeFullReceipts(tampered: boolean): OvbReceiptSummary[] {
  return Array.from({ length: 12 }, (_, idx) => {
    const num = String(idx + 1).padStart(2, '0');
    const baseHex =
      idx === 3
        ? EXPECTED_RECEIPT_04
        : `${num}a1b2c3d4e5f60718293a4b5c6d7e8f90${num}a1b2c3d4e5f60718293a4b5c6d7e`;
    const isTamperedTarget = tampered && idx === 3;
    return {
      index: idx,
      path: `receipts/${num}.cbor`,
      receiptId: `AFIR-${num}`,
      blake3Hex: isTamperedTarget ? ACTUAL_RECEIPT_04 : baseHex,
      expectedBlake3Hex: baseHex,
      ok: !isTamperedTarget,
      error: isTamperedTarget ? 'BLAKE3 digest mismatch on receipts/04.cbor' : null,
    };
  });
}

function makeFullPhases(tampered: boolean): OvbPhaseReport[] {
  const defs: Array<{ number: number; key: string; total: number; failWhenTampered?: boolean }> = [
    { number: 1, key: 'zip_parse', total: 3 },
    { number: 2, key: 'manifest_cbor', total: 4 },
    { number: 3, key: 'mldsa65_signature', total: 3 },
    { number: 4, key: 'bundle_id', total: 2 },
    { number: 5, key: 'file_integrity', total: 12, failWhenTampered: true },
    { number: 6, key: 'wasm_digest', total: 2 },
    { number: 7, key: 'execution_policy', total: 3 },
    { number: 8, key: 'afir_receipts', total: 12, failWhenTampered: true },
    { number: 9, key: 'mmr_consistency', total: 2, failWhenTampered: true },
    { number: 10, key: 'final_verdict', total: 1, failWhenTampered: true },
  ];

  return defs.map((def) => {
    const failed = tampered && Boolean(def.failWhenTampered);
    return {
      number: def.number,
      key: def.key,
      label: `${def.number}. ${def.key}`,
      ok: !failed,
      passedChecks: failed ? Math.max(0, def.total - 1) : def.total,
      totalChecks: def.total,
      checks: [
        {
          id: `${def.number}.1`,
          label: `Check ${def.number}.1`,
          ok: !failed,
          detail: failed
            ? `Failure detail for phase ${def.number}`
            : `Verified check ${def.number}.1`,
        },
      ],
      error: failed ? `Phase ${def.number} failed` : null,
    };
  });
}

function makeFullReport(tampered: boolean): OvbVerificationReport {
  return {
    ok: !tampered,
    verdictKind: tampered ? 'integrity_violation' : 'verified',
    passedPhases: tampered ? 6 : 10,
    totalPhases: 10,
    passedChecks: tampered ? 40 : 44,
    totalChecks: 44,
    phases: makeFullPhases(tampered),
    metadata: {
      formatVersion: 2,
      bundleId: FULL_BUNDLE_ID,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: FULL_MMR_ROOT,
      computedMmrRoot: tampered ? FULL_TAMPERED_MMR_ROOT : FULL_MMR_ROOT,
      wasmDigest: FULL_WASM_DIGEST,
      policyDigest: FULL_POLICY_DIGEST,
      receiptCount: 12,
      archiveBytes: 24576,
    },
    receipts: makeFullReceipts(tampered),
    error: tampered ? 'BLAKE3 digest mismatch on receipts/04.cbor' : null,
  };
}

function makeReport(overrides: Partial<OvbVerificationReport>): OvbVerificationReport {
  return {
    ok: false,
    verdictKind: 'untrusted_signer',
    passedPhases: 8,
    totalPhases: 10,
    passedChecks: 42,
    totalChecks: 45,
    phases: [
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. Assinatura ML-DSA-65',
        ok: false,
        passedChecks: 5,
        totalChecks: 6,
        checks: [
          {
            id: '3.6',
            label: 'Chave pública ML-DSA-65 autorizada no trust root',
            ok: false,
            detail: 'signatário não confiável',
          },
        ],
        error: 'signatário não confiável',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcdef0123456789',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '9876543210fedcba',
      computedMmrRoot: '9876543210fedcba',
      wasmDigest: '001122334455',
      policyDigest: '554433221100',
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'AFIR-01',
        blake3Hex: '00112233445566778899aabbccddeeff',
        expectedBlake3Hex: '00112233445566778899aabbccddeeff',
        ok: true,
        error: null,
      },
    ],
    error: 'signatário não confiável',
    ...overrides,
  };
}

function makeVerifiedReport(): OvbVerificationReport {
  return makeReport({
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    error: null,
  });
}

function makeVerifyApi(
  verifyOvbBundle: (
    bytes: Uint8Array,
    trustRootJson?: string,
    options?: VerifyCallOptions,
  ) => Promise<OvbVerificationReport>,
  tamperOvbReceiptByte: (
    bytes: Uint8Array,
    receiptIndex: number,
    options?: VerifyCallOptions,
  ) => Promise<Uint8Array> = async (bytes) => bytes,
  overrides?: Partial<VerifyApi>,
): VerifyApi {
  return {
    verifyAttestation: async () => ({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    }),
    validateTrustRoot: async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: [],
      error: null,
    }),
    verifyOvbBundle,
    tamperOvbReceiptByte,
    dispose: () => undefined,
    ...overrides,
  };
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));
  });
}

function TrustRootChangeHarness({
  api,
  initialTrustRoot,
  onRegisterUpdater,
}: {
  api: VerifyApi;
  initialTrustRoot: string;
  onRegisterUpdater: (updater: (next: string) => void) => void;
}) {
  const [currentTrustRoot, setCurrentTrustRoot] = useState(initialTrustRoot);
  onRegisterUpdater(setCurrentTrustRoot);
  return <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={currentTrustRoot} />;
}

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string) => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBeUndefined();

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--warning');
    expect(verdict?.className).not.toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('untrusted_signer');

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();
  });

  it('forwards trustRootJson and renders verified state only when the trust root authorizes the signer', async () => {
    const trustRootJson = '["abcd1234"]';
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
      tr === trustRootJson ? makeVerifiedReport() : makeReport({}),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={trustRootJson} />,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBe(trustRootJson);

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
    cleanupAll();
  });

  it('renders an inline Manage profiles action in the untrusted-signer banner when onOpenTrustRoots is provided', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);
    const onOpenTrustRoots = vi.fn();

    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={onOpenTrustRoots} />,
    );
    await flushAsync();

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();

    const manageBtn = warning?.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
    cleanupAll();
  });

  it('omits the inline Manage profiles button when onOpenTrustRoots is not provided', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();
    expect(
      warning?.querySelector('[data-testid="ovb-untrusted-manage-trust-roots-btn"]'),
    ).toBeNull();
    cleanupAll();
  });
});

describe('OvbVerifierPanel inline accordion, metadata card, and offline exports', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('toggles individual phases, supports Expand all / Collapse all across all 10 phases, and inspects Phase 8 receipts', async () => {
    const api = makeVerifyApi(vi.fn(async () => makeFullReport(false)));
    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />,
    );
    await flushAsync();

    // Clean bundle starts with all 10 phases collapsed
    for (let i = 1; i <= 10; i++) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-${i}-toggle"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('false');
    }

    // Expand Phase 1 individually and inspect its check detail
    const phase1Toggle = container.querySelector<HTMLElement>('[data-testid="ovb-phase-1-toggle"]');
    click(phase1Toggle as HTMLElement);
    expect(phase1Toggle?.getAttribute('aria-expanded')).toBe('true');
    const phase1Panel = container.querySelector('[data-testid="ovb-phase-1-panel"]');
    expect(phase1Panel?.textContent).toContain('1.1');
    expect(phase1Panel?.textContent).toContain('Verified check 1.1');

    // Click Expand all -> all 10 phases expand including Phase 8 receipt inspector
    const expandAllBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-expand-all"]',
    );
    const collapseAllBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-collapse-all"]',
    );
    expect(expandAllBtn?.disabled).toBe(false);
    click(expandAllBtn as HTMLElement);

    for (let i = 1; i <= 10; i++) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-${i}-toggle"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('true');
    }
    expect(expandAllBtn?.disabled).toBe(true);
    expect(collapseAllBtn?.disabled).toBe(false);
    expect(container.querySelector('[data-testid="ovb-receipts-inspector"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-0"]')?.textContent).toContain(
      'receipts/01.cbor',
    );
    expect(container.querySelector('[data-testid="ovb-receipt-11"]')?.textContent).toContain(
      'receipts/12.cbor',
    );

    // Click Collapse all -> all 10 phases collapse
    click(collapseAllBtn as HTMLElement);
    for (let i = 1; i <= 10; i++) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-${i}-toggle"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('false');
    }
    expect(collapseAllBtn?.disabled).toBe(true);
  });

  it('auto-expands failed phases on tamper, filters Phase 8 receipts to failed only, copies digests, and highlights MMR mismatch in 9-field metadata card', async () => {
    const writeTextMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextMock },
    });

    const announcements: string[] = [];
    const api = makeVerifyApi(vi.fn(async () => makeFullReport(true)));
    const { container } = render(
      <OvbVerifierPanel
        wasm={{ kind: 'ready', api }}
        trustRootJson='["abcd"]'
        onAnnounceResult={(msg) => announcements.push(msg)}
      />,
    );
    await flushAsync();

    // Tamper Test card is preserved in the right column alongside OvbMetadataCard
    expect(container.querySelector('[data-testid="btn-tamper-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-metadata-card"]')).not.toBeNull();

    // Failing phases (5, 8, 9, 10) auto-expand; passing phases remain collapsed
    for (const num of [5, 8, 9, 10]) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-${num}-toggle"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('true');
    }
    expect(
      container.querySelector('[data-testid="ovb-phase-1-toggle"]')?.getAttribute('aria-expanded'),
    ).toBe('false');

    // Phase 8 shows all 12 receipts initially; toggling Failed only shows only receipt #04
    expect(container.querySelector('[data-testid="ovb-receipt-0"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-3"]')).not.toBeNull();

    const failedOnlyCheckbox = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-receipts-failed-only"]',
    );
    expect(failedOnlyCheckbox).not.toBeNull();
    click(failedOnlyCheckbox as HTMLElement);

    expect(container.querySelector('[data-testid="ovb-receipt-0"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-3"]')?.textContent).toContain(
      'receipts/04.cbor',
    );

    // Copy expected and actual BLAKE3 digests of receipt #04
    click(container.querySelector('[data-testid="btn-copy-receipt-expected-3"]') as HTMLElement);
    await flushAsync();
    expect(writeTextMock).toHaveBeenCalledWith(EXPECTED_RECEIPT_04);

    click(container.querySelector('[data-testid="btn-copy-receipt-actual-3"]') as HTMLElement);
    await flushAsync();
    expect(writeTextMock).toHaveBeenLastCalledWith(ACTUAL_RECEIPT_04);
    expect(announcements.some((msg) => msg.includes('receipts/04.cbor'))).toBe(true);

    // OvbMetadataCard renders all 9 metadata fields
    expect(container.querySelector('[data-testid="ovb-meta-bundle-id"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-meta-algorithm"]')?.textContent).toBe(
      'ML-DSA-65 / BLAKE3',
    );
    expect(container.querySelector('[data-testid="ovb-meta-mmr-root"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-meta-computed-mmr-root"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-meta-wasm-digest"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-meta-policy-digest"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-meta-format-version"]')?.textContent).toBe(
      'v2',
    );
    expect(container.querySelector('[data-testid="ovb-meta-receipt-count"]')?.textContent).toBe(
      '12',
    );
    expect(
      container.querySelector('[data-testid="ovb-meta-archive-bytes"]')?.textContent,
    ).toContain('24576 B');

    // computedMmrRoot row is highlighted as mismatch
    const computedRow = container
      .querySelector('[data-testid="ovb-meta-computed-mmr-root"]')
      ?.closest('[data-mismatch]');
    expect(computedRow?.getAttribute('data-mismatch')).toBe('true');

    // Reveal full hash and copy full value for bundleId
    const bundleIdEl = container.querySelector('[data-testid="ovb-meta-bundle-id"]');
    expect(bundleIdEl?.textContent).not.toBe(FULL_BUNDLE_ID);
    click(container.querySelector('[data-testid="btn-reveal-bundleId"]') as HTMLElement);
    expect(bundleIdEl?.textContent).toBe(FULL_BUNDLE_ID);

    click(container.querySelector('[data-testid="btn-copy-bundleId"]') as HTMLElement);
    await flushAsync();
    expect(writeTextMock).toHaveBeenLastCalledWith(FULL_BUNDLE_ID);
  });

  it('exports CLI-compatible JSON and RFC 4180 CSV offline with live announcements and zero axe violations', async () => {
    const blobs: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return `blob:test-${blobs.length}`;
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL,
      revokeObjectURL,
    });
    const downloads: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloads.push(this.download);
    });

    const announcements: string[] = [];
    const api = makeVerifyApi(vi.fn(async () => makeFullReport(true)));
    const { container } = render(
      <OvbVerifierPanel
        wasm={{ kind: 'ready', api }}
        trustRootJson='["abcd"]'
        onAnnounceResult={(msg) => announcements.push(msg)}
      />,
    );
    await flushAsync();

    // Export JSON
    click(container.querySelector('[data-testid="btn-export-json"]') as HTMLElement);
    expect(downloads[0]).toBe('demo-report.json');
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:test-1');
    const jsonText = await blobs[0]?.text();
    const parsedJson = JSON.parse(jsonText ?? '{}') as Record<string, unknown>;
    expect(parsedJson.ok).toBe(false);
    expect(parsedJson.passed_phases).toBe(6);
    expect((parsedJson.metadata as Record<string, unknown>).bundle_id).toBe(FULL_BUNDLE_ID);
    expect(parseOvbReport(jsonText ?? '').metadata.computedMmrRoot).toBe(FULL_TAMPERED_MMR_ROOT);
    expect(announcements.some((msg) => msg.includes('demo-report.json'))).toBe(true);

    // Export CSV
    click(container.querySelector('[data-testid="btn-export-csv"]') as HTMLElement);
    expect(downloads[1]).toBe('demo-receipts.csv');
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:test-2');
    const csvText = await blobs[1]?.text();
    const csvLines = (csvText ?? '').split('\r\n');
    expect(csvLines[0]).toBe('index,path,receipt_id,blake3_hex,expected_blake3_hex,status,error');
    expect(csvLines).toHaveLength(13); // header + 12 receipts
    expect(csvLines[4]).toContain(ACTUAL_RECEIPT_04);
    expect(csvLines[4]).toContain(',failed,');
    expect(announcements.some((msg) => msg.includes('demo-receipts.csv'))).toBe(true);

    // Accessibility check
    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['button-name', 'aria-valid-attr-value', 'aria-allowed-attr', 'label'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});

describe('OvbVerifierPanel ephemeral isolation, cancel, and recovery modal', () => {
  it('opens the accessible recovery modal on worker timeout and recovers via Retry verification', async () => {
    let calls = 0;
    const verifyOvbBundle = vi.fn(async () => {
      calls += 1;
      if (calls === 1) {
        throw new Error(
          '[ERR_WORKER_TIMEOUT] Isolated verification worker exceeded the 15000ms time limit.',
        );
      }
      return makeVerifiedReport();
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
      </LocaleProvider>,
    );
    await flushAsync();

    const backdrop = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-modal-backdrop"]',
    );
    expect(backdrop).not.toBeNull();
    expect(backdrop?.getAttribute('role')).toBe('dialog');
    expect(backdrop?.getAttribute('aria-modal')).toBe('true');
    expect(backdrop?.textContent).toContain(EN.errors.ovb.workerTimeout.summary);
    expect(backdrop?.textContent).toContain(EN.errors.ovb.workerTimeout.hint);
    expect(container.querySelector('[data-testid="ovb-recovery-context-tag"]')?.textContent).toBe(
      'demo.ovb · 15s limit',
    );

    // Technical details start collapsed and expand on toggle
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-panel"]',
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-toggle"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('ERR_WORKER_TIMEOUT');

    // Retry verification closes modal and succeeds on a fresh worker call
    const retryBtn = container.querySelector<HTMLElement>('[data-testid="btn-recovery-retry"]');
    click(retryBtn as HTMLElement);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="ovb-recovery-modal-backdrop"]')).toBeNull();
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
  });

  it('opens the recovery modal on worker crash during tamper, traps focus, closes on Escape, and restores focus', async () => {
    const verifyOvbBundle = vi.fn(async () => makeVerifiedReport());
    const tamperOvbReceiptByte = vi.fn(async () => {
      throw new Error('[ERR_WORKER_CRASH] RuntimeError: unreachable');
    });
    const api = makeVerifyApi(verifyOvbBundle, tamperOvbReceiptByte);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    tamperBtn?.focus();
    expect(document.activeElement).toBe(tamperBtn);

    click(tamperBtn as HTMLElement);
    await flushAsync();

    const modal = container.querySelector<HTMLElement>('[data-testid="ovb-recovery-modal"]');
    expect(modal).not.toBeNull();
    expect(modal?.textContent).toContain(PT_BR.errors.ovb.workerCrash.summary);

    // Initial focus moves into the modal close button
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-close"]',
    );
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-retry"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    // Shift+Tab from first focusable element wraps to the last focusable element inside the modal
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(retryBtn);

    // Tab from last focusable element wraps back to the first focusable element
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(closeBtn);

    // Escape closes the modal and restores focus to the triggering tamper button
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(document.activeElement).toBe(tamperBtn);
  });

  it('shows inline Cancel button while verifying, aborts the signal immediately, and unlocks panel actions', async () => {
    let capturedSignal: AbortSignal | undefined;
    const verifyOvbBundle = vi.fn(
      (_bytes: Uint8Array, _trustRoot?: string, options?: VerifyCallOptions) => {
        capturedSignal = options?.signal;
        return new Promise<OvbVerificationReport>((_resolve, reject) => {
          options?.signal?.addEventListener('abort', () => {
            const abortError = new Error('[ERR_WORKER_ABORTED] Cancelled');
            abortError.name = 'AbortError';
            reject(abortError);
          });
        });
      },
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const cancelBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-cancel-ovb"]');
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-ovb"]',
    );
    expect(cancelBtn).not.toBeNull();
    expect(reverifyBtn?.disabled).toBe(true);
    expect(capturedSignal?.aborted).toBe(false);

    click(cancelBtn as HTMLElement);
    await flushAsync();

    expect(capturedSignal?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="btn-cancel-ovb"]')).toBeNull();
    expect(reverifyBtn?.disabled).toBe(false);
    // Cancel must not open the recovery modal or trigger an auto-verify loop
    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
  });

  it('keeps file validation errors in a dismissible inline alert banner instead of the recovery modal', async () => {
    const verifyOvbBundle = vi.fn(async () => makeVerifiedReport());
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();

    const emptyFile = new File([], 'empty.ovb', { type: 'application/zip' });
    await act(async () => {
      Object.defineProperty(fileInput, 'files', {
        configurable: true,
        value: [emptyFile],
      });
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    const banner = container.querySelector<HTMLElement>('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.fileEmpty.summary);

    const dismissBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-dismiss-ovb-error"]',
    );
    click(dismissBtn as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
  });

  it('Load another .ovb button in the recovery modal closes the modal and triggers the file picker', async () => {
    const verifyOvbBundle = vi.fn(async () => {
      throw new Error('[ERR_WORKER_CRASH] Worker crashed');
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).not.toBeNull();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    const clickSpy = vi.spyOn(fileInput as HTMLInputElement, 'click');

    const loadAnotherBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-load-another"]',
    );
    click(loadAnotherBtn as HTMLElement);

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(clickSpy).toHaveBeenCalledTimes(1);
  });
});

function LocaleSwitchHarness({ api }: { api: VerifyApi }) {
  const { setLocale } = useLocale();
  return (
    <>
      <button type="button" data-testid="switch-to-en" onClick={() => setLocale('en')}>
        English
      </button>
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
    </>
  );
}

describe('OvbVerifierPanel locale propagation and error mapping', () => {
  it('passes active BCP-47 locale to verifyOvbBundle and displays Report locale badge', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string, locale?: string) =>
      makeReport({
        ok: true,
        verdictKind: 'verified',
        locale: locale ?? 'en-US',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 45,
        totalChecks: 45,
        phases: [],
        error: null,
      }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-locale-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd1234"]' />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[2]).toBe('en-US');

    const localeBadge = container.querySelector('[data-testid="ovb-report-locale"]');
    expect(localeBadge).not.toBeNull();
    expect(localeBadge?.textContent).toContain(EN.app.ovb.reportLocaleLabel('en-US'));
  });

  it('re-verifies the active bundle when UI locale switches and updates localized diagnostics', async () => {
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string, locale?: string) => {
      if (locale === 'en-US') {
        return makeReport({
          ok: false,
          verdictKind: 'integrity_violation',
          locale: 'en-US',
          phases: [
            {
              number: 5,
              key: 'file_integrity',
              label: '5. File Integrity',
              ok: false,
              passedChecks: 11,
              totalChecks: 12,
              checks: [
                {
                  id: '5.4',
                  label: 'File receipts/04.cbor matches BLAKE3 digest',
                  ok: false,
                  detail: 'Corrupted file: receipts/04.cbor',
                },
              ],
              error: 'Corrupted file: receipts/04.cbor',
            },
          ],
          error: 'Corrupted file: receipts/04.cbor',
        });
      }
      return makeReport({
        ok: false,
        verdictKind: 'integrity_violation',
        locale: 'pt-BR',
        phases: [
          {
            number: 5,
            key: 'file_integrity',
            label: '5. Integridade de arquivos',
            ok: false,
            passedChecks: 11,
            totalChecks: 12,
            checks: [
              {
                id: '5.4',
                label: 'Arquivo receipts/04.cbor corresponde ao digest BLAKE3',
                ok: false,
                detail: 'Arquivo corrompido: receipts/04.cbor',
              },
            ],
            error: 'Arquivo corrompido: receipts/04.cbor',
          },
        ],
        error: 'Arquivo corrompido: receipts/04.cbor',
      });
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-ovb-locale-switch">
        <LocaleSwitchHarness api={api} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[2]).toBe('pt-BR');
    expect(container.textContent).toContain('Arquivo corrompido: receipts/04.cbor');
    expect(container.querySelector('[data-testid="ovb-report-locale"]')?.textContent).toContain(
      'pt-BR',
    );

    const switchBtn = container.querySelector('[data-testid="switch-to-en"]') as HTMLButtonElement;
    click(switchBtn);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(verifyOvbBundle.mock.calls[1]?.[2]).toBe('en-US');
    expect(container.textContent).toContain('Corrupted file: receipts/04.cbor');
    expect(container.textContent).not.toContain('Arquivo corrompido');
    expect(container.querySelector('[data-testid="ovb-report-locale"]')?.textContent).toContain(
      'en-US',
    );
  });

  it('maps unexpected errors via mapOvbError and keeps raw details inside collapsed TechnicalDetails', async () => {
    const rawDetail = 'RuntimeError: unreachable wasm trap at 0x004f';
    const verifyOvbBundle = vi.fn(async () => {
      throw new Error(rawDetail);
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-error-mapping">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const errorCard = container.querySelector('[data-testid="ovb-error-card"]');
    expect(errorCard).not.toBeNull();
    expect(errorCard?.getAttribute('role')).toBe('alert');

    // Summary and hint are localized and do not leak the raw exception
    const summary = errorCard?.querySelector('.ovb-error-card__summary');
    expect(summary?.textContent).toBe(EN.errors.ovb.unknown.summary);
    expect(summary?.textContent).not.toContain(rawDetail);

    // TechnicalDetails is collapsed by default and reveals the raw error when opened
    const toggle = errorCard?.querySelector(
      '[data-testid="ovb-error-details-toggle"]',
    ) as HTMLButtonElement | null;
    const panel = errorCard?.querySelector('[data-testid="ovb-error-details-panel"]');
    expect(toggle).not.toBeNull();
    expect(panel).not.toBeNull();
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hasAttribute('hidden')).toBe(true);
    expect(panel?.textContent).toContain(rawDetail);

    if (toggle) {
      click(toggle);
    }
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hasAttribute('hidden')).toBe(false);
  });

  it('marks unmapped fallback phase labels with lang="en" in OvbPhaseAccordion', async () => {
    const verifyOvbBundle = vi.fn(async () =>
      makeReport({
        ok: false,
        verdictKind: 'integrity_violation',
        locale: 'pt-BR',
        phases: [
          {
            number: 99,
            key: 'custom_unknown_phase' as unknown as import('../verify-adapter').OvbPhaseKey,
            label: '99. Custom Canonical Phase',
            ok: false,
            passedChecks: 0,
            totalChecks: 1,
            checks: [],
            error: 'Custom phase failed',
          },
        ],
        error: 'Custom phase failed',
      }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-ovb-phase-lang-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const fallbackSpan = container.querySelector('span[lang="en"]');
    expect(fallbackSpan).not.toBeNull();
    expect(fallbackSpan?.textContent).toBe('99. Custom Canonical Phase');
    expect(container.querySelector('span[lang="pt-BR"]')).toBeNull();
  });
});

class IntegrationFakeWorker implements WorkerLike {
  readonly listeners = new Map<string, Set<(event: unknown) => void>>();
  terminated = false;
  onPostMessage?: (message: VerifyWorkerRequest, worker: IntegrationFakeWorker) => void;

  postMessage(message: VerifyWorkerRequest): void {
    this.onPostMessage?.(message, this);
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const set = this.listeners.get(type) ?? new Set();
    set.add(listener);
    this.listeners.set(type, set);
  }

  removeEventListener(type: string, listener: (event: unknown) => void): void {
    this.listeners.get(type)?.delete(listener);
  }

  terminate(): void {
    this.terminated = true;
  }

  emitMessage(data: VerifyWorkerResponse): void {
    for (const listener of [...(this.listeners.get('message') ?? [])]) {
      listener({ data });
    }
  }

  emitError(message: string): void {
    for (const listener of [...(this.listeners.get('error') ?? [])]) {
      listener({ message });
    }
  }
}

function SupervisedHarness({ api }: { api: VerifyApi }) {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'ready', api });

  useEffect(() => {
    return api.onLifecycleChange?.((event) => {
      if (event.kind === 'ready') {
        setWasm({ kind: 'ready', api });
      } else if (event.kind === 'recovering') {
        setWasm({
          kind: 'recovering',
          api,
          reason: event.reason,
          attempt: event.attempt,
          maxAttempts: event.maxAttempts,
        });
      } else {
        setWasm({
          kind: 'failed',
          api,
          error: event.reason,
          circuitOpen: event.circuitOpen,
        });
      }
    });
  }, [api]);

  return (
    <LocaleProvider defaultLocale="en" storageKey="test-locale-supervised">
      <span data-testid="harness-wasm-state">{wasm.kind}</span>
      <OvbVerifierPanel
        wasm={wasm}
        onRestartVerifier={() => {
          void api.restart?.();
        }}
      />
    </LocaleProvider>
  );
}

describe('OvbVerifierPanel crash recovery, timeout, and cancellation', () => {
  it('maps verification crashes through mapOvbError and renders TechnicalDetails plus recovery buttons', async () => {
    const verifyOvbBundle = vi
      .fn<
        (
          bytes: Uint8Array,
          trustRootJson?: string,
          options?: VerifyRequestOptions,
        ) => Promise<OvbVerificationReport>
      >()
      .mockRejectedValueOnce(new VerifyWorkerError('worker-crash', 'WASM trap: unreachable'))
      .mockResolvedValueOnce(
        makeReport({
          ok: true,
          verdictKind: 'verified',
          passedPhases: 10,
          totalPhases: 10,
          passedChecks: 45,
          totalChecks: 45,
          phases: [],
          error: null,
        }),
      );
    const api = makeVerifyApi(verifyOvbBundle);
    const onRestartVerifier = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-locale-crash">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} onRestartVerifier={onRestartVerifier} />
      </LocaleProvider>,
    );
    await flushAsync();

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-worker-crashed');
    expect(banner?.textContent).toContain(EN.errors.ovb.workerCrashed.summary);
    expect(banner?.textContent).toContain(EN.errors.ovb.workerCrashed.hint);

    // Interrupted state shown in results card
    expect(container.querySelector('[data-testid="ovb-interrupted-state"]')).not.toBeNull();

    // TechnicalDetails collapsed by default (hidden), expands on click
    const detailsToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-error-details-toggle"]',
    );
    expect(detailsToggle).not.toBeNull();
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('false');
    const collapsedPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    expect(collapsedPanel?.hidden).toBe(true);

    await act(async () => {
      detailsToggle?.click();
    });
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('WASM trap: unreachable');

    // Retry re-runs verification and clears the banner on success
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-ovb-error-retry"]',
    );
    expect(retryBtn).not.toBeNull();
    await act(async () => {
      retryBtn?.click();
    });
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
  });

  it('maps tamper simulation failures through mapOvbError with recovery controls', async () => {
    const verifyOvbBundle = vi.fn(async () =>
      makeReport({
        ok: true,
        verdictKind: 'verified',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 45,
        totalChecks: 45,
        phases: [],
        error: null,
      }),
    );
    const tamperOvbReceiptByte = vi.fn(async () => {
      throw new VerifyWorkerError('worker-timeout', 'tamper worker timed out after 30000ms');
    });
    const api = makeVerifyApi(verifyOvbBundle, { tamperOvbReceiptByte });

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-locale-tamper">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    await act(async () => {
      tamperBtn?.click();
    });
    await flushAsync();

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-timeout');
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.timeout.summary);
    expect(container.querySelector('[data-testid="btn-ovb-error-retry"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-ovb-error-restart"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-ovb-error-dismiss"]')).not.toBeNull();
  });

  it('renders a Cancel button while verifying that aborts the active request and re-enables controls', async () => {
    let observedSignal: AbortSignal | undefined;
    const verifyOvbBundle = vi.fn(
      (_bytes: Uint8Array, _trustRootJson?: string, options?: VerifyRequestOptions) =>
        new Promise<OvbVerificationReport>((_resolve, reject) => {
          observedSignal = options?.signal;
          options?.signal?.addEventListener('abort', () => {
            reject(new VerifyWorkerError('worker-aborted', 'Verification cancelled by user'));
          });
        }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-locale-cancel">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const cancelBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-cancel-ovb"]');
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-ovb"]',
    );
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(cancelBtn).not.toBeNull();
    expect(reverifyBtn?.disabled).toBe(true);
    expect(tamperBtn?.disabled).toBe(true);
    expect(observedSignal?.aborted).toBe(false);

    await act(async () => {
      cancelBtn?.click();
    });
    await flushAsync();

    expect(observedSignal?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="btn-cancel-ovb"]')).toBeNull();
    expect(reverifyBtn?.disabled).toBe(false);
    expect(tamperBtn?.disabled).toBe(false);

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-cancelled');
    expect(banner?.textContent).toContain(EN.errors.ovb.cancelled.summary);

    // Dismiss hides banner and returns focus to the Re-verify button
    const dismissBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-ovb-error-dismiss"]',
    );
    await act(async () => {
      dismissBtn?.click();
    });
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    expect(document.activeElement).toBe(reverifyBtn);
  });

  it('opens circuit breaker after 3 worker crashes and recovers when clicking Restart verifier', async () => {
    let crashRemaining = 3;
    const api = await createWorkerVerifyApi(
      () => {
        const worker = new IntegrationFakeWorker();
        worker.onPostMessage = (msg, w) => {
          queueMicrotask(() => {
            if (msg.type === 'init') {
              w.emitMessage({ type: 'ready' });
              return;
            }
            if (crashRemaining > 0) {
              crashRemaining -= 1;
              w.emitError('fatal WASM worker crash');
            } else if (msg.type === 'verify-ovb') {
              w.emitMessage({
                type: 'ovb-result',
                id: msg.id,
                report: makeReport({
                  ok: true,
                  verdictKind: 'verified',
                  passedPhases: 10,
                  totalPhases: 10,
                  passedChecks: 45,
                  totalChecks: 45,
                  phases: [],
                  error: null,
                }),
              });
            }
          });
        };
        return worker;
      },
      { maxCrashes: 3, crashWindowMs: 60_000 },
    );

    const { container } = render(<SupervisedHarness api={api} />);
    // Crash 1 (initial auto-verify)
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );
    expect(
      container
        .querySelector('[data-testid="ovb-error-banner"]')
        ?.getAttribute('data-error-category'),
    ).toBe('ovb-worker-crashed');

    // Crash 2 (click Retry)
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-retry"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );

    // Crash 3 (click Retry) -> circuit opens -> failed state
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-retry"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'failed',
    );

    // Click Restart verifier -> resets circuit breaker -> ready -> re-verify succeeds
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-restart"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );

    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-reverify-ovb"]')?.click();
    });
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    api.dispose();
  });

  it('re-verifies automatically when trustRootJson prop changes and updates verdict', async () => {
    const initialTrustRoot = '["untrusted_key_0000"]';
    const trustedTrustRoot = '["trusted_key_1234"]';
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
      tr === trustedTrustRoot
        ? makeReport({
            ok: true,
            verdictKind: 'verified',
            passedPhases: 10,
            totalPhases: 10,
            passedChecks: 45,
            totalChecks: 45,
            phases: [],
            error: null,
          })
        : makeReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    let updateTrustRoot: ((next: string) => void) | null = null;
    const { container } = render(
      <TrustRootChangeHarness
        api={api}
        initialTrustRoot={initialTrustRoot}
        onRegisterUpdater={(updater) => {
          updateTrustRoot = updater;
        }}
      />,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBe(initialTrustRoot);
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('untrusted_signer');

    await act(async () => {
      updateTrustRoot?.(trustedTrustRoot);
    });
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(verifyOvbBundle.mock.calls[1]?.[1]).toBe(trustedTrustRoot);
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.className).toContain(
      'ovb-pill--verified',
    );
  });
});
