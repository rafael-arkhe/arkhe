import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { EN } from '../../i18n/en';
import { PT_BR } from '../../i18n/pt-BR';
import {
  BUILT_IN_TRUST_ROOT_PRESETS,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
  TRUST_ROOT_STORAGE_KEY,
  TRUST_ROOT_STORAGE_VERSION,
} from '../trust-root-store';
import { TrustRootProvider, useTrustRoots } from '../TrustRootProvider';
import type { OvbBundleInput, VerifyApi, VerifyCallOptions } from '../verify-adapter';
import {
  type OvbPhaseReport,
  type OvbReceiptSummary,
  type OvbVerificationReport,
  parseOvbReport,
  readOvbBundleBytes,
} from '../verify-protocol';
import { OvbVerifierPanel } from './OvbVerifierPanel';

function SessionActivationTrigger({ existingKey }: { existingKey: string }) {
  const { activeProfile, createSessionProfile } = useTrustRoots();
  return (
    <>
      <button
        type="button"
        data-testid="activate-session-profile"
        onClick={() =>
          createSessionProfile('Dropped Partner Root', JSON.stringify([existingKey]), true)
        }
      >
        Activate session
      </button>
      <output data-testid="session-active-json">{activeProfile.trustRootJson}</output>
    </>
  );
}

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
    bundle: OvbBundleInput,
    trustRootJson?: string,
    options?: VerifyCallOptions,
  ) => Promise<OvbVerificationReport>,
  tamperOvbReceiptByte: (
    bundle: OvbBundleInput,
    receiptIndex: number,
    options?: VerifyCallOptions,
  ) => Promise<Uint8Array> = async (bundle) => readOvbBundleBytes(bundle),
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
  };
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await flushAsync();
  }
}

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, _tr?: string) => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await waitForCondition(() => verifyOvbBundle.mock.calls.length >= 1);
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
    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, tr?: string) =>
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

describe('OvbVerifierPanel audit console, metadata, and offline exports', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('toggles individual phases, filters failed phases, and inspects receipts in OvbAuditConsole', async () => {
    const api = makeVerifyApi(vi.fn(async () => makeFullReport(false)));
    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />,
    );
    await flushAsync();

    // Clean bundle starts with all 10 phases collapsed
    for (let i = 1; i <= 10; i++) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-toggle-${i}"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('false');
    }

    // Expand Phase 1 individually and inspect its check detail
    const phase1Toggle = container.querySelector<HTMLElement>('[data-testid="ovb-phase-toggle-1"]');
    click(phase1Toggle as HTMLElement);
    expect(phase1Toggle?.getAttribute('aria-expanded')).toBe('true');
    const phase1Panel = container.querySelector('[data-testid="ovb-phase-checks-1"]');
    expect(phase1Panel?.textContent).toContain('1.1');
    expect(phase1Panel?.textContent).toContain('Verified check 1.1');

    // Switch to Receipts tab and verify all 12 receipts are rendered
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-receipt-row-0"]')?.textContent).toContain(
      'receipts/01.cbor',
    );
    expect(container.querySelector('[data-testid="ovb-receipt-row-11"]')?.textContent).toContain(
      'receipts/12.cbor',
    );
  });

  it('auto-expands failed phases on tamper, filters receipts to failed only, copies digests, and highlights MMR mismatch in 9-field metadata panel', async () => {
    const writeTextMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextMock },
    });

    const api = makeVerifyApi(vi.fn(async () => makeFullReport(true)));
    const { container } = render(
      <LiveAnnouncerProvider>
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
      </LiveAnnouncerProvider>,
    );
    await flushAsync();

    // OvbAuditConsole is mounted with tamper button and metadata panel
    expect(container.querySelector('[data-testid="ovb-audit-console"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-tamper-ovb"]')).not.toBeNull();

    // Failing phases (5, 8, 9, 10) auto-expand; passing phases remain collapsed
    for (const num of [5, 8, 9, 10]) {
      expect(
        container
          .querySelector(`[data-testid="ovb-phase-toggle-${num}"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('true');
    }
    expect(
      container.querySelector('[data-testid="ovb-phase-toggle-1"]')?.getAttribute('aria-expanded'),
    ).toBe('false');

    // Receipts tab shows all 12 receipts initially; filtering to failed shows only receipt #04
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-receipt-row-0"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-row-3"]')).not.toBeNull();

    const failedFilterBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="receipt-filter-failed"]',
    );
    expect(failedFilterBtn).not.toBeNull();
    click(failedFilterBtn as HTMLElement);

    expect(container.querySelector('[data-testid="ovb-receipt-row-0"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-row-3"]')?.textContent).toContain(
      'receipts/04.cbor',
    );

    // Copy BLAKE3 digest of receipt #04
    click(container.querySelector('[data-testid="btn-copy-receipt-3"]') as HTMLElement);
    await flushAsync();
    expect(writeTextMock).toHaveBeenCalledWith(ACTUAL_RECEIPT_04);

    // Metadata tab renders all 9 metadata fields and highlights MMR mismatch
    click(container.querySelector('[data-testid="tab-metadata"]') as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-meta-bundle-id"]')?.textContent).toBe(
      FULL_BUNDLE_ID,
    );
    expect(container.querySelector('[data-testid="ovb-meta-algorithm"]')?.textContent).toBe(
      'ML-DSA-65 / BLAKE3',
    );
    expect(
      container.querySelector('[data-testid="ovb-meta-archive-bytes"]')?.textContent,
    ).toContain('24576 B');

    expect(
      container.querySelector('[data-testid="ovb-mmr-match-status"]')?.getAttribute('data-status'),
    ).toBe('mismatch');

    // Copy full value for bundleId
    click(container.querySelector('[data-testid="btn-copy-meta-bundleId"]') as HTMLElement);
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

    const api = makeVerifyApi(vi.fn(async () => makeFullReport(true)));
    const { container } = render(
      <LiveAnnouncerProvider>
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
      </LiveAnnouncerProvider>,
    );
    await flushAsync();

    // Export JSON (VerifiableDiagnosticBundle)
    click(container.querySelector('[data-testid="btn-export-json"]') as HTMLElement);
    expect(downloads[0]).toBe('demo-report.json');
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:test-1');
    const jsonText = await blobs[0]?.text();
    const parsedJson = JSON.parse(jsonText ?? '{}') as Record<string, unknown>;
    const ovbPayload = parsedJson.ovb_payload as Record<string, unknown>;
    const epistemicState = parsedJson.epistemic_state as Record<string, unknown>;
    expect(parsedJson.bundle_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(epistemicState.tau).toBe('NÃO ENCONTRADO');
    expect(epistemicState.degraded).toBe(true);
    expect(ovbPayload.ok).toBe(false);
    expect(ovbPayload.passed_phases).toBe(6);
    expect((ovbPayload.metadata as Record<string, unknown>).bundle_id).toBe(FULL_BUNDLE_ID);
    expect(parseOvbReport(JSON.stringify(ovbPayload)).metadata.computedMmrRoot).toBe(
      FULL_TAMPERED_MMR_ROOT,
    );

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

function createMockOvbFile(name: string, payloadByte: number, overrideSize?: number): File {
  const bytes = new Uint8Array([payloadByte, 0x50, 0x4b, 0x03, 0x04]);
  const file = new File([bytes], name, { type: 'application/zip' });
  Object.defineProperty(file, 'arrayBuffer', {
    value: async () => bytes.buffer,
  });
  if (overrideSize !== undefined) {
    Object.defineProperty(file, 'size', {
      value: overrideSize,
      configurable: true,
    });
  }
  return file;
}

function makeBatchReport(
  ok: boolean,
  bundleId: string,
  mmrRoot: string,
  receiptCount: number,
): OvbVerificationReport {
  return makeReport({
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 7,
    totalPhases: 10,
    passedChecks: ok ? 18 : 13,
    totalChecks: 18,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
        label: '1. ZIP archive parsing',
        ok: true,
        passedChecks: 2,
        totalChecks: 2,
        checks: [],
        error: null,
      },
      {
        number: 5,
        key: 'file_integrity',
        label: '5. File integrity',
        ok,
        passedChecks: ok ? 4 : 3,
        totalChecks: 4,
        checks: [],
        error: ok ? null : `digest mismatch in ${bundleId}`,
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot,
      computedMmrRoot: mmrRoot,
      wasmDigest: '001122334455',
      policyDigest: '554433221100',
      receiptCount,
      archiveBytes: 4096,
    },
    error: ok ? null : `digest mismatch in ${bundleId}`,
  });
}

function TrustRootHarness({ api }: { api: VerifyApi }) {
  const [tr, setTr] = useState('["root-1"]');
  return (
    <LocaleProvider defaultLocale="en">
      <LiveAnnouncerProvider>
        <button type="button" data-testid="switch-trust-root" onClick={() => setTr('["root-2"]')}>
          Switch trust root
        </button>
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={tr} />
      </LiveAnnouncerProvider>
    </LocaleProvider>
  );
}

describe('OvbVerifierPanel batch queue and session history table', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('enables multiple on HiddenFileTrigger and verifies 5 dropped .ovb files sequentially', async () => {
    const inFlight: number[] = [];
    let maxConcurrent = 0;
    let activeCount = 0;

    const verifyOvbBundle = vi.fn(async (bundle: OvbBundleInput) => {
      activeCount += 1;
      maxConcurrent = Math.max(maxConcurrent, activeCount);
      const bytes = await readOvbBundleBytes(bundle);
      const marker = bytes[0] ?? 0;
      inFlight.push(marker);
      await new Promise((r) => setTimeout(r, 2));
      activeCount -= 1;
      const ok = marker !== 3;
      return makeBatchReport(
        ok,
        `id00000000000${marker}ff`,
        `mmr0000000000${marker}ee`,
        8 + marker,
      );
    });

    const api = makeVerifyApi(verifyOvbBundle);
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    // HiddenFileTrigger exposes multiple on <input type="file">
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    expect(fileInput).not.toBeNull();
    expect(fileInput?.multiple).toBe(true);

    // Clear initial demo row first, then drop 5 bundles
    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-history"]',
    );
    expect(clearBtn).not.toBeNull();
    if (clearBtn) click(clearBtn);
    await flushAsync();

    const files = [
      createMockOvbFile('release-core-v2.4.ovb', 1),
      createMockOvbFile('release-auth-v2.4.ovb', 2),
      createMockOvbFile('release-billing-v2.4.ovb', 3),
      createMockOvbFile('release-edge-v2.4.ovb', 4),
      createMockOvbFile('release-cli-v2.4.ovb', 5),
    ];

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    const dropEvent = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
    Object.defineProperty(dropEvent, 'dataTransfer', { value: { files } });

    await act(async () => {
      dropzone?.dispatchEvent(dropEvent);
      await Promise.resolve();
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 120));
    });

    // All 5 files were verified strictly sequentially (never > 1 concurrent worker call)
    expect(maxConcurrent).toBe(1);
    const rows = container.querySelectorAll('[data-testid="ovb-history-row"]');
    expect(rows).toHaveLength(5);
    expect(rows[0]?.getAttribute('data-status')).toBe('verified');
    expect(rows[1]?.getAttribute('data-status')).toBe('verified');
    expect(rows[2]?.getAttribute('data-status')).toBe('failed');
    expect(rows[3]?.getAttribute('data-status')).toBe('verified');
    expect(rows[4]?.getAttribute('data-status')).toBe('verified');

    const summary = container.querySelector('[data-testid="ovb-batch-summary"]');
    expect(summary?.textContent).toContain('5 bundles');
    expect(summary?.textContent).toContain('4 verified');
    expect(summary?.textContent).toContain('1 failed');

    // Screen-reader live announcer reported final batch summary
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('4 verified, 1 failed out of 5 bundles');

    // Clicking the failed row (#3) binds its checklist and metadata without losing other rows
    if (rows[2]) click(rows[2] as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-selected-bundle-name"]')?.textContent).toBe(
      'release-billing-v2.4.ovb',
    );
    click(container.querySelector('[data-testid="tab-metadata"]') as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-meta-bundle-id"]')?.textContent).toContain(
      'id000000000003ff',
    );
    click(container.querySelector('[data-testid="tab-phases"]') as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-phase-5"]')?.getAttribute('data-ok')).toBe(
      'false',
    );
    expect(container.querySelectorAll('[data-testid="ovb-history-row"]')).toHaveLength(5);

    // Zero axe accessibility violations across the full panel with 5-row table
    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: [
          'aria-valid-attr',
          'aria-valid-attr-value',
          'nested-interactive',
          'button-name',
          'table-fake-caption',
          'th-has-data-cells',
        ],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('marks only invalid/oversized files as error and continues verifying remaining valid bundles', async () => {
    const verifyOvbBundle = vi.fn(async (bundle: OvbBundleInput) => {
      const bytes = await readOvbBundleBytes(bundle);
      return makeBatchReport(true, `valid000000000${bytes[0]}`, `mmr000000000${bytes[0]}`, 12);
    });
    const api = makeVerifyApi(verifyOvbBundle);
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-history"]',
    );
    if (clearBtn) click(clearBtn);
    await flushAsync();
    verifyOvbBundle.mockClear();

    const mixedFiles = [
      createMockOvbFile('valid-a.ovb', 1),
      createMockOvbFile('oversized.ovb', 2, 33 * 1024 * 1024),
      createMockOvbFile('empty.ovb', 3, 0),
      createMockOvbFile('valid-b.ovb', 4),
    ];

    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    Object.defineProperty(fileInput, 'files', { value: mixedFiles, configurable: true });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 40));
    });

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    const rows = container.querySelectorAll('[data-testid="ovb-history-row"]');
    expect(rows).toHaveLength(4);
    expect(rows[0]?.getAttribute('data-status')).toBe('verified');
    expect(rows[1]?.getAttribute('data-status')).toBe('error');
    expect(rows[2]?.getAttribute('data-status')).toBe('error');
    expect(rows[3]?.getAttribute('data-status')).toBe('verified');
  });

  it('marks prior results stale when trustRootJson changes and re-verifies all on click', async () => {
    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, tr?: string) =>
      makeBatchReport(tr === '["root-2"]', 'bundle0000000001', 'mmr0000000000001', 12),
    );
    const api = makeVerifyApi(verifyOvbBundle);
    const { container } = render(<TrustRootHarness api={api} />);
    await flushAsync();

    expect(container.querySelector('[data-testid="ovb-stale-trust-root-banner"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-history-row"]')?.getAttribute('data-status'),
    ).toBe('failed');

    // Switch trust root -> row marked stale, banner appears
    const switchBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="switch-trust-root"]',
    );
    expect(switchBtn).not.toBeNull();
    if (switchBtn) click(switchBtn);
    await flushAsync();

    expect(container.querySelector('[data-testid="ovb-stale-trust-root-banner"]')).not.toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-history-row"]')?.getAttribute('data-stale'),
    ).toBe('true');

    // Click Re-verify all -> re-runs against ["root-2"], clears stale and passes
    const reverifyAllBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-stale-all"]',
    );
    expect(reverifyAllBtn).not.toBeNull();
    if (reverifyAllBtn) click(reverifyAllBtn);
    await flushAsync();

    expect(container.querySelector('[data-testid="ovb-stale-trust-root-banner"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-history-row"]')?.getAttribute('data-status'),
    ).toBe('verified');
    expect(verifyOvbBundle).toHaveBeenLastCalledWith(
      expect.any(Blob),
      '["root-2"]',
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  });

  it('exports BatchReportJson matching arkhe-cli schema and supports cancel, remove, and keyboard navigation', async () => {
    const resolvers: Array<() => void> = [];
    const verifyOvbBundle = vi.fn(async (bundle: OvbBundleInput) => {
      const bytes = await readOvbBundleBytes(bundle);
      if (bytes[0] === 9) {
        await new Promise<void>((resolve) => {
          resolvers.push(resolve);
        });
      }
      return makeBatchReport(true, `id00000000000${bytes[0]}`, `mmr0000000000${bytes[0]}`, 10);
    });
    const api = makeVerifyApi(verifyOvbBundle);
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    // Queue 2 files where the first blocks so we can cancel the second
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    Object.defineProperty(fileInput, 'files', {
      value: [createMockOvbFile('slow.ovb', 9), createMockOvbFile('queued-next.ovb', 8)],
      configurable: true,
    });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await Promise.resolve();
      await new Promise((r) => setTimeout(r, 15));
    });

    const cancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-cancel-batch"]',
    );
    expect(cancelBtn).not.toBeNull();
    if (cancelBtn) click(cancelBtn);

    // Finish the in-flight item
    await act(async () => {
      for (const r of resolvers) r();
      await new Promise((r) => setTimeout(r, 20));
    });

    const rowsAfterCancel = container.querySelectorAll('[data-testid="ovb-history-row"]');
    expect(rowsAfterCancel).toHaveLength(3);
    expect(rowsAfterCancel[2]?.getAttribute('data-status')).toBe('cancelled');

    // Keyboard navigation across table row select buttons (ArrowDown / ArrowUp / End / Home)
    const selectButtons = container.querySelectorAll<HTMLButtonElement>('.ovb-history-row__select');
    expect(selectButtons).toHaveLength(3);
    selectButtons[0]?.focus();
    expect(document.activeElement).toBe(selectButtons[0]);

    act(() => {
      selectButtons[0]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(selectButtons[1]);

    act(() => {
      selectButtons[1]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(selectButtons[2]);

    act(() => {
      selectButtons[2]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(selectButtons[0]);

    // Remove the cancelled row
    const removeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-remove-row-2"]',
    );
    expect(removeBtn).not.toBeNull();
    if (removeBtn) click(removeBtn);
    expect(container.querySelectorAll('[data-testid="ovb-history-row"]')).toHaveLength(2);

    // Export batch JSON and verify top-level BatchReportJson keys
    let capturedBlobText = '';
    const createObjectURL = vi.fn((blob: Blob) => {
      void blob.text().then((t) => {
        capturedBlobText = t;
      });
      return 'blob:batch-json';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { ...URL, createObjectURL, revokeObjectURL });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    const exportJsonBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-export-batch-json"]',
    );
    expect(exportJsonBtn).not.toBeNull();
    if (exportJsonBtn) click(exportJsonBtn);
    await flushAsync();

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    const exported = JSON.parse(capturedBlobText) as Record<string, unknown>;
    expect(Object.keys(exported)).toEqual(['ok', 'total', 'passed', 'failed', 'results']);
    expect(exported.total).toBe(2);
    expect(exported.passed).toBe(2);
    expect(exported.failed).toBe(0);
    expect(exported.ok).toBe(true);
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
      (_bundle: OvbBundleInput, _trustRoot?: string, options?: VerifyCallOptions) => {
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

  it('forwards active UI locale into verifyOvbBundle on initial verification and tamper re-verification', async () => {
    const verifyOvbBundle = vi.fn(
      async (_bundle: OvbBundleInput, _trustRoot?: string, _options?: VerifyCallOptions) =>
        makeFullReport(false),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-locale-forward">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    const initialOptions = verifyOvbBundle.mock.calls[0]?.[2];
    expect(initialOptions).toMatchObject({ locale: 'en' });

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    const tamperOptions = verifyOvbBundle.mock.calls[1]?.[2];
    expect(tamperOptions).toMatchObject({ locale: 'en' });
  });
});

describe('OvbVerifierPanel folder intake, table filters, and batch SARIF export', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  function makeRelativeOvbFile(name: string, relativePath: string, markerByte: number): File {
    const file = new File([new Uint8Array([markerByte, 0xaa, 0xbb, 0xcc])], name, {
      type: 'application/octet-stream',
    });
    Object.defineProperty(file, 'webkitRelativePath', {
      configurable: true,
      value: relativePath,
    });
    return file;
  }

  it('renders folder picker only when directory selection is supported and queues nested folder files with relative paths and intake notice', async () => {
    const verifyOvbBundle = vi.fn(async (bundle: OvbBundleInput) => {
      const bytes = await readOvbBundleBytes(bundle);
      const isFailed = bytes[0] === 2;
      return makeFullReport(isFailed);
    });
    const api = makeVerifyApi(verifyOvbBundle);

    // Hidden when directorySelectionSupported={false}
    const hiddenRender = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-folder-hidden">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={false} />
      </LocaleProvider>,
    );
    expect(hiddenRender.container.querySelector('[data-testid="ovb-folder-input"]')).toBeNull();
    cleanupAll();

    // Visible when directorySelectionSupported={true}
    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-folder-intake">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    // Clear initial demo entry
    click(container.querySelector('[data-testid="btn-clear-history"]') as HTMLElement);
    await flushAsync();

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();
    expect(folderInput?.getAttribute('webkitdirectory')).toBe('');
    expect(folderInput?.tabIndex).toBe(-1);
    expect(folderInput?.getAttribute('aria-hidden')).toBe('true');

    const folderFiles = [
      makeRelativeOvbFile('01-auth.ovb', 'release-2026.12/core/01-auth.ovb', 1),
      makeRelativeOvbFile('02-billing.ovb', 'release-2026.12/core/02-billing.ovb', 2),
      makeRelativeOvbFile('03-edge.ovb', 'release-2026.12/edge/03-edge.ovb', 3),
      makeRelativeOvbFile('README.md', 'release-2026.12/README.md', 99),
    ];

    Object.defineProperty(folderInput, 'files', {
      configurable: true,
      value: folderFiles,
    });
    act(() => {
      folderInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80));
    });

    // Relative paths preserved in ovb-history-table
    const rows = Array.from(container.querySelectorAll('[data-testid="ovb-history-row"]'));
    expect(rows.map((r) => r.getAttribute('data-bundle-name'))).toEqual([
      'release-2026.12/core/01-auth.ovb',
      'release-2026.12/core/02-billing.ovb',
      'release-2026.12/edge/03-edge.ovb',
    ]);

    // Intake notice mentions folder and ignored non-.ovb file
    const notice = container.querySelector('[data-testid="ovb-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain('release-2026.12');
    expect(notice?.textContent).toContain('1 non-.ovb file ignored');
  });

  it('recursively traverses dropped directory entries via webkitGetAsEntry', async () => {
    const verifyOvbBundle = vi.fn(async () => makeFullReport(false));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-folder-drop">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    click(container.querySelector('[data-testid="btn-clear-history"]') as HTMLElement);
    await flushAsync();

    const makeFileEntry = (name: string, byte: number) => ({
      isFile: true as const,
      isDirectory: false as const,
      name,
      file: (cb: (f: File) => void) => cb(new File([new Uint8Array([byte, 1, 2])], name)),
    });
    const makeDirEntry = (name: string, children: unknown[]) => ({
      isFile: false as const,
      isDirectory: true as const,
      name,
      createReader: () => {
        let done = false;
        return {
          readEntries: (cb: (entries: unknown[]) => void) => {
            if (done) {
              cb([]);
              return;
            }
            done = true;
            cb(children);
          },
        };
      },
    });

    const rootDir = makeDirEntry('release-drop', [
      makeFileEntry('notes.txt', 9),
      makeDirEntry('services', [makeFileEntry('api.ovb', 1), makeFileEntry('worker.ovb', 2)]),
    ]);

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    const dropEvent = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
    Object.defineProperty(dropEvent, 'dataTransfer', {
      value: {
        items: [{ kind: 'file', webkitGetAsEntry: () => rootDir }],
        files: [],
      },
    });

    await act(async () => {
      dropzone?.dispatchEvent(dropEvent);
      await Promise.resolve();
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80));
    });

    const rows = Array.from(container.querySelectorAll('[data-testid="ovb-history-row"]'));
    expect(rows.map((r) => r.getAttribute('data-bundle-name'))).toEqual([
      'release-drop/services/api.ovb',
      'release-drop/services/worker.ovb',
    ]);
    expect(container.querySelector('[data-testid="ovb-intake-notice"]')?.textContent).toContain(
      '1 non-.ovb file ignored',
    );
  });

  it('filters rows by status tab and path search, bounds arrow-key navigation to filtered rows, and exports batch SARIF', async () => {
    const verifyOvbBundle = vi.fn(async (bundle: OvbBundleInput) => {
      const bytes = await readOvbBundleBytes(bundle);
      const isFailed = bytes[0] === 2 || bytes[0] === 4;
      return makeFullReport(isFailed);
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-filter-sarif">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();

    click(container.querySelector('[data-testid="btn-clear-history"]') as HTMLElement);
    await flushAsync();

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    const folderFiles = [
      makeRelativeOvbFile('01-auth.ovb', 'release-2026.12/core/01-auth.ovb', 1),
      makeRelativeOvbFile('02-billing.ovb', 'release-2026.12/core/02-billing.ovb', 2),
      makeRelativeOvbFile('03-ledger.ovb', 'release-2026.12/core/03-ledger.ovb', 3),
      makeRelativeOvbFile('04-payments.ovb', 'release-2026.12/edge/04-payments.ovb', 4),
    ];

    Object.defineProperty(folderInput, 'files', {
      configurable: true,
      value: folderFiles,
    });
    act(() => {
      folderInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 100));
    });

    // All 4 rows visible initially
    expect(container.querySelectorAll('[data-testid="ovb-history-row"]')).toHaveLength(4);

    // Filter to Failed (2 rows) using native SegmentedControl (no tablist/tab roles)
    const queuePanel = container.querySelector('[data-testid="batch-queue-panel"]');
    expect(queuePanel?.querySelector('[role="tablist"]')).toBeNull();
    expect(queuePanel?.querySelector('[role="tab"]')).toBeNull();
    const failedTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-failed"]',
    );
    expect(failedTab?.getAttribute('role')).toBeNull();
    expect(failedTab?.textContent).toContain('Failed (2)');
    if (failedTab) click(failedTab);
    expect(failedTab?.getAttribute('aria-pressed')).toBe('true');

    const failedRows = Array.from(container.querySelectorAll('[data-testid="ovb-history-row"]'));
    expect(failedRows.map((r) => r.getAttribute('data-bundle-name'))).toEqual([
      'release-2026.12/core/02-billing.ovb',
      'release-2026.12/edge/04-payments.ovb',
    ]);

    // Session summary still reflects all 4 bundles (not cleared)
    expect(container.querySelector('[data-testid="ovb-batch-summary"]')?.textContent).toContain(
      '4 bundles',
    );

    // Keyboard navigation operates on the 2 filtered rows (ArrowDown moves from 0 -> 1 and stops at 1)
    const filteredButtons = container.querySelectorAll<HTMLButtonElement>(
      '.ovb-history-row__select',
    );
    expect(filteredButtons).toHaveLength(2);
    filteredButtons[0]?.focus();
    act(() => {
      filteredButtons[0]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(filteredButtons[1]);

    // ArrowDown at the end of filtered list stays on last filtered row
    act(() => {
      filteredButtons[1]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(filteredButtons[1]);

    // Home returns to first filtered row
    act(() => {
      filteredButtons[1]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(filteredButtons[0]);

    // Path search narrows further to 1 row
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="batch-path-search"]',
    );
    expect(searchInput).not.toBeNull();
    act(() => {
      if (searchInput) {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        setter?.call(searchInput, 'billing');
        searchInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
    });
    const searchedRows = Array.from(container.querySelectorAll('[data-testid="ovb-history-row"]'));
    expect(searchedRows.map((r) => r.getAttribute('data-bundle-name'))).toEqual([
      'release-2026.12/core/02-billing.ovb',
    ]);

    // Non-matching search shows empty-filter message
    act(() => {
      if (searchInput) {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        setter?.call(searchInput, 'nonexistent-service');
        searchInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
    });
    expect(container.querySelector('[data-testid="ovb-history-no-matches"]')).not.toBeNull();

    // Export SARIF button downloads a valid SARIF v2.1.0 report with relative bundle URIs
    const capturedBlobs: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      capturedBlobs.push(blob);
      return 'blob:mock-sarif-batch';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL,
      revokeObjectURL,
    });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    const exportSarifBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-export-batch-sarif"]',
    );
    expect(exportSarifBtn).not.toBeNull();
    expect(exportSarifBtn?.disabled).toBe(false);
    if (exportSarifBtn) click(exportSarifBtn);

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    const sarifText = await capturedBlobs[0]?.text();
    const parsedSarif = JSON.parse(sarifText ?? '{}') as {
      version: string;
      runs: Array<{
        results: Array<{
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        }>;
      }>;
    };
    expect(parsedSarif.version).toBe('2.1.0');
    const uris = new Set(
      parsedSarif.runs[0]?.results.map(
        (r) => r.locations[0]?.physicalLocation.artifactLocation.uri,
      ),
    );
    expect(uris.has('release-2026.12/core/02-billing.ovb')).toBe(true);
    expect(uris.has('release-2026.12/edge/04-payments.ovb')).toBe(true);

    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('arkhe-ovb-batch-report.sarif');
  });

  it('inline trust signer recovery clones built-in preset, validates via WASM, and auto-re-verifies to verified', async () => {
    const SIGNER_PK = 'ab'.repeat(1952);
    const SIGNER_FP = 'cd'.repeat(32);

    const backing = new Map<string, string>();
    const memoryStorage: Storage = {
      get length() {
        return backing.size;
      },
      clear: () => backing.clear(),
      getItem: (key: string) => backing.get(key) ?? null,
      key: (index: number) => Array.from(backing.keys())[index] ?? null,
      removeItem: (key: string) => {
        backing.delete(key);
      },
      setItem: (key: string, value: string) => {
        backing.set(key, value);
      },
    };

    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, trustRootJson?: string) => {
      const keys = trustRootJson ? (JSON.parse(trustRootJson) as string[]) : [];
      if (keys.includes(SIGNER_PK)) {
        return makeReport({
          ok: true,
          verdictKind: 'verified',
          passedPhases: 10,
          totalPhases: 10,
          passedChecks: 45,
          totalChecks: 45,
          phases: [],
          metadata: {
            formatVersion: 2,
            bundleId: FULL_BUNDLE_ID,
            algorithm: 'ML-DSA-65 / BLAKE3',
            mmrRoot: FULL_MMR_ROOT,
            computedMmrRoot: FULL_MMR_ROOT,
            wasmDigest: FULL_WASM_DIGEST,
            policyDigest: FULL_POLICY_DIGEST,
            signerPublicKey: SIGNER_PK,
            signerKeyFingerprint: SIGNER_FP,
            receiptCount: 12,
            archiveBytes: 2048,
          },
          error: null,
        });
      }
      return makeReport({
        ok: false,
        verdictKind: 'untrusted_signer',
        metadata: {
          formatVersion: 2,
          bundleId: FULL_BUNDLE_ID,
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: FULL_MMR_ROOT,
          computedMmrRoot: FULL_MMR_ROOT,
          wasmDigest: FULL_WASM_DIGEST,
          policyDigest: FULL_POLICY_DIGEST,
          signerPublicKey: SIGNER_PK,
          signerKeyFingerprint: SIGNER_FP,
          receiptCount: 12,
          archiveBytes: 2048,
        },
      });
    });

    const validateTrustRoot = vi.fn(async (json: string) => {
      const parsed = JSON.parse(json) as string[];
      return {
        ok: true,
        keyCount: parsed.length,
        fingerprints: parsed.map((k) => `${k.slice(0, 4)}…${k.slice(-4)}`),
        error: null,
      };
    });

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      validateTrustRoot,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-inline-trust-preset">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={memoryStorage}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={() => undefined} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushAsync();

    // Untrusted signer warning and inline action button are shown.
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).not.toBeNull();
    const trustBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-trust-signer-btn"]',
    );
    expect(trustBtn).not.toBeNull();
    expect(trustBtn?.textContent).toContain(EN.app.ovb.verdicts.untrusted_signer.trustSignerButton);

    // Clicking opens accessible modal dialog and moves focus into the modal close button.
    trustBtn?.focus();
    expect(document.activeElement).toBe(trustBtn);
    if (trustBtn) click(trustBtn);
    const dialogBackdrop = container.querySelector('[data-testid="trust-signer-modal-backdrop"]');
    const dialogModal = container.querySelector<HTMLElement>('[data-testid="trust-signer-modal"]');
    const signerCloseBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-close"]',
    );
    const signerCancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-cancel"]',
    );
    expect(dialogBackdrop?.getAttribute('role')).toBe('dialog');
    expect(dialogBackdrop?.getAttribute('aria-modal')).toBe('true');
    expect(document.activeElement).toBe(signerCloseBtn);

    // Shift+Tab from first focusable wraps to the last enabled focusable (Cancel while Confirm is disabled).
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
    expect(document.activeElement).toBe(signerCancelBtn);
    expect(dialogModal?.contains(document.activeElement)).toBe(true);

    // Tab from last focusable wraps back to the first focusable element inside the dialog.
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(signerCloseBtn);
    expect(dialogModal?.contains(document.activeElement)).toBe(true);

    // Escape dismisses the modal cleanly and restores focus to the triggering button.
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="trust-signer-modal"]')).toBeNull();
    expect(document.activeElement).toBe(trustBtn);

    // Re-open dialog and verify fingerprint, collapsed public key, readonly hint, and disabled confirm.
    if (trustBtn) click(trustBtn);
    expect(
      container.querySelector('[data-testid="trust-signer-fingerprint"]')?.textContent,
    ).toContain(SIGNER_FP);
    expect(
      container.querySelector('[data-testid="trust-signer-public-key"]')?.textContent,
    ).not.toBe(SIGNER_PK);
    expect(container.querySelector('[data-testid="trust-signer-readonly-hint"]')).not.toBeNull();
    const confirmBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-confirm"]',
    );
    expect(confirmBtn?.disabled).toBe(true);

    // Check out-of-band verification checkbox to enable confirm.
    const checkbox = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-signer-oob-checkbox"]',
    );
    expect(checkbox).not.toBeNull();
    if (checkbox) click(checkbox);
    expect(confirmBtn?.disabled).toBe(false);

    // Confirm triggers validateTrustRoot, creates new custom profile, and auto-re-verifies.
    if (confirmBtn) click(confirmBtn);
    await flushAsync();
    await flushAsync();

    // Built-in preset remains completely immutable.
    expect(BUILT_IN_TRUST_ROOT_PRESETS[0]?.trustRootJson).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
    expect(JSON.parse(OFFICIAL_RELEASE_TRUST_ROOT_JSON)).not.toContain(SIGNER_PK);

    // validateTrustRoot was called with merged JSON containing existing keys + SIGNER_PK.
    const validatedCall = validateTrustRoot.mock.calls.find(([json]) => json.includes(SIGNER_PK));
    expect(validatedCall).toBeDefined();
    const persistedRaw = memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY);
    expect(persistedRaw).not.toBeNull();
    const persisted = JSON.parse(persistedRaw ?? '{}') as {
      customProfiles: Array<{ id: string; name: string; trustRootJson: string }>;
      activeProfileId: string;
    };
    expect(persisted.customProfiles).toHaveLength(1);
    expect(persisted.activeProfileId).toBe(persisted.customProfiles[0]?.id);
    expect(JSON.parse(persisted.customProfiles[0]?.trustRootJson ?? '[]')).toContain(SIGNER_PK);

    // Automatic re-verification flipped verdict to verified and removed warning banner.
    expect(verifyOvbBundle.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-signer-modal"]')).toBeNull();
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('Verified');
  });

  it('appends signer key to active custom profile without duplicates and shows session-only notice when storage is blocked', async () => {
    const EXISTING_KEY = '11'.repeat(32);
    const SIGNER_PK = 'ef'.repeat(1952);
    const SIGNER_FP = '99'.repeat(32);

    const backing = new Map<string, string>();
    backing.set(
      TRUST_ROOT_STORAGE_KEY,
      JSON.stringify({
        version: TRUST_ROOT_STORAGE_VERSION,
        activeProfileId: 'custom-team',
        customProfiles: [
          {
            id: 'custom-team',
            name: 'Team Custom Root',
            description: 'Team keys',
            trustRootJson: JSON.stringify([EXISTING_KEY]),
            createdAt: '2026-01-01T00:00:00.000Z',
          },
        ],
      }),
    );
    const memoryStorage: Storage = {
      get length() {
        return backing.size;
      },
      clear: () => backing.clear(),
      getItem: (key: string) => backing.get(key) ?? null,
      key: (index: number) => Array.from(backing.keys())[index] ?? null,
      removeItem: (key: string) => {
        backing.delete(key);
      },
      setItem: (key: string, value: string) => {
        backing.set(key, value);
      },
    };

    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, trustRootJson?: string) => {
      const keys = trustRootJson ? (JSON.parse(trustRootJson) as string[]) : [];
      if (keys.includes(SIGNER_PK)) {
        return makeVerifiedReport();
      }
      return makeReport({
        ok: false,
        verdictKind: 'untrusted_signer',
        metadata: {
          formatVersion: 2,
          bundleId: FULL_BUNDLE_ID,
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: FULL_MMR_ROOT,
          computedMmrRoot: FULL_MMR_ROOT,
          wasmDigest: FULL_WASM_DIGEST,
          policyDigest: FULL_POLICY_DIGEST,
          signerPublicKey: SIGNER_PK,
          signerKeyFingerprint: SIGNER_FP,
          receiptCount: 12,
          archiveBytes: 2048,
        },
      });
    });

    const validateTrustRoot = vi.fn(async (json: string) => {
      const parsed = JSON.parse(json) as string[];
      return { ok: true, keyCount: parsed.length, fingerprints: [], error: null };
    });

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      validateTrustRoot,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-inline-trust-custom">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={memoryStorage}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushAsync();

    const trustBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-trust-signer-btn"]',
    );
    if (trustBtn) click(trustBtn);

    const appendRadio = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-signer-mode-append"]',
    );
    expect(appendRadio?.checked).toBe(true);

    const checkbox = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-signer-oob-checkbox"]',
    );
    if (checkbox) click(checkbox);

    const confirmBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-confirm"]',
    );
    if (confirmBtn) click(confirmBtn);
    await flushAsync();
    await flushAsync();

    const persisted = JSON.parse(memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY) ?? '{}') as {
      customProfiles: Array<{ id: string; trustRootJson: string }>;
      activeProfileId: string;
    };
    expect(persisted.customProfiles).toHaveLength(1);
    expect(persisted.activeProfileId).toBe('custom-team');
    expect(JSON.parse(persisted.customProfiles[0]?.trustRootJson ?? '[]')).toEqual([
      EXISTING_KEY,
      SIGNER_PK,
    ]);
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();

    // Now verify blocked localStorage shows non-blocking session-only notice in dialog.
    cleanupAll();
    const { container: blockedContainer } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-inline-trust-blocked">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={null}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushAsync();
    const blockedTrustBtn = blockedContainer.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-trust-signer-btn"]',
    );
    if (blockedTrustBtn) click(blockedTrustBtn);
    expect(
      blockedContainer.querySelector('[data-testid="trust-signer-session-only-notice"]'),
    ).not.toBeNull();
  });

  it('appends signer key to active session profile in memory and auto-re-verifies without persisting to storage', async () => {
    const EXISTING_KEY = '11'.repeat(32);
    const SIGNER_PK = 'ef'.repeat(1952);
    const SIGNER_FP = '99'.repeat(32);

    const backing = new Map<string, string>();
    const memoryStorage: Storage = {
      get length() {
        return backing.size;
      },
      clear: () => backing.clear(),
      getItem: (key: string) => backing.get(key) ?? null,
      key: (index: number) => Array.from(backing.keys())[index] ?? null,
      removeItem: (key: string) => {
        backing.delete(key);
      },
      setItem: (key: string, value: string) => {
        backing.set(key, value);
      },
    };

    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, trustRootJson?: string) => {
      const keys = trustRootJson ? (JSON.parse(trustRootJson) as string[]) : [];
      if (keys.includes(SIGNER_PK)) {
        return makeVerifiedReport();
      }
      return makeReport({
        ok: false,
        verdictKind: 'untrusted_signer',
        metadata: {
          formatVersion: 2,
          bundleId: FULL_BUNDLE_ID,
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: FULL_MMR_ROOT,
          computedMmrRoot: FULL_MMR_ROOT,
          wasmDigest: FULL_WASM_DIGEST,
          policyDigest: FULL_POLICY_DIGEST,
          signerPublicKey: SIGNER_PK,
          signerKeyFingerprint: SIGNER_FP,
          receiptCount: 12,
          archiveBytes: 2048,
        },
      });
    });

    const validateTrustRoot = vi.fn(async (json: string) => {
      const parsed = JSON.parse(json) as string[];
      return { ok: true, keyCount: parsed.length, fingerprints: [], error: null };
    });

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      validateTrustRoot,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-inline-trust-session">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={memoryStorage}>
            <SessionActivationTrigger existingKey={EXISTING_KEY} />
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushAsync();

    // Activate temporary session profile in memory (storage remains empty).
    click(container.querySelector('[data-testid="activate-session-profile"]') as HTMLButtonElement);
    await flushAsync();
    await flushAsync();
    expect(memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();

    // Open TrustSignerDialog from untrusted_signer warning.
    const trustBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-trust-signer-btn"]',
    );
    expect(trustBtn).not.toBeNull();
    click(trustBtn as HTMLButtonElement);

    // Append mode is selected by default and displays the session-only notice.
    const appendRadio = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-signer-mode-append"]',
    );
    expect(appendRadio?.checked).toBe(true);
    const sessionNotice = container.querySelector(
      '[data-testid="trust-signer-session-only-notice"]',
    );
    expect(sessionNotice).not.toBeNull();
    expect(sessionNotice?.textContent).toContain(EN.app.ovb.trustSignerModal.activeSessionNotice);

    // Confirm out-of-band verification and authorize signer into the session profile.
    click(container.querySelector('[data-testid="trust-signer-oob-checkbox"]') as HTMLInputElement);
    click(container.querySelector('[data-testid="btn-trust-signer-confirm"]') as HTMLButtonElement);
    await flushAsync();
    await flushAsync();

    // In-memory session profile was updated with SIGNER_PK without persisting to localStorage.
    expect(memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBeNull();
    const updatedKeys = JSON.parse(
      container.querySelector('[data-testid="session-active-json"]')?.textContent ?? '[]',
    ) as string[];
    expect(updatedKeys).toEqual([EXISTING_KEY, SIGNER_PK]);

    // OvbVerifierPanel automatically re-verified and transitioned to verified.
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-signer-modal"]')).toBeNull();
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('Verified');
  });

  it('aborts pending trust-signer submission when user closes dialog', async () => {
    const EXISTING_KEY = '11'.repeat(32);
    const SIGNER_PK = 'ef'.repeat(1952);
    const SIGNER_FP = '99'.repeat(32);

    const backing = new Map<string, string>();
    const initialStorePayload = JSON.stringify({
      version: TRUST_ROOT_STORAGE_VERSION,
      activeProfileId: 'custom-team',
      customProfiles: [
        {
          id: 'custom-team',
          name: 'Team Custom Root',
          description: 'Team keys',
          trustRootJson: JSON.stringify([EXISTING_KEY]),
          createdAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    });
    backing.set(TRUST_ROOT_STORAGE_KEY, initialStorePayload);
    const memoryStorage: Storage = {
      get length() {
        return backing.size;
      },
      clear: () => backing.clear(),
      getItem: (key: string) => backing.get(key) ?? null,
      key: (index: number) => Array.from(backing.keys())[index] ?? null,
      removeItem: (key: string) => {
        backing.delete(key);
      },
      setItem: (key: string, value: string) => {
        backing.set(key, value);
      },
    };

    const verifyOvbBundle = vi.fn(async (_bundle: OvbBundleInput, trustRootJson?: string) => {
      const keys = trustRootJson ? (JSON.parse(trustRootJson) as string[]) : [];
      if (keys.includes(SIGNER_PK)) {
        return makeVerifiedReport();
      }
      return makeReport({
        ok: false,
        verdictKind: 'untrusted_signer',
        metadata: {
          formatVersion: 2,
          bundleId: FULL_BUNDLE_ID,
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: FULL_MMR_ROOT,
          computedMmrRoot: FULL_MMR_ROOT,
          wasmDigest: FULL_WASM_DIGEST,
          policyDigest: FULL_POLICY_DIGEST,
          signerPublicKey: SIGNER_PK,
          signerKeyFingerprint: SIGNER_FP,
          receiptCount: 12,
          archiveBytes: 2048,
        },
      });
    });

    const capturedSignals: Array<AbortSignal | undefined> = [];
    const deferredResolvers: Array<
      (result: {
        ok: boolean;
        keyCount: number;
        fingerprints: string[];
        error: string | null;
      }) => void
    > = [];

    const validateTrustRoot = vi.fn(
      (json: string, options?: { signal?: AbortSignal }) =>
        new Promise<{
          ok: boolean;
          keyCount: number;
          fingerprints: string[];
          error: string | null;
        }>((resolve) => {
          if (json.includes(SIGNER_PK)) {
            capturedSignals.push(options?.signal);
            deferredResolvers.push(resolve);
            return;
          }
          const parsed = JSON.parse(json) as string[];
          resolve({ ok: true, keyCount: parsed.length, fingerprints: [], error: null });
        }),
    );

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      validateTrustRoot,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-ovb-inline-trust-abort">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={memoryStorage}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushAsync();

    // 1. Open dialog, start submission, verify cancel button is enabled with "Cancelar envio", then close via X.
    const trustBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-trust-signer-btn"]',
    );
    expect(trustBtn).not.toBeNull();
    click(trustBtn as HTMLButtonElement);

    click(container.querySelector('[data-testid="trust-signer-oob-checkbox"]') as HTMLInputElement);
    click(container.querySelector('[data-testid="btn-trust-signer-confirm"]') as HTMLButtonElement);
    await flushAsync();

    expect(capturedSignals).toHaveLength(1);
    expect(capturedSignals[0]).toBeInstanceOf(AbortSignal);
    expect(capturedSignals[0]?.aborted).toBe(false);

    const cancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-cancel"]',
    );
    expect(cancelBtn).not.toBeNull();
    expect(cancelBtn?.disabled).toBe(false);
    expect(cancelBtn?.textContent?.trim()).toBe(
      PT_BR.app.ovb.trustSignerModal.cancelSubmittingButton,
    );

    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-close"]',
    );
    expect(closeBtn).not.toBeNull();
    click(closeBtn as HTMLButtonElement);

    expect(capturedSignals[0]?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="trust-signer-modal"]')).toBeNull();

    // Even if the aborted validation resolves late, nothing is persisted.
    deferredResolvers[0]?.({ ok: true, keyCount: 2, fingerprints: [], error: null });
    await flushAsync();
    expect(memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBe(initialStorePayload);
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).not.toBeNull();

    // 2. Re-open dialog, start submission, and cancel via btn-trust-signer-cancel ("Cancelar envio").
    click(
      container.querySelector(
        '[data-testid="ovb-untrusted-trust-signer-btn"]',
      ) as HTMLButtonElement,
    );
    click(container.querySelector('[data-testid="trust-signer-oob-checkbox"]') as HTMLInputElement);
    click(container.querySelector('[data-testid="btn-trust-signer-confirm"]') as HTMLButtonElement);
    await flushAsync();

    expect(capturedSignals).toHaveLength(2);
    expect(capturedSignals[1]).toBeInstanceOf(AbortSignal);
    expect(capturedSignals[1]?.aborted).toBe(false);

    const cancelSubmittingBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-trust-signer-cancel"]',
    );
    expect(cancelSubmittingBtn?.disabled).toBe(false);
    expect(cancelSubmittingBtn?.textContent?.trim()).toBe('Cancelar envio');
    click(cancelSubmittingBtn as HTMLButtonElement);

    expect(capturedSignals[1]?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="trust-signer-modal"]')).toBeNull();

    deferredResolvers[1]?.({ ok: true, keyCount: 2, fingerprints: [], error: null });
    await flushAsync();
    expect(memoryStorage.getItem(TRUST_ROOT_STORAGE_KEY)).toBe(initialStorePayload);
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).not.toBeNull();
  });
});
