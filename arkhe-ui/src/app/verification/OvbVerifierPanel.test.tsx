import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../../test/render';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { OvbVerifierPanel } from './OvbVerifierPanel';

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

function makeVerifyApi(
  verifyOvbBundle: (bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>,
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
    tamperOvbReceiptByte: async (bytes) => bytes,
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

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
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
      tr === trustRootJson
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
        : makeReport({}),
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
  });

  it('enables multiple on HiddenFileTrigger and verifies 5 dropped .ovb files sequentially', async () => {
    const inFlight: number[] = [];
    let maxConcurrent = 0;
    let activeCount = 0;

    const verifyOvbBundle = vi.fn(async (bytes: Uint8Array) => {
      activeCount += 1;
      maxConcurrent = Math.max(maxConcurrent, activeCount);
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
    expect(container.querySelector('[data-testid="ovb-meta-bundle-id"]')?.textContent).toContain(
      'id00…03ff',
    );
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
    const verifyOvbBundle = vi.fn(async (bytes: Uint8Array) =>
      makeBatchReport(true, `valid000000000${bytes[0]}`, `mmr000000000${bytes[0]}`, 12),
    );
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
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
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
    expect(verifyOvbBundle).toHaveBeenLastCalledWith(expect.any(Uint8Array), '["root-2"]');
  });

  it('exports BatchReportJson matching arkhe-cli schema and supports cancel, remove, and keyboard navigation', async () => {
    const resolvers: Array<() => void> = [];
    const verifyOvbBundle = vi.fn(async (bytes: Uint8Array) => {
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
