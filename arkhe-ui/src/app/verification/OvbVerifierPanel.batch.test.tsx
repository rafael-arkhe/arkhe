import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { LocaleProvider } from '../../i18n/LocaleProvider';
import {
  type OvbVerificationReport,
  readOvbBundleBytes,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from '../verify-protocol';
import type { VerifyApi, WorkerLike } from '../verify-worker-pool';
import { OvbVerifierPanel } from './OvbVerifierPanel';

function makeReport(overrides: Partial<OvbVerificationReport> = {}): OvbVerificationReport {
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
        label: '1. Container format',
        ok: true,
        passedChecks: 2,
        totalChecks: 2,
        checks: [],
        error: null,
      },
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. ML-DSA-65 signature',
        ok: true,
        passedChecks: 6,
        totalChecks: 6,
        checks: [],
        error: null,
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
    error: null,
    ...overrides,
  };
}

function makeUntrustedReport(): OvbVerificationReport {
  return makeReport({
    ok: false,
    verdictKind: 'untrusted_signer',
    passedPhases: 9,
    passedChecks: 44,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
        label: '1. Container format',
        ok: true,
        passedChecks: 2,
        totalChecks: 2,
        checks: [],
        error: null,
      },
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. ML-DSA-65 signature',
        ok: false,
        passedChecks: 5,
        totalChecks: 6,
        checks: [
          {
            id: '3.6',
            label: 'ML-DSA-65 signer key authorized',
            ok: false,
            detail: 'ERR_UNTRUSTED_SIGNER',
          },
        ],
        error: 'ERR_UNTRUSTED_SIGNER: key not in trust root',
      },
    ],
    error: 'ERR_UNTRUSTED_SIGNER: key not in trust root',
  });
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
    tamperOvbReceiptByte: async (bytes) => readOvbBundleBytes(bytes),
    dispose: () => undefined,
  };
}

function makeRelativeFile(name: string, relativePath: string, markerByte: number): File {
  const file = new File([new Uint8Array([markerByte, 2, 3, 4])], name, {
    type: 'application/octet-stream',
  });
  Object.defineProperty(file, 'webkitRelativePath', {
    configurable: true,
    value: relativePath,
  });
  return file;
}

async function flushAsync(ms = 25): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, ms));
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
}

function selectFilesOnInput(input: HTMLInputElement, files: File[]): void {
  Object.defineProperty(input, 'files', {
    configurable: true,
    value: files,
  });
  act(() => {
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('OvbVerifierPanel parallel batch & folder drop', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('runs a folder batch with fail-fast, labels unstarted items as Skipped, filters results, and exports BatchReportJson', async () => {
    // 10 bundles: bundle #2 (markerByte === 2) fails Phase 3 untrusted signer.
    const verifyOvbBundle = vi.fn(async (bytes: Uint8Array) => {
      await new Promise((r) => setTimeout(r, 15));
      if (bytes[0] === 2) {
        return makeUntrustedReport();
      }
      return makeReport();
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
      </LocaleProvider>,
    );
    await flushAsync();

    // Concurrency selector has options 1..4 only (hard cap)
    const workersSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="batch-workers-select"]',
    );
    expect(workersSelect).not.toBeNull();
    expect(Array.from(workersSelect?.options ?? []).map((o) => o.value)).toEqual([
      '1',
      '2',
      '3',
      '4',
    ]);

    // Set concurrency to 2 and enable Fail-fast switch
    act(() => {
      if (workersSelect) {
        workersSelect.value = '2';
        workersSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });

    const failFastToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-fail-fast-toggle"]',
    );
    expect(failFastToggle?.getAttribute('role')).toBe('switch');
    expect(failFastToggle?.getAttribute('aria-checked')).toBe('false');
    if (failFastToggle) click(failFastToggle);
    expect(failFastToggle?.getAttribute('aria-checked')).toBe('true');

    // Select a nested release folder with 6 .ovb bundles + 1 non-.ovb file
    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();
    expect(folderInput?.tabIndex).toBe(-1);
    expect(folderInput?.getAttribute('aria-hidden')).toBe('true');

    const folderFiles = [
      makeRelativeFile('01-api.ovb', 'release-2026.12/core/01-api.ovb', 1),
      makeRelativeFile('02-billing.ovb', 'release-2026.12/core/02-billing.ovb', 2),
      makeRelativeFile('03-auth.ovb', 'release-2026.12/core/03-auth.ovb', 3),
      makeRelativeFile('04-proxy.ovb', 'release-2026.12/edge/04-proxy.ovb', 4),
      makeRelativeFile('05-sync.ovb', 'release-2026.12/workers/05-sync.ovb', 5),
      makeRelativeFile('06-export.ovb', 'release-2026.12/workers/06-export.ovb', 6),
      makeRelativeFile('README.md', 'release-2026.12/README.md', 99),
    ];

    verifyOvbBundle.mockClear();
    if (folderInput) selectFilesOnInput(folderInput, folderFiles);
    await waitForCondition(
      () =>
        container.querySelectorAll('[data-status="skipped"]').length >= 2 &&
        container.querySelector('[data-testid="ovb-untrusted-signer-warning"]') !== null &&
        (container.textContent?.includes('Halted on failure') ?? false),
    );

    // Split batch workspace is visible
    expect(container.querySelector('[data-testid="batch-queue-panel"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="batch-inspector-panel"]')).not.toBeNull();

    // Fail-fast should have halted after bundle 2 failed; unstarted bundles labeled Skipped
    const skippedItems = container.querySelectorAll('[data-status="skipped"]');
    expect(skippedItems.length).toBeGreaterThanOrEqual(2);
    expect(container.textContent).toContain('Halted on failure');

    // Failing bundle should be highlighted in the inspector with Phase 3 failure
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).not.toBeNull();

    // Segmented filter controls work (Failed / Skipped / Passed / All) without broken tablist/tab roles
    const queuePanel = container.querySelector('[data-testid="batch-queue-panel"]');
    expect(queuePanel?.querySelector('[role="tablist"]')).toBeNull();
    expect(queuePanel?.querySelector('[role="tab"]')).toBeNull();
    const failedTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-failed"]',
    );
    expect(failedTab?.getAttribute('role')).toBeNull();
    if (failedTab) click(failedTab);
    expect(failedTab?.getAttribute('aria-pressed')).toBe('true');
    expect(container.querySelectorAll('.ovb-batch-row')).toHaveLength(1);

    const skippedTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-skipped"]',
    );
    if (skippedTab) click(skippedTab);
    expect(container.querySelectorAll('.ovb-batch-row').length).toBe(skippedItems.length);

    // Export Batch JSON produces CLI-compatible BatchReportJson with relative paths
    let capturedBlobText = '';
    const originalCreateObjectURL = URL.createObjectURL;
    const originalRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) {
        void blob.text().then((t) => {
          capturedBlobText = t;
        });
      }
      return 'blob:mock-batch';
    });
    URL.revokeObjectURL = vi.fn();

    try {
      const exportBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-export-batch-json"]',
      );
      expect(exportBtn?.disabled).toBe(false);
      if (exportBtn) click(exportBtn);
      await flushAsync(20);

      const parsed = JSON.parse(capturedBlobText) as {
        ok: boolean;
        total: number;
        passed: number;
        failed: number;
        results: Array<{ path: string; ok: boolean }>;
      };
      expect(parsed.ok).toBe(false);
      expect(parsed.failed).toBe(1);
      expect(parsed.total).toBe(parsed.passed + parsed.failed);
      expect(parsed.results.some((r) => r.path === 'release-2026.12/core/02-billing.ovb')).toBe(
        true,
      );
    } finally {
      URL.createObjectURL = originalCreateObjectURL;
      URL.revokeObjectURL = originalRevokeObjectURL;
    }
  });

  it('shows inline fallback notice and hides Select folder when webkitdirectory is unavailable', async () => {
    const api = makeVerifyApi(async () => makeReport());

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={false} />
      </LocaleProvider>,
    );
    await flushAsync();

    expect(container.querySelector('[data-testid="btn-select-folder"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="batch-directory-fallback-notice"]'),
    ).not.toBeNull();
    // Multi-file selection remains enabled
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    expect(fileInput?.multiple).toBe(true);
  });

  it('terminates all spawned workers when the panel unmounts', async () => {
    const terminatedFlags: boolean[] = [];

    class StubWorker implements WorkerLike {
      private idx: number;
      private listeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();

      constructor() {
        this.idx = terminatedFlags.length;
        terminatedFlags.push(false);
      }

      postMessage(message: VerifyWorkerRequest): void {
        if (message.type === 'init') {
          queueMicrotask(() => {
            for (const l of this.listeners) {
              l({ data: { type: 'ready' } } as MessageEvent<VerifyWorkerResponse>);
            }
          });
        }
      }

      terminate(): void {
        terminatedFlags[this.idx] = true;
      }

      addEventListener(type: string, listener: unknown): void {
        if (type === 'message') {
          this.listeners.add(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
        }
      }

      removeEventListener(type: string, listener: unknown): void {
        if (type === 'message') {
          this.listeners.delete(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
        }
      }
    }

    vi.stubGlobal('Worker', StubWorker);
    try {
      const api = makeVerifyApi(async () => makeReport());
      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
        </LocaleProvider>,
      );
      await flushAsync();

      const folderInput = container.querySelector<HTMLInputElement>(
        '[data-testid="ovb-folder-input"]',
      );
      const files = [
        makeRelativeFile('a.ovb', 'rel/a.ovb', 1),
        makeRelativeFile('b.ovb', 'rel/b.ovb', 2),
      ];
      if (folderInput) selectFilesOnInput(folderInput, files);
      await flushAsync();

      expect(terminatedFlags.length).toBeGreaterThan(0);
      cleanupAll();
      expect(terminatedFlags.every(Boolean)).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('filters queue by relative path search, displays ignored non-.ovb notice, and exports aggregated SARIF', async () => {
    const api = makeVerifyApi(async (bundle) => {
      const bytes = await readOvbBundleBytes(bundle);
      if (bytes[0] === 2) {
        return makeUntrustedReport();
      }
      return makeReport();
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
      </LocaleProvider>,
    );
    await flushAsync();

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    const files = [
      makeRelativeFile('01-auth.ovb', 'release-2026.12/core/01-auth.ovb', 1),
      makeRelativeFile('02-billing.ovb', 'release-2026.12/core/02-billing.ovb', 2),
      makeRelativeFile('README.md', 'release-2026.12/README.md', 3),
    ];
    if (folderInput) selectFilesOnInput(folderInput, files);
    await flushAsync(20);

    // Non-.ovb file triggers inline intake notice
    const intakeNotice = container.querySelector('[data-testid="ovb-intake-notice"]');
    expect(intakeNotice?.textContent).toContain('1 non-.ovb');

    // Path search narrows visible queue rows
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="batch-path-search"]',
    );
    expect(searchInput).not.toBeNull();
    if (searchInput) {
      await act(async () => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        setter?.call(searchInput, 'billing');
        searchInput.dispatchEvent(new Event('input', { bubbles: true }));
        searchInput.dispatchEvent(new Event('change', { bubbles: true }));
      });
    }
    const filteredRows = container.querySelectorAll('[data-testid="ovb-history-row"]');
    expect(filteredRows.length).toBe(1);
    expect(filteredRows[0]?.textContent).toContain('release-2026.12/core/02-billing.ovb');

    // Export SARIF button writes valid SARIF v2.1.0 JSON with relative URI
    let capturedSarif = '';
    const originalCreateObjectURL = URL.createObjectURL;
    const originalRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) {
        void blob.text().then((text) => {
          capturedSarif = text;
        });
      }
      return 'blob:batch-sarif';
    });
    URL.revokeObjectURL = vi.fn();

    try {
      const sarifBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-export-batch-sarif"]',
      );
      expect(sarifBtn?.disabled).toBe(false);
      if (sarifBtn) click(sarifBtn);
      await flushAsync(20);

      const parsed = JSON.parse(capturedSarif) as {
        version: string;
        runs: Array<{
          tool: { driver: { rules: Array<{ id: string }> } };
          results: Array<{
            ruleId: string;
            locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
          }>;
        }>;
      };
      expect(parsed.version).toBe('2.1.0');
      expect(parsed.runs[0]?.results).toHaveLength(1);
      expect(parsed.runs[0]?.results[0]?.ruleId).toBe('3.6');
      expect(parsed.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'release-2026.12/core/02-billing.ovb',
      );
    } finally {
      URL.createObjectURL = originalCreateObjectURL;
      URL.revokeObjectURL = originalRevokeObjectURL;
    }
  });

  it('includes cancelled entries in the Skipped filter without clearing history and shows empty-filter state for non-matching filters', async () => {
    let releaseFirstBundle: (() => void) | null = null;
    const api = makeVerifyApi(async (bundle) => {
      const bytes = await readOvbBundleBytes(bundle);
      if (bytes[0] === 1) {
        await new Promise<void>((resolve) => {
          releaseFirstBundle = resolve;
        });
      }
      return makeReport();
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
      </LocaleProvider>,
    );
    await flushAsync();

    // Verify only one filter bar and one search input exist in the batch queue panel
    const queuePanel = container.querySelector('[data-testid="batch-queue-panel"]');
    expect(queuePanel?.querySelectorAll('fieldset[data-slot="segmented-control"]')).toHaveLength(1);
    expect(queuePanel?.querySelectorAll('input[type="search"]')).toHaveLength(1);

    // Force concurrency to 1 so bundle 2 stays queued while bundle 1 is verifying
    const workersSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="batch-workers-select"]',
    );
    act(() => {
      if (workersSelect) {
        workersSelect.value = '1';
        workersSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    const files = [
      makeRelativeFile('01-slow.ovb', 'release/01-slow.ovb', 1),
      makeRelativeFile('02-queued.ovb', 'release/02-queued.ovb', 2),
    ];
    if (folderInput) selectFilesOnInput(folderInput, files);
    await flushAsync(20);

    // Cancel remaining queued bundle so it becomes 'cancelled'
    const cancelQueueBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-cancel-batch"]',
    );
    expect(cancelQueueBtn).not.toBeNull();
    if (cancelQueueBtn) click(cancelQueueBtn);

    // Let the in-flight bundle finish
    act(() => {
      releaseFirstBundle?.();
    });
    await flushAsync(40);

    const cancelledRows = container.querySelectorAll('[data-status="cancelled"]');
    expect(cancelledRows.length).toBeGreaterThanOrEqual(1);

    // Clicking Skipped filter displays cancelled entries and preserves session history
    const skippedBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-skipped"]',
    );
    expect(skippedBtn?.textContent).toContain(`Skipped (${cancelledRows.length})`);
    if (skippedBtn) click(skippedBtn);
    expect(skippedBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(container.querySelectorAll('.ovb-batch-row')).toHaveLength(cancelledRows.length);
    expect(container.querySelector('[data-testid="ovb-batch-summary"]')?.textContent).toContain(
      '3 bundles',
    );

    // Clicking Failed filter with 0 failed entries renders empty-filter message instead of empty table
    const failedBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-failed"]',
    );
    if (failedBtn) click(failedBtn);
    expect(container.querySelector('[data-testid="ovb-history-no-matches"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-history-table"]')).toBeNull();
  });

  // 200-bundle batch performance benchmark (jsdom, Vitest):
  //   Before (per-item updateEntries + per-item skip callbacks):
  //     - 200-bundle full run:    404 full-array map passes (~780.0 ms incl. 80 ms settle + jsdom mount)
  //     - 200-bundle cancel:      203 full-array map passes (~222.5 ms incl. 30 ms settle)
  //   After (per-frame patch coalescing + bulk onItemsSkipped + React.memo rows):
  //     - 200-bundle full run:    5 full-array map passes (-98.8%, ~803.0 ms incl. 80 ms settle + jsdom mount)
  //     - 200-bundle cancel:      4 full-array map passes (-98.0%, ~229.6 ms incl. 30 ms settle)
  it('bounds state flushes and full-array clones across 200-bundle full runs, cancellations, and fail-fast halts', async () => {
    const origMap = Array.prototype.map;
    let largeArrayMapCalls = 0;
    const mapSpy = vi.spyOn(Array.prototype, 'map').mockImplementation(function (
      this: unknown[],
      fn,
      thisArg,
    ) {
      if (this.length >= 190) {
        largeArrayMapCalls += 1;
      }
      return origMap.call(this, fn, thisArg);
    });

    const files200 = Array.from({ length: 200 }, (_, i) =>
      makeRelativeFile(
        `bundle-${String(i + 1).padStart(3, '0')}.ovb`,
        `release-2026.12/svc-${String(i + 1).padStart(3, '0')}.ovb`,
        (i % 250) + 1,
      ),
    );

    try {
      // 1. Full 200-bundle run: coalesced per-frame flushes instead of ~400 per-item array clones
      const fullApi = makeVerifyApi(async () => makeReport());
      const { container: fullContainer } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel
            wasm={{ kind: 'ready', api: fullApi }}
            directorySelectionSupported={true}
          />
        </LocaleProvider>,
      );
      await flushAsync();

      const fullFolderInput = fullContainer.querySelector<HTMLInputElement>(
        '[data-testid="ovb-folder-input"]',
      );
      expect(fullFolderInput).not.toBeNull();

      largeArrayMapCalls = 0;
      const fullStart = performance.now();
      if (fullFolderInput) selectFilesOnInput(fullFolderInput, files200);
      await flushAsync(80);
      const fullElapsedMs = performance.now() - fullStart;

      expect(fullContainer.querySelectorAll('[data-status="verified"]')).toHaveLength(200);
      // Unbatched code performs ~400+ map passes over the 200-entry array; batched stays well under 30.
      expect(largeArrayMapCalls).toBeLessThan(30);
      expect(fullElapsedMs).toBeGreaterThanOrEqual(0);
      cleanupAll();

      // 2. 200-bundle cancellation: bulk onItemsSkipped + single flush instead of ~200 array clones
      const cancelResolvers: Array<() => void> = [];
      const cancelApi = makeVerifyApi(async () => {
        await new Promise<void>((resolve) => {
          cancelResolvers.push(resolve);
        });
        return makeReport();
      });
      const { container: cancelContainer } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel
            wasm={{ kind: 'ready', api: cancelApi }}
            directorySelectionSupported={true}
          />
        </LocaleProvider>,
      );
      await act(async () => {
        while (cancelResolvers.length > 0) cancelResolvers.shift()?.();
        await new Promise((r) => setTimeout(r, 20));
      });

      const cancelFolderInput = cancelContainer.querySelector<HTMLInputElement>(
        '[data-testid="ovb-folder-input"]',
      );
      if (cancelFolderInput) selectFilesOnInput(cancelFolderInput, files200);
      await flushAsync(30);

      const cancelBtn = cancelContainer.querySelector<HTMLButtonElement>(
        '[data-testid="btn-cancel-batch"]',
      );
      expect(cancelBtn).not.toBeNull();

      largeArrayMapCalls = 0;
      const cancelStart = performance.now();
      if (cancelBtn) click(cancelBtn);
      await act(async () => {
        while (cancelResolvers.length > 0) cancelResolvers.shift()?.();
        await new Promise((r) => setTimeout(r, 30));
      });
      const cancelElapsedMs = performance.now() - cancelStart;

      const cancelledRows = cancelContainer.querySelectorAll('[data-status="cancelled"]');
      expect(cancelledRows.length).toBeGreaterThanOrEqual(195);
      // Unbatched code performs ~200+ map passes in one tick on cancel; bulk skip stays <= 10.
      expect(largeArrayMapCalls).toBeLessThanOrEqual(10);
      expect(cancelElapsedMs).toBeGreaterThanOrEqual(0);
      cleanupAll();

      // 3. 200-bundle fail-fast halt: bulk onItemsSkipped marks unstarted items in one pass
      const failFastApi = makeVerifyApi(async (bytes) => {
        await new Promise((r) => setTimeout(r, 5));
        if (bytes[0] === 2) {
          return makeUntrustedReport();
        }
        return makeReport();
      });
      const { container: ffContainer } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel
            wasm={{ kind: 'ready', api: failFastApi }}
            directorySelectionSupported={true}
          />
        </LocaleProvider>,
      );
      await flushAsync();

      const failFastToggle = ffContainer.querySelector<HTMLButtonElement>(
        '[data-testid="batch-fail-fast-toggle"]',
      );
      if (failFastToggle) click(failFastToggle);
      expect(failFastToggle?.getAttribute('aria-checked')).toBe('true');

      const ffFolderInput = ffContainer.querySelector<HTMLInputElement>(
        '[data-testid="ovb-folder-input"]',
      );

      largeArrayMapCalls = 0;
      if (ffFolderInput) selectFilesOnInput(ffFolderInput, files200);
      await waitForCondition(
        () =>
          ffContainer.querySelectorAll('[data-status="skipped"]').length >= 190 &&
          ffContainer.querySelector('[data-testid="ovb-untrusted-signer-warning"]') !== null,
      );

      const skippedRows = ffContainer.querySelectorAll('[data-status="skipped"]');
      expect(skippedRows.length).toBeGreaterThanOrEqual(190);
      expect(
        ffContainer.querySelector('[data-testid="ovb-untrusted-signer-warning"]'),
      ).not.toBeNull();
      // Unbatched fail-fast performs ~200+ map passes; bulk skip stays well under 20.
      expect(largeArrayMapCalls).toBeLessThan(20);
    } finally {
      mapSpy.mockRestore();
    }
  });

  it('clears OvbAuditConsole filters when switching batch bundles while preserving filters across in-place onSimulateTamper', async () => {
    let tamperCount = 0;
    const verifyOvbBundle = vi.fn(async (bytes: Uint8Array) => {
      if (bytes[0] === 1) {
        return makeReport({
          ok: false,
          verdictKind: 'integrity_violation',
          passedPhases: 9,
          passedChecks: 44,
          phases: [
            {
              number: 1,
              key: 'zip_parse',
              label: '1. Container format',
              ok: true,
              passedChecks: 2,
              totalChecks: 2,
              checks: [],
              error: null,
            },
            {
              number: 5,
              key: 'receipt_hashes',
              label: '5. Receipt BLAKE3 hashes',
              ok: false,
              passedChecks: 0,
              totalChecks: 1,
              checks: [],
              error: 'Receipt hash mismatch',
            },
          ],
          receipts: [
            {
              index: 0,
              path: 'receipts/01.cbor',
              receiptId: 'AFIR-FAIL-01',
              blake3Hex: '1111',
              expectedBlake3Hex: '2222',
              ok: false,
              error: 'Hash mismatch',
            },
            {
              index: 1,
              path: 'receipts/02.cbor',
              receiptId: 'AFIR-PASS-02',
              blake3Hex: '3333',
              expectedBlake3Hex: '3333',
              ok: true,
              error: null,
            },
          ],
          error: 'Receipt hash mismatch',
        });
      }
      return makeReport({
        receipts: [
          {
            index: 0,
            path: 'receipts/01.cbor',
            receiptId: 'AFIR-CLEAN-01',
            blake3Hex: 'aaaa',
            expectedBlake3Hex: 'aaaa',
            ok: true,
            error: null,
          },
          {
            index: 1,
            path: 'receipts/02.cbor',
            receiptId: 'AFIR-CLEAN-02',
            blake3Hex: 'bbbb',
            expectedBlake3Hex: 'bbbb',
            ok: true,
            error: null,
          },
        ],
      });
    });

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      tamperOvbReceiptByte: vi.fn(async (bytes) => {
        tamperCount += 1;
        const raw = await readOvbBundleBytes(bytes);
        return new Uint8Array(raw);
      }),
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
      </LocaleProvider>,
    );
    await flushAsync();

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();
    selectFilesOnInput(folderInput as HTMLInputElement, [
      makeRelativeFile('failed.ovb', 'batch/failed.ovb', 1),
      makeRelativeFile('passed.ovb', 'batch/passed.ovb', 2),
    ]);
    await flushAsync(80);

    // Select failed.ovb
    const failedRow = container.querySelector<HTMLElement>(
      '[data-testid="ovb-history-row"][data-bundle-name="batch/failed.ovb"]',
    );
    const passedRow = container.querySelector<HTMLElement>(
      '[data-testid="ovb-history-row"][data-bundle-name="batch/passed.ovb"]',
    );
    expect(failedRow).not.toBeNull();
    expect(passedRow).not.toBeNull();
    click(failedRow as HTMLElement);
    await flushAsync();

    // Activate receipt tab, search filter, and failed-only receipt status filter on failed.ovb
    const receiptsTab = container.querySelector<HTMLButtonElement>('[data-testid="tab-receipts"]');
    expect(receiptsTab).not.toBeNull();
    click(receiptsTab as HTMLButtonElement);
    await flushAsync();

    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="receipt-search-input"]',
    );
    expect(searchInput).not.toBeNull();
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      inputSetter?.call(searchInput, 'AFIR-FAIL');
      searchInput?.dispatchEvent(new Event('input', { bubbles: true }));
      searchInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const failedReceiptFilterBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="receipt-filter-failed"]',
    );
    click(failedReceiptFilterBtn as HTMLButtonElement);
    await flushAsync();

    expect(searchInput?.value).toBe('AFIR-FAIL');
    expect(failedReceiptFilterBtn?.getAttribute('aria-pressed')).toBe('true');

    // Trigger in-place tamper simulation -> selectedEntry.id stays unchanged and filters persist
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLButtonElement);
    await flushAsync(80);

    expect(tamperCount).toBe(1);
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="receipt-search-input"]')?.value,
    ).toBe('AFIR-FAIL');
    expect(
      container
        .querySelector<HTMLButtonElement>('[data-testid="receipt-filter-failed"]')
        ?.getAttribute('aria-pressed'),
    ).toBe('true');
    expect(
      container
        .querySelector<HTMLButtonElement>('[data-testid="tab-receipts"]')
        ?.getAttribute('aria-selected'),
    ).toBe('true');

    // Switch to passed.ovb -> keyed OvbAuditConsole remounts and clears all filter/search/tab state
    click(passedRow as HTMLElement);
    await flushAsync();

    expect(
      container
        .querySelector<HTMLButtonElement>('[data-testid="tab-phases"]')
        ?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(
      container
        .querySelector<HTMLButtonElement>('[data-testid="phase-filter-all"]')
        ?.getAttribute('aria-pressed'),
    ).toBe('true');

    // Switching to Receipts tab on passed.ovb shows cleared search and both passing receipts
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="tab-receipts"]',
      ) as HTMLButtonElement,
    );
    await flushAsync();

    expect(
      container.querySelector<HTMLInputElement>('[data-testid="receipt-search-input"]')?.value,
    ).toBe('');
    expect(
      container
        .querySelector<HTMLButtonElement>('[data-testid="receipt-filter-all"]')
        ?.getAttribute('aria-pressed'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="ovb-receipt-row-0"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-row-1"]')).not.toBeNull();
  });

  it('resets OvbAuditConsole filters, search, and expansion when switching batch bundles while preserving state on tamper simulation', async () => {
    const makeRichReport = (bundleTag: string, tamperedIndex: number | null = null) =>
      makeReport({
        ok: tamperedIndex === null,
        verdictKind: tamperedIndex === null ? 'verified' : 'integrity_violation',
        metadata: {
          formatVersion: 2,
          bundleId: `${bundleTag}-bundle-id`,
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: '9876543210fedcba',
          computedMmrRoot: tamperedIndex === null ? '9876543210fedcba' : 'deadbeef00000000',
          wasmDigest: '001122334455',
          policyDigest: '554433221100',
          receiptCount: 2,
          archiveBytes: 2048,
        },
        receipts: [
          {
            index: 0,
            path: `receipts/${bundleTag}-01.cbor`,
            receiptId: `${bundleTag}-AFIR-01`,
            blake3Hex: '00112233445566778899aabbccddeeff',
            expectedBlake3Hex: '00112233445566778899aabbccddeeff',
            ok: tamperedIndex !== 0,
            error: tamperedIndex === 0 ? 'Digest mismatch' : null,
          },
          {
            index: 1,
            path: `receipts/${bundleTag}-02.cbor`,
            receiptId: `${bundleTag}-AFIR-02`,
            blake3Hex: '11223344556677889900aabbccddeeff',
            expectedBlake3Hex: '11223344556677889900aabbccddeeff',
            ok: tamperedIndex !== 1,
            error: tamperedIndex === 1 ? 'Digest mismatch' : null,
          },
        ],
      });

    const verifyOvbBundle = vi.fn(async (input: Uint8Array | Blob) => {
      const bytes = await readOvbBundleBytes(input);
      if (bytes[0] === 0xaa) {
        return makeRichReport('ALPHA', bytes[1] === 0xff ? 0 : null);
      }
      if (bytes[0] === 0xbb) {
        return makeRichReport('BETA', bytes[1] === 0xff ? 0 : null);
      }
      return makeRichReport('DEMO');
    });

    const api: VerifyApi = {
      ...makeVerifyApi(verifyOvbBundle),
      tamperOvbReceiptByte: async (bytes) => {
        const raw = await readOvbBundleBytes(bytes);
        const tampered = new Uint8Array(raw);
        tampered[1] = 0xff;
        return tampered;
      },
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} directorySelectionSupported={true} />
      </LocaleProvider>,
    );
    await flushAsync();

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();
    selectFilesOnInput(folderInput as HTMLInputElement, [
      makeRelativeFile('alpha.ovb', 'batch/alpha.ovb', 0xaa),
      makeRelativeFile('beta.ovb', 'batch/beta.ovb', 0xbb),
    ]);
    await flushAsync(80);

    const alphaRow = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-history-row"][data-bundle-name="batch/alpha.ovb"] .ovb-history-row__select',
    );
    const betaRow = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-history-row"][data-bundle-name="batch/beta.ovb"] .ovb-history-row__select',
    );
    expect(alphaRow).not.toBeNull();
    expect(betaRow).not.toBeNull();

    // Select bundle A (alpha.ovb) and apply phase expansion, phase filter, receipt search, and receipt status filter
    click(alphaRow as HTMLElement);
    await flushAsync();

    const phaseToggle1 = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-phase-toggle-1"]',
    );
    expect(phaseToggle1?.getAttribute('aria-expanded')).toBe('false');
    click(phaseToggle1 as HTMLElement);
    expect(phaseToggle1?.getAttribute('aria-expanded')).toBe('true');

    click(container.querySelector('[data-testid="phase-filter-failed"]') as HTMLElement);
    expect(container.querySelector('[data-testid="phases-empty-state"]')).not.toBeNull();

    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="receipt-search-input"]',
    );
    const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      nativeSetter?.call(searchInput, 'ALPHA-AFIR-02');
      searchInput?.dispatchEvent(new Event('input', { bubbles: true }));
      searchInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    click(container.querySelector('[data-testid="receipt-filter-failed"]') as HTMLElement);
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(0);

    // Switch selectedId to bundle B (beta.ovb) -> console remounts cleanly with default state
    click(betaRow as HTMLElement);
    await flushAsync();

    expect(
      container.querySelector('[data-testid="tab-phases"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="phases-empty-state"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-phase-toggle-1"]')?.getAttribute('aria-expanded'),
    ).toBe('false');

    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    const betaSearchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="receipt-search-input"]',
    );
    expect(betaSearchInput?.value).toBe('');
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(2);

    // Filter search on bundle B and trigger tamper simulation -> stays on same bundle & keeps console state
    act(() => {
      nativeSetter?.call(betaSearchInput, 'BETA-AFIR-01');
      betaSearchInput?.dispatchEvent(new Event('input', { bubbles: true }));
      betaSearchInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(1);

    click(container.querySelector('[data-testid="btn-tamper-receipt-0"]') as HTMLElement);
    await flushAsync(80);

    expect(
      container.querySelector('[data-testid="tab-receipts"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="receipt-search-input"]')?.value,
    ).toBe('BETA-AFIR-01');
    expect(container.querySelector('[data-testid="badge-tampered-receipt-0"]')).not.toBeNull();
  });
});
