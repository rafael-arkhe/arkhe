import { createHash } from 'node:crypto';
import { LiveAnnouncerProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import * as browserIo from './browser-io';
import { OVB_DIAGNOSTIC_DOCS_URLS } from './docs-links';
import { OvbAuditConsole } from './OvbAuditConsole';
import {
  canonicalizeJson,
  VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION,
  type VerifiableDiagnosticBundle,
} from './ovb-export';
import type { OvbVerificationReport } from './verify-protocol';

const FULL_BUNDLE_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
const FULL_MMR_ROOT = '111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000';
const FULL_COMPUTED_MMR_MISMATCH =
  '9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa';
const FULL_WASM_DIGEST = '22223333444455556666777788889999aaaabbbbccccddddeeeeffff00001111';
const FULL_POLICY_DIGEST = '3333444455556666777788889999aaaabbbbccccddddeeeeffff000011112222';

function buildReport(tamperedIndex: number | null): OvbVerificationReport {
  const receipts = [0, 1, 2, 3].map((idx) => {
    const num = String(idx + 1).padStart(2, '0');
    const expected = `${num}aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff0011${num}`;
    const tampered = tamperedIndex === idx;
    const actual = tampered
      ? `ff00ee11dd22cc33bb44aa559966887766554433221100ffeeddccbbaa9988${num}`
      : expected;
    return {
      index: idx,
      path: `receipts/${num}.cbor`,
      receiptId: `AFIR-${num}`,
      blake3Hex: actual,
      expectedBlake3Hex: expected,
      ok: !tampered,
      error: tampered ? `Digest mismatch on receipts/${num}.cbor` : null,
    };
  });

  const isTampered = tamperedIndex !== null;
  const tamperedPath =
    tamperedIndex !== null ? `receipts/${String(tamperedIndex + 1).padStart(2, '0')}.cbor` : null;

  const phases = [
    {
      number: 1,
      key: 'zip_parse',
      label: '1. Estrutura ZIP',
      ok: true,
      passedChecks: 2,
      totalChecks: 2,
      checks: [
        {
          id: 'zip.manifest',
          label: 'manifest.cbor presente',
          ok: true,
          detail: 'manifest.cbor (1.2 KB)',
        },
        {
          id: 'zip.receipts',
          label: 'Diretório receipts/ válido',
          ok: true,
          detail: '4 recibos encontrados',
        },
      ],
      error: null,
    },
    {
      number: 5,
      key: 'file_integrity',
      label: '5. Integridade de arquivos',
      ok: !isTampered,
      passedChecks: isTampered ? 3 : 4,
      totalChecks: 4,
      checks: receipts.map((r) => ({
        id: `integrity.${r.receiptId}`,
        label: `BLAKE3 ${r.path}`,
        ok: r.ok,
        detail: r.ok ? 'Digest verificado' : `Divergência em ${r.path}`,
      })),
      error: tamperedPath ? `Digest mismatch on ${tamperedPath}` : null,
    },
    {
      number: 8,
      key: 'afir_receipts',
      label: '8. Recibos AFiR',
      ok: !isTampered,
      passedChecks: isTampered ? 3 : 4,
      totalChecks: 4,
      checks: receipts.map((r) => ({
        id: `afir.${r.receiptId}`,
        label: `Assinatura ${r.receiptId}`,
        ok: r.ok,
        detail: r.ok ? 'ML-DSA-65 válida' : 'Assinatura inválida após adulteração',
      })),
      error: tamperedPath ? `Signature check failed for ${tamperedPath}` : null,
    },
    {
      number: 9,
      key: 'mmr_consistency',
      label: '9. Prova de consistência MMR',
      ok: !isTampered,
      passedChecks: isTampered ? 0 : 1,
      totalChecks: 1,
      checks: [
        {
          id: 'mmr.root',
          label: 'Raiz MMR recomputada',
          ok: !isTampered,
          detail: isTampered ? 'computed_mmr_root != mmr_root' : 'Raiz MMR coincide',
        },
      ],
      error: isTampered ? 'MMR root mismatch' : null,
    },
    {
      number: 10,
      key: 'final_verdict',
      label: '10. Veredito final',
      ok: !isTampered,
      passedChecks: isTampered ? 0 : 1,
      totalChecks: 1,
      checks: [
        {
          id: 'verdict.final',
          label: 'Decisão fail-closed',
          ok: !isTampered,
          detail: isTampered ? 'Rejeitado por divergência criptográfica' : 'Todas as fases OK',
        },
      ],
      error: isTampered ? 'Bundle rejected' : null,
    },
  ];

  return {
    ok: !isTampered,
    verdictKind: isTampered ? 'integrity_violation' : 'verified',
    passedPhases: isTampered ? 6 : 10,
    totalPhases: 10,
    passedChecks: isTampered ? 40 : 44,
    totalChecks: 44,
    phases,
    metadata: {
      formatVersion: 2,
      bundleId: FULL_BUNDLE_ID,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: FULL_MMR_ROOT,
      computedMmrRoot: isTampered ? FULL_COMPUTED_MMR_MISMATCH : FULL_MMR_ROOT,
      wasmDigest: FULL_WASM_DIGEST,
      policyDigest: FULL_POLICY_DIGEST,
      receiptCount: 4,
      archiveBytes: 24576,
    },
    receipts,
    error: isTampered ? 'Tampering detected' : null,
  };
}

let lastTamperedIndex: number | null = null;
const tamperSpy = vi.fn(async (_bundleInput: Uint8Array | Blob, receiptIndex: number) => {
  lastTamperedIndex = receiptIndex;
  return new Uint8Array([0x50, 0x4b, receiptIndex]);
});

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(async () => ({
    verifyAttestation: vi.fn(async () => ({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    })),
    validateTrustRoot: vi.fn(async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: [],
      error: null,
    })),
    verifyOvbBundle: vi.fn(async (bundleInput: Uint8Array | Blob) => {
      const bytes =
        bundleInput instanceof Uint8Array
          ? bundleInput
          : new Uint8Array(await bundleInput.arrayBuffer());
      if (bytes.length === 3 && bytes[0] === 0x50 && bytes[1] === 0x4b) {
        return buildReport(bytes[2] ?? lastTamperedIndex);
      }
      return buildReport(null);
    }),
    tamperOvbReceiptByte: tamperSpy,
    dispose: () => undefined,
  })),
}));

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function setInputValue(input: HTMLInputElement, value: string): void {
  const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    nativeSetter?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function BundleSwitchHarness({
  reportA,
  reportB,
}: {
  reportA: OvbVerificationReport;
  reportB: OvbVerificationReport;
}) {
  const [bundleName, setBundleName] = useState('bundle-a.ovb');
  return (
    <>
      <button
        type="button"
        data-testid="switch-bundle-btn"
        onClick={() => setBundleName('bundle-b.ovb')}
      >
        Switch bundle
      </button>
      <OvbAuditConsole
        report={bundleName === 'bundle-a.ovb' ? reportA : reportB}
        bundleName={bundleName}
        verifying={false}
        tamperedReceiptIndex={null}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />
    </>
  );
}

describe('Tabbed OVB Audit Console', () => {
  beforeEach(() => {
    lastTamperedIndex = null;
    tamperSpy.mockClear();
  });

  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('supports WAI-ARIA tab switching with keyboard navigation and preserves bundle state', async () => {
    const { container } = render(<App />);

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const tabPhases = container.querySelector<HTMLButtonElement>('[data-testid="tab-phases"]');
    const tabReceipts = container.querySelector<HTMLButtonElement>('[data-testid="tab-receipts"]');
    const tabMetadata = container.querySelector<HTMLButtonElement>('[data-testid="tab-metadata"]');
    const tabRawJson = container.querySelector<HTMLButtonElement>('[data-testid="tab-raw-json"]');

    expect(tabPhases?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="panel-phases"]')?.hasAttribute('hidden')).toBe(
      false,
    );
    expect(container.querySelector('[data-testid="panel-receipts"]')?.hasAttribute('hidden')).toBe(
      true,
    );

    // ArrowRight moves from Phases -> Receipts
    act(() => {
      tabPhases?.focus();
      tabPhases?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    });
    expect(tabReceipts?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="panel-receipts"]')?.hasAttribute('hidden')).toBe(
      false,
    );

    // End jumps to Raw JSON
    act(() => {
      tabReceipts?.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    });
    expect(tabRawJson?.getAttribute('aria-selected')).toBe('true');

    // ArrowLeft moves from Raw JSON -> Metadata
    act(() => {
      tabRawJson?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    });
    expect(tabMetadata?.getAttribute('aria-selected')).toBe('true');

    // Home jumps back to Phases
    act(() => {
      tabMetadata?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
    });
    expect(tabPhases?.getAttribute('aria-selected')).toBe('true');

    // Bundle verdict remains intact after tab navigation
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.textContent).toContain(
      '10/10',
    );
  });

  it('expands per-phase checks and filters phases by failed status', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => container.querySelector('[data-testid="ovb-phase-1"]') !== null);

    // Expand phase 1 to inspect individual checks
    const toggle1 = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-phase-toggle-1"]',
    );
    expect(toggle1?.getAttribute('aria-expanded')).toBe('false');
    click(toggle1 as HTMLElement);

    expect(toggle1?.getAttribute('aria-expanded')).toBe('true');
    const checks1 = container.querySelector('[data-testid="ovb-phase-checks-1"]');
    expect(checks1?.textContent).toContain('zip.manifest');
    expect(checks1?.textContent).toContain('manifest.cbor (1.2 KB)');

    // Filter to failed only while all pass -> empty state
    const failedFilter = container.querySelector<HTMLElement>(
      '[data-testid="phase-filter-failed"]',
    );
    click(failedFilter as HTMLElement);
    expect(container.querySelector('[data-testid="phases-empty-state"]')).not.toBeNull();
  });

  it('searches and filters receipts, copies full BLAKE3 digest, and tampers any selected receipt row', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const { container } = render(<App />);
    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Switch to Receipts tab
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(4);

    // Copy full BLAKE3 digest for receipt #02 (index 1)
    click(container.querySelector('[data-testid="btn-copy-receipt-1"]') as HTMLElement);
    expect(writeText).toHaveBeenCalledWith(
      '02aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff001102',
    );

    // Search by receiptId narrows rows
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="receipt-search-input"]',
    );
    setInputValue(searchInput as HTMLInputElement, 'AFIR-02');
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(1);
    expect(container.querySelector('[data-testid="ovb-receipt-row-1"]')).not.toBeNull();

    // Trigger per-row tamper on receipt #02 (index 1, not hardcoded index 3)
    click(container.querySelector('[data-testid="btn-tamper-receipt-1"]') as HTMLElement);

    await waitForCondition(() => {
      const badge = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return badge?.textContent?.includes('6/10') ?? false;
    });

    expect(tamperSpy).toHaveBeenCalledWith(
      expect.any(Blob),
      1,
      expect.objectContaining({
        timeoutMs: expect.any(Number),
        signal: expect.any(AbortSignal),
      }),
    );
    expect(container.querySelector('[data-testid="badge-tampered-receipt-1"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="receipts-mmr-mismatch"]')).not.toBeNull();

    // Clear search and filter by Failed status -> only tampered receipt #02 remains
    setInputValue(searchInput as HTMLInputElement, '');
    click(container.querySelector('[data-testid="receipt-filter-failed"]') as HTMLElement);
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(1);
    expect(container.querySelector('[data-testid="ovb-receipt-row-1"]')).not.toBeNull();

    // Switch to Metadata tab and confirm MMR mismatch and untruncated digests
    click(container.querySelector('[data-testid="tab-metadata"]') as HTMLElement);
    const mmrBadge = container.querySelector('[data-testid="ovb-mmr-match-status"]');
    expect(mmrBadge?.getAttribute('data-status')).toBe('mismatch');
    expect(container.querySelector('[data-testid="ovb-meta-bundle-id"]')?.textContent).toBe(
      FULL_BUNDLE_ID,
    );
    expect(container.querySelector('[data-testid="ovb-meta-mmr-root"]')?.textContent).toBe(
      FULL_MMR_ROOT,
    );
    expect(container.querySelector('[data-testid="ovb-meta-computed-mmr-root"]')?.textContent).toBe(
      FULL_COMPUTED_MMR_MISMATCH,
    );
    expect(container.querySelector('[data-testid="ovb-meta-wasm-digest"]')?.textContent).toBe(
      FULL_WASM_DIGEST,
    );
    expect(container.querySelector('[data-testid="ovb-meta-policy-digest"]')?.textContent).toBe(
      FULL_POLICY_DIGEST,
    );
  });

  it('renders CLI-parity Raw JSON and triggers local JSON, CSV, SARIF, and print exports', async () => {
    const createObjectURL = vi.fn(() => 'blob:local-test');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true });
    const printSpy = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    const { container } = render(<App />);
    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Raw JSON tab (VerifiableDiagnosticBundle)
    click(container.querySelector('[data-testid="tab-raw-json"]') as HTMLElement);
    const rawCode = container.querySelector('[data-testid="ovb-raw-json-code"]')?.textContent ?? '';
    const parsed = JSON.parse(rawCode) as VerifiableDiagnosticBundle;
    expect(parsed.schema_version).toBe(VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION);
    expect(parsed.epistemic_state.tau).toBe('CONFIRMADO');
    expect(parsed.epistemic_state.degraded).toBe(false);
    expect(parsed.bundle_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(parsed.ovb_payload.passed_phases).toBe(10);
    expect(parsed.ovb_payload.total_checks).toBe(44);
    expect(parsed.ovb_payload.metadata.computed_mmr_root).toBe(FULL_MMR_ROOT);

    // Export JSON + Export CSV + Export SARIF + Print summary from verdict bar
    vi.useFakeTimers();
    try {
      click(container.querySelector('[data-testid="btn-export-json"]') as HTMLElement);
      click(container.querySelector('[data-testid="btn-export-csv"]') as HTMLElement);
      click(container.querySelector('[data-testid="btn-export-sarif"]') as HTMLElement);
      click(container.querySelector('[data-testid="btn-print-summary"]') as HTMLElement);

      expect(createObjectURL).toHaveBeenCalledTimes(3);
      expect(revokeObjectURL).not.toHaveBeenCalled();
      expect(anchorClickSpy).toHaveBeenCalledTimes(3);
      expect(printSpy).toHaveBeenCalledTimes(1);

      vi.advanceTimersByTime(1000);
      expect(revokeObjectURL).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('passes axe accessibility checks on the tabbed audit console', async () => {
    const { container } = render(<App />);
    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'button-name', 'label'],
      },
    });
    expect(results.violations).toEqual([]);
  });

  it('links failed ovb-diag-code badges to OVB spec anchors with rel="noopener noreferrer" and passes axe', async () => {
    const base = buildReport(0);
    const reportWithCodes: OvbVerificationReport = {
      ...base,
      code: 'OVB_DIGEST_MISMATCH',
      phases: base.phases.map((phase) =>
        phase.number === 5
          ? {
              ...phase,
              code: 'OVB_DIGEST_MISMATCH',
              params: { path: 'receipts/01.cbor' },
              checks: phase.checks.map((c, idx) =>
                idx === 0
                  ? { ...c, code: 'OVB_DIGEST_MISMATCH', params: { path: 'receipts/01.cbor' } }
                  : c,
              ),
            }
          : phase,
      ),
      receipts: base.receipts.map((r, idx) =>
        idx === 0
          ? {
              ...r,
              code: 'OVB_RECEIPT_TAMPERED',
              params: { receipt_id: r.receiptId, path: r.path },
            }
          : r,
      ),
    };

    const { container } = render(
      <OvbAuditConsole
        report={reportWithCodes}
        bundleName="tampered.ovb"
        verifying={false}
        tamperedReceiptIndex={0}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const phaseCodeLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="ovb-phase-5-code"]',
    );
    expect(phaseCodeLink?.tagName).toBe('A');
    expect(phaseCodeLink?.getAttribute('href')).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_DIGEST_MISMATCH);
    expect(phaseCodeLink?.getAttribute('target')).toBe('_blank');
    expect(phaseCodeLink?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(phaseCodeLink?.textContent).toContain('OVB_DIGEST_MISMATCH');

    // Switch to Receipts tab and verify receipt diagnostic code badge is also linked.
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    const receiptLinks = Array.from(
      container.querySelectorAll<HTMLAnchorElement>('a.ovb-diag-code--link'),
    );
    const receiptLink = receiptLinks.find((el) => el.textContent?.includes('OVB_RECEIPT_TAMPERED'));
    expect(receiptLink).toBeDefined();
    expect(receiptLink?.getAttribute('href')).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_RECEIPT_TAMPERED);
    expect(receiptLink?.getAttribute('target')).toBe('_blank');
    expect(receiptLink?.getAttribute('rel')).toBe('noopener noreferrer');

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['link-name', 'aria-valid-attr', 'aria-valid-attr-value'],
      },
    });
    expect(results.violations).toEqual([]);
  });

  it('resets tab, phase filter, expanded phases, receipt search, and receipt status filter when bundleName changes', () => {
    const reportA = buildReport(null);
    const reportB = buildReport(null);

    const { container } = render(<BundleSwitchHarness reportA={reportA} reportB={reportB} />);

    // Expand phase 1 and filter phases to failed
    const toggle1 = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-phase-toggle-1"]',
    );
    click(toggle1 as HTMLElement);
    expect(toggle1?.getAttribute('aria-expanded')).toBe('true');

    click(container.querySelector('[data-testid="phase-filter-failed"]') as HTMLElement);
    expect(container.querySelector('[data-testid="phases-empty-state"]')).not.toBeNull();

    // Switch to Receipts tab, enter search query, and filter by failed
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="receipt-search-input"]',
    );
    setInputValue(searchInput as HTMLInputElement, 'AFIR-02');
    click(container.querySelector('[data-testid="receipt-filter-failed"]') as HTMLElement);
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(0);

    // Rerender same OvbAuditConsole instance with a new bundleName -> all state resets
    click(container.querySelector('[data-testid="switch-bundle-btn"]') as HTMLElement);

    expect(
      container.querySelector('[data-testid="tab-phases"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="phases-empty-state"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-phase-toggle-1"]')?.getAttribute('aria-expanded'),
    ).toBe('false');

    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="receipt-search-input"]')?.value,
    ).toBe('');
    expect(container.querySelectorAll('[data-testid^="ovb-receipt-row-"]')).toHaveLength(4);
  });

  it('exports_verifiable_diagnostic_bundle_with_tau_and_digest', async () => {
    let exportedBlob: Blob | null = null;
    const createObjectURL = vi.fn((blob: Blob) => {
      exportedBlob = blob;
      return 'blob:diagnostic-bundle';
    });
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true });
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const copySafeSpy = vi.spyOn(browserIo, 'copyToClipboardSafe');

    const degradedReport = buildReport(0);
    const { container } = render(
      <OvbAuditConsole
        report={degradedReport}
        bundleName="degraded-tampered.ovb"
        verifying={false}
        tamperedReceiptIndex={0}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const exportBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-export-json"]');
    expect(exportBtn).not.toBeNull();
    expect(exportBtn?.textContent).toContain('Exportar Diagnóstico Verificável');
    expect(exportBtn?.getAttribute('data-exported')).toBe('false');

    vi.useFakeTimers();
    try {
      click(exportBtn as HTMLElement);
      expect(revokeObjectURL).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1000);
    } finally {
      vi.useRealTimers();
    }
    await waitForCondition(() => exportBtn?.getAttribute('data-exported') === 'true');

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:diagnostic-bundle');
    expect(exportBtn?.getAttribute('data-exported')).toBe('true');
    expect(exportBtn?.textContent).toContain('Diagnóstico exportado e copiado');

    const exportedText = await (exportedBlob as unknown as Blob).text();
    expect(copySafeSpy).toHaveBeenCalledWith(exportedText);
    expect(writeText).toHaveBeenCalledWith(exportedText);

    const bundle = JSON.parse(exportedText) as VerifiableDiagnosticBundle;
    expect(bundle.schema_version).toBe(VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION);
    expect(Number.isNaN(Date.parse(bundle.generated_at))).toBe(false);
    expect(bundle.epistemic_state.tau).toBe('NÃO ENCONTRADO');
    expect(bundle.epistemic_state.degraded).toBe(true);
    expect(bundle.epistemic_state.reason).toBe('Tampering detected');
    expect(bundle.ovb_payload.ok).toBe(false);
    expect(bundle.ovb_payload.verdict_kind).toBe('integrity_violation');
    expect(bundle.ovb_payload.receipts).toHaveLength(4);
    expect(bundle.bundle_digest).toMatch(/^[0-9a-f]{64}$/);

    const { bundle_digest, ...unsignedBundle } = bundle;
    const expectedSha256 = createHash('sha256')
      .update(canonicalizeJson(unsignedBundle), 'utf8')
      .digest('hex');
    expect(bundle_digest).toBe(expectedSha256);
  });

  it('does not announce copied state when clipboard writeText rejects or is unavailable', async () => {
    const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    const report = buildReport(null);
    const copySafeSpy = vi.spyOn(browserIo, 'copyToClipboardSafe');

    try {
      // Case 1: navigator.clipboard.writeText rejects
      const writeText = vi.fn().mockRejectedValue(new Error('Clipboard permission denied'));
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LiveAnnouncerProvider>
          <OvbAuditConsole
            report={report}
            bundleName="valid.ovb"
            verifying={false}
            tamperedReceiptIndex={null}
            disabled={false}
            catalog={EN}
            onSimulateTamper={vi.fn()}
            onRestoreOriginal={vi.fn()}
          />
        </LiveAnnouncerProvider>,
      );

      click(container.querySelector('[data-testid="tab-raw-json"]') as HTMLElement);
      const copyRawJsonBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-raw-json"]',
      );
      expect(copyRawJsonBtn).not.toBeNull();

      click(copyRawJsonBtn as HTMLElement);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(copySafeSpy).toHaveBeenCalledTimes(1);
      await expect(copySafeSpy.mock.results[0]?.value).resolves.toBe(false);
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(copyRawJsonBtn?.textContent).not.toContain(EN.app.ovb.copiedLabel);
      expect(copyRawJsonBtn?.textContent).toContain(EN.app.ovb.copyJsonButton);
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe('');
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        EN.app.ovb.copyErrorAnnouncement(EN.app.ovb.tabRawJson),
      );

      // Case 2: navigator.clipboard is unavailable
      Object.defineProperty(navigator, 'clipboard', {
        value: undefined,
        configurable: true,
      });

      click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
      const copyReceiptBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-receipt-0"]',
      );
      expect(copyReceiptBtn).not.toBeNull();

      click(copyReceiptBtn as HTMLElement);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(copySafeSpy).toHaveBeenCalledTimes(2);
      await expect(copySafeSpy.mock.results[1]?.value).resolves.toBe(false);
      expect(copyReceiptBtn?.getAttribute('title')).toBe(EN.app.ovb.copyButton);
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe('');
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        EN.app.ovb.copyErrorAnnouncement('AFIR-01'),
      );
    } finally {
      if (originalClipboard) {
        Object.defineProperty(navigator, 'clipboard', originalClipboard);
      } else {
        Object.defineProperty(navigator, 'clipboard', {
          value: undefined,
          configurable: true,
        });
      }
    }
  });

  it('renders a single consistent canonical tau label for untrusted_signer without REPORTADO/HIPÓTESE contradiction', () => {
    const untrustedReport: OvbVerificationReport = {
      ...buildReport(null),
      ok: false,
      verdictKind: 'untrusted_signer',
      error: 'Signer key is not authorized in active trust root.',
    };

    const { container } = render(
      <LiveAnnouncerProvider>
        <OvbAuditConsole
          report={untrustedReport}
          bundleName="untrusted.ovb"
          verifying={false}
          tamperedReceiptIndex={null}
          disabled={false}
          catalog={EN}
          onSimulateTamper={vi.fn()}
          onRestoreOriginal={vi.fn()}
        />
      </LiveAnnouncerProvider>,
    );

    const statusBar = container.querySelector('.ovb-verdict-bar__status');
    expect(statusBar).not.toBeNull();

    // Deve existir apenas o emblema canônico único, sem o TauBadge duplicado.
    expect(container.querySelector('[data-testid="ovb-tau-badge"]')).toBeNull();
    const tauBadges = statusBar?.querySelectorAll('[data-tau]') ?? [];
    expect(tauBadges).toHaveLength(1);

    const epistemicBadge = container.querySelector('[data-testid="ovb-epistemic-tau-badge"]');
    expect(epistemicBadge).not.toBeNull();
    expect(epistemicBadge?.getAttribute('data-epistemic-tau')).toBe('INDETERMINATE');
    expect(epistemicBadge?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(epistemicBadge?.textContent).toContain('HIPÓTESE');
    expect(statusBar?.textContent).not.toContain('REPORTADO');
  });
});
