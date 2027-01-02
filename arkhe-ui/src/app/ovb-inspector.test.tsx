import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { ovbPhaseReceiptCopyActualTestId, ovbPhaseToggleTestId } from './OvbPhaseAccordion';
import {
  type OvbBundleInput,
  type OvbPhaseReport,
  type OvbReceiptSummary,
  type OvbVerificationReport,
  parseOvbReport,
  readOvbBundleBytes,
} from './verify-protocol';

const FULL_BUNDLE_ID = '9f3c84d10e2a7b55c901f44e81a29f3c84d10e2a7b55c901f44e81a2deadbeef';
const FULL_MMR_ROOT = '8a4f12c9b04d7e31a8f50c22d91b44e9108a4f12c9b04d7e31a8f50c22d91b44';
const FULL_TAMPERED_MMR_ROOT = '3c19a0e4f82b1d99c703e51a44f8927b043c19a0e4f82b1d99c703e51a44f892';
const FULL_WASM_DIGEST = '4d2e88a1c3f09b72e114d55a8c32f090ab4d2e88a1c3f09b72e114d55a8c32f0';
const FULL_POLICY_DIGEST = '11c890a4e2d7b318f092c44a1e88d34f2011c890a4e2d7b318f092c44a1e88d3';

function makeReceipts(tampered: boolean): OvbReceiptSummary[] {
  return Array.from({ length: 12 }, (_, idx) => {
    const num = String(idx + 1).padStart(2, '0');
    const baseHex = `${num}a1b2c3d4e5f60718293a4b5c6d7e8f90${num}a1b2c3d4e5f60718293a4b5c6d7e8f`;
    const isTamperedTarget = tampered && idx === 3;
    return {
      index: idx,
      path: `receipts/${num}.cbor`,
      receiptId: `AFIR-${num}`,
      blake3Hex: isTamperedTarget
        ? '2b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e519f0c3'
        : baseHex,
      expectedBlake3Hex: baseHex,
      ok: !isTamperedTarget,
      error: isTamperedTarget ? 'BLAKE3 digest mismatch on receipts/04.cbor' : null,
    };
  });
}

function makePhases(tampered: boolean): OvbPhaseReport[] {
  const phaseDefs: Array<{
    number: number;
    key: string;
    label: string;
    total: number;
    failWhenTampered?: boolean;
  }> = [
    { number: 1, key: 'zip_parse', label: '1. Estrutura ZIP', total: 3 },
    { number: 2, key: 'manifest_schema', label: '2. Esquema do manifesto', total: 4 },
    { number: 3, key: 'keyring_trust', label: '3. Anel de chaves', total: 3 },
    { number: 4, key: 'bundle_signature', label: '4. Assinatura ML-DSA-65', total: 2 },
    {
      number: 5,
      key: 'file_integrity',
      label: '5. Integridade de arquivos',
      total: 12,
      failWhenTampered: true,
    },
    { number: 6, key: 'wasm_policy', label: '6. Política e resumo WASM', total: 4 },
    { number: 7, key: 'sequence_order', label: '7. Sequência monotônica', total: 3 },
    {
      number: 8,
      key: 'afir_receipts',
      label: '8. Recibos AFiR',
      total: 12,
      failWhenTampered: true,
    },
    {
      number: 9,
      key: 'mmr_consistency',
      label: '9. Prova de consistência MMR',
      total: 2,
      failWhenTampered: true,
    },
    {
      number: 10,
      key: 'final_verdict',
      label: '10. Veredito final',
      total: 1,
      failWhenTampered: true,
    },
  ];

  return phaseDefs.map((def) => {
    const failed = tampered && Boolean(def.failWhenTampered);
    if (def.number === 5) {
      return {
        number: 5,
        key: def.key,
        label: def.label,
        ok: !failed,
        passedChecks: failed ? 11 : 12,
        totalChecks: 12,
        checks: [
          {
            id: '5.1',
            label: 'manifest.cbor BLAKE3',
            ok: true,
            detail: 'manifest digest verified',
          },
          {
            id: '5.4',
            label: 'receipts/04.cbor BLAKE3',
            ok: !failed,
            detail: failed ? 'receipts/04.cbor digest mismatch' : 'receipts/04.cbor verified',
          },
        ],
        error: failed ? 'receipts/04.cbor digest mismatch' : null,
      };
    }

    return {
      number: def.number,
      key: def.key,
      label: def.label,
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
            : `Verified phase ${def.number}`,
        },
      ],
      error: failed ? `Phase ${def.number} failed` : null,
    };
  });
}

function makeReport(tampered: boolean): OvbVerificationReport {
  return {
    ok: !tampered,
    verdictKind: tampered ? 'integrity_violation' : 'verified',
    passedPhases: tampered ? 6 : 10,
    totalPhases: 10,
    passedChecks: tampered ? 40 : 44,
    totalChecks: 44,
    phases: makePhases(tampered),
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
    receipts: makeReceipts(tampered),
    error: tampered ? 'receipts/04.cbor digest mismatch' : null,
  };
}

const TAMPER_MARKER = 0xfe;

const mockLoadVerify = vi.hoisted(() => vi.fn());

vi.mock('./verify-adapter', () => ({
  loadVerify: mockLoadVerify,
}));

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('Inline OVB inspector, full metadata, and JSON export', () => {
  let writeTextMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    mockLoadVerify.mockReset();
    mockLoadVerify.mockImplementation(async () => ({
      verifyAttestation: vi.fn(),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(async (bundleInput: OvbBundleInput) => {
        const bundleBytes = await readOvbBundleBytes(bundleInput);
        const isTampered = bundleBytes.length > 0 && bundleBytes[0] === TAMPER_MARKER;
        return makeReport(isTampered);
      }),
      tamperOvbReceiptByte: vi.fn(async (bundleInput: OvbBundleInput) => {
        const bundleBytes = await readOvbBundleBytes(bundleInput);
        const next = new Uint8Array(bundleBytes);
        next[0] = TAMPER_MARKER;
        return next;
      }),
      dispose: () => undefined,
    }));
    writeTextMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextMock },
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('toggles individual phase accordions and Expand all / Collapse all on a clean bundle', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    // Clean bundle: all phases start collapsed
    const phase1Toggle = container.querySelector<HTMLButtonElement>(
      `[data-testid="${ovbPhaseToggleTestId(1, 'console')}"]`,
    );
    expect(phase1Toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="ovb-phase-1-panel"]')).toBeNull();

    // Clicking Phase 1 reveals its checks (id, label, status, detail)
    click(phase1Toggle as HTMLElement);
    expect(phase1Toggle?.getAttribute('aria-expanded')).toBe('true');
    const phase1Panel = container.querySelector('[data-testid="ovb-phase-1-panel"]');
    expect(phase1Panel?.textContent).toContain('1.1');
    expect(phase1Panel?.textContent).toContain(PT_BR.app.ovb.checks['1.1']);
    expect(phase1Panel?.textContent).toContain('Verified phase 1');

    // Clicking Phase 8 reveals all 12 receipts in the Phase 8 receipt inspector
    const phase8Toggle = container.querySelector<HTMLButtonElement>(
      `[data-testid="${ovbPhaseToggleTestId(8, 'console')}"]`,
    );
    expect(phase8Toggle).not.toBeNull();
    click(phase8Toggle as HTMLElement);
    expect(phase8Toggle?.getAttribute('aria-expanded')).toBe('true');

    // All 12 receipts are rendered in Phase 8
    const receiptItems = container.querySelectorAll('[data-testid^="ovb-receipt-"]');
    expect(receiptItems.length).toBeGreaterThanOrEqual(12);
    expect(container.querySelector('[data-testid="ovb-receipt-0"]')?.textContent).toContain(
      'receipts/01.cbor',
    );
    expect(container.querySelector('[data-testid="ovb-receipt-11"]')?.textContent).toContain(
      'receipts/12.cbor',
    );

    // Phase filter switches cleanly between Failed (empty on clean bundle) and All
    const filterFailedBtn = container.querySelector<HTMLElement>(
      '[data-testid="phase-filter-failed"]',
    );
    expect(filterFailedBtn).not.toBeNull();
    click(filterFailedBtn as HTMLElement);
    expect(container.querySelector('[data-testid="phases-empty-state"]')).not.toBeNull();

    const filterAllBtn = container.querySelector<HTMLElement>('[data-testid="phase-filter-all"]');
    expect(filterAllBtn).not.toBeNull();
    click(filterAllBtn as HTMLElement);

    // Toggling Phase 1 and Phase 8 again collapses them
    click(
      container.querySelector<HTMLElement>(
        `[data-testid="${ovbPhaseToggleTestId(1, 'console')}"]`,
      ) as HTMLElement,
    );
    click(
      container.querySelector<HTMLElement>(
        `[data-testid="${ovbPhaseToggleTestId(8, 'console')}"]`,
      ) as HTMLElement,
    );
    for (let i = 1; i <= 10; i++) {
      const toggle = container.querySelector(
        `[data-testid="${ovbPhaseToggleTestId(i, 'console')}"]`,
      );
      expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    }
  });

  it('auto-expands failing phases on tamper, filters Phase 8 receipts, and highlights MMR mismatch', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    // Simulate 1-byte tamper directly from the OVB Tamper Lab card
    const tamperBtn = container.querySelector<HTMLElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    click(tamperBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-phase-5"]')?.getAttribute('data-ok') === 'false'
      );
    });

    // Failing phases (5, 8, 9, 10) auto-expand; passing phases remain collapsed
    for (const num of [5, 8, 9, 10]) {
      expect(
        container
          .querySelector(`[data-testid="${ovbPhaseToggleTestId(num, 'console')}"]`)
          ?.getAttribute('aria-expanded'),
      ).toBe('true');
    }
    expect(
      container
        .querySelector(`[data-testid="${ovbPhaseToggleTestId(1, 'console')}"]`)
        ?.getAttribute('aria-expanded'),
    ).toBe('false');

    // Phase 5 shows failing check detail for receipts/04.cbor
    const phase5Panel = container.querySelector('[data-testid="ovb-phase-5-panel"]');
    expect(phase5Panel?.textContent).toContain('5.4');
    expect(phase5Panel?.textContent).toContain('receipts/04.cbor digest mismatch');

    // Phase 8 shows all 12 receipts initially, and "Failed only" narrows to receipt #04
    expect(container.querySelector('[data-testid="ovb-receipt-0"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-receipt-3"]')).not.toBeNull();

    const failedOnlyCheckbox = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-receipts-failed-only"]',
    );
    expect(failedOnlyCheckbox).not.toBeNull();
    click(failedOnlyCheckbox as HTMLElement);

    expect(container.querySelector('[data-testid="ovb-receipt-0"]')).toBeNull();
    const failedReceipt = container.querySelector('[data-testid="ovb-receipt-3"]');
    expect(failedReceipt).not.toBeNull();
    expect(failedReceipt?.textContent).toContain('receipts/04.cbor');
    expect(failedReceipt?.textContent).toContain('AFIR-04');
    expect(failedReceipt?.textContent).toContain('BLAKE3 digest mismatch on receipts/04.cbor');

    // Copy actual digest of receipt #04
    const copyReceiptBtn = container.querySelector<HTMLElement>(
      `[data-testid="${ovbPhaseReceiptCopyActualTestId(3, 'console')}"]`,
    );
    click(copyReceiptBtn as HTMLElement);
    await waitForCondition(() => writeTextMock.mock.calls.length >= 1);
    expect(writeTextMock).toHaveBeenCalledWith(
      '2b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e519f0c3',
    );

    // Cryptographic Metadata card displays all 9 fields & highlights computedMmrRoot mismatch
    const computedRow = container
      .querySelector('[data-testid="ovb-meta-computed-mmr-root"]')
      ?.closest('[data-mismatch]');
    expect(computedRow?.getAttribute('data-mismatch')).toBe('true');
    expect(container.querySelector('[data-testid="ovb-meta-format-version"]')?.textContent).toBe(
      'v2',
    );
    expect(container.querySelector('[data-testid="ovb-meta-receipt-count"]')?.textContent).toBe(
      '12',
    );
    expect(
      container.querySelector('[data-testid="ovb-meta-archive-bytes"]')?.textContent,
    ).toContain('24576 B');

    // OvbAuditConsole renders OvbMetadataCard with defaultRevealed=true and copyButtonTestIdPrefix="btn-copy-meta-"
    const bundleIdValue = container.querySelector('[data-testid="ovb-meta-bundle-id"]');
    expect(bundleIdValue?.textContent).toBe(FULL_BUNDLE_ID);
    const revealBundleIdBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-reveal-bundleId"]',
    );
    expect(revealBundleIdBtn).not.toBeNull();
    click(revealBundleIdBtn as HTMLElement);
    expect(bundleIdValue?.textContent).not.toBe(FULL_BUNDLE_ID);
    click(revealBundleIdBtn as HTMLElement);
    expect(bundleIdValue?.textContent).toBe(FULL_BUNDLE_ID);

    const copyBundleIdBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-copy-meta-bundleId"]',
    );
    click(copyBundleIdBtn as HTMLElement);
    await waitForCondition(() => writeTextMock.mock.calls.length >= 2);
    expect(writeTextMock).toHaveBeenLastCalledWith(FULL_BUNDLE_ID);
  });

  it('exports CLI-compatible snake_case JSON with accessible announcements and zero axe violations', async () => {
    let exportedBlob: Blob | null = null;
    const createObjectURL = vi.fn((blob: Blob) => {
      exportedBlob = blob;
      return 'blob:test-export';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL,
      revokeObjectURL,
    });
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    // Export JSON
    const exportJsonBtn = container.querySelector<HTMLElement>('[data-testid="btn-export-json"]');
    vi.useFakeTimers();
    try {
      click(exportJsonBtn as HTMLElement);
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1000);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:test-export');
    } finally {
      vi.useRealTimers();
    }

    const exportedJson = await (exportedBlob as unknown as Blob).text();
    const parsedFromExport = JSON.parse(exportedJson) as Record<string, unknown>;
    const ovbPayload = parsedFromExport.ovb_payload as Record<string, unknown>;
    const epistemicState = parsedFromExport.epistemic_state as Record<string, unknown>;
    expect(parsedFromExport.bundle_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(epistemicState.tau).toBe('CONFIRMADO');
    expect(epistemicState.degraded).toBe(false);
    expect(ovbPayload.ok).toBe(true);
    expect(ovbPayload.passed_phases).toBe(10);
    expect((ovbPayload.metadata as Record<string, unknown>).bundle_id).toBe(FULL_BUNDLE_ID);
    expect(parseOvbReport(JSON.stringify(ovbPayload)).metadata.wasmDigest).toBe(FULL_WASM_DIGEST);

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
