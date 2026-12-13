import { afterEach, describe, expect, it, vi } from 'vitest';

import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import {
  buildOvbReportFilename,
  copyTextToClipboard,
  downloadOvbReportJson,
  serializeOvbReportToCliJson,
  toCliOvbReport,
} from './ovb-report-export';
import { type OvbVerificationReport, parseOvbReport } from './verify-protocol';

function makeSampleReport(): OvbVerificationReport {
  return {
    ok: false,
    passedPhases: 6,
    totalPhases: 10,
    passedChecks: 40,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'zip_parse',
        label: '1. Estrutura ZIP',
        ok: true,
        passedChecks: 3,
        totalChecks: 3,
        checks: [
          {
            id: '1.1',
            label: 'Magic header ZIP válido',
            ok: true,
            detail: 'archive_bytes=24576',
          },
        ],
        error: null,
      },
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
            label: 'receipts/04.cbor digest',
            ok: false,
            detail: 'digest mismatch on receipts/04.cbor',
          },
        ],
        error: 'receipts/04.cbor: BLAKE3 mismatch',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: '9f3c84d10e2a7b55c901f44e81a29f3c84d10e2a7b55c901f44e81a2deadbeef',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '8a4f12c9b04d7e31a8f50c22d91b44e9108a4f12c9b04d7e31a8f50c22d91b44',
      computedMmrRoot: '3c19a0e4f82b1d99c703e51a44f8927b043c19a0e4f82b1d99c703e51a44f892',
      wasmDigest: '4d2e88a1c3f09b72e114d55a8c32f090ab4d2e88a1c3f09b72e114d55a8c32f0',
      policyDigest: '11c890a4e2d7b318f092c44a1e88d34f2011c890a4e2d7b318f092c44a1e88d3',
      receiptCount: 12,
      archiveBytes: 24576,
    },
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'AFIR-04',
        blake3Hex: '2b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e5d87a022b04f9c1e519f0c3',
        expectedBlake3Hex: '9e41d0f8a7c2b3199e41d0f8a7c2b3199e41d0f8a7c2b3199e41d0f8a788a1e4',
        ok: false,
        error: 'digest mismatch',
      },
    ],
    error: 'receipts/04.cbor: BLAKE3 mismatch',
  };
}

describe('ovb-report-export', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('serializes OvbVerificationReport to exact arkhe-cli snake_case schema without fabricated fields', () => {
    const report = makeSampleReport();
    const json = serializeOvbReportToCliJson(report);
    const parsed = JSON.parse(json) as Record<string, unknown>;

    // Exact top-level key order matching Rust OvbVerificationReport
    expect(Object.keys(parsed)).toEqual([
      'ok',
      'passed_phases',
      'total_phases',
      'passed_checks',
      'total_checks',
      'phases',
      'metadata',
      'receipts',
      'error',
    ]);

    // Exact metadata key order matching Rust OvbMetadata
    expect(Object.keys(parsed.metadata as Record<string, unknown>)).toEqual([
      'format_version',
      'bundle_id',
      'algorithm',
      'mmr_root',
      'computed_mmr_root',
      'wasm_digest',
      'policy_digest',
      'receipt_count',
      'archive_bytes',
    ]);

    // Exact receipt key order matching Rust OvbReceiptSummary
    const receipts = parsed.receipts as Record<string, unknown>[];
    expect(Object.keys(receipts[0] ?? {})).toEqual([
      'index',
      'path',
      'receipt_id',
      'blake3_hex',
      'expected_blake3_hex',
      'ok',
      'error',
    ]);

    // Deterministic round-trip with parseOvbReport
    expect(parseOvbReport(json)).toEqual(report);

    // Deterministic output across repeated calls (no timestamps or random fields)
    expect(serializeOvbReportToCliJson(report)).toBe(json);
    expect(toCliOvbReport(report)).toEqual(parsed);
  });

  it('localizes phase labels when a MessageCatalog is provided and preserves raw labels when omitted', () => {
    const base = makeSampleReport();
    const report: OvbVerificationReport = {
      ...base,
      phases: [
        ...base.phases,
        {
          number: 8,
          key: 'afir_receipts',
          label: '8. AFiR Receipts',
          ok: true,
          passedChecks: 12,
          totalChecks: 12,
          checks: [],
          error: null,
        },
        {
          number: 99,
          key: 'custom_unknown_phase',
          label: '99. Custom fallback',
          ok: true,
          passedChecks: 1,
          totalChecks: 1,
          checks: [],
          error: null,
        },
      ],
    };

    // Without catalog: preserves raw phase.label values.
    const rawCli = toCliOvbReport(report);
    expect(rawCli.phases.map((p) => p.label)).toEqual([
      '1. Estrutura ZIP',
      '5. Integridade de arquivos',
      '8. AFiR Receipts',
      '99. Custom fallback',
    ]);

    // With PT_BR catalog: resolves via resolveOvbPhaseLabel (including receiptCount for afir_receipts).
    const ptCli = toCliOvbReport(report, PT_BR);
    expect(ptCli.phases.map((p) => p.label)).toEqual([
      PT_BR.app.ovb.phases.zip_parse,
      PT_BR.app.ovb.phases.file_integrity,
      PT_BR.app.ovb.phaseAfirReceipts(report.metadata.receiptCount),
      '99. Custom fallback',
    ]);

    // With EN catalog via serializeOvbReportToCliJson.
    const enParsed = parseOvbReport(serializeOvbReportToCliJson(report, EN));
    expect(enParsed?.phases.map((p) => p.label)).toEqual([
      EN.app.ovb.phases.zip_parse,
      EN.app.ovb.phases.file_integrity,
      EN.app.ovb.phaseAfirReceipts(report.metadata.receiptCount),
      '99. Custom fallback',
    ]);
  });

  it('builds clean deterministic report filenames', () => {
    expect(buildOvbReportFilename('demo.ovb')).toBe('demo.ovb-report.json');
    expect(buildOvbReportFilename('audit 2026/prod.ovb')).toBe('audit-2026-prod.ovb-report.json');
    expect(buildOvbReportFilename('  ')).toBe('bundle.ovb-report.json');
  });

  it('triggers a local JSON file download and revokes object URL', () => {
    const report = makeSampleReport();
    const createObjectURL = vi.fn(() => 'blob:mock-report');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL,
      revokeObjectURL,
    });

    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    const { filename, json } = downloadOvbReportJson(report, 'demo.ovb');

    expect(filename).toBe('demo.ovb-report.json');
    expect(parseOvbReport(json)).toEqual(report);
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-report');
  });

  it('copies text via navigator.clipboard when available', async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const ok = await copyTextToClipboard('blake3-sample-digest');
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith('blake3-sample-digest');
  });
});
