import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  type BatchOvbExportEntry,
  buildBatchOvbReportFilename,
  buildOvbReportFilename,
  copyTextToClipboard,
  downloadBatchOvbReportCsv,
  downloadBatchOvbReportJson,
  downloadOvbReportJson,
  serializeBatchOvbReportToCliJson,
  serializeBatchOvbReportToCsv,
  serializeOvbReportToCliJson,
  toCliBatchOvbReport,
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
        label: '5. Integridade de ficheiros',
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

  describe('batch OVB report export (BatchReportJson & CSV)', () => {
    function makePassingReport(): OvbVerificationReport {
      return {
        ...makeSampleReport(),
        ok: true,
        verdictKind: 'verified',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 44,
        totalChecks: 44,
        error: null,
      };
    }

    it('serializes BatchReportJson with exact arkhe-cli top-level keys and optional report/error fields', () => {
      const entries: BatchOvbExportEntry[] = [
        {
          name: 'release-core.ovb',
          sizeBytes: 49152,
          status: 'verified',
          report: makePassingReport(),
          error: null,
        },
        {
          name: 'release-billing.ovb',
          sizeBytes: 53248,
          status: 'failed',
          report: makeSampleReport(),
          error: 'receipts/04.cbor: BLAKE3 mismatch',
        },
        {
          name: 'oversized.ovb',
          sizeBytes: 40 * 1024 * 1024,
          status: 'error',
          report: null,
          error: 'File exceeds 32 MB limit',
        },
      ];

      const json = serializeBatchOvbReportToCliJson(entries);
      const parsed = JSON.parse(json) as Record<string, unknown>;

      // Exact top-level key order matching Rust BatchReportJson
      expect(Object.keys(parsed)).toEqual(['ok', 'total', 'passed', 'failed', 'results']);
      expect(parsed.ok).toBe(false);
      expect(parsed.total).toBe(3);
      expect(parsed.passed).toBe(1);
      expect(parsed.failed).toBe(2);

      const results = parsed.results as Array<Record<string, unknown>>;
      expect(results).toHaveLength(3);
      expect(Object.keys(results[0] ?? {})).toEqual(['path', 'ok', 'report']);
      expect(results[0]?.path).toBe('release-core.ovb');
      expect(results[0]?.ok).toBe(true);

      // Failed verification has report, omits io_error
      expect(Object.keys(results[1] ?? {})).toEqual(['path', 'ok', 'report']);
      expect(results[1]?.ok).toBe(false);

      // Pre-verification invalid/oversized file has error, omits report
      expect(Object.keys(results[2] ?? {})).toEqual(['path', 'ok', 'error']);
      expect(results[2]?.ok).toBe(false);
      expect(results[2]?.error).toBe('File exceeds 32 MB limit');

      expect(toCliBatchOvbReport(entries)).toEqual(parsed);
    });

    it('sets top-level ok=true only when total > 0 and failed === 0', () => {
      expect(toCliBatchOvbReport([]).ok).toBe(false);
      const allPass = toCliBatchOvbReport([
        {
          name: 'a.ovb',
          sizeBytes: 1024,
          status: 'verified',
          report: makePassingReport(),
          error: null,
        },
      ]);
      expect(allPass.ok).toBe(true);
      expect(allPass.total).toBe(1);
      expect(allPass.passed).toBe(1);
      expect(allPass.failed).toBe(0);
    });

    it('serializes flat RFC 4180 CSV summary with proper escaping', () => {
      const entries: BatchOvbExportEntry[] = [
        {
          name: 'release,core "v2".ovb',
          sizeBytes: 4096,
          status: 'verified',
          report: makePassingReport(),
          error: null,
        },
        {
          name: 'bad.ovb',
          sizeBytes: 0,
          status: 'error',
          report: null,
          error: 'Empty file, rejected',
        },
      ];

      const csv = serializeBatchOvbReportToCsv(entries);
      const lines = csv.split('\r\n');
      expect(lines).toHaveLength(3);
      expect(lines[0]).toBe(
        'filename,size_bytes,receipts,status,verdict,passed_phases,total_phases,passed_checks,total_checks,bundle_id,mmr_root,error',
      );
      expect(lines[1]).toContain('"release,core ""v2"".ovb"');
      expect(lines[1]).toContain(',4096,12,verified,verified,10,10,44,44,');
      expect(lines[2]).toContain('bad.ovb,0,,error,error,,,,,,,"Empty file, rejected"');
    });

    it('downloads batch JSON and CSV locally via Blob without network calls', () => {
      const createObjectURL = vi.fn(() => 'blob:mock-batch');
      const revokeObjectURL = vi.fn();
      vi.stubGlobal('URL', {
        ...URL,
        createObjectURL,
        revokeObjectURL,
      });
      const clickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, 'click')
        .mockImplementation(() => undefined);

      const entries: BatchOvbExportEntry[] = [
        {
          name: 'bundle-1.ovb',
          sizeBytes: 2048,
          status: 'verified',
          report: makePassingReport(),
          error: null,
        },
      ];

      const jsonRes = downloadBatchOvbReportJson(entries);
      expect(jsonRes.filename).toBe(buildBatchOvbReportFilename('json'));
      expect(JSON.parse(jsonRes.json).total).toBe(1);

      const csvRes = downloadBatchOvbReportCsv(entries);
      expect(csvRes.filename).toBe(buildBatchOvbReportFilename('csv'));
      expect(csvRes.csv).toContain('bundle-1.ovb');

      expect(createObjectURL).toHaveBeenCalledTimes(2);
      expect(clickSpy).toHaveBeenCalledTimes(2);
      expect(revokeObjectURL).toHaveBeenCalledTimes(2);
    });
  });
});
