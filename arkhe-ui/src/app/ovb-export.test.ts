import { describe, expect, it } from 'vitest';

import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import {
  buildExportFilename,
  formatCliOvbJson,
  formatReceiptsCsv,
  shortenReceiptDigest,
  toCliOvbReport,
} from './ovb-export';
import { type OvbVerificationReport, parseOvbReport } from './verify-protocol';

const SAMPLE_REPORT: OvbVerificationReport = {
  ok: false,
  verdictKind: 'integrity_violation',
  passedPhases: 6,
  totalPhases: 10,
  passedChecks: 40,
  totalChecks: 44,
  phases: [
    {
      number: 1,
      key: 'zip_parse',
      label: '1. Archive structure',
      ok: true,
      passedChecks: 2,
      totalChecks: 2,
      checks: [
        {
          id: 'zip.entries',
          label: 'Required entries present',
          ok: true,
          detail: 'manifest.cbor, receipts/',
        },
      ],
      error: null,
    },
    {
      number: 5,
      key: 'file_integrity',
      label: '5. File integrity',
      ok: false,
      passedChecks: 11,
      totalChecks: 12,
      checks: [
        {
          id: 'file.receipt_04',
          label: 'receipts/04.cbor digest',
          ok: false,
          detail: 'expected 5b20c88a, got e409f11c',
        },
      ],
      error: 'Digest mismatch on receipts/04.cbor',
    },
  ],
  metadata: {
    formatVersion: 2,
    bundleId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    computedMmrRoot: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
    wasmDigest: 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
    policyDigest: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
    receiptCount: 2,
    archiveBytes: 24576,
  },
  receipts: [
    {
      index: 0,
      path: 'receipts/01.cbor',
      receiptId: 'AFIR-01',
      blake3Hex: '7f9a4c1e00000000000000000000000000000000000000000000000082d09a41',
      expectedBlake3Hex: '7f9a4c1e00000000000000000000000000000000000000000000000082d09a41',
      ok: true,
      error: null,
    },
    {
      index: 1,
      path: 'receipts/02.cbor',
      receiptId: 'AFIR-02',
      blake3Hex: 'e409f11c0000000000000000000000000000000000000000000000009a72d401',
      expectedBlake3Hex: '5b20c88a00000000000000000000000000000000000000000000000011d6f30e',
      ok: false,
      error: 'Digest mismatch, "receipts/02.cbor" altered',
    },
  ],
  error: 'Digest mismatch on receipts/04.cbor',
};

describe('ovb-export utilities', () => {
  it('converts OvbVerificationReport to exact snake_case CLI schema and round-trips through parseOvbReport', () => {
    const cli = toCliOvbReport(SAMPLE_REPORT);
    expect(cli.passed_phases).toBe(6);
    expect(cli.total_phases).toBe(10);
    expect(cli.passed_checks).toBe(40);
    expect(cli.total_checks).toBe(44);
    expect(cli.metadata.format_version).toBe(2);
    expect(cli.metadata.bundle_id).toBe(SAMPLE_REPORT.metadata.bundleId);
    expect(cli.metadata.mmr_root).toBe(SAMPLE_REPORT.metadata.mmrRoot);
    expect(cli.metadata.computed_mmr_root).toBe(SAMPLE_REPORT.metadata.computedMmrRoot);
    expect(cli.metadata.wasm_digest).toBe(SAMPLE_REPORT.metadata.wasmDigest);
    expect(cli.metadata.policy_digest).toBe(SAMPLE_REPORT.metadata.policyDigest);
    expect(cli.metadata.receipt_count).toBe(2);
    expect(cli.metadata.archive_bytes).toBe(24576);
    expect(cli.receipts[0]?.receipt_id).toBe('AFIR-01');
    expect(cli.receipts[0]?.blake3_hex).toBe(SAMPLE_REPORT.receipts[0]?.blake3Hex);
    expect(cli.receipts[0]?.expected_blake3_hex).toBe(SAMPLE_REPORT.receipts[0]?.expectedBlake3Hex);

    const json = formatCliOvbJson(SAMPLE_REPORT);
    const reparsed = parseOvbReport(json);
    expect(reparsed).toEqual(SAMPLE_REPORT);
  });

  it('localizes phase labels when a MessageCatalog is passed to toCliOvbReport and formatCliOvbJson', () => {
    const reportWithAfir: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      phases: [
        ...SAMPLE_REPORT.phases,
        {
          number: 8,
          key: 'afir_receipts',
          label: '8. AFiR Receipts',
          ok: true,
          passedChecks: 2,
          totalChecks: 2,
          checks: [],
          error: null,
        },
        {
          number: 99,
          key: 'unknown_phase',
          label: '99. Unknown phase',
          ok: true,
          passedChecks: 1,
          totalChecks: 1,
          checks: [],
          error: null,
        },
      ],
    };

    // Without catalog: keeps raw phase.label.
    expect(toCliOvbReport(reportWithAfir).phases.map((p) => p.label)).toEqual([
      '1. Archive structure',
      '5. File integrity',
      '8. AFiR Receipts',
      '99. Unknown phase',
    ]);

    // With PT_BR catalog: resolves localized phase labels.
    expect(toCliOvbReport(reportWithAfir, PT_BR).phases.map((p) => p.label)).toEqual([
      PT_BR.app.ovb.phases.zip_parse,
      PT_BR.app.ovb.phases.file_integrity,
      PT_BR.app.ovb.phaseAfirReceipts(reportWithAfir.metadata.receiptCount),
      '99. Unknown phase',
    ]);

    // With EN catalog via formatCliOvbJson.
    const enReparsed = parseOvbReport(formatCliOvbJson(reportWithAfir, EN));
    expect(enReparsed?.phases.map((p) => p.label)).toEqual([
      EN.app.ovb.phases.zip_parse,
      EN.app.ovb.phases.file_integrity,
      EN.app.ovb.phaseAfirReceipts(reportWithAfir.metadata.receiptCount),
      '99. Unknown phase',
    ]);
  });

  it('formats receipts as RFC 4180 CSV with headers and proper quoting', () => {
    const csv = formatReceiptsCsv(SAMPLE_REPORT.receipts);
    const lines = csv.split('\r\n');
    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe('index,path,receipt_id,blake3_hex,expected_blake3_hex,status,error');
    expect(lines[1]).toBe(
      '01,receipts/01.cbor,AFIR-01,7f9a4c1e00000000000000000000000000000000000000000000000082d09a41,7f9a4c1e00000000000000000000000000000000000000000000000082d09a41,passed,',
    );
    expect(lines[2]).toContain('"Digest mismatch, ""receipts/02.cbor"" altered"');
    expect(lines[2]).toContain(',failed,');
  });

  it('builds safe export filenames and shortens digests consistently', () => {
    expect(buildExportFilename('demo.ovb', 'report', 'json')).toBe('demo-report.json');
    expect(buildExportFilename('my audit bundle (v2).zip', 'receipts', 'csv')).toBe(
      'my-audit-bundle-v2-receipts.csv',
    );
    expect(shortenReceiptDigest(null)).toBe('—');
    expect(shortenReceiptDigest('abcdef123456')).toBe('b3:abcdef123456');
    expect(
      shortenReceiptDigest('7f9a4c1e00000000000000000000000000000000000000000000000082d09a41'),
    ).toBe('b3:7f9a4c1e…82d09a41');
  });
});
