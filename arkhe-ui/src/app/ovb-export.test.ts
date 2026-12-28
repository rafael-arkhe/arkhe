import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import {
  type BatchOvbExportEntry,
  buildBatchOvbReportFilename,
  buildExportFilename,
  buildVerifiableDiagnosticBundle,
  canonicalizeJson,
  DEFAULT_OBJECT_URL_REVOKE_DELAY_MS,
  downloadBatchOvbReportCsv,
  downloadBatchOvbReportJson,
  downloadBatchOvbReportSarif,
  downloadTextFile,
  formatOvbSarif,
  formatReceiptsCsv,
  isOvbEpistemicTauConsistent,
  resolveOvbEpistemicTau,
  resolveOvbTau,
  type SarifLog,
  serializeBatchOvbReportToCliJson,
  serializeBatchOvbReportToCsv,
  serializeBatchOvbReportToSarif,
  shortenReceiptDigest,
  toBatchOvbSarifLog,
  toCliBatchOvbReport,
  toCliOvbReport,
  toOvbSarifLog,
  VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION,
} from './ovb-export';
import { type OvbVerdictKind, type OvbVerificationReport, parseOvbReport } from './verify-protocol';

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

    const json = JSON.stringify(cli, null, 2);
    const reparsed = parseOvbReport(json);
    expect(reparsed).toEqual(SAMPLE_REPORT);
  });

  it('builds deterministic VerifiableDiagnosticBundle with epistemic_state and canonical SHA-256 bundle_digest', () => {
    const generatedAt = '2026-12-19T12:00:00.000Z';
    const bundle = buildVerifiableDiagnosticBundle({
      report: SAMPLE_REPORT,
      isTampered: true,
      generatedAt,
    });

    expect(bundle.schema_version).toBe(VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION);
    expect(bundle.generated_at).toBe(generatedAt);
    expect(bundle.epistemic_state).toEqual({
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'Digest mismatch on receipts/04.cbor',
    });
    expect(bundle.ovb_payload).toEqual(toCliOvbReport(SAMPLE_REPORT));
    expect(bundle.bundle_digest).toMatch(/^[0-9a-f]{64}$/);

    const { bundle_digest, ...unsignedBundle } = bundle;
    const expectedDigest = createHash('sha256')
      .update(canonicalizeJson(unsignedBundle), 'utf8')
      .digest('hex');
    expect(bundle_digest).toBe(expectedDigest);

    // Policy violation maps to HIPÓTESE degraded state
    const policyState = resolveOvbTau(
      { ...SAMPLE_REPORT, ok: false, verdictKind: 'policy_violation', error: null },
      false,
    );
    expect(policyState.tau).toBe('HIPÓTESE');
    expect(policyState.degraded).toBe(true);
    expect(policyState.reason.length).toBeGreaterThan(0);

    // Untrusted signer maps to HIPÓTESE degraded state (aligned with INDETERMINATE) in pt-BR without anglicism
    const untrustedState = resolveOvbTau(
      { ...SAMPLE_REPORT, ok: false, verdictKind: 'untrusted_signer', error: null },
      false,
    );
    expect(untrustedState.tau).toBe('HIPÓTESE');
    expect(untrustedState.degraded).toBe(true);
    expect(untrustedState.reason).toContain('raiz de confiança ativa');
    expect(untrustedState.reason.toLowerCase()).not.toContain('trust root');
  });

  it('resolveOvbTau_and_resolveOvbEpistemicTau_agree_on_untrusted_signer', () => {
    const allVerdictKinds: readonly OvbVerdictKind[] = [
      'verified',
      'untrusted_signer',
      'policy_violation',
      'invalid_format',
      'integrity_violation',
    ];

    const untrustedReport: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      ok: false,
      verdictKind: 'untrusted_signer',
      error: null,
    };
    const untrustedTau = resolveOvbTau(untrustedReport, false);
    const untrustedEpistemic = resolveOvbEpistemicTau(untrustedReport, false);

    expect(untrustedTau.tau).toBe('HIPÓTESE');
    expect(untrustedTau.degraded).toBe(true);
    expect(untrustedEpistemic.state).toBe('INDETERMINATE');
    expect(untrustedEpistemic.canonicalTau).toBe('HIPÓTESE');
    expect(untrustedTau.tau).toBe(untrustedEpistemic.canonicalTau);
    expect(untrustedTau.tau).toBe(untrustedEpistemic.labelPtBr);

    for (const verdictKind of allVerdictKinds) {
      for (const isTampered of [false, true]) {
        const report: OvbVerificationReport = {
          ...SAMPLE_REPORT,
          ok: verdictKind === 'verified' && !isTampered,
          verdictKind,
          error: verdictKind === 'verified' && !isTampered ? null : SAMPLE_REPORT.error,
        };
        const tauState = resolveOvbTau(report, isTampered);
        const epistemicState = resolveOvbEpistemicTau(report, isTampered);
        expect(tauState.tau).toBe(epistemicState.canonicalTau);
        expect(tauState.tau).toBe(epistemicState.labelPtBr);
      }
    }
  });

  it('exports signer_public_key and signer_key_fingerprint in CLI JSON and SARIF metadata', () => {
    const signerPublicKey = 'ab'.repeat(1952);
    const signerKeyFingerprint = 'cd'.repeat(32);
    const reportWithSigner: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      metadata: {
        ...SAMPLE_REPORT.metadata,
        signerPublicKey,
        signerKeyFingerprint,
      },
    };
    const cli = toCliOvbReport(reportWithSigner);
    expect(cli.metadata.signer_public_key).toBe(signerPublicKey);
    expect(cli.metadata.signer_key_fingerprint).toBe(signerKeyFingerprint);
    expect(parseOvbReport(JSON.stringify(cli, null, 2))).toEqual(reportWithSigner);

    const sarif = toOvbSarifLog(reportWithSigner, 'signed.ovb');
    expect(sarif.runs[0]?.invocations[0]?.properties.signerKeyFingerprint).toBe(
      signerKeyFingerprint,
    );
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

    // With EN catalog via buildVerifiableDiagnosticBundle.
    const enBundle = buildVerifiableDiagnosticBundle({
      report: reportWithAfir,
      isTampered: false,
      catalog: EN,
    });
    const enReparsed = parseOvbReport(JSON.stringify(enBundle.ovb_payload));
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

  it('formats phase and check failures into valid SARIF v2.1.0 JSON', () => {
    const sarifJson = formatOvbSarif(SAMPLE_REPORT, 'demo.ovb');
    const sarif = JSON.parse(sarifJson) as SarifLog;

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0];
    expect(run?.tool.driver.name).toBe('arkhe-ovb-verifier');
    expect(run?.tool.driver.rules).toHaveLength(1);
    expect(run?.tool.driver.rules[0]?.id).toBe('file.receipt_04');

    expect(run?.results).toHaveLength(1);
    const finding = run?.results[0];
    expect(finding?.ruleId).toBe('file.receipt_04');
    expect(finding?.level).toBe('error');
    expect(finding?.message.text).toBe('receipts/04.cbor digest: expected 5b20c88a, got e409f11c');
    expect(finding?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('demo.ovb');
    expect(finding?.properties.phaseKey).toBe('file_integrity');
    expect(finding?.properties.checkId).toBe('file.receipt_04');

    expect(run?.invocations[0]?.executionSuccessful).toBe(true);
    expect(run?.invocations[0]?.properties.ok).toBe(false);
    expect(run?.invocations[0]?.properties.passedPhases).toBe(6);
  });

  it('maps receipt-linked failures, phase-only failures, untrusted signer warnings, and passing reports in SARIF', () => {
    const passingReport: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      ok: true,
      verdictKind: 'verified',
      passedPhases: 10,
      passedChecks: 44,
      phases: SAMPLE_REPORT.phases.slice(0, 1),
      error: null,
    };
    const passingSarif = JSON.parse(formatOvbSarif(passingReport, 'clean.ovb')) as SarifLog;
    expect(passingSarif.runs[0]?.results).toEqual([]);
    expect(passingSarif.runs[0]?.tool.driver.rules).toEqual([]);

    const mixedReport: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      verdictKind: 'untrusted_signer',
      phases: [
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
              label: 'Signer key authorized in trust root',
              ok: false,
              detail: 'untrusted signer',
            },
          ],
          error: 'untrusted signer',
        },
        {
          number: 8,
          key: 'afir_receipts',
          label: '8. AFiR Receipts',
          ok: false,
          passedChecks: 1,
          totalChecks: 2,
          checks: [
            {
              id: 'afir.AFIR-02',
              label: 'Receipt receipts/02.cbor signature',
              ok: false,
              detail: 'invalid digest',
            },
          ],
          error: 'receipt failure',
        },
        {
          number: 10,
          key: 'final_verdict',
          label: '10. Final verdict',
          ok: false,
          passedChecks: 0,
          totalChecks: 1,
          checks: [],
          error: 'Bundle rejected',
        },
      ],
    };

    const mixedSarif = JSON.parse(formatOvbSarif(mixedReport, 'audit.ovb')) as SarifLog;
    const results = mixedSarif.runs[0]?.results ?? [];
    expect(results).toHaveLength(3);
    expect(results[0]?.ruleId).toBe('3.6');
    expect(results[0]?.level).toBe('warning');
    expect(results[1]?.ruleId).toBe('afir.AFIR-02');
    expect(results[1]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'receipts/02.cbor',
    );
    expect(results[2]?.ruleId).toBe('phase.final_verdict');
    expect(results[2]?.message.text).toBe('Bundle rejected');
  });

  it('localizes CLI JSON check labels, details, phase errors, receipt errors, and report error when catalog is supplied', () => {
    const ptBrReport: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      locale: 'pt-BR',
      code: 'OVB_DIGEST_MISMATCH',
      params: { path: 'receipts/02.cbor' },
      error: 'digest BLAKE3 divergente em receipts/02.cbor',
      phases: [
        {
          number: 5,
          key: 'file_integrity',
          label: '5. Integridade de arquivos',
          ok: false,
          passedChecks: 1,
          totalChecks: 2,
          code: 'OVB_DIGEST_MISMATCH',
          params: { path: 'receipts/02.cbor' },
          error: 'digest BLAKE3 divergente em receipts/02.cbor',
          checks: [
            {
              id: '5.1',
              label: 'Integridade BLAKE3 de policy.cbor',
              ok: true,
              detail: null,
            },
            {
              id: '5.4',
              label: 'Digests BLAKE3 de todos os recibos conferem',
              ok: false,
              code: 'OVB_DIGEST_MISMATCH',
              params: { path: 'receipts/02.cbor' },
              detail: 'digest BLAKE3 divergente em receipts/02.cbor',
            },
          ],
        },
      ],
      receipts: [
        {
          index: 1,
          path: 'receipts/02.cbor',
          receiptId: 'AFIR-02',
          blake3Hex: 'e409f11c',
          expectedBlake3Hex: '5b20c88a',
          ok: false,
          code: 'OVB_RECEIPT_TAMPERED',
          params: { receipt_id: 'AFIR-02', path: 'receipts/02.cbor' },
          error: 'assinatura ML-DSA-65 inválida no recibo AFIR-02 (receipts/02.cbor)',
        },
      ],
    };

    // Without catalog: raw pt-BR strings are preserved verbatim.
    const rawCli = toCliOvbReport(ptBrReport);
    expect(rawCli.error).toBe('digest BLAKE3 divergente em receipts/02.cbor');
    expect(rawCli.phases[0]?.label).toBe('5. Integridade de arquivos');
    expect(rawCli.phases[0]?.error).toBe('digest BLAKE3 divergente em receipts/02.cbor');
    expect(rawCli.phases[0]?.checks[0]?.label).toBe('Integridade BLAKE3 de policy.cbor');
    expect(rawCli.phases[0]?.checks[1]?.detail).toBe(
      'digest BLAKE3 divergente em receipts/02.cbor',
    );
    expect(rawCli.receipts[0]?.error).toBe(
      'assinatura ML-DSA-65 inválida no recibo AFIR-02 (receipts/02.cbor)',
    );

    // With EN catalog (e.g. user switched UI from pt-BR to en-US after verification):
    const enCli = toCliOvbReport(ptBrReport, EN);
    expect(enCli.error).toBe(
      EN.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' }),
    );
    expect(enCli.phases[0]?.label).toBe(EN.app.ovb.phases.file_integrity);
    expect(enCli.phases[0]?.error).toBe(
      EN.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' }),
    );
    expect(enCli.phases[0]?.checks[0]?.label).toBe(EN.app.ovb.checks['5.1']);
    expect(enCli.phases[0]?.checks[0]?.detail).toBeNull();
    expect(enCli.phases[0]?.checks[1]?.label).toBe(EN.app.ovb.checks['5.4']);
    expect(enCli.phases[0]?.checks[1]?.detail).toBe(
      EN.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' }),
    );
    expect(enCli.receipts[0]?.error).toBe(
      EN.app.ovb.diagnostics.OVB_RECEIPT_TAMPERED({
        receipt_id: 'AFIR-02',
        path: 'receipts/02.cbor',
      }),
    );

    // With PT_PT catalog:
    const ptPtCli = toCliOvbReport(ptBrReport, PT_PT);
    expect(ptPtCli.phases[0]?.label).toBe(PT_PT.app.ovb.phases.file_integrity);
    expect(ptPtCli.phases[0]?.label).toContain('ficheiros');
    expect(ptPtCli.error).toBe(
      PT_PT.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' }),
    );
    expect(ptPtCli.receipts[0]?.error).toBe(
      PT_PT.app.ovb.diagnostics.OVB_RECEIPT_TAMPERED({
        receipt_id: 'AFIR-02',
        path: 'receipts/02.cbor',
      }),
    );
  });

  it('localizes SARIF v2.1.0 phase labels, check labels, details, and phase errors when catalog is supplied while preserving ruleIds', () => {
    const ptBrReport: OvbVerificationReport = {
      ...SAMPLE_REPORT,
      locale: 'pt-BR',
      phases: [
        {
          number: 5,
          key: 'file_integrity',
          label: '5. Integridade de arquivos',
          ok: false,
          passedChecks: 5,
          totalChecks: 6,
          code: 'OVB_DIGEST_MISMATCH',
          params: { path: 'receipts/02.cbor' },
          error: 'digest BLAKE3 divergente em receipts/02.cbor',
          checks: [
            {
              id: '5.4',
              label: 'Digests BLAKE3 de todos os recibos conferem',
              ok: false,
              code: 'OVB_DIGEST_MISMATCH',
              params: { path: 'receipts/02.cbor' },
              detail: 'digest BLAKE3 divergente em receipts/02.cbor',
            },
          ],
        },
        {
          number: 10,
          key: 'final_verdict',
          label: '10. Veredito final',
          ok: false,
          passedChecks: 0,
          totalChecks: 2,
          checks: [],
          code: 'OVB_BUNDLE_REJECTED',
          error: 'pacote rejeitado por falha de integridade ou autenticação',
        },
      ],
    };

    // Without catalog: raw pt-BR strings are preserved verbatim.
    const rawSarif = toOvbSarifLog(ptBrReport, 'audit.ovb');
    expect(rawSarif.runs[0]?.tool.driver.rules.map((r) => r.id)).toEqual([
      '5.4',
      'phase.final_verdict',
    ]);
    expect(rawSarif.runs[0]?.results[0]?.properties.phaseLabel).toBe('5. Integridade de arquivos');
    expect(rawSarif.runs[0]?.results[0]?.message.text).toBe(
      'Digests BLAKE3 de todos os recibos conferem: digest BLAKE3 divergente em receipts/02.cbor',
    );
    expect(rawSarif.runs[0]?.results[1]?.message.text).toBe(
      'pacote rejeitado por falha de integridade ou autenticação',
    );

    // With EN catalog via formatOvbSarif (auditor switched to en-US after verification):
    const enSarif = JSON.parse(formatOvbSarif(ptBrReport, 'audit.ovb', EN)) as SarifLog;
    expect(enSarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(enSarif.version).toBe('2.1.0');
    expect(enSarif.runs[0]?.tool.driver.rules.map((r) => r.id)).toEqual([
      '5.4',
      'phase.final_verdict',
    ]);
    expect(enSarif.runs[0]?.tool.driver.rules[0]?.shortDescription.text).toBe(
      EN.app.ovb.checks['5.4'],
    );
    expect(enSarif.runs[0]?.tool.driver.rules[1]?.shortDescription.text).toBe(
      EN.app.ovb.phases.final_verdict,
    );
    expect(enSarif.runs[0]?.results[0]?.ruleId).toBe('5.4');
    expect(enSarif.runs[0]?.results[0]?.properties.phaseLabel).toBe(
      EN.app.ovb.phases.file_integrity,
    );
    expect(enSarif.runs[0]?.results[0]?.message.text).toBe(
      `${EN.app.ovb.checks['5.4']}: ${EN.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' })}`,
    );
    expect(enSarif.runs[0]?.results[1]?.ruleId).toBe('phase.final_verdict');
    expect(enSarif.runs[0]?.results[1]?.properties.phaseLabel).toBe(
      EN.app.ovb.phases.final_verdict,
    );
    expect(enSarif.runs[0]?.results[1]?.message.text).toBe(
      EN.app.ovb.diagnostics.OVB_BUNDLE_REJECTED({}),
    );

    // With PT_PT catalog:
    const ptPtSarif = toOvbSarifLog(ptBrReport, 'audit.ovb', PT_PT);
    expect(ptPtSarif.runs[0]?.results[0]?.properties.phaseLabel).toBe(
      PT_PT.app.ovb.phases.file_integrity,
    );
    expect(ptPtSarif.runs[0]?.results[0]?.message.text).toBe(
      `${PT_PT.app.ovb.checks['5.4']}: ${PT_PT.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' })}`,
    );
  });

  describe('batch OVB report export (BatchReportJson & CSV)', () => {
    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    function makePassingReport(): OvbVerificationReport {
      return {
        ...SAMPLE_REPORT,
        ok: true,
        verdictKind: 'verified',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 44,
        totalChecks: 44,
        metadata: {
          ...SAMPLE_REPORT.metadata,
          receiptCount: 12,
        },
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
          report: SAMPLE_REPORT,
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
      vi.useFakeTimers();
      try {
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
        expect(revokeObjectURL).not.toHaveBeenCalled();

        vi.advanceTimersByTime(DEFAULT_OBJECT_URL_REVOKE_DELAY_MS);
        expect(revokeObjectURL).toHaveBeenCalledTimes(2);
      } finally {
        vi.useRealTimers();
      }
    });

    it('combines multi-bundle SARIF v2.1.0 findings with deduplicated rules and relative bundle URIs', () => {
      const untrustedReport: OvbVerificationReport = {
        ...SAMPLE_REPORT,
        verdictKind: 'untrusted_signer',
        phases: [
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
                label: 'Signer key authorized in trust root',
                ok: false,
                detail: 'untrusted signer',
              },
            ],
            error: 'untrusted signer',
          },
        ],
      };

      const entries: BatchOvbExportEntry[] = [
        {
          name: 'release-2026.12/core/01-auth.ovb',
          sizeBytes: 4096,
          status: 'verified',
          report: { ...makePassingReport(), phases: SAMPLE_REPORT.phases.slice(0, 1) },
          error: null,
        },
        {
          name: 'release-2026.12/core/02-billing.ovb',
          sizeBytes: 2048,
          status: 'failed',
          report: untrustedReport,
          error: 'untrusted signer',
        },
        {
          name: 'release-2026.12/edge/03-proxy.ovb',
          sizeBytes: 3072,
          status: 'failed',
          report: SAMPLE_REPORT,
          error: 'Digest mismatch',
        },
        {
          name: 'release-2026.12/edge/04-dup.ovb',
          sizeBytes: 3072,
          status: 'failed',
          report: SAMPLE_REPORT,
          error: 'Digest mismatch',
        },
        {
          name: 'release-2026.12/broken/05-empty.ovb',
          sizeBytes: 0,
          status: 'error',
          report: null,
          error: 'Empty file (0 bytes)',
        },
      ];

      const sarif = toBatchOvbSarifLog(entries);
      expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs).toHaveLength(1);

      const run = sarif.runs[0];
      expect(run?.tool.driver.name).toBe('arkhe-ovb-verifier');
      // Rules are deduplicated across bundles sharing file.receipt_04
      expect(run?.tool.driver.rules.map((r) => r.id)).toEqual([
        '3.6',
        'file.receipt_04',
        'bundle.error',
      ]);

      expect(run?.results).toHaveLength(4);
      expect(run?.results[0]?.level).toBe('warning');
      expect(run?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'release-2026.12/core/02-billing.ovb',
      );
      expect(run?.results[1]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'release-2026.12/edge/03-proxy.ovb',
      );
      expect(run?.results[2]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'release-2026.12/edge/04-dup.ovb',
      );
      expect(run?.results[3]?.ruleId).toBe('bundle.error');
      expect(run?.results[3]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'release-2026.12/broken/05-empty.ovb',
      );

      expect(run?.invocations[0]?.properties).toMatchObject({
        ok: false,
        total: 5,
        passed: 1,
        failed: 4,
      });

      const serialized = serializeBatchOvbReportToSarif(entries);
      expect(JSON.parse(serialized)).toEqual(sarif);
    });

    it('downloads batch SARIF v2.1.0 locally via Blob without network calls', () => {
      vi.useFakeTimers();
      try {
        const createObjectURL = vi.fn(() => 'blob:mock-batch-sarif');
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
            name: 'release-2026.12/core/02-billing.ovb',
            sizeBytes: 2048,
            status: 'failed',
            report: SAMPLE_REPORT,
            error: 'Digest mismatch',
          },
        ];

        const sarifRes = downloadBatchOvbReportSarif(entries);
        expect(sarifRes.filename).toBe(buildBatchOvbReportFilename('sarif'));
        expect(sarifRes.filename).toBe('arkhe-ovb-batch-report.sarif');
        const parsed = JSON.parse(sarifRes.sarif) as SarifLog;
        expect(parsed.version).toBe('2.1.0');
        expect(
          parsed.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
        ).toBe('release-2026.12/core/02-billing.ovb');

        expect(createObjectURL).toHaveBeenCalledTimes(1);
        expect(clickSpy).toHaveBeenCalledTimes(1);
        expect(revokeObjectURL).not.toHaveBeenCalled();

        vi.advanceTimersByTime(DEFAULT_OBJECT_URL_REVOKE_DELAY_MS);
        expect(revokeObjectURL).toHaveBeenCalledTimes(1);
      } finally {
        vi.useRealTimers();
      }
    });

    it('localizes bundle.error and propagates MessageCatalog to per-bundle findings in batch SARIF', () => {
      const structuredFailReport: OvbVerificationReport = {
        ...SAMPLE_REPORT,
        ok: false,
        verdictKind: 'integrity_violation',
        phases: [
          {
            number: 5,
            key: 'file_integrity',
            label: '5. File integrity',
            ok: false,
            passedChecks: 3,
            totalChecks: 4,
            checks: [
              {
                id: '5.4',
                label: 'All receipt BLAKE3 digests match',
                ok: false,
                code: 'OVB_DIGEST_MISMATCH',
                params: { path: 'receipts/02.cbor' },
                detail: 'BLAKE3 digest mismatch in receipts/02.cbor',
              },
            ],
            error: null,
          },
        ],
      };

      const entries: BatchOvbExportEntry[] = [
        {
          name: 'release-2026.12/edge/01-corrupt.ovb',
          sizeBytes: 1024,
          status: 'failed',
          report: structuredFailReport,
          error: null,
        },
        {
          name: 'release-2026.12/broken/02-unreadable.ovb',
          sizeBytes: 0,
          status: 'error',
          report: null,
          error: null,
        },
      ];

      // Default (PT_BR) and explicit PT_BR
      const defaultBatch = toBatchOvbSarifLog(entries);
      const ptBrBatch = JSON.parse(serializeBatchOvbReportToSarif(entries, PT_BR)) as SarifLog;
      expect(ptBrBatch).toEqual(defaultBatch);

      const ptBrRaw = JSON.stringify(ptBrBatch);
      expect(ptBrRaw).not.toContain('Bundle verification error');

      const ptBrRun = ptBrBatch.runs[0];
      const ptBrBundleRule = ptBrRun?.tool.driver.rules.find((r) => r.id === 'bundle.error');
      expect(ptBrBundleRule?.shortDescription.text).toBe(PT_BR.app.ovb.batch.sarifBundleError);

      const ptBrBundleResult = ptBrRun?.results.find((r) => r.ruleId === 'bundle.error');
      expect(ptBrBundleResult?.message.text).toBe(PT_BR.app.ovb.batch.sarifBundleError);
      expect(ptBrBundleResult?.properties.phaseLabel).toBe(PT_BR.app.ovb.batch.sarifBundleError);

      // Catalog propagated to toOvbSarifLog for structured report findings
      const ptBrCheckResult = ptBrRun?.results.find((r) => r.ruleId === '5.4');
      expect(ptBrCheckResult?.properties.phaseLabel).toBe(PT_BR.app.ovb.phases.file_integrity);
      expect(ptBrCheckResult?.message.text).toBe(
        `${PT_BR.app.ovb.checks['5.4']}: ${PT_BR.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/02.cbor' })}`,
      );

      // Explicit EN catalog
      const enBatch = toBatchOvbSarifLog(entries, EN);
      const enRun = enBatch.runs[0];
      expect(
        enRun?.tool.driver.rules.find((r) => r.id === 'bundle.error')?.shortDescription.text,
      ).toBe(EN.app.ovb.batch.sarifBundleError);
      expect(enRun?.results.find((r) => r.ruleId === 'bundle.error')?.properties.phaseLabel).toBe(
        EN.app.ovb.batch.sarifBundleError,
      );
      expect(enRun?.results.find((r) => r.ruleId === '5.4')?.properties.phaseLabel).toBe(
        EN.app.ovb.phases.file_integrity,
      );

      // Explicit PT_PT catalog
      const ptPtBatch = toBatchOvbSarifLog(entries, PT_PT);
      const ptPtRun = ptPtBatch.runs[0];
      expect(ptPtRun?.results.find((r) => r.ruleId === '5.4')?.properties.phaseLabel).toBe(
        PT_PT.app.ovb.phases.file_integrity,
      );
      expect(ptPtRun?.results.find((r) => r.ruleId === 'bundle.error')?.message.text).toBe(
        PT_PT.app.ovb.batch.sarifBundleError,
      );
    });
  });

  describe('downloadTextFile async ObjectURL revocation contract', () => {
    afterEach(() => {
      vi.useRealTimers();
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    });

    it('does not revoke ObjectURL synchronously and revokes after default 1000ms timer', () => {
      vi.useFakeTimers();
      const createObjectURL = vi.fn(() => 'blob:async-revoke-default');
      const revokeObjectURL = vi.fn();
      vi.stubGlobal('URL', {
        ...URL,
        createObjectURL,
        revokeObjectURL,
      });
      const clickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, 'click')
        .mockImplementation(() => undefined);

      downloadTextFile('report.json', '{"ok":true}', 'application/json;charset=utf-8');

      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).not.toHaveBeenCalled();

      vi.advanceTimersByTime(DEFAULT_OBJECT_URL_REVOKE_DELAY_MS - 1);
      expect(revokeObjectURL).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(revokeObjectURL).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:async-revoke-default');
    });

    it('respects custom revokeDelayMs option before calling URL.revokeObjectURL', () => {
      vi.useFakeTimers();
      const createObjectURL = vi.fn(() => 'blob:async-revoke-custom');
      const revokeObjectURL = vi.fn();
      vi.stubGlobal('URL', {
        ...URL,
        createObjectURL,
        revokeObjectURL,
      });
      vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

      downloadTextFile('custom.txt', 'hello', 'text/plain;charset=utf-8', { revokeDelayMs: 250 });

      expect(revokeObjectURL).not.toHaveBeenCalled();
      vi.advanceTimersByTime(249);
      expect(revokeObjectURL).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(revokeObjectURL).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:async-revoke-custom');
    });
  });

  it('resolveOvbEpistemicTau matches resolveOvbTau canonicalTau across all verdictKinds including untrusted_signer', () => {
    const cases: Array<{
      label: string;
      report: OvbVerificationReport;
      isTampered: boolean;
      expectedCanonicalTau: 'CONFIRMADO' | 'HIPÓTESE' | 'NÃO ENCONTRADO';
      expectedDegraded: boolean;
    }> = [
      {
        label: 'verified',
        report: { ...SAMPLE_REPORT, ok: true, verdictKind: 'verified', error: null },
        isTampered: false,
        expectedCanonicalTau: 'CONFIRMADO',
        expectedDegraded: false,
      },
      {
        label: 'untrusted_signer',
        report: { ...SAMPLE_REPORT, ok: false, verdictKind: 'untrusted_signer', error: null },
        isTampered: false,
        expectedCanonicalTau: 'HIPÓTESE',
        expectedDegraded: true,
      },
      {
        label: 'policy_violation',
        report: {
          ...SAMPLE_REPORT,
          ok: false,
          verdictKind: 'policy_violation',
          error: 'Política violada.',
        },
        isTampered: false,
        expectedCanonicalTau: 'HIPÓTESE',
        expectedDegraded: true,
      },
      {
        label: 'integrity_violation',
        report: {
          ...SAMPLE_REPORT,
          ok: false,
          verdictKind: 'integrity_violation',
          error: 'Integridade violada.',
        },
        isTampered: false,
        expectedCanonicalTau: 'NÃO ENCONTRADO',
        expectedDegraded: true,
      },
      {
        label: 'invalid_format',
        report: {
          ...SAMPLE_REPORT,
          ok: false,
          verdictKind: 'invalid_format',
          error: 'Formato inválido.',
        },
        isTampered: false,
        expectedCanonicalTau: 'NÃO ENCONTRADO',
        expectedDegraded: true,
      },
      {
        label: 'tampered',
        report: { ...SAMPLE_REPORT, ok: true, verdictKind: 'verified', error: null },
        isTampered: true,
        expectedCanonicalTau: 'NÃO ENCONTRADO',
        expectedDegraded: true,
      },
    ];

    for (const testCase of cases) {
      const legacyTau = resolveOvbTau(testCase.report, testCase.isTampered);
      const epistemicRecord = resolveOvbEpistemicTau(testCase.report, testCase.isTampered);

      expect(epistemicRecord.canonicalTau, testCase.label).toBe(testCase.expectedCanonicalTau);
      expect(legacyTau.tau, testCase.label).toBe(epistemicRecord.canonicalTau);
      expect(legacyTau.degraded, testCase.label).toBe(testCase.expectedDegraded);
      expect(isOvbEpistemicTauConsistent(legacyTau, epistemicRecord), testCase.label).toBe(true);
    }
  });
});
