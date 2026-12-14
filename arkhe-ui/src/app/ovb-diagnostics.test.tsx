import { describe, expect, it, vi } from 'vitest';
import { render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { OvbAuditConsole } from './OvbAuditConsole';
import { OvbMetadataCard } from './OvbMetadataCard';
import { OvbPhaseAccordion } from './OvbPhaseAccordion';
import { resolveOvbCheckLabel, resolveOvbDiagnostic } from './ovb-diagnostics';
import { resolveOvbPhaseLabel } from './ovb-phase-label';
import { type OvbVerdictKind, type OvbVerificationReport, parseOvbReport } from './verify-protocol';

const TAMPERED_RAW_JSON = JSON.stringify({
  ok: false,
  verdict_kind: 'integrity_violation',
  passed_phases: 6,
  total_phases: 10,
  passed_checks: 40,
  total_checks: 45,
  code: 'OVB_DIGEST_MISMATCH',
  params: {
    path: 'receipts/04.cbor',
    expected: 'aaaaaaaaaaaaaaaa',
    actual: 'bbbbbbbbbbbbbbbb',
  },
  error:
    'BLAKE3 digest mismatch on receipts/04.cbor: expected aaaaaaaaaaaaaaaa, got bbbbbbbbbbbbbbbb',
  phases: [
    {
      number: 5,
      key: 'file_integrity',
      label: '5. File integrity',
      ok: false,
      passed_checks: 4,
      total_checks: 6,
      code: 'OVB_DIGEST_MISMATCH',
      params: {
        path: 'receipts/04.cbor',
        expected: 'aaaaaaaaaaaaaaaa',
        actual: 'bbbbbbbbbbbbbbbb',
      },
      error: 'BLAKE3 digest mismatch on receipts/04.cbor',
      checks: [
        {
          id: '5.1',
          label: 'BLAKE3 integrity of policy.cbor',
          ok: true,
          detail: null,
        },
        {
          id: '5.4',
          label: 'BLAKE3 digests of all receipts match',
          ok: false,
          code: 'OVB_DIGEST_MISMATCH',
          params: { path: 'receipts/04.cbor' },
          detail: 'BLAKE3 digest mismatch on receipts/04.cbor',
        },
      ],
    },
    {
      number: 8,
      key: 'afir_receipts',
      label: '8. AFiR Receipts',
      ok: false,
      passed_checks: 11,
      total_checks: 12,
      code: 'OVB_RECEIPT_TAMPERED',
      params: { receipt_id: 'AFIR-04', path: 'receipts/04.cbor' },
      error: 'Invalid ML-DSA-65 signature on receipt AFIR-04 (receipts/04.cbor)',
      checks: [
        {
          id: '8.4',
          label: 'Receipt AFIR-04 (receipts/04.cbor): CBOR + ML-DSA-65 + BLAKE3',
          ok: false,
          code: 'OVB_RECEIPT_TAMPERED',
          params: { receipt_id: 'AFIR-04', path: 'receipts/04.cbor' },
          detail: 'Invalid ML-DSA-65 signature on receipt AFIR-04 (receipts/04.cbor)',
        },
      ],
    },
  ],
  metadata: {
    format_version: 2,
    bundle_id: 'abcdef0123456789',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmr_root: '1111111111111111',
    computed_mmr_root: '2222222222222222',
    wasm_digest: '3333333333333333',
    policy_digest: '4444444444444444',
    receipt_count: 12,
    archive_bytes: 4096,
  },
  receipts: [
    {
      index: 3,
      path: 'receipts/04.cbor',
      receipt_id: 'AFIR-04',
      blake3_hex: 'bbbbbbbbbbbbbbbb',
      expected_blake3_hex: 'aaaaaaaaaaaaaaaa',
      ok: false,
      code: 'OVB_RECEIPT_TAMPERED',
      params: { receipt_id: 'AFIR-04', path: 'receipts/04.cbor' },
      error: 'Invalid ML-DSA-65 signature on receipt AFIR-04 (receipts/04.cbor)',
    },
  ],
});

describe('OVB structured diagnostics and localization', () => {
  it('parseOvbReport preserves structured code and params on report, phases, checks, and receipts', () => {
    const parsed = parseOvbReport(TAMPERED_RAW_JSON);
    expect(parsed.code).toBe('OVB_DIGEST_MISMATCH');
    expect(parsed.params?.path).toBe('receipts/04.cbor');
    expect(parsed.phases[0]?.code).toBe('OVB_DIGEST_MISMATCH');
    expect(parsed.phases[0]?.checks[0]?.code).toBeUndefined();
    expect(parsed.phases[0]?.checks[1]?.code).toBe('OVB_DIGEST_MISMATCH');
    expect(parsed.phases[0]?.checks[1]?.params?.path).toBe('receipts/04.cbor');
    expect(parsed.receipts[0]?.code).toBe('OVB_RECEIPT_TAMPERED');
    expect(parsed.receipts[0]?.params?.receipt_id).toBe('AFIR-04');
  });

  it('resolveOvbPhaseLabel wraps unmapped canonical English labels in <LangText lang="en">', () => {
    const resolved = resolveOvbPhaseLabel(
      { key: 'unknown_future_phase', label: '11. Future verification phase' },
      0,
      PT_BR,
    );
    expect(resolved.isFallback).toBe(true);
    expect(resolved.text).toBe('11. Future verification phase');
    const { container } = render(<div>{resolved.node}</div>);
    const span = container.querySelector('[lang="en"]');
    expect(span).not.toBeNull();
    expect(span?.textContent).toBe('11. Future verification phase');
    expect(container.querySelector('[lang="pt-BR"]')).toBeNull();
  });

  it('resolveOvbCheckLabel and resolveOvbDiagnostic localize across en, pt-BR, and pt-PT with <LangText lang="en"> fallback', () => {
    const check = {
      id: '5.4',
      label: 'BLAKE3 digests of all receipts match',
      code: 'OVB_DIGEST_MISMATCH',
      params: { path: 'receipts/04.cbor' },
    };
    expect(resolveOvbCheckLabel(check, EN).text).toBe('BLAKE3 digests of all receipts match');
    expect(resolveOvbCheckLabel(check, PT_BR).text).toBe(
      'Resumos BLAKE3 de todos os recibos conferem',
    );
    expect(resolveOvbCheckLabel(check, PT_PT).text).toBe(
      'Resumos BLAKE3 de todos os recibos conferem',
    );

    const receiptCheck = {
      id: '8.4',
      label: 'Receipt AFIR-04 (receipts/04.cbor): CBOR + ML-DSA-65 + BLAKE3',
      code: 'OVB_RECEIPT_TAMPERED',
      params: { receipt_id: 'AFIR-04', path: 'receipts/04.cbor' },
    };
    expect(resolveOvbCheckLabel(receiptCheck, EN).text).toContain('Receipt AFIR-04');
    expect(resolveOvbCheckLabel(receiptCheck, PT_BR).text).toContain('Recibo AFIR-04');
    expect(resolveOvbCheckLabel(receiptCheck, PT_PT).text).toContain('Recibo AFIR-04');

    const diagEn = resolveOvbDiagnostic(
      { code: 'OVB_DIGEST_MISMATCH', params: { path: 'receipts/04.cbor' } },
      EN,
    );
    const diagBr = resolveOvbDiagnostic(
      { code: 'OVB_DIGEST_MISMATCH', params: { path: 'receipts/04.cbor' } },
      PT_BR,
    );
    const diagBrMissing = resolveOvbDiagnostic(
      { code: 'OVB_FILE_MISSING_IN_ZIP', params: { path: 'policy.cbor' } },
      PT_BR,
    );
    expect(diagEn?.text).toBe('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(diagEn?.code).toBe('OVB_DIGEST_MISMATCH');
    expect(diagBr?.text).toBe('Resumo BLAKE3 divergente em receipts/04.cbor');
    expect(diagBrMissing?.text).toBe(
      PT_BR.app.ovb.diagnostics.OVB_FILE_MISSING_IN_ZIP({ path: 'policy.cbor' }),
    );

    // Unknown code falls back to canonical English wrapped in <LangText lang="en">.
    const fallback = resolveOvbDiagnostic(
      { code: 'OVB_FUTURE_CODE', message: 'Future canonical English diagnostic' },
      PT_BR,
    );
    expect(fallback?.isFallback).toBe(true);
    expect(fallback?.code).toBe('OVB_FUTURE_CODE');
    const { container } = render(<div>{fallback?.node}</div>);
    expect(container.querySelector('[lang="en"]')?.textContent).toBe(
      'Future canonical English diagnostic',
    );
  });

  it('OvbPhaseAccordion renders localized checks, diagnostics, and code pills in EN and PT_BR', () => {
    const report: OvbVerificationReport = parseOvbReport(TAMPERED_RAW_JSON);
    const { container: enContainer } = render(
      <OvbPhaseAccordion
        phases={report.phases}
        receipts={report.receipts}
        receiptCount={report.metadata.receiptCount}
        expandedPhases={new Set([5, 8])}
        failedOnlyReceipts={false}
        copiedKey={null}
        catalog={EN}
        onTogglePhase={vi.fn()}
        onToggleFailedOnly={vi.fn()}
        onCopy={vi.fn()}
      />,
    );

    const enText = enContainer.textContent ?? '';
    expect(enText).toContain('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(enText).toContain('OVB_DIGEST_MISMATCH');
    expect(enText).toContain('Invalid ML-DSA-65 signature on receipt AFIR-04');
    expect(enText).toContain('OVB_RECEIPT_TAMPERED');
    expect(enText).not.toMatch(/assinatura|recibo|divergente|arquivo/i);

    const { container: ptBrContainer } = render(
      <OvbPhaseAccordion
        phases={report.phases}
        receipts={report.receipts}
        receiptCount={report.metadata.receiptCount}
        expandedPhases={new Set([5, 8])}
        failedOnlyReceipts={false}
        copiedKey={null}
        catalog={PT_BR}
        onTogglePhase={vi.fn()}
        onToggleFailedOnly={vi.fn()}
        onCopy={vi.fn()}
      />,
    );

    const ptBrText = ptBrContainer.textContent ?? '';
    expect(ptBrText).toContain('Resumo BLAKE3 divergente em receipts/04.cbor');
    expect(ptBrText).toContain('Assinatura ML-DSA-65 inválida no recibo AFIR-04');
    expect(ptBrText).toContain(PT_BR.app.ovb.phases.file_integrity);
  });

  it('OvbPhaseAccordion localizes known diagnostics in pt-BR and wraps unmapped English fallbacks in <LangText lang="en">', () => {
    const report: OvbVerificationReport = parseOvbReport(TAMPERED_RAW_JSON);
    const reportWithUnmapped: OvbVerificationReport = {
      ...report,
      phases: [
        ...report.phases,
        {
          number: 6,
          key: 'wasm_digest',
          label: '6. WASM Digest',
          ok: false,
          passedChecks: 0,
          totalChecks: 1,
          error: 'Unmapped raw WASM phase failure',
          checks: [
            {
              id: '6.99',
              label: 'Unmapped experimental check',
              ok: false,
              detail: 'Unmapped raw check detail',
            },
          ],
        },
      ],
      receipts: [
        ...report.receipts,
        {
          index: 4,
          path: 'receipts/05.cbor',
          receiptId: 'AFIR-05',
          blake3Hex: 'c'.repeat(64),
          expectedBlake3Hex: 'd'.repeat(64),
          ok: false,
          error: 'Unmapped raw receipt engine error',
        },
      ],
    };

    const { container } = render(
      <OvbPhaseAccordion
        phases={reportWithUnmapped.phases}
        receipts={reportWithUnmapped.receipts}
        receiptCount={reportWithUnmapped.metadata.receiptCount}
        expandedPhases={new Set([5, 6, 8])}
        failedOnlyReceipts={false}
        copiedKey={null}
        catalog={PT_BR}
        onTogglePhase={vi.fn()}
        onToggleFailedOnly={vi.fn()}
        onCopy={vi.fn()}
      />,
    );

    const text = container.textContent ?? '';
    expect(text).toContain('Resumo BLAKE3 divergente em receipts/04.cbor');
    expect(text).toContain('Assinatura ML-DSA-65 inválida no recibo AFIR-04');
    expect(text).toContain('5. Integridade de arquivos');

    const langSpans = Array.from(container.querySelectorAll('[data-slot="lang-text"][lang="en"]'));
    const langTexts = langSpans.map((el) => el.textContent);
    expect(langTexts).toContain('Unmapped raw WASM phase failure');
    expect(langTexts).toContain('Unmapped experimental check');
    expect(langTexts).toContain('Unmapped raw check detail');
    expect(langTexts).toContain('Unmapped raw receipt engine error');
  });

  it('OvbAuditConsole renders localized phase and receipt diagnostics with code pills', () => {
    const report: OvbVerificationReport = parseOvbReport(TAMPERED_RAW_JSON);
    const { container } = render(
      <OvbAuditConsole
        report={report}
        bundleName="demo.ovb"
        verifying={false}
        tamperedReceiptIndex={3}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const text = container.textContent ?? '';
    expect(text).toContain('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(text).toContain('OVB_DIGEST_MISMATCH');
    expect(text).toContain('Invalid ML-DSA-65 signature on receipt AFIR-04');
    expect(text).toContain('OVB_RECEIPT_TAMPERED');

    // Primary error text omits inline uppercase diagnostic codes while keeping them in secondary ref badges.
    const phaseErrorText = container.querySelector('[data-testid="ovb-phase-5-error-text"]');
    const phaseCodeBadge = container.querySelector('[data-testid="ovb-phase-5-code"]');
    expect(phaseErrorText?.textContent).toBe('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(phaseErrorText?.textContent).not.toMatch(/OVB_[A-Z_]+/);
    expect(phaseCodeBadge?.textContent).toBe('OVB_DIGEST_MISMATCH');

    const checkDetail = container.querySelector('[data-testid="ovb-check-5.4-detail"]');
    const checkCode = container.querySelector('[data-testid="ovb-check-5.4-code"]');
    expect(checkDetail?.textContent).toBe('BLAKE3 digest mismatch on receipts/04.cbor');
    expect(checkDetail?.textContent).not.toMatch(/OVB_[A-Z_]+/);
    expect(checkCode?.textContent).toBe('OVB_DIGEST_MISMATCH');

    const receiptError = container.querySelector('[data-testid="ovb-receipt-error-3"]');
    const receiptCode = container.querySelector('[data-testid="ovb-receipt-code-3"]');
    expect(receiptError?.textContent).toBe(
      'Invalid ML-DSA-65 signature on receipt AFIR-04 (receipts/04.cbor)',
    );
    expect(receiptError?.textContent).not.toMatch(/OVB_[A-Z_]+/);
    expect(receiptCode?.textContent).toBe('OVB_RECEIPT_TAMPERED');
  });

  it('OvbAuditConsole renders distinct localized verdict labels, callouts, and tones for all five verdict kinds', () => {
    const baseReport = parseOvbReport(TAMPERED_RAW_JSON);
    const cases: ReadonlyArray<{
      kind: OvbVerdictKind;
      ok: boolean;
      expectedTone: string;
      expectedPill: string;
      expectedTitle: string;
      expectedDescription: string;
    }> = [
      {
        kind: 'verified',
        ok: true,
        expectedTone: 'verified',
        expectedPill: EN.app.ovb.verdictPassed(10, 10, 45, 45),
        expectedTitle: EN.app.ovb.verdicts.verified.title,
        expectedDescription: EN.app.ovb.verdicts.verified.description,
      },
      {
        kind: 'untrusted_signer',
        ok: false,
        expectedTone: 'warning',
        expectedPill: EN.app.ovb.verdictUntrustedSigner(9, 10, 42, 45),
        expectedTitle: EN.app.ovb.verdicts.untrusted_signer.title,
        expectedDescription: EN.app.ovb.verdicts.untrusted_signer.description,
      },
      {
        kind: 'invalid_format',
        ok: false,
        expectedTone: 'invalid',
        expectedPill: EN.app.ovb.verdictInvalidFormat(1, 10, 4, 45),
        expectedTitle: EN.app.ovb.verdicts.invalid_format.title,
        expectedDescription: EN.app.ovb.verdicts.invalid_format.description,
      },
      {
        kind: 'policy_violation',
        ok: false,
        expectedTone: 'policy',
        expectedPill: EN.app.ovb.verdictPolicyViolation(8, 10, 41, 45),
        expectedTitle: EN.app.ovb.verdicts.policy_violation.title,
        expectedDescription: EN.app.ovb.verdicts.policy_violation.description,
      },
      {
        kind: 'integrity_violation',
        ok: false,
        expectedTone: 'error',
        expectedPill: EN.app.ovb.verdictFailed(6, 10, 40, 45),
        expectedTitle: EN.app.ovb.verdicts.integrity_violation.title,
        expectedDescription: EN.app.ovb.verdicts.integrity_violation.description,
      },
    ];

    const phaseCounts: Record<OvbVerdictKind, [number, number]> = {
      verified: [10, 45],
      untrusted_signer: [9, 42],
      invalid_format: [1, 4],
      policy_violation: [8, 41],
      integrity_violation: [6, 40],
    };

    for (const testCase of cases) {
      const [passedPhases, passedChecks] = phaseCounts[testCase.kind];
      const report: OvbVerificationReport = {
        ...baseReport,
        ok: testCase.ok,
        verdictKind: testCase.kind,
        passedPhases,
        totalPhases: 10,
        passedChecks,
        totalChecks: 45,
      };
      const { container } = render(
        <OvbAuditConsole
          report={report}
          bundleName="demo.ovb"
          verifying={false}
          tamperedReceiptIndex={null}
          disabled={false}
          catalog={EN}
          onSimulateTamper={vi.fn()}
          onRestoreOriginal={vi.fn()}
        />,
      );

      const pill = container.querySelector('[data-testid="ovb-overall-verdict"]');
      expect(pill?.getAttribute('data-verdict-kind')).toBe(testCase.kind);
      expect(pill?.getAttribute('data-verdict-tone')).toBe(testCase.expectedTone);
      expect(pill?.textContent).toContain(testCase.expectedPill);

      const callout = container.querySelector('[data-testid="ovb-verdict-callout"]');
      expect(callout?.getAttribute('data-verdict-kind')).toBe(testCase.kind);
      expect(callout?.getAttribute('data-verdict-tone')).toBe(testCase.expectedTone);
      expect(
        container.querySelector('[data-testid="ovb-verdict-callout-title"]')?.textContent,
      ).toBe(testCase.expectedTitle);
      expect(
        container.querySelector('[data-testid="ovb-verdict-callout-description"]')?.textContent,
      ).toBe(testCase.expectedDescription);
    }
  });

  it('OvbMetadataCard labels wasmDigest with blake3: instead of sha256:', () => {
    const report: OvbVerificationReport = parseOvbReport(TAMPERED_RAW_JSON);
    const { container } = render(
      <OvbMetadataCard
        metadata={{
          ...report.metadata,
          wasmDigest: 'e21d9a04c8b7f312e5a901c4d8e7f2a1b6c3d9e0f4a2b8c1d7e3f5a9b0c24f80',
        }}
        copiedKey={null}
        catalog={EN}
        formatBundleSize={(bytes) => `${bytes} B`}
        onCopy={vi.fn()}
      />,
    );

    const wasmDigest = container.querySelector('[data-testid="ovb-meta-wasm-digest"]');
    expect(wasmDigest?.textContent).toBe('blake3:e21d…4f80');
    expect(wasmDigest?.textContent).not.toContain('sha256:');
  });

  it('resolves all structured OVB diagnostic codes formerly covered by Portuguese regex fallbacks across EN, PT_BR, and PT_PT', () => {
    const samples: ReadonlyArray<{
      code: string;
      params?: Record<string, string>;
      enExpected: string;
      ptBrExpected: string;
      ptPtExpected: string;
    }> = [
      {
        code: 'OVB_MANIFEST_FILE_DIGEST_INVALID',
        params: { path: 'policy.cbor' },
        enExpected: "Invalid BLAKE3 digest for 'policy.cbor'",
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_MANIFEST_FILE_DIGEST_INVALID({
          path: 'policy.cbor',
        }),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_MANIFEST_FILE_DIGEST_INVALID({
          path: 'policy.cbor',
        }),
      },
      {
        code: 'OVB_MANIFEST_FILE_DIGEST_INVALID',
        params: { path: 'receipts/01.cbor', reason: 'invalid hex' },
        enExpected: "Invalid BLAKE3 digest for 'receipts/01.cbor': invalid hex",
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_MANIFEST_FILE_DIGEST_INVALID({
          path: 'receipts/01.cbor',
          reason: 'invalid hex',
        }),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_MANIFEST_FILE_DIGEST_INVALID({
          path: 'receipts/01.cbor',
          reason: 'invalid hex',
        }),
      },
      {
        code: 'OVB_POLICY_CBOR_INVALID',
        enExpected: EN.app.ovb.diagnostics.OVB_POLICY_CBOR_INVALID({}),
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_POLICY_CBOR_INVALID({}),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_POLICY_CBOR_INVALID({}),
      },
      {
        code: 'OVB_WASM_HEADER_INVALID',
        enExpected: EN.app.ovb.diagnostics.OVB_WASM_HEADER_INVALID({}),
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_WASM_HEADER_INVALID({}),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_WASM_HEADER_INVALID({}),
      },
      {
        code: 'OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS',
        enExpected: 'Archive size is out of allowed bounds',
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS({}),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS({}),
      },
      {
        code: 'OVB_INVALID_ZIP',
        params: { reason: 'Could not find central directory end' },
        enExpected: EN.app.ovb.diagnostics.OVB_INVALID_ZIP({
          reason: 'Could not find central directory end',
        }),
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_INVALID_ZIP({
          reason: 'Could not find central directory end',
        }),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_INVALID_ZIP({
          reason: 'Could not find central directory end',
        }),
      },
      {
        code: 'OVB_ENTRY_COUNT_OUT_OF_BOUNDS',
        enExpected: 'ZIP entry count is out of allowed bounds',
        ptBrExpected: PT_BR.app.ovb.diagnostics.OVB_ENTRY_COUNT_OUT_OF_BOUNDS({}),
        ptPtExpected: PT_PT.app.ovb.diagnostics.OVB_ENTRY_COUNT_OUT_OF_BOUNDS({}),
      },
    ];

    for (const sample of samples) {
      const enResolved = resolveOvbDiagnostic({ code: sample.code, params: sample.params }, EN);
      const ptBrResolved = resolveOvbDiagnostic(
        { code: sample.code, params: sample.params },
        PT_BR,
      );
      const ptPtResolved = resolveOvbDiagnostic(
        { code: sample.code, params: sample.params },
        PT_PT,
      );

      expect(enResolved?.isFallback).toBe(false);
      expect(enResolved?.code).toBe(sample.code);
      expect(enResolved?.text).toBe(sample.enExpected);
      expect(enResolved?.text).not.toMatch(/inválido|pacote|entradas|limites|vazio/i);
      expect(ptBrResolved?.text).toBe(sample.ptBrExpected);
      expect(ptPtResolved?.text).toBe(sample.ptPtExpected);
    }

    // Without a structured code, raw messages are treated as verbatim fallbacks (no regex rewriting).
    const uncoded = resolveOvbDiagnostic({ message: 'tamanho do pacote fora dos limites' }, EN);
    expect(uncoded?.isFallback).toBe(true);
    expect(uncoded?.text).toBe('tamanho do pacote fora dos limites');
  });

  it('resolves docsUrl for known OVB_* codes and falls back safely for unknown or non-OVB codes', async () => {
    const { DOCS_URLS, getOvbDiagnosticDocsUrl, OVB_DIAGNOSTIC_DOCS_URLS } = await import(
      './docs-links'
    );
    const known = resolveOvbDiagnostic(
      { code: 'OVB_DIGEST_MISMATCH', params: { path: 'receipts/04.cbor' } },
      EN,
    );
    expect(known?.docsUrl).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_DIGEST_MISMATCH);
    expect(known?.docsUrl?.startsWith(`${DOCS_URLS.ovbSpec}#`)).toBe(true);

    const check = resolveOvbCheckLabel(
      {
        id: '5.4',
        label: 'BLAKE3 digests of all receipts match',
        code: 'OVB_DIGEST_MISMATCH',
        params: { path: 'receipts/04.cbor' },
      },
      PT_BR,
    );
    expect(check.docsUrl).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_DIGEST_MISMATCH);

    const futureOvb = resolveOvbDiagnostic(
      { code: 'OVB_FUTURE_UNKNOWN_CODE', message: 'Future diagnostic' },
      EN,
    );
    expect(futureOvb?.docsUrl).toBe(DOCS_URLS.ovbSpec);

    const noCode = resolveOvbDiagnostic({ message: 'Plain diagnostic without code' }, EN);
    expect(noCode?.docsUrl).toBeUndefined();

    expect(getOvbDiagnosticDocsUrl('OVB_FUTURE_CODE')).toBe(DOCS_URLS.ovbSpec);
    expect(getOvbDiagnosticDocsUrl('OTHER_ERROR')).toBe(DOCS_URLS.index);
    expect(getOvbDiagnosticDocsUrl(null)).toBe(DOCS_URLS.index);

    // Every localized OVB diagnostic code has an explicit anchor in OVB_DIAGNOSTIC_DOCS_URLS.
    for (const code of Object.keys(PT_BR.app.ovb.diagnostics)) {
      expect(Object.hasOwn(OVB_DIAGNOSTIC_DOCS_URLS, code), `Missing docs anchor for ${code}`).toBe(
        true,
      );
    }
  });

  it('OvbAuditConsole exports SARIF localized in the active UI catalog when switching language', async () => {
    const capturedBlobs: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      capturedBlobs.push(blob);
      return 'blob:mock-sarif';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { ...URL, createObjectURL, revokeObjectURL });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    try {
      const report = parseOvbReport(TAMPERED_RAW_JSON);

      const { container: enContainer } = render(
        <OvbAuditConsole
          report={report}
          bundleName="audit.ovb"
          verifying={false}
          tamperedReceiptIndex={3}
          disabled={false}
          catalog={EN}
          onSimulateTamper={vi.fn()}
          onRestoreOriginal={vi.fn()}
        />,
      );
      (enContainer.querySelector('[data-testid="btn-export-sarif"]') as HTMLElement).click();
      expect(capturedBlobs).toHaveLength(1);
      const enSarif = JSON.parse(await (capturedBlobs[0] as Blob).text());
      expect(enSarif.runs[0].results[0].properties.phaseLabel).toBe(
        EN.app.ovb.phases.file_integrity,
      );
      expect(enSarif.runs[0].results[0].message.text).toBe(
        `${EN.app.ovb.checks['5.4']}: ${EN.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/04.cbor' })}`,
      );

      const { container: ptPtContainer } = render(
        <OvbAuditConsole
          report={report}
          bundleName="audit.ovb"
          verifying={false}
          tamperedReceiptIndex={3}
          disabled={false}
          catalog={PT_PT}
          onSimulateTamper={vi.fn()}
          onRestoreOriginal={vi.fn()}
        />,
      );
      (ptPtContainer.querySelector('[data-testid="btn-export-sarif"]') as HTMLElement).click();
      expect(capturedBlobs).toHaveLength(2);
      const ptPtSarif = JSON.parse(await (capturedBlobs[1] as Blob).text());
      expect(ptPtSarif.runs[0].results[0].properties.phaseLabel).toBe(
        PT_PT.app.ovb.phases.file_integrity,
      );
      expect(ptPtSarif.runs[0].results[0].message.text).toBe(
        `${PT_PT.app.ovb.checks['5.4']}: ${PT_PT.app.ovb.diagnostics.OVB_DIGEST_MISMATCH({ path: 'receipts/04.cbor' })}`,
      );
    } finally {
      clickSpy.mockRestore();
      vi.unstubAllGlobals();
    }
  });
});
