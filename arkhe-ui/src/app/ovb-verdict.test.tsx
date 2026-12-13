import { describe, expect, it, vi } from 'vitest';
import { click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { OvbAuditConsole } from './OvbAuditConsole';
import { OvbMetadataCard } from './OvbMetadataCard';
import { formatOvbVerdict } from './ovb-verdict';
import { type OvbVerdictKind, type OvbVerificationReport, parseOvbReport } from './verify-protocol';

const SAMPLE_TAMPERED_JSON = JSON.stringify({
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
          label: 'Receipt AFIR-04 (receipts/04.cbor)',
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
    bundle_id: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmr_root: '1111111111111111111111111111111111111111111111111111111111111111',
    computed_mmr_root: '2222222222222222222222222222222222222222222222222222222222222222',
    wasm_digest: 'e21d99aa11223344556677889900aabbccddeeff001122334455667788994f80',
    policy_digest: '4444444444444444444444444444444444444444444444444444444444444444',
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

describe('OVB unified verdicts, technical details disclosure, and metadata digests', () => {
  it('OvbAuditConsole renders distinct localized copy and visual tones for all 5 verdicts', () => {
    const baseReport: OvbVerificationReport = parseOvbReport(SAMPLE_TAMPERED_JSON);
    const cases: Array<{
      ok: boolean;
      verdictKind: OvbVerdictKind;
      expectedSnippet: string;
      expectedClass: string;
      expectedTone: 'verified' | 'warning' | 'error';
    }> = [
      {
        ok: true,
        verdictKind: 'verified',
        expectedSnippet: 'Verified',
        expectedClass: 'ovb-pill--verified',
        expectedTone: 'verified',
      },
      {
        ok: false,
        verdictKind: 'untrusted_signer',
        expectedSnippet: 'Untrusted signer',
        expectedClass: 'ovb-pill--warning',
        expectedTone: 'warning',
      },
      {
        ok: false,
        verdictKind: 'invalid_format',
        expectedSnippet: 'Invalid file format',
        expectedClass: 'ovb-pill--error',
        expectedTone: 'error',
      },
      {
        ok: false,
        verdictKind: 'policy_violation',
        expectedSnippet: 'Policy violation',
        expectedClass: 'ovb-pill--error',
        expectedTone: 'error',
      },
      {
        ok: false,
        verdictKind: 'integrity_violation',
        expectedSnippet: 'Tampering detected',
        expectedClass: 'ovb-pill--error',
        expectedTone: 'error',
      },
    ];

    for (const c of cases) {
      const report: OvbVerificationReport = {
        ...baseReport,
        ok: c.ok,
        verdictKind: c.verdictKind,
      };
      const formatted = formatOvbVerdict(report, EN);
      expect(formatted.tone).toBe(c.expectedTone);
      expect(formatted.pillClass).toBe(c.expectedClass);
      expect(formatted.label).toContain(c.expectedSnippet);

      const { container } = render(
        <OvbAuditConsole
          report={report}
          bundleName="demo.ovb"
          verifying={false}
          isTampered={false}
          tamperedReceiptIndex={null}
          disabled={false}
          catalog={EN}
          onSimulateTamper={vi.fn()}
          onRestoreOriginal={vi.fn()}
        />,
      );

      const pill = container.querySelector<HTMLElement>('[data-testid="ovb-overall-verdict"]');
      expect(pill).not.toBeNull();
      expect(pill?.textContent).toContain(c.expectedSnippet);
      expect(pill?.className).toContain(c.expectedClass);
    }
  });

  it('OvbAuditConsole collapses machine diagnostic codes behind a Technical details disclosure toggle', () => {
    const report: OvbVerificationReport = parseOvbReport(SAMPLE_TAMPERED_JSON);
    const { container } = render(
      <OvbAuditConsole
        report={report}
        bundleName="demo.ovb"
        verifying={false}
        isTampered={true}
        tamperedReceiptIndex={3}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const toggles = container.querySelectorAll<HTMLButtonElement>('.ovb-diag-disclosure__trigger');
    const panels = container.querySelectorAll<HTMLElement>('.ovb-diag-disclosure__panel');
    expect(toggles.length).toBeGreaterThan(0);
    expect(panels.length).toBe(toggles.length);

    // Collapsed by default, yet machine code remains accessible in the DOM
    expect(toggles[0]?.getAttribute('aria-expanded')).toBe('false');
    expect(panels[0]?.hidden).toBe(true);
    expect(panels[0]?.textContent).toContain('OVB_DIGEST_MISMATCH');

    // Clicking toggle expands the panel
    click(toggles[0] as HTMLElement);
    expect(toggles[0]?.getAttribute('aria-expanded')).toBe('true');
    expect(panels[0]?.hidden).toBe(false);
  });

  it('OvbMetadataCard formats wasmDigest with blake3: prefix instead of sha256:', () => {
    const report: OvbVerificationReport = parseOvbReport(SAMPLE_TAMPERED_JSON);
    const { container } = render(
      <OvbMetadataCard
        metadata={report.metadata}
        copiedKey={null}
        catalog={EN}
        formatBundleSize={(bytes) => `${bytes} B`}
        onCopy={vi.fn()}
      />,
    );

    const wasmField = container.querySelector<HTMLElement>('[data-testid="ovb-meta-wasm-digest"]');
    expect(wasmField).not.toBeNull();
    expect(wasmField?.textContent).toContain('blake3:');
    expect(wasmField?.textContent).not.toContain('sha256:');
  });
});
