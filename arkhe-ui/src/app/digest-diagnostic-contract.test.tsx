import {
  DEFAULT_DIGEST_FEEDBACK_MS,
  Digest,
  isCanonicalNonPlaceholderSha256Digest,
  isPlaceholderSha256Digest,
  LiveAnnouncerProvider,
  LocaleProvider,
} from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { SupportedLocale } from '../i18n/types';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { OvbAuditConsole } from './OvbAuditConsole';
import { OvbPhaseAccordion } from './OvbPhaseAccordion';
import { TrustRootProvider } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { TrustRootsView } from './TrustRootsView';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { VERIFIER_A11Y_TEST_IDS } from './verification/shared-ui';
import type { VerifyApi } from './verify-adapter';
import { type OvbVerificationReport, parseOvbReport } from './verify-protocol';

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

const FULL_ACTUAL = 'b'.repeat(64);
const FULL_EXPECTED = 'a'.repeat(64);
const FULL_BUNDLE_ID = 'c'.repeat(64);
const FULL_MMR = 'd'.repeat(64);
const FULL_COMPUTED_MMR = 'e'.repeat(64);

const SAMPLE_OVB_REPORT: OvbVerificationReport = parseOvbReport(
  JSON.stringify({
    ok: false,
    verdict_kind: 'integrity_violation',
    passed_phases: 8,
    total_phases: 10,
    passed_checks: 40,
    total_checks: 45,
    code: 'OVB_DIGEST_MISMATCH',
    params: { path: 'receipts/04.cbor' },
    error: 'BLAKE3 digest mismatch on receipts/04.cbor',
    phases: [
      {
        number: 5,
        key: 'file_integrity',
        label: '5. File integrity',
        ok: false,
        passed_checks: 4,
        total_checks: 6,
        code: 'OVB_DIGEST_MISMATCH',
        params: { path: 'receipts/04.cbor' },
        error: 'BLAKE3 digest mismatch on receipts/04.cbor',
        checks: [
          {
            id: '5.4',
            label: 'BLAKE3 digests of all receipts match',
            ok: false,
            code: 'OVB_FUTURE_UNMAPPED',
            detail: 'Raw canonical English check detail',
          },
        ],
      },
    ],
    metadata: {
      format_version: 2,
      bundle_id: FULL_BUNDLE_ID,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmr_root: FULL_MMR,
      computed_mmr_root: FULL_COMPUTED_MMR,
      wasm_digest: '1'.repeat(64),
      policy_digest: '2'.repeat(64),
      receipt_count: 1,
      archive_bytes: 4096,
    },
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receipt_id: 'AFIR-04',
        blake3_hex: FULL_ACTUAL,
        expected_blake3_hex: FULL_EXPECTED,
        ok: false,
        code: 'OVB_RECEIPT_TAMPERED',
        params: { receipt_id: 'AFIR-04', path: 'receipts/04.cbor' },
        error: 'Invalid ML-DSA-65 signature on receipt AFIR-04 (receipts/04.cbor)',
      },
    ],
  }),
);

const GGUF_MODEL_WITH_ERRORS: GgufSessionModel = {
  id: '/models/corrupt.gguf',
  inspection: {
    path: '/models/corrupt.gguf',
    bytes: 16 * 1024 * 1024,
    digest_hex: '11'.repeat(32),
    header: {
      ok: false,
      magic_ok: false,
      available_bytes: 16 * 1024 * 1024,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      error: 'Invalid GGUF magic header',
    },
    metadata_entries: [],
    metadata_truncated: false,
    metadata_error: 'Unexpected EOF while reading metadata',
  },
  attestationReport: {
    ok: false,
    header: {
      ok: false,
      magic_ok: false,
      available_bytes: 16 * 1024 * 1024,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      error: 'Invalid GGUF magic header',
    },
    model_digest_hex: '11'.repeat(32),
    declared_payload_digest_hex: '22'.repeat(32),
    link: {
      ok: false,
      expected_hex: '22'.repeat(32),
      computed_hex: '11'.repeat(32),
      error: 'Digest mismatch',
    },
    payload_is_model: true,
    binding_mode: 'full_payload',
    attestation: {
      ok: false,
      sha256: false,
      signature: false,
      inclusion: true,
      quorum: true,
      error: 'Attestation signature invalid',
    },
    error: 'Model attestation verification failed',
  },
  attestationError: 'Native verifier command rejected payload',
  attestationJson: '{}',
};

const LOCALE_CASES = [
  ['en', EN],
  ['pt-BR', PT_BR],
  ['pt-PT', PT_PT],
] as const;

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('Shared DigestField and DiagnosticText accessibility contracts', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it.each(LOCALE_CASES)(
    'OvbAuditConsole exposes full phase toggle name (SC 4.1.2 / 2.5.3) and keyboard DigestField cells (SC 2.1.1 / 4.1.3) in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="demo.ovb"
              report={SAMPLE_OVB_REPORT}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={3}
              catalog={catalog}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      // Phase toggle must NOT override visible label with aria-label
      const toggleBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="ovb-phase-toggle-5"]',
      );
      expect(toggleBtn).not.toBeNull();
      expect(toggleBtn?.getAttribute('aria-label')).toBeNull();
      expect(toggleBtn?.textContent).toContain(catalog.app.ovb.phases.file_integrity);
      expect(toggleBtn?.textContent).toContain('4/6');
      expect(toggleBtn?.textContent).toContain(catalog.app.ovb.phaseFailed);

      // Switch to Receipts tab and verify both actual and expected digest cells use DigestField
      const receiptsTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="tab-receipts"]',
      );
      click(receiptsTab as HTMLButtonElement);

      const actualVal = container.querySelector('[data-testid="ovb-receipt-actual-3"]');
      const expectedVal = container.querySelector('[data-testid="ovb-receipt-expected-3"]');
      const revealActual = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-reveal-receipt-actual-3"]',
      );
      const copyExpected = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-receipt-expected-3"]',
      );

      expect(actualVal?.closest('[data-slot="digest-field"]')?.getAttribute('data-layout')).toBe(
        'compact',
      );
      expect(expectedVal?.closest('[data-slot="digest-field"]')?.getAttribute('data-layout')).toBe(
        'compact',
      );
      expect(actualVal?.textContent).not.toBe(FULL_ACTUAL);
      expect(revealActual?.getAttribute('aria-pressed')).toBe('false');

      click(revealActual as HTMLButtonElement);
      expect(actualVal?.textContent).toBe(FULL_ACTUAL);
      expect(revealActual?.getAttribute('aria-pressed')).toBe('true');

      copyExpected?.focus();
      click(copyExpected as HTMLButtonElement);
      await flushMicrotasks();

      expect(writeText).toHaveBeenCalledWith(FULL_EXPECTED);
      expect(document.activeElement).toBe(copyExpected);
      const polite = container.querySelector('[data-slot="live-announcer-polite"]');
      expect(polite?.textContent).toContain('AFIR-04');
    },
  );

  it.each(LOCALE_CASES)(
    'OvbAuditConsole metadata tab renders digest rows with copy button and live announcements in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="sample.ovb"
              report={SAMPLE_OVB_REPORT}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={null}
              catalog={catalog}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const metadataTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="tab-metadata"]',
      );
      if (metadataTab) click(metadataTab);

      const bundleEl = container.querySelector('[data-testid="ovb-meta-bundle-id"]');
      const copyBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-meta-bundleId"]',
      );

      expect(bundleEl?.textContent).toBe(FULL_BUNDLE_ID);
      expect(copyBtn).not.toBeNull();

      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(writeText).toHaveBeenCalledWith(FULL_BUNDLE_ID);
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe(
        catalog.app.ovb.copiedAnnouncement(catalog.app.ovb.metadataBundleId),
      );

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    },
  );

  it.each(LOCALE_CASES)(
    'OvbAuditConsole metadata DigestField announces copy failure assertively when clipboard rejects or is unavailable in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockRejectedValue(new Error('Clipboard blocked'));
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="sample.ovb"
              report={SAMPLE_OVB_REPORT}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={null}
              catalog={catalog}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const metadataTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="tab-metadata"]',
      );
      if (metadataTab) click(metadataTab);

      const copyBundleBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-meta-bundleId"]',
      );
      const copyMmrBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-meta-mmrRoot"]',
      );
      expect(copyBundleBtn).not.toBeNull();
      expect(copyMmrBtn).not.toBeNull();

      copyBundleBtn?.focus();
      click(copyBundleBtn as HTMLButtonElement);
      await flushMicrotasks();

      const bundleError = catalog.app.ovb.copyErrorAnnouncement(catalog.app.ovb.metadataBundleId);
      expect(writeText).toHaveBeenCalledWith(FULL_BUNDLE_ID);
      expect(copyBundleBtn?.getAttribute('data-copy-status')).toBe('error');
      expect(
        copyBundleBtn?.closest('[data-slot="digest-field"]')?.getAttribute('data-copy-status'),
      ).toBe('error');
      expect(copyBundleBtn?.getAttribute('title')).toBe(bundleError);
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        bundleError,
      );
      expect(document.activeElement).toBe(copyBundleBtn);

      Object.defineProperty(navigator, 'clipboard', {
        value: undefined,
        configurable: true,
      });

      copyMmrBtn?.focus();
      click(copyMmrBtn as HTMLButtonElement);
      await flushMicrotasks();

      const mmrError = catalog.app.ovb.copyErrorAnnouncement(catalog.app.ovb.metadataMmrRoot);
      expect(copyMmrBtn?.getAttribute('data-copy-status')).toBe('error');
      expect(
        copyMmrBtn?.closest('[data-slot="digest-field"]')?.getAttribute('data-copy-status'),
      ).toBe('error');
      expect(copyMmrBtn?.getAttribute('title')).toBe(mmrError);
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        mmrError,
      );
      expect(document.activeElement).toBe(copyMmrBtn);
    },
  );

  it.each(LOCALE_CASES)(
    'GgufWorkbenchView SHA-256 DigestField exposes data-copy-status="error" and announces failure assertively when clipboard rejects or is unavailable in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockRejectedValue(new Error('Clipboard permission denied'));
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <GgufWorkbenchView
              models={[GGUF_MODEL_WITH_ERRORS]}
              selectedModelId={GGUF_MODEL_WITH_ERRORS.id}
              onAddOrUpdateModel={vi.fn()}
              onSelectModel={vi.fn()}
              defaultTrustRootJson="[]"
              isNativeAvailable
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const copyBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-gguf-digest"]',
      );
      const digestContainer = copyBtn?.closest('[data-slot="digest-field"]');
      const expectedError = catalog.app.ovb.copyErrorAnnouncement(
        catalog.app.inspectionCard.facts.digest,
      );

      expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');
      expect(digestContainer?.getAttribute('data-copy-status')).toBe('idle');

      copyBtn?.focus();
      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(writeText).toHaveBeenCalledWith(`sha256:${'11'.repeat(32)}`);
      expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
      expect(digestContainer?.getAttribute('data-copy-status')).toBe('error');
      expect(copyBtn?.textContent).toContain(expectedError);
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        expectedError,
      );
      expect(document.activeElement).toBe(copyBtn);

      Object.defineProperty(navigator, 'clipboard', {
        value: undefined,
        configurable: true,
      });

      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
      expect(digestContainer?.getAttribute('data-copy-status')).toBe('error');
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        expectedError,
      );
      expect(document.activeElement).toBe(copyBtn);
    },
  );

  it.each(LOCALE_CASES)(
    'GgufWorkbenchView uses DigestField for SHA-256 bar with live copy announcement and DiagnosticText for engine errors in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <GgufWorkbenchView
              models={[GGUF_MODEL_WITH_ERRORS]}
              selectedModelId={GGUF_MODEL_WITH_ERRORS.id}
              onAddOrUpdateModel={vi.fn()}
              onSelectModel={vi.fn()}
              defaultTrustRootJson="[]"
              isNativeAvailable
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      // Digest bar copy + polite live announcement without moving focus
      const copyBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-gguf-digest"]',
      );
      expect(
        container
          .querySelector('[data-testid="gguf-active-digest"]')
          ?.closest('[data-slot="digest-field"]')
          ?.getAttribute('data-layout'),
      ).toBe('bar');
      copyBtn?.focus();
      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(writeText).toHaveBeenCalledWith(`sha256:${'11'.repeat(32)}`);
      expect(document.activeElement).toBe(copyBtn);
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe(
        catalog.app.ggufForm.copyDigestAnnouncement,
      );

      const expectLangEn = locale !== 'en';

      // Overview tab: header error
      const overviewHint = container.querySelector('.ovb-error-banner__hint');
      expect(overviewHint?.textContent).toBe('Invalid GGUF magic header');
      expect(overviewHint?.querySelector('[lang="en"]') !== null).toBe(expectLangEn);

      // Metadata tab: metadata_error with localized prefix/suffix
      click(container.querySelector('[data-testid="gguf-tab-metadata"]') as HTMLButtonElement);
      const metaNotice = container.querySelector('[data-testid="gguf-kv-error-notice"]');
      expect(metaNotice?.textContent).toContain('Unexpected EOF while reading metadata');
      expect(metaNotice?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Unexpected EOF while reading metadata' : null,
      );

      // Attestation tab: attestationError and attestationReport.error
      click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLButtonElement);
      const attErr = container.querySelector('[data-testid="gguf-attestation-error"]');
      const reportErr = container.querySelector('.ovb-phase__error');
      expect(attErr?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Native verifier command rejected payload' : null,
      );
      expect(reportErr?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Model attestation verification failed' : null,
      );
    },
  );

  it.each(LOCALE_CASES)(
    'GgufWorkbenchView announces DigestField clipboard rejection assertively without shifting focus in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockRejectedValue(new Error('Clipboard permission denied'));
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <GgufWorkbenchView
              models={[GGUF_MODEL_WITH_ERRORS]}
              selectedModelId={GGUF_MODEL_WITH_ERRORS.id}
              onAddOrUpdateModel={vi.fn()}
              onSelectModel={vi.fn()}
              defaultTrustRootJson="[]"
              isNativeAvailable
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const copyBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-gguf-digest"]',
      );
      const fieldRoot = copyBtn?.closest('[data-slot="digest-field"]');
      expect(copyBtn).not.toBeNull();
      expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');

      copyBtn?.focus();
      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      const expectedError = catalog.app.ovb.copyErrorAnnouncement(
        catalog.app.inspectionCard.facts.digest,
      );
      expect(writeText).toHaveBeenCalledWith(`sha256:${'11'.repeat(32)}`);
      expect(document.activeElement).toBe(copyBtn);
      expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
      expect(fieldRoot?.getAttribute('data-copy-status')).toBe('error');
      expect(copyBtn?.textContent).toContain(expectedError);
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        expectedError,
      );
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe('');
    },
  );

  it.each(LOCALE_CASES)(
    'OvbAuditConsole announces DigestField clipboard unavailability assertively in receipts table in %s',
    async (locale: SupportedLocale, catalog) => {
      Object.defineProperty(navigator, 'clipboard', {
        value: undefined,
        configurable: true,
      });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="demo.ovb"
              report={SAMPLE_OVB_REPORT}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={3}
              catalog={catalog}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const receiptsTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="tab-receipts"]',
      );
      click(receiptsTab as HTMLButtonElement);

      const copyExpected = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-receipt-expected-3"]',
      );
      const fieldRoot = copyExpected?.closest('[data-slot="digest-field"]');
      expect(copyExpected).not.toBeNull();

      copyExpected?.focus();
      click(copyExpected as HTMLButtonElement);
      await flushMicrotasks();

      const expectedError = catalog.app.ovb.copyErrorAnnouncement(
        `AFIR-04 (${catalog.app.ovb.receiptExpectedLabel})`,
      );
      expect(document.activeElement).toBe(copyExpected);
      expect(copyExpected?.getAttribute('data-copy-status')).toBe('error');
      expect(fieldRoot?.getAttribute('data-copy-status')).toBe('error');
      expect(copyExpected?.getAttribute('title')).toBe(expectedError);
      expect(container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent).toBe(
        expectedError,
      );
      expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toBe('');
    },
  );

  it.each(LOCALE_CASES)(
    'TrustRootSelector, TrustRootsView, OvbAuditConsole, and LegacyAttestationPanel render diagnostics through DiagnosticText in %s',
    async (locale: SupportedLocale, catalog) => {
      const expectLangEn = locale !== 'en';
      const invalidApi: VerifyApi = {
        verifyOvbBundle: vi.fn(),
        tamperOvbReceiptByte: vi.fn(),
        verifyAttestation: vi.fn(async () => ({
          ok: false,
          sha256: true,
          signature: false,
          inclusion: true,
          quorum: true,
          error: 'Invalid Ed25519 signature',
        })),
        validateTrustRoot: vi.fn(async () => ({
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: 'Expected JSON array of hex keys',
        })),
        dispose: vi.fn(),
      };

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <div>
                <TrustRootsView verifyApi={invalidApi} />
                <TrustRootSelector verifyApi={invalidApi} />
                <OvbAuditConsole
                  bundleName="sample.ovb"
                  report={SAMPLE_OVB_REPORT}
                  verifying={false}
                  disabled={false}
                  tamperedReceiptIndex={null}
                  catalog={catalog}
                  onSimulateTamper={vi.fn()}
                  onRestoreOriginal={vi.fn()}
                />
                <LegacyAttestationPanel
                  wasm={{ kind: 'ready', api: invalidApi }}
                  initialAttestationJson="{}"
                  trustRootJson="[]"
                />
              </div>
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 275));
      });
      await flushMicrotasks();

      // TrustRootsView validation error keeps localized prefix/suffix outside lang="en"
      const managerError = container.querySelector('#trust-root-manager-json-error');
      expect(managerError?.textContent).toContain('Expected JSON array of hex keys');
      expect(managerError?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Expected JSON array of hex keys' : null,
      );

      // TrustRootSelector validation error
      const selectorErrors = container.querySelectorAll(
        '[data-testid="trust-root-validation-error"]',
      );
      expect(selectorErrors.length).toBeGreaterThan(0);
      expect(selectorErrors[0]?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Expected JSON array of hex keys' : null,
      );

      // OvbAuditConsole unmapped English check detail
      const checkDetail = container.querySelector(
        `[data-testid$="${VERIFIER_A11Y_TEST_IDS.ovbCheckDetailSuffix}"]`,
      );
      expect(checkDetail).not.toBeNull();
      expect(checkDetail?.querySelector('span[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Raw canonical English check detail' : null,
      );

      // LegacyAttestationPanel report.error
      const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
      click(submitBtn as HTMLButtonElement);
      await flushMicrotasks();

      const legacyCause = container.querySelector('.app-result__cause');
      expect(legacyCause?.textContent).toContain(catalog.app.reportCard.causeLabel);
      expect(legacyCause?.textContent).toContain('Invalid Ed25519 signature');
      expect(legacyCause?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Invalid Ed25519 signature' : null,
      );
    },
  );

  it.each(LOCALE_CASES)(
    'OvbPhaseAccordion Phase 8 passing receipts use keyboard-operable DigestField and failing receipts start revealed in %s',
    async (locale: SupportedLocale, catalog) => {
      const writeText = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText },
        configurable: true,
      });

      const passingHex = 'f'.repeat(64);
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbPhaseAccordion
              phases={[
                {
                  number: 8,
                  key: 'afir_receipts',
                  label: '8. AFiR receipts',
                  ok: false,
                  passedChecks: 1,
                  totalChecks: 2,
                  checks: [],
                  error: null,
                },
              ]}
              receipts={[
                {
                  index: 0,
                  path: 'receipts/01.cbor',
                  receiptId: 'AFIR-01',
                  blake3Hex: passingHex,
                  expectedBlake3Hex: passingHex,
                  ok: true,
                  error: null,
                },
                {
                  index: 1,
                  path: 'receipts/02.cbor',
                  receiptId: 'AFIR-02',
                  blake3Hex: FULL_ACTUAL,
                  expectedBlake3Hex: FULL_EXPECTED,
                  ok: false,
                  error: 'Digest mismatch',
                },
              ]}
              receiptCount={2}
              expandedPhases={new Set([8])}
              failedOnlyReceipts={false}
              copiedKey={null}
              catalog={catalog}
              onTogglePhase={vi.fn()}
              onToggleFailedOnly={vi.fn()}
              onCopy={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      // Passing receipt starts collapsed and reveals full 64-char BLAKE3 digest via keyboard-focusable button
      const passingExpectedVal = container.querySelector('[data-testid="ovb-receipt-expected-0"]');
      const passingActualVal = container.querySelector('[data-testid="ovb-receipt-actual-0"]');
      const revealPassingExpected = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-reveal-receipt-expected-0"]',
      );
      const revealPassingActual = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-reveal-receipt-actual-0"]',
      );
      const copyPassingActual = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-receipt-actual-0"]',
      );

      expect(
        passingExpectedVal?.closest('[data-slot="digest-field"]')?.getAttribute('data-layout'),
      ).toBe('compact');
      expect(
        passingActualVal?.closest('[data-slot="digest-field"]')?.getAttribute('data-layout'),
      ).toBe('compact');
      expect(passingExpectedVal?.textContent).not.toContain(passingHex);
      expect(passingActualVal?.textContent).not.toContain(passingHex);
      expect(revealPassingExpected?.getAttribute('aria-pressed')).toBe('false');
      expect(revealPassingActual?.getAttribute('aria-pressed')).toBe('false');

      revealPassingActual?.focus();
      expect(document.activeElement).toBe(revealPassingActual);
      click(revealPassingActual as HTMLButtonElement);
      expect(revealPassingActual?.getAttribute('aria-pressed')).toBe('true');
      expect(passingActualVal?.textContent).toBe(`blake3:${passingHex}`);

      click(revealPassingExpected as HTMLButtonElement);
      expect(revealPassingExpected?.getAttribute('aria-pressed')).toBe('true');
      expect(passingExpectedVal?.textContent).toBe(`blake3:${passingHex}`);

      click(copyPassingActual as HTMLButtonElement);
      await flushMicrotasks();
      expect(writeText).toHaveBeenCalledWith(passingHex);

      // Failing receipt starts revealed (defaultRevealed={!receipt.ok})
      const failingActualVal = container.querySelector('[data-testid="ovb-receipt-actual-1"]');
      const revealFailingActual = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-reveal-receipt-actual-1"]',
      );
      expect(revealFailingActual?.getAttribute('aria-pressed')).toBe('true');
      expect(failingActualVal?.textContent).toBe(`blake3:${FULL_ACTUAL}`);

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    },
  );

  it.each(LOCALE_CASES)(
    'TrustRootSelector inlineError wraps raw WASM errors in lang="en" without mistagging localized file-read errors in %s',
    async (locale: SupportedLocale, catalog) => {
      const expectLangEn = locale !== 'en';
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <TrustRootSelector
                onValidateImportJson={vi.fn(async () => ({
                  ok: false,
                  keyCount: 0,
                  fingerprints: [],
                  error: 'Invalid ML-DSA-65 public key length',
                }))}
              />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      const importInput = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-root-import-input"]',
      );
      expect(importInput).not.toBeNull();

      // 1) Raw English WASM validation error -> wrapped in <span lang="en"> for Portuguese locales
      const wasmBadFile = new File(['["bad-key"]'], 'bad-root.json', {
        type: 'application/json',
      });
      await act(async () => {
        Object.defineProperty(importInput, 'files', {
          value: [wasmBadFile],
          configurable: true,
        });
        importInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await flushMicrotasks();

      const wasmErrorEl = container.querySelector('[data-testid="trust-root-inline-error"]');
      expect(wasmErrorEl?.textContent).toContain('Invalid ML-DSA-65 public key length');
      expect(wasmErrorEl?.querySelector('[lang="en"]')?.textContent ?? null).toBe(
        expectLangEn ? 'Invalid ML-DSA-65 public key length' : null,
      );

      // 2) Localized file-read/size error (> 5 MB) -> rendered without lang="en"
      const oversizedFile = new File(['x'], 'huge.json', { type: 'application/json' });
      Object.defineProperty(oversizedFile, 'size', {
        value: 6 * 1024 * 1024,
        configurable: true,
      });
      await act(async () => {
        Object.defineProperty(importInput, 'files', {
          value: [oversizedFile],
          configurable: true,
        });
        importInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await flushMicrotasks();

      const localizedErrorEl = container.querySelector('[data-testid="trust-root-inline-error"]');
      expect(localizedErrorEl?.textContent).toBe(
        catalog.trustRoots.importErrors.fileTooLarge('huge.json'),
      );
      expect(localizedErrorEl?.querySelector('[lang="en"]')).toBeNull();
    },
  );
});

describe('Digest clipboard error handling and feedback timer cleanup contract', () => {
  afterEach(() => {
    cleanupAll();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('shows visible error state without unhandled rejection when navigator.clipboard is unavailable', async () => {
    vi.useFakeTimers();
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });
    const onCopyError = vi.fn();

    const { container } = render(
      <Digest value="abcdef0123456789abcdef0123456789" onCopyError={onCopyError} />,
    );
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();
    expect(button?.getAttribute('data-copy-status')).toBe('idle');

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(button?.getAttribute('data-copy-status')).toBe('error');
    expect(button?.getAttribute('aria-label')).toBe('Falha ao copiar. Tente novamente.');
    expect(button?.textContent).toContain('Tentar copiar');
    expect(onCopyError).toHaveBeenCalledTimes(1);

    act(() => {
      vi.advanceTimersByTime(DEFAULT_DIGEST_FEEDBACK_MS);
    });
    expect(button?.getAttribute('data-copy-status')).toBe('idle');
    expect(button?.textContent).toContain('abcdef0123…');
  });

  it('handles rejected navigator.clipboard.writeText with visible error feedback and cleans up timer on unmount', async () => {
    vi.useFakeTimers();
    const rejection = new Error('Clipboard permission denied');
    const writeText = vi.fn().mockRejectedValue(rejection);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const onCopyError = vi.fn();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');

    const { container } = render(
      <Digest
        value="0123456789abcdef0123456789abcdef"
        feedbackDurationMs={1500}
        onCopyError={onCopyError}
      />,
    );
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(writeText).toHaveBeenCalledWith('0123456789abcdef0123456789abcdef');
    expect(button?.getAttribute('data-copy-status')).toBe('error');
    expect(button?.textContent).toContain('Tentar copiar');
    expect(onCopyError).toHaveBeenCalledWith(rejection);

    cleanupAll();
    expect(clearTimeoutSpy).toHaveBeenCalled();

    // Advancing timers after unmount must not throw or leak
    act(() => {
      vi.advanceTimersByTime(2000);
    });
  });
});

describe('SHA-256 canonical non-placeholder digest guard contract', () => {
  const PLACEHOLDER_DIGESTS = [
    `sha256:${'0'.repeat(64)}`,
    `sha256:${'a'.repeat(64)}`,
    `sha256:${'f'.repeat(64)}`,
    `sha256:${'A'.repeat(64)}`,
    '0'.repeat(64),
  ] as const;

  const NON_HEX_OR_MALFORMED = [
    `sha256:${'g'.repeat(64)}`,
    'sha256:0000...',
    'sha256:aaaa...',
    'sha256:ffff...',
    'sha256:4a91f0c2e8b1...90aa',
    'sha256:1234',
    '4a91f0c2e8b173d495a6e2c1840f3b7d9a2c5e8f1b4d6a9c0e3f7b2a5d8c90aa',
    'sha256:4A91F0C2E8B173D495A6E2C1840F3B7D9A2C5E8F1B4D6A9C0E3F7B2A5D8C90AA',
    '',
    null,
    undefined,
    42,
  ] as const;

  it.each(PLACEHOLDER_DIGESTS)(
    'detects and rejects repetitive placeholder SHA-256 digest: %s',
    (digest) => {
      expect(isPlaceholderSha256Digest(digest)).toBe(true);
      expect(isCanonicalNonPlaceholderSha256Digest(digest)).toBe(false);
    },
  );

  it.each(NON_HEX_OR_MALFORMED)(
    'rejects non-hex, uppercase, truncated, or non-string SHA-256 input: %s',
    (candidate) => {
      expect(isPlaceholderSha256Digest(candidate)).toBe(false);
      expect(isCanonicalNonPlaceholderSha256Digest(candidate)).toBe(false);
    },
  );

  it('accepts canonical lowercase 64-hex non-placeholder SHA-256 digests', () => {
    const valid = 'sha256:4a91f0c2e8b173d495a6e2c1840f3b7d9a2c5e8f1b4d6a9c0e3f7b2a5d8c90aa';
    expect(isPlaceholderSha256Digest(valid)).toBe(false);
    expect(isCanonicalNonPlaceholderSha256Digest(valid)).toBe(true);
  });
});
