import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { DEFAULT_LOCALE, LOCALE_STORAGE_KEY } from '../i18n/types';
import type {
  AttestationReport,
  OvbBundleInput,
  OvbVerificationReport,
  VerifyApi,
} from './verify-adapter';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

import { App } from './App';
import { OvbAuditConsole } from './OvbAuditConsole';
import { resolveOvbPhaseLabel } from './ovb-phase-label';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import { type OvbPhaseReport, readOvbBundleBytes } from './verify-protocol';

function createOvbReport(ok: boolean): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 44 : 40,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'final_verdict',
        label: '10. Veredito final',
        ok,
        passedChecks: ok ? 1 : 0,
        totalChecks: 1,
        checks: [],
        error: ok ? null : 'Adulteração detectada no recibo #04',
      },
    ],
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'receipt-04',
        blake3Hex: 'a'.repeat(64),
        expectedBlake3Hex: 'a'.repeat(64),
        ok,
        error: ok ? null : 'hash mismatch',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'b'.repeat(64),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'c'.repeat(64),
      computedMmrRoot: 'c'.repeat(64),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 4096,
    },
    error: ok ? null : 'Adulteração detectada',
  };
}

function createLegacyReport(ok: boolean): AttestationReport {
  return {
    ok,
    sha256: true,
    signature: ok,
    inclusion: true,
    quorum: true,
    error: ok ? null : 'Assinatura inválida',
  };
}

const VALID_TRUST_ROOT_RESULT = {
  ok: true,
  keyCount: 2,
  fingerprints: ['aa', 'bb'],
  error: null,
};

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App accessibility — announcer, headings, dropzone errors, and document title', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
  });

  afterEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
  });

  it('anuncia verificação OVB, simulação de adulteração e verificação legada via LiveAnnouncerProvider sem mover foco', async () => {
    const verifyOvbBundle = vi
      .fn<(bundle: OvbBundleInput) => Promise<OvbVerificationReport>>()
      .mockResolvedValueOnce(createOvbReport(true))
      .mockResolvedValueOnce(createOvbReport(false));
    const tamperOvbReceiptByte = vi.fn(async () => new Uint8Array([1, 2, 3, 4]));
    const verifyAttestation = vi
      .fn<(a: string, t: string) => Promise<AttestationReport>>()
      .mockResolvedValueOnce(createLegacyReport(true));

    loadVerifyMock.mockResolvedValue({
      verifyOvbBundle,
      tamperOvbReceiptByte,
      verifyAttestation,
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <App />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite).not.toBeNull();
    expect(polite?.getAttribute('role')).toBe('status');
    expect(polite?.getAttribute('aria-live')).toBe('polite');

    await flushMicrotasks();
    expect(polite?.textContent).toContain('Verificada · 10/10 fases (44/44 passos)');

    // Simular adulteração mantém o foco no botão acionado
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    tamperBtn?.focus();
    expect(document.activeElement).toBe(tamperBtn);
    if (tamperBtn) click(tamperBtn);
    await flushMicrotasks();

    expect(document.activeElement).toBe(tamperBtn);
    expect(polite?.textContent).toContain('Adulteração detectada · 6/10 fases (40/44 passos)');

    // Alternar para modo legado e executar verificação
    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(toggleBtn).not.toBeNull();
    if (toggleBtn) click(toggleBtn);
    for (let i = 0; i < 40 && !container.querySelector('form button[type="submit"]'); i += 1) {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 15));
      });
    }

    let submitBtn: HTMLButtonElement | null = null;
    for (let i = 0; i < 100; i += 1) {
      submitBtn = container.querySelector<HTMLButtonElement>('form button[type="submit"]');
      if (submitBtn) break;
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
      });
    }
    expect(submitBtn).not.toBeNull();
    submitBtn?.focus();
    const form = container.querySelector<HTMLFormElement>('form');
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect(document.activeElement).toBe(submitBtn);
    expect(polite?.textContent).toContain(
      `${PT_BR.app.reportCard.title}: ${PT_BR.app.reportCard.verdicts.verified}.`,
    );
  });

  it('vincula erros de upload no FileDropzone via aria-describedby com role="alert" no modo legado', async () => {
    loadVerifyMock.mockResolvedValue({
      verifyOvbBundle: async () => createOvbReport(true),
      tamperOvbReceiptByte: async () => new Uint8Array([1]),
      verifyAttestation: async () => createLegacyReport(true),
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <App />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    if (toggleBtn) click(toggleBtn);

    const dropzone = container.querySelector<HTMLDivElement>('[data-slot="file-dropzone"]');
    expect(dropzone).not.toBeNull();

    const badFile = new File(['not-json'], 'invalid.json', { type: 'application/json' });
    Object.defineProperty(badFile, 'text', { value: async () => 'not-json' });
    const dropEvent = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
    Object.defineProperty(dropEvent, 'dataTransfer', { value: { files: [badFile] } });

    act(() => {
      dropzone?.dispatchEvent(dropEvent);
    });
    await flushMicrotasks();

    const errorEl = container.querySelector('[data-slot="file-dropzone-error"]');
    expect(errorEl).not.toBeNull();
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(errorEl?.id).toBeTruthy();
    expect(errorEl?.textContent).toContain('invalid.json');
    expect(dropzone?.getAttribute('aria-invalid')).toBe('true');
    const describedBy = dropzone?.getAttribute('aria-describedby') ?? '';
    expect(describedBy.split(' ')).toContain(errorEl?.id);
  });

  it('mantém hierarquia sequencial de cabeçalhos (h1 único e h2 nos cartões) e sincroniza lang e document.title', async () => {
    loadVerifyMock.mockResolvedValue({
      verifyOvbBundle: async () => createOvbReport(true),
      tamperOvbReceiptByte: async () => new Uint8Array([1]),
      verifyAttestation: async () => {
        throw new Error('json inválido');
      },
      validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
      dispose: vi.fn(),
    });

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <App />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Modo OVB: um único h1 e todos os cartões em h2 (nenhum h3 órfão)
    expect(container.querySelectorAll('h1')).toHaveLength(1);
    expect(container.querySelectorAll('h3')).toHaveLength(0);
    expect(document.documentElement.lang).toBe('pt-BR');
    expect(document.title).toBe(PT_BR.app.documentTitles.ovb);

    const ovbAxe = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one', 'valid-lang'],
      },
    });
    expect(ovbAxe.violations).toEqual([]);

    // Troca idioma via LocaleSelector e confirma lang nas options + document.title
    const localeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="locale-selector"]',
    );
    expect(localeSelect).not.toBeNull();
    if (localeSelect) {
      const optionLangs = Array.from(localeSelect.querySelectorAll('option')).map((o) =>
        o.getAttribute('lang'),
      );
      expect(optionLangs).toEqual(['pt-BR', 'pt-PT', 'en']);

      act(() => {
        localeSelect.value = 'en';
        localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      });
    }
    expect(document.documentElement.lang).toBe('en');
    expect(document.title).toBe(EN.app.documentTitles.ovb);

    // Alterna para modo legado e dispara erro de verificação para checar heading do cartão de falha
    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    if (toggleBtn) click(toggleBtn);
    expect(document.title).toBe(EN.app.documentTitles.legacy);

    const form = container.querySelector<HTMLFormElement>('form');
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    expect(container.querySelectorAll('h1')).toHaveLength(1);
    expect(container.querySelectorAll('h3')).toHaveLength(0);
    const legacyAxe = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one', 'valid-lang'],
      },
    });
    expect(legacyAxe.violations).toEqual([]);
  });
});

function createAllTenPhasesReport(includeUnmapped = false): OvbVerificationReport {
  const phases: OvbPhaseReport[] = [
    {
      number: 1,
      key: 'zip_parse',
      label: '1. Parse ZIP',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 2,
      key: 'manifest_cbor',
      label: '2. Manifesto CBOR',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 3,
      key: 'mldsa65_signature',
      label: '3. Assinatura ML-DSA-65',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 4,
      key: 'bundle_id',
      label: '4. Identificador do pacote',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 5,
      key: 'file_integrity',
      label: '5. Integridade de arquivos',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 6,
      key: 'wasm_digest',
      label: '6. Digest WASM',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 7,
      key: 'execution_policy',
      label: '7. Política de execução',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 8,
      key: 'afir_receipts',
      label: '8. Recibos AFiR',
      ok: true,
      passedChecks: 12,
      totalChecks: 12,
      checks: [],
      error: null,
    },
    {
      number: 9,
      key: 'mmr_consistency',
      label: '9. Consistência MMR',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
    {
      number: 10,
      key: 'final_verdict',
      label: '10. Veredito final',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
  ];
  if (includeUnmapped) {
    phases.push({
      number: 11,
      key: 'custom_wasm_phase',
      label: '11. Experimental custom phase',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    });
  }
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: phases.length,
    totalPhases: phases.length,
    passedChecks: 21,
    totalChecks: 21,
    phases,
    receipts: [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'receipt-01',
        blake3Hex: 'a'.repeat(64),
        expectedBlake3Hex: 'a'.repeat(64),
        ok: true,
        error: null,
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'b'.repeat(64),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'c'.repeat(64),
      computedMmrRoot: 'c'.repeat(64),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 4096,
    },
    error: null,
  };
}

describe('OVB phase label resolver and LangText fallback', () => {
  it('renders all 10 OVB phases in English in OvbVerifierPanel with LangText lang="pt-BR" fallback for unmapped keys', async () => {
    const report = createAllTenPhasesReport(true);
    const expectedEnglishLabels = [
      EN.app.ovb.phases.zip_parse,
      EN.app.ovb.phases.manifest_cbor,
      EN.app.ovb.phases.mldsa65_signature,
      EN.app.ovb.phases.bundle_id,
      EN.app.ovb.phases.file_integrity,
      EN.app.ovb.phases.wasm_digest,
      EN.app.ovb.phases.execution_policy,
      EN.app.ovb.phaseAfirReceipts(12),
      EN.app.ovb.phases.mmr_consistency,
      EN.app.ovb.phases.final_verdict,
    ];

    // Direct helper check
    const fallback = resolveOvbPhaseLabel(
      { key: 'custom_wasm_phase', label: '11. Experimental custom phase' },
      12,
      EN,
    );
    expect(fallback.isFallback).toBe(true);
    expect(fallback.text).toBe('11. Experimental custom phase');

    // 1) OvbVerifierPanel in English mode
    const verifierView = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel
            wasm={{
              kind: 'ready',
              api: {
                verifyOvbBundle: async () => report,
                tamperOvbReceiptByte: async (bundle) => readOvbBundleBytes(bundle),
                verifyAttestation: async () => createLegacyReport(true),
                validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
                dispose: vi.fn(),
              },
            }}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    for (const label of expectedEnglishLabels) {
      expect(verifierView.container.textContent).toContain(label);
    }
    const verifierFallbackLang = verifierView.container.querySelector(
      '[data-testid="ovb-phase-11"] [data-slot="lang-text"][lang="en"]',
    );
    expect(verifierFallbackLang?.textContent).toBe('11. Experimental custom phase');
  });

  it('supports keyboard navigation across session history table rows in OvbVerifierPanel with zero axe violations', async () => {
    const report = createAllTenPhasesReport(false);
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel
            wasm={{
              kind: 'ready',
              api: {
                verifyOvbBundle: async () => report,
                tamperOvbReceiptByte: async (bundle) => readOvbBundleBytes(bundle),
                verifyAttestation: async () => createLegacyReport(true),
                validateTrustRoot: async () => VALID_TRUST_ROOT_RESULT,
                dispose: vi.fn(),
              },
            }}
            trustRootJson='["abcd"]'
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    const extraFile = new File([new Uint8Array([1, 2, 3, 4])], 'release-v2.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(extraFile, 'arrayBuffer', {
      value: async () => new Uint8Array([1, 2, 3, 4]).buffer,
    });
    Object.defineProperty(fileInput, 'files', { value: [extraFile], configurable: true });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 20));
    });

    const rowButtons = container.querySelectorAll<HTMLButtonElement>('.ovb-history-row__select');
    expect(rowButtons).toHaveLength(2);
    rowButtons[0]?.focus();
    expect(document.activeElement).toBe(rowButtons[0]);

    act(() => {
      rowButtons[0]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(rowButtons[1]);

    act(() => {
      rowButtons[1]?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(rowButtons[0]);

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: [
          'aria-valid-attr',
          'aria-valid-attr-value',
          'nested-interactive',
          'button-name',
          'heading-order',
        ],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });
});

describe('OvbAuditConsole accessibility primitives (SC 4.1.2, 2.5.3, 2.1.1, 4.1.3)', () => {
  it.each([
    ['en', EN],
    ['pt-BR', PT_BR],
    ['pt-PT', PT_PT],
  ] as const)(
    'omits aria-label override on .ovb-phase__toggle in %s so accessible name includes label, check count, and status',
    (locale, catalog) => {
      const report = createOvbReport(false);
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="demo.ovb"
              report={report}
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

      const toggle = container.querySelector<HTMLButtonElement>(
        '[data-testid="ovb-phase-toggle-1"]',
      );
      expect(toggle).not.toBeNull();
      expect(toggle?.getAttribute('aria-label')).toBeNull();
      expect(toggle?.textContent).toContain(catalog.app.ovb.phases.final_verdict);
      expect(toggle?.textContent).toContain('0/1');
      expect(toggle?.textContent).toContain(catalog.app.ovb.phaseRejected);
    },
  );

  it('provides keyboard-operable reveal (aria-pressed) and copy controls with live announcement for actual and expected receipt digests', async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const actualHex = 'a'.repeat(64);
    const expectedHex = 'b'.repeat(64);
    const report: OvbVerificationReport = {
      ...createOvbReport(false),
      receipts: [
        {
          index: 3,
          path: 'receipts/04.cbor',
          receiptId: 'receipt-04',
          blake3Hex: actualHex,
          expectedBlake3Hex: expectedHex,
          ok: false,
          error: 'hash mismatch',
        },
      ],
    };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <LiveAnnouncerProvider>
          <OvbAuditConsole
            bundleName="demo.ovb"
            report={report}
            verifying={false}
            disabled={false}
            tamperedReceiptIndex={3}
            catalog={PT_BR}
            onSimulateTamper={vi.fn()}
            onRestoreOriginal={vi.fn()}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const receiptsTab = container.querySelector<HTMLButtonElement>('[data-testid="tab-receipts"]');
    expect(receiptsTab).not.toBeNull();
    if (receiptsTab) click(receiptsTab);

    const actualCell = container.querySelector('[data-testid="ovb-receipt-actual-3"]');
    const expectedCell = container.querySelector('[data-testid="ovb-receipt-expected-3"]');
    expect(actualCell?.textContent).not.toContain(actualHex);
    expect(expectedCell?.textContent).not.toContain(expectedHex);

    const revealActualBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reveal-receipt-actual-3"]',
    );
    const copyActualBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-copy-receipt-actual-3"]',
    );
    const revealExpectedBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reveal-receipt-expected-3"]',
    );
    const copyExpectedBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-copy-receipt-expected-3"]',
    );

    expect(revealActualBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(revealExpectedBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(copyActualBtn).not.toBeNull();
    expect(copyExpectedBtn).not.toBeNull();

    if (revealActualBtn) click(revealActualBtn);
    expect(revealActualBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(actualCell?.textContent).toContain(actualHex);
    expect(actualCell?.classList.contains('ovb-mono-code--expanded')).toBe(true);

    if (revealExpectedBtn) click(revealExpectedBtn);
    expect(revealExpectedBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(expectedCell?.textContent).toContain(expectedHex);

    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    if (copyActualBtn) click(copyActualBtn);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(writeText).toHaveBeenCalledWith(actualHex);
    expect(polite?.textContent).toContain(
      PT_BR.app.ovb.copiedAnnouncement(`receipt-04 (${PT_BR.app.ovb.receiptActualLabel})`),
    );

    if (copyExpectedBtn) click(copyExpectedBtn);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(writeText).toHaveBeenCalledWith(expectedHex);
    expect(polite?.textContent).toContain(
      PT_BR.app.ovb.copiedAnnouncement(`receipt-04 (${PT_BR.app.ovb.receiptExpectedLabel})`),
    );

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['button-name', 'aria-valid-attr', 'aria-valid-attr-value', 'nested-interactive'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });
});

function BatchTriageTrustRootHarness({
  api,
  onRegisterSetter,
}: {
  api: VerifyApi;
  onRegisterSetter: (setter: (next: string) => void) => void;
}) {
  const [trustRootJson, setTrustRootJson] = useState('["abcd"]');
  onRegisterSetter(setTrustRootJson);
  return (
    <LocaleProvider defaultLocale="pt-BR">
      <LiveAnnouncerProvider>
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={trustRootJson} />
      </LiveAnnouncerProvider>
    </LocaleProvider>
  );
}

describe('OvbVerifierPanel batch triage accessibility contracts (SC 4.1.2, 2.1.1, 2.5.3, 3.1.2)', () => {
  it('keeps Export SARIF and Clear history outside filter fieldsets and uses native aria-pressed SegmentedControl without tablist/tab roles', async () => {
    const api = {
      verifyOvbBundle: vi.fn(async () => createOvbReport(true)),
      tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3])),
      verifyAttestation: vi.fn(async () => createLegacyReport(true)),
      validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_RESULT),
      dispose: vi.fn(),
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // No broken tablist / tab roles in the batch queue panel
    const queuePanel = container.querySelector('[data-testid="batch-queue-panel"]');
    expect(queuePanel).not.toBeNull();
    expect(queuePanel?.querySelector('[role="tablist"]')).toBeNull();
    expect(queuePanel?.querySelector('[role="tab"]')).toBeNull();

    // Unified filter bar renders as a single native <fieldset data-slot="segmented-control">
    const filterFieldsets = queuePanel?.querySelectorAll('fieldset[data-slot="segmented-control"]');
    expect(filterFieldsets?.length).toBe(1);
    expect(queuePanel?.querySelectorAll('input[type="search"]').length).toBe(1);
    expect(queuePanel?.querySelector('[data-testid="ovb-history-triage"]')).toBeNull();
    expect(queuePanel?.querySelector('[data-testid="ovb-filter-tab-all"]')).toBeNull();
    expect(queuePanel?.querySelector('[data-testid="ovb-history-search"]')).toBeNull();

    // Neither action button sits inside the filter <fieldset>
    const exportSarifBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-export-batch-sarif"]',
    );
    const clearHistoryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-history"]',
    );
    expect(exportSarifBtn).not.toBeNull();
    expect(clearHistoryBtn).not.toBeNull();
    expect(exportSarifBtn?.closest('fieldset')).toBeNull();
    expect(clearHistoryBtn?.closest('fieldset')).toBeNull();

    // Segmented filter items expose aria-pressed
    const allFilterBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="batch-filter-all"]',
    );
    expect(allFilterBtn?.getAttribute('aria-pressed')).toBe('true');

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'nested-interactive', 'button-name'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it('derives native accessible names on .ovb-history-row__select with bundle path, verdict, stale badge, and error text, and wraps pt-BR inline errors in <span lang="en">', async () => {
    const rawEngineError = 'ERR_INVALID_ARCHIVE: missing manifest.json';
    let verifyCallCount = 0;
    const api = {
      verifyOvbBundle: vi.fn(async () => {
        verifyCallCount += 1;
        if (verifyCallCount > 1) {
          throw new Error(rawEngineError);
        }
        return createOvbReport(true);
      }),
      tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3])),
      verifyAttestation: vi.fn(async () => createLegacyReport(true)),
      validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_RESULT),
      dispose: vi.fn(),
    };

    let setTrustRoot: ((next: string) => void) | null = null;
    const { container } = render(
      <BatchTriageTrustRootHarness
        api={api}
        onRegisterSetter={(setter) => {
          setTrustRoot = setter;
        }}
      />,
    );
    await flushMicrotasks();

    // Upload a bundle that triggers an engine error
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    const brokenFile = new File([new Uint8Array([9, 8, 7, 6])], 'corrupt-bundle.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(brokenFile, 'arrayBuffer', {
      value: async () => new Uint8Array([9, 8, 7, 6]).buffer,
    });
    Object.defineProperty(fileInput, 'files', { value: [brokenFile], configurable: true });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 40));
    });

    // Change trustRootJson so the previously verified demo row becomes stale
    await act(async () => {
      setTrustRoot?.('["ef01"]');
    });
    await flushMicrotasks();

    const rowButtons = Array.from(
      container.querySelectorAll<HTMLButtonElement>('.ovb-history-row__select'),
    );
    expect(rowButtons).toHaveLength(2);

    // Neither row button overrides its accessible name with aria-label
    for (const btn of rowButtons) {
      expect(btn.getAttribute('aria-label')).toBeNull();
    }

    // Stale verified row exposes bundle path, verdict text, and stale badge with spacing
    const staleBtn = rowButtons.find((btn) => !btn.textContent?.includes('corrupt-bundle.ovb'));
    expect(staleBtn).toBeDefined();
    expect(staleBtn?.textContent).toContain('.ovb');
    expect(staleBtn?.textContent).toContain(PT_BR.app.ovb.batch.statusVerified);
    expect(staleBtn?.textContent).toContain(PT_BR.app.ovb.batch.staleBadge);
    expect(staleBtn?.textContent).not.toContain(
      `${PT_BR.app.ovb.batch.statusVerified}${PT_BR.app.ovb.batch.staleBadge}`,
    );

    // Errored row exposes bundle path, raw error text, and error verdict pill
    const errorBtn = rowButtons.find((btn) => btn.textContent?.includes('corrupt-bundle.ovb'));
    expect(errorBtn).toBeDefined();
    expect(errorBtn?.textContent).toContain('corrupt-bundle.ovb');
    expect(errorBtn?.textContent).toContain(rawEngineError);
    expect(errorBtn?.textContent).toContain(PT_BR.app.ovb.batch.statusError);

    // In pt-BR locale, DiagnosticText wraps raw English inline error in <span lang="en">
    const inlineError = errorBtn?.querySelector('.ovb-history-row__inline-error');
    expect(inlineError).not.toBeNull();
    const langSpan = inlineError?.querySelector('span[lang="en"]');
    expect(langSpan).not.toBeNull();
    expect(langSpan?.textContent).toBe(rawEngineError);

    const axeResults = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'nested-interactive', 'button-name'],
      },
    });
    expect(axeResults.violations).toEqual([]);
  });
});
