import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { DEFAULT_LOCALE, LOCALE_STORAGE_KEY, type SupportedLocale } from '../i18n/types';
import type {
  AttestationReport,
  OvbPhaseKey,
  OvbPhaseReport,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from './verify-adapter';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  nativeInspectionAvailable: vi.fn<() => boolean>(() => false),
  inspectGgufModel: vi.fn(),
  pickGgufModelFile: vi.fn(),
  subscribeGgufFileDrop: vi.fn((..._args: unknown[]) => () => {}),
  verifyModelAttestation: vi.fn(),
  updaterAvailable: vi.fn<() => boolean>(() => false),
  checkForUpdate: vi.fn(),
  installUpdate: vi.fn(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => mocks.nativeInspectionAvailable(),
    inspectGgufModel: (...args: unknown[]) => mocks.inspectGgufModel(...args),
    pickGgufModelFile: (...args: unknown[]) => mocks.pickGgufModelFile(...args),
    subscribeGgufFileDrop: (...args: unknown[]) => mocks.subscribeGgufFileDrop(...args),
    verifyModelAttestation: (...args: unknown[]) => mocks.verifyModelAttestation(...args),
  };
});

vi.mock('./updater-adapter', async () => {
  const actual = await vi.importActual<typeof import('./updater-adapter')>('./updater-adapter');
  return {
    ...actual,
    updaterRuntimeAvailable: () => mocks.updaterAvailable(),
    checkForUpdate: (...args: unknown[]) => mocks.checkForUpdate(...args),
    installUpdate: (...args: unknown[]) => mocks.installUpdate(...args),
  };
});

import { App } from './App';
import { DesktopApp } from './DesktopApp';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { MAX_REPLICATION_BUNDLE_BYTES } from './replication-diff';
import { TrustRootProvider } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { TrustRootsView } from './TrustRootsView';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';

const ALL_PHASE_KEYS: readonly OvbPhaseKey[] = [
  'zip_parse',
  'manifest_cbor',
  'mldsa65_signature',
  'bundle_id',
  'file_integrity',
  'wasm_digest',
  'execution_policy',
  'afir_receipts',
  'mmr_consistency',
  'final_verdict',
];

function buildAllPhasesReport(ok = true, extraUnknownPhase = false): OvbVerificationReport {
  const phases: OvbPhaseReport[] = ALL_PHASE_KEYS.map((key, idx) => ({
    number: idx + 1,
    key,
    label: `${idx + 1}. Canonical English (${key})`,
    ok,
    passedChecks: ok ? 2 : 1,
    totalChecks: 2,
    checks: [
      {
        id: `${idx + 1}.1`,
        label: `Check ${idx + 1}`,
        ok,
        detail: null,
      },
    ],
    error: ok ? null : `Error in ${key}`,
  }));

  if (extraUnknownPhase) {
    phases.push({
      number: 11,
      key: 'custom_extension_phase',
      label: '11. Custom English Phase',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    });
  }

  return {
    ok,
    verdictKind: ok ? 'verified' : 'integrity_violation',
    passedPhases: ok ? 10 : 6,
    totalPhases: 10,
    passedChecks: ok ? 44 : 40,
    totalChecks: 44,
    phases,
    receipts: [
      {
        index: 3,
        path: 'receipts/04.cbor',
        receiptId: 'AFIR-04',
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
    error: ok ? null : 'Integrity violation',
  };
}

function createLegacyReport(ok = true): AttestationReport {
  return {
    ok,
    sha256: true,
    signature: ok,
    inclusion: true,
    quorum: true,
    error: ok ? null : 'Invalid signature',
  };
}

const VALID_TRUST_ROOT_VALIDATION: TrustRootValidation = {
  ok: true,
  keyCount: 1,
  fingerprints: ['aaaa…bbbb'],
  error: null,
};

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function pressKey(el: Element, key: string): void {
  act(() => {
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
  });
}

function changeValue(el: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('Panel ARIA and key-only WASM phase contract', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState(null, '', '/');
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
    mocks.nativeInspectionAvailable.mockReturnValue(false);
    mocks.updaterAvailable.mockReturnValue(false);
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
  });

  describe('OvbVerifierPanel', () => {
    it('invokes onAnnounceResult on verification and tamper completion without double-announcing inline', async () => {
      const announce = vi.fn();
      const api: VerifyApi = {
        verifyOvbBundle: vi
          .fn()
          .mockResolvedValueOnce(buildAllPhasesReport(true))
          .mockResolvedValueOnce(buildAllPhasesReport(false)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3, 4])),
        verifyAttestation: vi.fn(async () => createLegacyReport(true)),
        validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
        dispose: vi.fn(),
      };

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} onAnnounceResult={announce} />
        </LocaleProvider>,
      );

      await waitForCondition(
        () =>
          announce.mock.calls.length > 0 &&
          container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
      );

      expect(announce).toHaveBeenCalledWith(EN.app.ovb.verdictPassed(10, 10, 44, 44));
      const verdictPill = container.querySelector('[data-testid="ovb-overall-verdict"]');
      expect(verdictPill).not.toBeNull();
      // When onAnnounceResult is wired, avoid duplicate announcement on the inline pill.
      expect(verdictPill?.getAttribute('role')).toBeNull();
      expect(verdictPill?.getAttribute('aria-live')).toBeNull();

      const tamperBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-tamper-ovb"]',
      );
      expect(tamperBtn).not.toBeNull();
      if (tamperBtn) click(tamperBtn);
      await waitForCondition(() => announce.mock.calls.length >= 2);

      expect(announce).toHaveBeenLastCalledWith(EN.app.ovb.verdictFailed(6, 10, 40, 44));
      const tamperedVerdictPill = container.querySelector('[data-testid="ovb-overall-verdict"]');
      expect(tamperedVerdictPill?.getAttribute('role')).toBeNull();
      expect(tamperedVerdictPill?.getAttribute('aria-live')).toBeNull();
    });

    it('exposes role="status" and aria-live="polite" on the verdict pill when standalone', async () => {
      const api: VerifyApi = {
        verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3, 4])),
        verifyAttestation: vi.fn(async () => createLegacyReport(true)),
        validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
        dispose: vi.fn(),
      };

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
        </LocaleProvider>,
      );

      await waitForCondition(
        () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
      );

      const verdictPill = container.querySelector('[data-testid="ovb-overall-verdict"]');
      expect(verdictPill?.getAttribute('role')).toBe('status');
      expect(verdictPill?.getAttribute('aria-live')).toBe('polite');
    });

    it.each([
      ['en', EN],
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
    ] as const)(
      'resolves all 10 phases from catalog.app.ovb.phases in %s and wraps unknown keys in LangText',
      async (locale: SupportedLocale, expectedCatalog) => {
        const api: VerifyApi = {
          verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true, true)),
          tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
          verifyAttestation: vi.fn(async () => createLegacyReport(true)),
          validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
          dispose: vi.fn(),
        };

        const { container } = render(
          <LocaleProvider defaultLocale={locale}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </LocaleProvider>,
        );

        await flushMicrotasks();

        for (const [idx, key] of ALL_PHASE_KEYS.entries()) {
          const phaseRow = container.querySelector(`[data-testid="ovb-phase-${idx + 1}"]`);
          const labelEl = phaseRow?.querySelector('.ovb-phase__label');
          const expected =
            key === 'afir_receipts'
              ? expectedCatalog.app.ovb.phaseAfirReceipts(12)
              : expectedCatalog.app.ovb.phases[key];
          expect(labelEl?.textContent).toBe(expected);
        }

        const unknownRow = container.querySelector('[data-testid="ovb-phase-11"]');
        const langSpan = unknownRow?.querySelector('[data-slot="lang-text"]');
        expect(langSpan?.getAttribute('lang')).toBe('en');
        expect(langSpan?.textContent).toBe('11. Custom English Phase');
      },
    );
  });

  describe('App live announcer wiring', () => {
    it('wires useLiveAnnouncer().announce to both OvbVerifierPanel and LegacyAttestationPanel', async () => {
      const api: VerifyApi = {
        verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3, 4])),
        verifyAttestation: vi.fn(async () => createLegacyReport(true)),
        validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
        dispose: vi.fn(),
      };
      mocks.loadVerify.mockResolvedValue(api);

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      await flushMicrotasks();

      const polite = container.querySelector('[data-slot="live-announcer-polite"]');
      expect(polite?.textContent).toContain(EN.app.ovb.verdictPassed(10, 10, 44, 44));

      const toggleBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-legacy-json"]',
      );
      expect(toggleBtn).not.toBeNull();
      if (toggleBtn) click(toggleBtn);
      await flushMicrotasks();

      const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
      expect(submitBtn).not.toBeNull();
      if (submitBtn) click(submitBtn);
      await flushMicrotasks();

      expect(polite?.textContent).toContain(EN.app.reportCard.verdicts.verified);
    });
  });

  describe('GgufWorkbenchView', () => {
    const model: GgufSessionModel = {
      id: '/models/demo.gguf',
      inspection: {
        path: '/models/demo.gguf',
        bytes: 64 * 1024 * 1024,
        digest_hex: '11'.repeat(32),
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 64 * 1024 * 1024,
          version: 3,
          tensor_count: 42,
          metadata_kv_count: 1,
          error: null,
        },
        metadata_entries: [
          { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
        ],
        metadata_truncated: false,
        metadata_error: null,
      },
      attestationReport: {
        ok: true,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 64 * 1024 * 1024,
          version: 3,
          tensor_count: 42,
          metadata_kv_count: 1,
          error: null,
        },
        model_digest_hex: '11'.repeat(32),
        declared_payload_digest_hex: '11'.repeat(32),
        link: {
          ok: true,
          expected_hex: '11'.repeat(32),
          computed_hex: '11'.repeat(32),
          error: null,
        },
        payload_is_model: true,
        binding_mode: 'full_payload',
        attestation: {
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          error: null,
        },
        error: null,
      },
      attestationError: null,
      attestationJson: '{}',
    };

    it('supports roving tabIndex, aria-controls/aria-labelledby, arrow/Home/End navigation, and live verdict', () => {
      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <GgufWorkbenchView
            models={[model]}
            selectedModelId={model.id}
            onAddOrUpdateModel={vi.fn()}
            onSelectModel={vi.fn()}
            defaultTrustRootJson="[]"
            isNativeAvailable
          />
        </LocaleProvider>,
      );

      const tabOverview = container.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-tab-overview"]',
      );
      const tabMetadata = container.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-tab-metadata"]',
      );
      const tabAttestation = container.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-tab-attestation"]',
      );
      const activePanel = () =>
        container.querySelector<HTMLElement>('[role="tabpanel"]:not([hidden])');

      expect(tabOverview?.tabIndex).toBe(0);
      expect(tabMetadata?.tabIndex).toBe(-1);
      expect(tabAttestation?.tabIndex).toBe(-1);
      expect(tabOverview?.getAttribute('aria-controls')).toBe(activePanel()?.id);
      expect(activePanel()?.getAttribute('aria-labelledby')).toBe(tabOverview?.id);

      // ArrowRight -> metadata
      tabOverview?.focus();
      if (tabOverview) pressKey(tabOverview, 'ArrowRight');
      expect(document.activeElement).toBe(tabMetadata);
      expect(tabMetadata?.tabIndex).toBe(0);
      expect(tabOverview?.tabIndex).toBe(-1);
      expect(activePanel()?.getAttribute('aria-labelledby')).toBe(tabMetadata?.id);

      // End -> attestation
      if (tabMetadata) pressKey(tabMetadata, 'End');
      expect(document.activeElement).toBe(tabAttestation);
      expect(tabAttestation?.tabIndex).toBe(0);
      expect(activePanel()?.getAttribute('aria-labelledby')).toBe(tabAttestation?.id);

      const verdict = container.querySelector('[data-testid="gguf-attestation-verdict"]');
      expect(verdict?.getAttribute('role')).toBe('status');
      expect(verdict?.getAttribute('aria-live')).toBe('polite');

      // Home -> overview
      if (tabAttestation) pressKey(tabAttestation, 'Home');
      expect(document.activeElement).toBe(tabOverview);
      expect(tabOverview?.tabIndex).toBe(0);

      // ArrowLeft from overview wraps to attestation
      if (tabOverview) pressKey(tabOverview, 'ArrowLeft');
      expect(document.activeElement).toBe(tabAttestation);
      expect(tabAttestation?.tabIndex).toBe(0);
    });

    it.each([
      ['en', EN],
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
    ] as const)(
      'announces GGUF digest copy confirmation via LiveAnnouncer in %s while keeping focus on btn-copy-gguf-digest',
      async (locale, catalog) => {
        const writeText = vi.fn(async () => undefined);
        Object.defineProperty(navigator, 'clipboard', {
          value: { writeText },
          configurable: true,
        });

        const { container } = render(
          <LocaleProvider defaultLocale={locale}>
            <LiveAnnouncerProvider>
              <GgufWorkbenchView
                models={[model]}
                selectedModelId={model.id}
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
        expect(copyBtn).not.toBeNull();
        copyBtn?.focus();
        expect(document.activeElement).toBe(copyBtn);

        if (copyBtn) click(copyBtn);
        await flushMicrotasks();

        expect(writeText).toHaveBeenCalledWith(`sha256:${model.inspection.digest_hex}`);
        expect(document.activeElement).toBe(copyBtn);
        const polite = container.querySelector('[data-slot="live-announcer-polite"]');
        expect(polite?.textContent).toBe(catalog.app.ggufForm.copyDigestAnnouncement);
      },
    );

    it.each([
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
    ] as const)(
      'wraps raw English GGUF header, metadata, and attestation errors in <LangText lang="en"> while keeping %s framing outside',
      (locale, catalog) => {
        const baseAttestation = model.attestationReport;
        if (!baseAttestation) throw new Error('expected base attestationReport');
        const errorModel: GgufSessionModel = {
          ...model,
          inspection: {
            ...model.inspection,
            header: {
              ...model.inspection.header,
              ok: false,
              error: 'Invalid GGUF magic bytes',
            },
            metadata_error: 'Unexpected EOF while reading KV pair 12',
          },
          attestationReport: {
            ...baseAttestation,
            ok: false,
            error: 'Ed25519 signature verification failed',
          },
        };

        const { container } = render(
          <LocaleProvider defaultLocale={locale}>
            <GgufWorkbenchView
              models={[errorModel]}
              selectedModelId={errorModel.id}
              onAddOrUpdateModel={vi.fn()}
              onSelectModel={vi.fn()}
              defaultTrustRootJson="[]"
              isNativeAvailable
            />
          </LocaleProvider>,
        );

        // Overview tab: header.error
        const headerHint = container.querySelector('.ovb-error-banner__hint');
        const headerLang = headerHint?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(headerLang?.textContent).toBe('Invalid GGUF magic bytes');

        // Metadata tab: metadata_error separated from localized prefix/suffix
        const tabMetadata = container.querySelector<HTMLButtonElement>(
          '[data-testid="gguf-tab-metadata"]',
        );
        if (tabMetadata) click(tabMetadata);
        const metaNotice = container.querySelector('[data-testid="gguf-kv-error-notice"]');
        const metaLang = metaNotice?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(metaLang?.textContent).toBe('Unexpected EOF while reading KV pair 12');
        expect(metaNotice?.textContent).toBe(
          catalog.app.ggufWorkbench.metadataErrorNotice('Unexpected EOF while reading KV pair 12'),
        );
        expect(metaLang?.textContent).not.toContain('Leitura de metadados interrompida');

        // Attestation tab: attestationReport.error
        const tabAttestation = container.querySelector<HTMLButtonElement>(
          '[data-testid="gguf-tab-attestation"]',
        );
        if (tabAttestation) click(tabAttestation);
        const attError = container.querySelector('.ovb-phase__error');
        const attLang = attError?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(attLang?.textContent).toBe('Ed25519 signature verification failed');
      },
    );

    it('rejeita arquivo de replicação acima de MAX_REPLICATION_BUNDLE_BYTES e arquivo vazio (size === 0) antes de chamar file.text()', async () => {
      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <GgufWorkbenchView
            models={[model]}
            selectedModelId={model.id}
            onAddOrUpdateModel={vi.fn()}
            onSelectModel={vi.fn()}
            defaultTrustRootJson="[]"
            isNativeAvailable={false}
          />
        </LocaleProvider>,
      );

      const fileInput = container.querySelector<HTMLInputElement>(
        '[data-testid="gguf-replication-file-input"]',
      );
      expect(fileInput).not.toBeNull();

      const oversizedTextSpy = vi.fn(() => {
        throw new Error('file.text() não deve ser chamado para arquivo acima do limite');
      });
      const oversizedFile = new File(['{}'], 'oversized-bundle.json', {
        type: 'application/json',
      });
      Object.defineProperty(oversizedFile, 'size', {
        value: MAX_REPLICATION_BUNDLE_BYTES + 1,
        configurable: true,
      });
      Object.defineProperty(oversizedFile, 'text', {
        value: oversizedTextSpy,
        configurable: true,
      });

      Object.defineProperty(fileInput, 'files', {
        value: [oversizedFile],
        configurable: true,
      });
      act(() => {
        fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await flushMicrotasks();

      expect(oversizedTextSpy).not.toHaveBeenCalled();
      const oversizedError = container.querySelector('[data-testid="gguf-replication-read-error"]');
      expect(oversizedError).not.toBeNull();
      expect(oversizedError?.getAttribute('role')).toBe('alert');
      expect(oversizedError?.getAttribute('data-error-code')).toBe('FILE_TOO_LARGE');
      expect(oversizedError?.textContent).toContain('oversized-bundle.json');
      expect(container.querySelector('[data-testid="gguf-replication-verdict"]')).toBeNull();

      const emptyTextSpy = vi.fn(() => {
        throw new Error('file.text() não deve ser chamado para arquivo vazio');
      });
      const emptyFile = new File([], 'empty-bundle.json', {
        type: 'application/json',
      });
      Object.defineProperty(emptyFile, 'size', {
        value: 0,
        configurable: true,
      });
      Object.defineProperty(emptyFile, 'text', {
        value: emptyTextSpy,
        configurable: true,
      });

      Object.defineProperty(fileInput, 'files', {
        value: [emptyFile],
        configurable: true,
      });
      act(() => {
        fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await flushMicrotasks();

      expect(emptyTextSpy).not.toHaveBeenCalled();
      const emptyError = container.querySelector('[data-testid="gguf-replication-read-error"]');
      expect(emptyError).not.toBeNull();
      expect(emptyError?.getAttribute('role')).toBe('alert');
      expect(emptyError?.getAttribute('data-error-code')).toBe('EMPTY_FILE');
      expect(emptyError?.textContent).toContain('empty-bundle.json');
      expect(container.querySelector('[data-testid="gguf-replication-verdict"]')).toBeNull();
    });

    it('exibe erro de leitura dedicado e distinto de JSON vazio quando file.text() falha sem chamar onImportBundle', async () => {
      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <GgufWorkbenchView
            models={[model]}
            selectedModelId={model.id}
            onAddOrUpdateModel={vi.fn()}
            onSelectModel={vi.fn()}
            defaultTrustRootJson="[]"
            isNativeAvailable={false}
          />
        </LocaleProvider>,
      );

      const fileInput = container.querySelector<HTMLInputElement>(
        '[data-testid="gguf-replication-file-input"]',
      );
      expect(fileInput).not.toBeNull();

      const unreadableTextSpy = vi.fn(() => Promise.reject(new Error('EIO: disk read failed')));
      const unreadableFile = new File(['{"manifestHash":"abc"}'], 'unreadable-bundle.json', {
        type: 'application/json',
      });
      Object.defineProperty(unreadableFile, 'text', {
        value: unreadableTextSpy,
        configurable: true,
      });

      Object.defineProperty(fileInput, 'files', {
        value: [unreadableFile],
        configurable: true,
      });
      act(() => {
        fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await flushMicrotasks();

      expect(unreadableTextSpy).toHaveBeenCalledTimes(1);
      const readError = container.querySelector('[data-testid="gguf-replication-read-error"]');
      expect(readError).not.toBeNull();
      expect(readError?.getAttribute('role')).toBe('alert');
      expect(readError?.getAttribute('data-error-code')).toBe('READ_FAILED');
      expect(readError?.textContent).toContain('Falha ao ler');
      expect(readError?.textContent).toContain('unreadable-bundle.json');
      expect(readError?.textContent).toContain('EIO: disk read failed');
      expect(readError?.textContent).not.toContain(
        'O conteúdo do pacote de replicação está vazio.',
      );
      expect(container.querySelector('[data-testid="gguf-replication-verdict"]')).toBeNull();
    });
  });

  describe('LangText lang="en" markup on TrustRootSelector, TrustRootsView, and LegacyAttestationPanel', () => {
    it.each([
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
    ] as const)(
      'wraps raw English validation errors in TrustRootSelector and separates localized framing in TrustRootsView (%s)',
      async (locale, catalog) => {
        const api: VerifyApi = {
          verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
          tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
          verifyAttestation: vi.fn(async () => createLegacyReport(true)),
          validateTrustRoot: vi.fn(async () => ({
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error: 'invalid hex key at index 0',
          })),
          dispose: vi.fn(),
        };

        const { container } = render(
          <LocaleProvider defaultLocale={locale}>
            <TrustRootProvider>
              <TrustRootsView verifyApi={api} />
            </TrustRootProvider>
          </LocaleProvider>,
        );

        await waitForCondition(
          () =>
            container.querySelector('[data-testid="trust-root-validation-error"]') !== null &&
            container.querySelector('#trust-root-manager-json-error') !== null,
        );

        // TrustRootSelector inline validation error
        const selectorErr = container.querySelector('[data-testid="trust-root-validation-error"]');
        const selectorLang = selectorErr?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(selectorLang?.textContent).toBe('invalid hex key at index 0');

        // TrustRootsView interpolated validation error keeps localized prefix/suffix outside lang="en"
        const viewErr = container.querySelector('#trust-root-manager-json-error');
        const viewLang = viewErr?.querySelector('[data-slot="lang-text"][lang="en"]');
        expect(viewLang?.textContent).toBe('invalid hex key at index 0');
        expect(viewErr?.textContent).toBe(
          catalog.app.desktop.trustRootUi.invalidError('invalid hex key at index 0'),
        );
        expect(viewLang?.textContent).not.toContain('Raiz de confiança inválida');
      },
    );

    it('wraps raw English report.error in <LangText lang="en"> in LegacyAttestationPanel', async () => {
      const api: VerifyApi = {
        verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
        verifyAttestation: vi.fn(async () => ({
          ok: false,
          sha256: true,
          signature: false,
          inclusion: true,
          quorum: true,
          error: 'ML-DSA-65 signature verification failed',
        })),
        validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
        dispose: vi.fn(),
      };

      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <TrustRootProvider>
            <LegacyAttestationPanel
              wasm={{ kind: 'ready', api }}
              initialAttestationJson="{}"
              trustRootJson="[]"
              trustRootProfilesSlot={<TrustRootSelector verifyApi={api} />}
              defaultManualEditorOpen
            />
          </TrustRootProvider>
        </LocaleProvider>,
      );

      const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
      expect(submitBtn).not.toBeNull();
      if (submitBtn) click(submitBtn);
      await flushMicrotasks();

      const cause = container.querySelector('.app-result__cause');
      const langSpan = cause?.querySelector('[data-slot="lang-text"][lang="en"]');
      expect(langSpan?.textContent).toBe('ML-DSA-65 signature verification failed');
      expect(cause?.textContent).toContain(PT_BR.app.reportCard.causeLabel);
      expect(langSpan?.textContent).not.toContain(PT_BR.app.reportCard.causeLabel);
    });
  });

  describe('DesktopApp', () => {
    it('supports keyboard tab navigation across VerifierShell tabs, announces OVB verdicts once via LiveAnnouncerProvider, and links trust-root-manager-json errors', async () => {
      const api: VerifyApi = {
        verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1, 2, 3, 4])),
        verifyAttestation: vi.fn(async () => createLegacyReport(true)),
        validateTrustRoot: vi.fn(async (json: string): Promise<TrustRootValidation> => {
          if (json.includes('invalid')) {
            return { ok: false, keyCount: 0, fingerprints: [], error: 'Invalid trust root JSON' };
          }
          return VALID_TRUST_ROOT_VALIDATION;
        }),
        dispose: vi.fn(),
      };
      mocks.loadVerify.mockResolvedValue(api);
      mocks.nativeInspectionAvailable.mockReturnValue(false);

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      await waitForCondition(
        () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
      );

      const tabOvb = container.querySelector<HTMLButtonElement>('#desktop-shell-tab-ovb');
      const tabLegacy = container.querySelector<HTMLButtonElement>(
        '#desktop-shell-tab-legacy-json',
      );
      const tabTrustRoots = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-trust-roots"]',
      );

      expect(tabOvb?.tabIndex).toBe(0);
      expect(tabLegacy?.tabIndex).toBe(-1);
      expect(tabTrustRoots?.tabIndex).toBe(-1);

      // OVB verdict announced via LiveAnnouncerProvider polite region without duplicate inline live region
      const politeLiveRegion = container.querySelector('[data-slot="live-announcer-polite"]');
      expect(politeLiveRegion?.getAttribute('role')).toBe('status');
      expect(politeLiveRegion?.getAttribute('aria-live')).toBe('polite');
      expect(politeLiveRegion?.textContent).toContain(EN.app.ovb.verdictPassed(10, 10, 44, 44));
      const ovbPill = container.querySelector('[data-testid="ovb-overall-verdict"]');
      expect(ovbPill?.getAttribute('role')).toBeNull();
      expect(ovbPill?.getAttribute('aria-live')).toBeNull();

      // ArrowRight from OVB moves focus and selection to Legacy JSON tab
      tabOvb?.focus();
      if (tabOvb) pressKey(tabOvb, 'ArrowRight');
      await flushMicrotasks();

      expect(document.activeElement).toBe(tabLegacy);
      expect(tabLegacy?.tabIndex).toBe(0);
      expect(tabLegacy?.getAttribute('aria-selected')).toBe('true');
      expect(tabOvb?.tabIndex).toBe(-1);

      // Switch to Trust Roots workflow, duplicate read-only preset into editable custom profile, and trigger error
      expect(tabTrustRoots).not.toBeNull();
      if (tabTrustRoots) click(tabTrustRoots);
      await waitForCondition(() => container.querySelector('#trust-root-manager-json') !== null);

      const duplicateBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-duplicate-btn"]',
      );
      expect(duplicateBtn).not.toBeNull();
      if (duplicateBtn) click(duplicateBtn);
      await flushMicrotasks();

      const managerTextarea = container.querySelector<HTMLTextAreaElement>(
        '#trust-root-manager-json',
      );
      expect(managerTextarea).not.toBeNull();
      expect(managerTextarea?.readOnly).toBe(false);
      if (managerTextarea) changeValue(managerTextarea, '{invalid');
      await waitForCondition(
        () => container.querySelector('#trust-root-manager-json-error') !== null,
      );

      const managerError = container.querySelector('#trust-root-manager-json-error');
      expect(managerError?.getAttribute('role')).toBe('alert');
      expect(managerTextarea?.getAttribute('aria-invalid')).toBe('true');
      expect(managerTextarea?.getAttribute('aria-describedby')).toBe(
        'trust-root-manager-json-error',
      );
    });

    it('announces legacy verification via LiveAnnouncerProvider and scopes update progress live region in UpdatesView', async () => {
      const api: VerifyApi = {
        verifyOvbBundle: vi.fn(async () => buildAllPhasesReport(true)),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
        verifyAttestation: vi.fn(async () => createLegacyReport(true)),
        validateTrustRoot: vi.fn(async () => VALID_TRUST_ROOT_VALIDATION),
        dispose: vi.fn(),
      };
      mocks.loadVerify.mockResolvedValue(api);
      mocks.nativeInspectionAvailable.mockReturnValue(true);
      mocks.updaterAvailable.mockReturnValue(true);

      const updateInfo = {
        currentVersion: '0.1.0',
        version: '0.2.0',
        assetName: 'arkhe-0.2.0.AppImage',
        assetKind: 'AppImage',
        publishedAt: null,
        notes: null,
      };
      mocks.checkForUpdate.mockResolvedValue({ kind: 'available', update: updateInfo });
      let resolveInstall: ((val: unknown) => void) | null = null;
      mocks.installUpdate.mockImplementation(
        async (_info: unknown, onProgress: (p: unknown) => void) => {
          onProgress({ phase: 'downloading', downloaded: 512, total: 1024 });
          return await new Promise((resolve) => {
            resolveInstall = resolve;
          });
        },
      );

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );

      await flushMicrotasks();

      // Navigate to Legacy JSON tab and trigger sample verification -> announced via LiveAnnouncerProvider
      const legacyTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-legacy-json"]',
      );
      expect(legacyTab).not.toBeNull();
      if (legacyTab) click(legacyTab);
      await waitForCondition(
        () => container.querySelector('[data-testid="legacy-active-trust-root-strip"]') !== null,
      );

      const loadSampleBtn = Array.from(
        container.querySelectorAll<HTMLButtonElement>('button'),
      ).find((b) => b.textContent?.includes(EN.app.attestationForm.loadSampleButton));
      expect(loadSampleBtn).toBeDefined();
      if (loadSampleBtn) click(loadSampleBtn);
      await waitForCondition(() =>
        (
          container.querySelector('[data-slot="live-announcer-polite"]')?.textContent ?? ''
        ).includes(EN.app.reportCard.verdicts.verified),
      );

      const politeLiveRegion = container.querySelector('[data-slot="live-announcer-polite"]');
      expect(politeLiveRegion?.textContent).toContain(EN.app.reportCard.verdicts.verified);

      // Navigate to Updates workflow and check download progress live region
      const updatesTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-updates"]',
      );
      expect(updatesTab).not.toBeNull();
      if (updatesTab) click(updatesTab);
      await waitForCondition(
        () => container.querySelector('[data-testid="btn-check-updates"]') !== null,
      );

      const checkBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-check-updates"]',
      );
      if (checkBtn) click(checkBtn);
      await waitForCondition(() =>
        Array.from(container.querySelectorAll<HTMLButtonElement>('button')).some((b) =>
          b.textContent?.includes(EN.app.updateResultCard.installButton),
        ),
      );

      const installBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.includes(EN.app.updateResultCard.installButton),
      );
      if (installBtn) click(installBtn);
      await waitForCondition(() =>
        Array.from(container.querySelectorAll<HTMLButtonElement>('button')).some((b) =>
          b.textContent?.includes(EN.app.updateResultCard.confirmInstallButton),
        ),
      );

      const confirmBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.includes(EN.app.updateResultCard.confirmInstallButton),
      );
      if (confirmBtn) click(confirmBtn);
      await waitForCondition(
        () => container.querySelector('[data-testid="update-install-progress"]') !== null,
      );

      const progressSection = container.querySelector('[data-testid="update-install-progress"]');
      const phaseLabel = container.querySelector('.app-update__progress-label');
      const byteStats = container.querySelector('.app-update__progress-stats');
      expect(progressSection?.getAttribute('role')).toBe('status');
      expect(progressSection?.getAttribute('aria-live')).toBe('polite');
      expect(phaseLabel).not.toBeNull();
      expect(byteStats).not.toBeNull();
      expect(byteStats?.getAttribute('role')).toBeNull();
      expect(byteStats?.getAttribute('aria-live')).toBeNull();
      expect(phaseLabel?.contains(byteStats as Node)).toBe(false);

      // Resolve pending install promise cleanly
      await act(async () => {
        resolveInstall?.({ kind: 'installed', update: updateInfo });
        await Promise.resolve();
      });
    });
  });
});
