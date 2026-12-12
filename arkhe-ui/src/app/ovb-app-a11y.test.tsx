import axe from 'axe-core';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { click, render as renderBase } from '../../test/render';
import { LocaleProvider } from '../i18n';
import { PT_BR } from '../i18n/pt-BR';
import { ErrorBoundary } from './ErrorBoundary';
import { GgufPanel } from './GgufPanel';
import { OvbAuditConsole } from './OvbAuditConsole';
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { BUILT_IN_TRUST_ROOT_PRESETS } from './trust-root-store';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';
import type { OvbVerificationReport, VerifyApi } from './verify-adapter';

function render(ui: React.ReactElement) {
  return renderBase(<LocaleProvider>{ui}</LocaleProvider>);
}

const mockVerifyApi: VerifyApi = {
  verifyAttestation: vi.fn(async () => ({
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  })),
  validateTrustRoot: vi.fn(async () => ({ ok: true, keyCount: 1, error: null })),
  verifyOvbBundle: vi.fn(async () => ({
    ok: true,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    phases: [
      {
        number: 1,
        key: 'manifest',
        label: '1. Manifesto e esquema do pacote',
        ok: true,
        passedChecks: 4,
        totalChecks: 4,
        error: null,
      },
    ],
    receipts: [{ index: 3, blake3Hex: 'a1b2c3d4e5f60718293a4b5c' }],
    metadata: {
      bundleId: 'deadbeef0123456789abcdef',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'cafebabe0123456789abcdef',
      receiptCount: 12,
    },
  })),
  tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
  dispose: vi.fn(),
};

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(async () => mockVerifyApi),
}));

import { App } from './App';

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App OVB accessibility remediation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders a localized skip link before header targeting <main id="ovb-main" tabIndex={-1}>', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const skipLink = container.querySelector<HTMLAnchorElement>('a.ovb-skip-link');
    const header = container.querySelector('header.ovb-topbar');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(header).not.toBeNull();
    expect(main).not.toBeNull();

    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(skipLink?.textContent?.trim()).toBe('Pular para o conteúdo principal');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // Skip link appears before <header> in DOM order
    expect(
      (skipLink as HTMLElement).compareDocumentPosition(header as HTMLElement) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // First focusable control in the document is the skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);
  });

  it('exposes the shield status as a keyboard-focusable IconButton with accessible label and tooltip', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    expect(container.querySelector('.ovb-topbar__icon')).toBeNull();

    const shieldBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-shield-status"]',
    );
    expect(shieldBtn).not.toBeNull();
    expect(shieldBtn?.tagName).toBe('BUTTON');
    expect(shieldBtn?.getAttribute('aria-label')).toBe('Verificação criptográfica offline');

    const tooltipId = shieldBtn?.getAttribute('aria-describedby');
    expect(tooltipId).toBeTruthy();
    const tooltip = container.querySelector(`#${CSS.escape(tooltipId as string)}`);
    expect(tooltip?.getAttribute('role')).toBe('tooltip');
    expect(tooltip?.textContent).toBe('Verificação criptográfica offline');

    // Escape dismisses the tooltip without throwing
    act(() => {
      shieldBtn?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(shieldBtn?.closest('.ovb-shield')?.classList.contains('ovb-shield--dismissed')).toBe(
      true,
    );
  });

  it('reuses shared FileDropzone for OVB upload with excluded native file input (no invisible tab stops)', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();
    expect(dropzone?.getAttribute('data-slot')).toBe('file-dropzone');
    expect(dropzone?.getAttribute('role')).toBe('button');
    expect(dropzone?.getAttribute('tabindex')).toBe('0');

    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs).toHaveLength(1);
    expect(fileInputs[0].getAttribute('data-slot')).toBe('file-dropzone-input');
    expect(fileInputs[0].tabIndex).toBe(-1);
    expect(fileInputs[0].getAttribute('aria-hidden')).toBe('true');
    expect(fileInputs[0].className).toContain('hidden');

    // Bundle summary and Re-verify button remain accessible
    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-reverify-ovb"]')).not.toBeNull();
  });

  it('updates skip-link text across locales and passes axe-core with zero violations', async () => {
    const { container } = render(<App />);
    await flushMicrotasks();

    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();

    act(() => {
      if (select) {
        select.value = 'en';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(container.querySelector('a.ovb-skip-link')?.textContent).toBe('Skip to main content');

    act(() => {
      if (select) {
        select.value = 'pt-PT';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(container.querySelector('a.ovb-skip-link')?.textContent).toBe(
      'Saltar para o conteúdo principal',
    );

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    // Also verify switching to legacy mode still works
    const toggle = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    expect(toggle).not.toBeNull();
    click(toggle as HTMLElement);
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();
  });
});

function ThrowingChild(): never {
  throw new Error('render failure');
}

function assertAllFileInputsExcludedFromTabOrder(container: HTMLElement): HTMLInputElement[] {
  const inputs = Array.from(container.querySelectorAll<HTMLInputElement>('input[type="file"]'));
  expect(inputs.length).toBeGreaterThan(0);
  for (const input of inputs) {
    expect(input.tabIndex).toBe(-1);
    expect(input.getAttribute('aria-hidden')).toBe('true');
    expect(input.getAttribute('aria-label')).toBeNull();
    expect(input.className).toContain('hidden');
  }
  return inputs;
}

describe('Shared HiddenFileTrigger, TechnicalDetails, and ScrollableRegion views', () => {
  it('excludes hidden file input from tab order in OvbVerifierPanel and triggers click via btn-upload-ovb', async () => {
    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api: mockVerifyApi }} />);
    await flushMicrotasks();

    const [input] = assertAllFileInputsExcludedFromTabOrder(container);
    const uploadBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-upload-ovb"]');
    expect(uploadBtn).not.toBeNull();

    const clickSpy = vi.spyOn(input, 'click');
    click(uploadBtn as HTMLButtonElement);
    expect(clickSpy).toHaveBeenCalledTimes(1);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('excludes hidden file inputs from tab order in TrustRootDrawer and TrustRootSelector', async () => {
    const returnFocusRef = { current: null };
    const drawerRender = render(
      <TrustRootProvider>
        <TrustRootDrawer
          open
          mode="ovb"
          verifyApi={mockVerifyApi}
          validations={{}}
          onEnsureValidated={vi.fn()}
          onClose={vi.fn()}
          returnFocusRef={returnFocusRef}
        />
      </TrustRootProvider>,
    );
    await flushMicrotasks();

    const drawerInputs = assertAllFileInputsExcludedFromTabOrder(drawerRender.container);
    expect(drawerInputs[0].getAttribute('data-testid')).toBe('trust-root-import-input');
    const drawerBtn = drawerRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-import-btn"]',
    );
    const drawerClickSpy = vi.spyOn(drawerInputs[0], 'click');
    click(drawerBtn as HTMLButtonElement);
    expect(drawerClickSpy).toHaveBeenCalledTimes(1);

    const drawerAxe = await axe.run(drawerRender.container, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] },
    });
    expect(drawerAxe.violations).toEqual([]);

    const preset = BUILT_IN_TRUST_ROOT_PRESETS[0];
    const selectorRender = render(
      <TrustRootSelector
        builtInPresets={BUILT_IN_TRUST_ROOT_PRESETS}
        customProfiles={[]}
        activeProfile={preset}
        trustRootJson={preset.trustRootJson}
        trustRootInputId="test-trust-root"
        validation={{ ok: true, keyCount: 1, fingerprints: [], error: null }}
        validating={false}
        storageNotice={null}
        pendingDropzoneProfile={null}
        onSelectProfile={vi.fn()}
        onTrustRootJsonChange={vi.fn()}
        onCreateProfile={vi.fn()}
        onRenameProfile={vi.fn()}
        onUpdateProfileJson={vi.fn()}
        onDeleteProfile={vi.fn()}
        onSaveDropzoneProfile={vi.fn()}
      />,
    );
    await flushMicrotasks();

    const selectorInputs = assertAllFileInputsExcludedFromTabOrder(selectorRender.container);
    expect(selectorInputs[0].getAttribute('data-testid')).toBe('trust-root-import-input');
    const selectorBtn = selectorRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-import-btn"]',
    );
    const selectorClickSpy = vi.spyOn(selectorInputs[0], 'click');
    click(selectorBtn as HTMLButtonElement);
    expect(selectorClickSpy).toHaveBeenCalledTimes(1);

    const selectorAxe = await axe.run(selectorRender.container);
    expect(selectorAxe.violations).toEqual([]);
  });

  it('renders keyboard-focusable ScrollableRegion wrappers in OvbAuditConsole, GgufPanel, and ErrorBoundary', async () => {
    const sampleReport: OvbVerificationReport = {
      ok: true,
      verdictKind: 'verified',
      passedPhases: 1,
      totalPhases: 1,
      passedChecks: 1,
      totalChecks: 1,
      phases: [
        {
          number: 1,
          key: 'manifest',
          label: '1. Manifesto',
          ok: true,
          passedChecks: 1,
          totalChecks: 1,
          checks: [],
          error: null,
        },
      ],
      receipts: [
        {
          index: 0,
          path: 'receipts/01.cbor',
          receiptId: 'r-01',
          blake3Hex: 'a1b2c3d4e5f60718293a4b5c',
          expectedBlake3Hex: 'a1b2c3d4e5f60718293a4b5c',
          ok: true,
          error: null,
        },
      ],
      metadata: {
        formatVersion: 1,
        bundleId: 'deadbeef0123456789abcdef',
        algorithm: 'ML-DSA-65 / BLAKE3',
        mmrRoot: 'cafebabe0123456789abcdef',
        computedMmrRoot: 'cafebabe0123456789abcdef',
        wasmDigest: null,
        policyDigest: null,
        receiptCount: 1,
        archiveBytes: 1024,
      },
      error: null,
    };

    const auditRender = render(
      <OvbAuditConsole
        catalog={PT_BR}
        report={sampleReport}
        bundleName="demo.ovb"
        verifying={false}
        tamperedReceiptIndex={null}
        canTamper={false}
        onTamperReceipt={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const tableWrap = auditRender.container.querySelector<HTMLElement>('.ovb-table-wrap');
    const jsonPre = auditRender.container.querySelector<HTMLElement>('pre.ovb-json-pre');
    expect(tableWrap?.getAttribute('data-slot')).toBe('scrollable-region');
    expect(tableWrap?.getAttribute('tabindex')).toBe('0');
    expect(tableWrap?.getAttribute('role')).toBe('region');
    expect(tableWrap?.getAttribute('aria-label')).toBe(PT_BR.app.ovb.receiptsTableAriaLabel);

    expect(jsonPre?.getAttribute('data-slot')).toBe('scrollable-region');
    expect(jsonPre?.getAttribute('tabindex')).toBe('0');
    expect(jsonPre?.getAttribute('role')).toBe('region');
    expect(jsonPre?.getAttribute('aria-label')).toBe(PT_BR.app.ovb.rawJsonTitle);

    const auditAxe = await axe.run(auditRender.container);
    expect(auditAxe.violations).toEqual([]);

    const ggufRender = render(
      <GgufPanel
        nativeAvailable
        modelPath="/tmp/model.gguf"
        onModelPathChange={vi.fn()}
        inspecting={false}
        picking={false}
        pickError={null}
        ggufDragging={false}
        inspection={{ kind: 'failed', message: 'ERR_CORRUPT_HEADER: invalid magic' }}
        inspectedPath="/tmp/model.gguf"
        onInspectSubmit={vi.fn()}
        onPickModelFile={vi.fn()}
        attestationJson=""
        trustRootJson=""
        verifyingModel={false}
        modelAttestation={null}
        onVerifyModelAttestation={vi.fn()}
      />,
    );

    const detailsToggle = ggufRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-error-details-toggle"]',
    );
    expect(detailsToggle).not.toBeNull();
    click(detailsToggle as HTMLButtonElement);
    const detailsPre =
      ggufRender.container.querySelector<HTMLPreElement>('pre.app-failure__detail');
    expect(detailsPre?.getAttribute('data-slot')).toBe('scrollable-region');
    expect(detailsPre?.getAttribute('tabindex')).toBe('0');
    expect(detailsPre?.getAttribute('role')).toBe('region');
    expect(detailsPre?.getAttribute('aria-label')).toBeTruthy();

    const ggufAxe = await axe.run(ggufRender.container);
    expect(ggufAxe.violations).toEqual([]);

    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const boundaryRender = render(
      <ErrorBoundary>
        <ThrowingChild />
      </ErrorBoundary>,
    );
    const errorPre =
      boundaryRender.container.querySelector<HTMLPreElement>('pre.app-failure__detail');
    expect(errorPre?.getAttribute('data-slot')).toBe('scrollable-region');
    expect(errorPre?.getAttribute('tabindex')).toBe('0');
    expect(errorPre?.getAttribute('role')).toBe('region');
    expect(errorPre?.getAttribute('aria-label')).toBeTruthy();
    consoleErrorSpy.mockRestore();
  });
});
