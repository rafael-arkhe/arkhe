import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  createEpistemicTauRecord,
  EPISTEMIC_TAU_LABELS_PT_BR,
  EpistemicTauBadge,
  LiveAnnouncerProvider,
  LocaleProvider,
  PT_BR,
  resolveEpistemicTauDescriptor,
  ThemeProvider,
} from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import { ActiveTrustRootStrip } from '../ActiveTrustRootStrip';
import { OvbAuditConsole } from '../OvbAuditConsole';
import {
  OfflineReplicationVerifier,
  verifyOfflineReplicationBundle,
} from '../offline-replication-verifier';
import type { WasmState } from '../verification/shared-ui';
import type { VerifyApi } from '../verify-adapter';
import type { OvbVerificationReport } from '../verify-protocol';

vi.mock('../verify-adapter', () => ({
  loadVerify: vi.fn(async () => createMockVerifyApi(true)),
}));

vi.mock('../verification/OvbVerifierPanel', () => ({
  OvbVerifierPanel: () => null,
}));

import { App } from '../App';

const MODEL_HASH = 'a'.repeat(64);
const HARNESS_HASH = 'b'.repeat(64);
const SEEDS_HASH = 'c'.repeat(64);
const DIVERGENT_HASH = 'd'.repeat(64);
const VALID_TRUST_ROOT_JSON = JSON.stringify(['11'.repeat(32)]);
const SAMPLE_PREREG_DIGEST =
  'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

function createMockVerifyApi(signatureValid = true): VerifyApi {
  return {
    verifyAttestation: vi.fn(async () => ({
      ok: signatureValid,
      sha256: true,
      signature: signatureValid,
      inclusion: signatureValid,
      quorum: signatureValid,
      error: signatureValid ? null : 'Assinatura Ed25519 inválida.',
    })),
    validateTrustRoot: vi.fn(async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: ['1111…1111'],
      error: null,
    })),
    verifyOvbBundle: vi.fn(),
    tamperOvbReceiptByte: vi.fn(),
    dispose: vi.fn(),
  };
}

function makeOvbReport(overrides: Partial<OvbVerificationReport> = {}): OvbVerificationReport {
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 3,
    totalPhases: 3,
    passedChecks: 6,
    totalChecks: 6,
    phases: [],
    metadata: {
      formatVersion: 1,
      bundleId: 'ovb-teste-01',
      algorithm: 'ed25519',
      mmrRoot: 'f'.repeat(64),
      computedMmrRoot: 'f'.repeat(64),
      wasmDigest: '0'.repeat(64),
      policyDigest: '1'.repeat(64),
      receiptCount: 1,
      archiveBytes: 2048,
    },
    receipts: [
      {
        index: 0,
        receiptId: 'rec-01',
        path: 'receipts/001.cbor',
        blake3Hex: 'e'.repeat(64),
        expectedBlake3Hex: 'e'.repeat(64),
        ok: true,
        error: null,
      },
    ],
    error: null,
    ...overrides,
  };
}

function setFieldValue(field: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    field instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('Onda 6 — Contrato EpistemicTauState em pt-BR e consumidores reais + WCAG 2.2 AA', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('enforça contrato fail-closed de EpistemicTauState em pt-BR sem antropomorfismo', () => {
    expect(EPISTEMIC_TAU_LABELS_PT_BR).toEqual({
      VERIFICADO: 'CONFIRMADO',
      HOLD: 'HIPÓTESE',
      INDETERMINATE: 'HIPÓTESE',
      NAO_DEMONSTRADO: 'NÃO ENCONTRADO',
    });

    // Fail-closed: tentar promover para VERIFICADO sem verificação criptográfica degrada para INDETERMINATE.
    const downgraded = createEpistemicTauRecord({
      state: 'VERIFICADO',
      provenance: {
        source: 'teste-fail-closed',
        cryptographicallyVerified: false,
      },
    });
    expect(downgraded.state).toBe('INDETERMINATE');
    expect(downgraded.canonicalTau).toBe('HIPÓTESE');
    expect(downgraded.labelPtBr).toBe('HIPÓTESE');

    // Estado desconhecido degrada para INDETERMINATE.
    expect(resolveEpistemicTauDescriptor('DESCONHECIDO').state).toBe('INDETERMINATE');
  });

  it('conecta OfflineReplicationVerifier ao estado τ real (VERIFICADO, INDETERMINATE, NÃO DEMONSTRADO) e corrige defeitos WCAG 2.2 AA', async () => {
    const verifyApi = createMockVerifyApi(true);
    const readyWasm: WasmState = { kind: 'ready', api: verifyApi };

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <OfflineReplicationVerifier wasm={readyWasm} trustRootJson={VALID_TRUST_ROOT_JSON} />
        </ThemeProvider>
      </LocaleProvider>,
    );

    // 1. Classes quebradas/inexistentes removidas e substituídas por .app-form__*
    expect(container.querySelector('.app-chamber__field')).toBeNull();
    expect(container.querySelector('.app-chamber__actions')).toBeNull();
    expect(container.querySelectorAll('.app-form__field').length).toBe(4);
    expect(container.querySelectorAll('.app-form__label').length).toBe(4);
    expect(container.querySelector('.app-form__actions')).not.toBeNull();

    // 2. Inputs de texto usam o primitivo acessível `@arkhe/ui` Input (SC 1.4.11 >= 3:1 e SC 2.5.8 >= 24px)
    const modelInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-model-hash"]',
    );
    const harnessInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-harness-hash"]',
    );
    const seedsInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-seeds-hash"]',
    );
    for (const input of [modelInput, harnessInput, seedsInput]) {
      expect(input).not.toBeNull();
      expect(input?.getAttribute('data-slot')).toBe('input');
      expect(input?.className).toContain('border-border-control');
      expect(input?.className).toContain('h-9');
    }

    // 3. Verificação positiva -> estado τ VERIFICADO + live region role="status" aria-live="polite" (SC 4.1.3)
    const bundleTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="replication-bundle-json"]',
    );
    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-replication-bundle"]',
    );
    setFieldValue(modelInput as HTMLInputElement, MODEL_HASH);
    setFieldValue(harnessInput as HTMLInputElement, HARNESS_HASH);
    setFieldValue(seedsInput as HTMLInputElement, SEEDS_HASH);
    setFieldValue(
      bundleTextarea as HTMLTextAreaElement,
      JSON.stringify({
        bundleId: 'rep-ok-01',
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'ab'.repeat(64) },
      }),
    );

    act(() => {
      verifyBtn?.click();
    });
    await flushMicrotasks();

    const resultBox = container.querySelector<HTMLElement>(
      '[data-testid="offline-replication-result"]',
    );
    expect(resultBox?.getAttribute('data-epistemic-tau')).toBe('VERIFICADO');

    const epistemicBadge = container.querySelector<HTMLElement>(
      '[data-testid="replication-epistemic-tau"]',
    );
    expect(epistemicBadge?.getAttribute('data-epistemic-tau')).toBe('VERIFICADO');
    expect(epistemicBadge?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(epistemicBadge?.textContent).toContain('CONFIRMADO');

    const positiveLiveRegion = container.querySelector<HTMLElement>(
      '[data-testid="replication-verified-summary"]',
    );
    expect(positiveLiveRegion).not.toBeNull();
    expect(positiveLiveRegion?.getAttribute('role')).toBe('status');
    expect(positiveLiveRegion?.getAttribute('aria-live')).toBe('polite');
    expect(positiveLiveRegion?.getAttribute('aria-atomic')).toBe('true');

    // 4. Divergência de hash -> estado τ NÃO DEMONSTRADO com role="alert"
    setFieldValue(
      bundleTextarea as HTMLTextAreaElement,
      JSON.stringify({
        bundleId: 'rep-bad-01',
        modelHash: MODEL_HASH,
        harnessHash: DIVERGENT_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'ab'.repeat(64) },
      }),
    );
    act(() => {
      verifyBtn?.click();
    });
    await flushMicrotasks();

    expect(
      container
        .querySelector('[data-testid="offline-replication-result"]')
        ?.getAttribute('data-epistemic-tau'),
    ).toBe('NAO_DEMONSTRADO');
    expect(
      container.querySelector('[data-testid="replication-epistemic-tau"]')?.textContent,
    ).toContain('NÃO ENCONTRADO');
    expect(container.querySelector('[data-testid="replication-verified-summary"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="replication-mismatch-summary"]')?.getAttribute('role'),
    ).toBe('alert');

    // 5. Verificador WASM indisponível -> estado τ INDETERMINATE (fail-closed)
    const indeterminateResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        bundleId: 'rep-no-wasm',
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'ab'.repeat(64) },
      }),
      { modelHash: MODEL_HASH, harnessHash: HARNESS_HASH, seedsHash: SEEDS_HASH },
      VALID_TRUST_ROOT_JSON,
      null,
    );
    expect(indeterminateResult.epistemicState.state).toBe('INDETERMINATE');
    expect(indeterminateResult.epistemicState.canonicalTau).toBe('HIPÓTESE');
    expect(indeterminateResult.epistemicState.labelPtBr).toBe('HIPÓTESE');

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('conecta ActiveTrustRootStrip aos estados VERIFICADO, HOLD e INDETERMINATE e fecha defeitos WCAG 2.2 (SC 2.5.8 e SC 1.4.13)', async () => {
    const verifyApi = createMockVerifyApi(true);

    // 1. VERIFICADO: chaves válidas + pré-registro assinado + envelope íntegro
    const verifiedRender = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <ActiveTrustRootStrip
            verifyApi={verifyApi}
            fallbackTrustRootJson={VALID_TRUST_ROOT_JSON}
            verdictOrigin={{
              kind: 'signed_prereg_verdict',
              preregDigest: SAMPLE_PREREG_DIGEST,
              signatureVerified: true,
            }}
            operationalEnvelope={{ status: 'within_envelope', workloadId: 'wl-01' }}
            domainParity={{ domain: 'Auditoria', parityFloor: 95, jaggedFrontier: false }}
            testIdPrefix="wcag-verified"
          />
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const verifiedStrip = verifiedRender.container.querySelector<HTMLElement>(
      '[data-testid="wcag-verified-strip"]',
    );
    expect(verifiedStrip?.getAttribute('data-epistemic-tau')).toBe('VERIFICADO');
    expect(
      verifiedRender.container.querySelector('[data-testid="wcag-verified-epistemic-tau"]')
        ?.textContent,
    ).toContain('CONFIRMADO');

    // Botão de paridade usa disclosure acessível (aria-expanded/aria-controls) sem atributo `title` duplicado
    const parityBtn = verifiedRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="wcag-verified-domain-parity"]',
    );
    expect(parityBtn).not.toBeNull();
    expect(parityBtn?.getAttribute('title')).toBeNull();
    expect(parityBtn?.getAttribute('aria-expanded')).toBe('false');
    const controlsId = parityBtn?.getAttribute('aria-controls');
    expect(controlsId).toBeTruthy();
    const disclosurePanel = verifiedRender.container.querySelector<HTMLElement>(
      `#${CSS.escape(controlsId as string)}`,
    );
    expect(disclosurePanel?.hidden).toBe(true);

    // 2. HOLD: violação de envelope operacional sobrepõe estado verde
    const holdRender = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <ActiveTrustRootStrip
            verifyApi={verifyApi}
            fallbackTrustRootJson={VALID_TRUST_ROOT_JSON}
            operationalEnvelope={{
              status: 'breached_hold',
              breachReason: 'Deriva fora do envelope calibrado.',
              workloadId: 'wl-02',
            }}
            testIdPrefix="wcag-hold"
          />
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    expect(
      holdRender.container
        .querySelector('[data-testid="wcag-hold-strip"]')
        ?.getAttribute('data-epistemic-tau'),
    ).toBe('HOLD');
    expect(
      holdRender.container.querySelector('[data-testid="wcag-hold-epistemic-tau"]')?.textContent,
    ).toContain('HIPÓTESE');

    // 3. Regras CSS de SC 2.5.8 (>= 24x24px) e disclosure ocultável sem hover-only frágil (SC 1.4.13)
    const verifierCss = readFileSync(resolve(process.cwd(), 'src/app/verifier.css'), {
      encoding: 'utf8',
    });
    expect(verifierCss).toMatch(
      /\.ovb-trust-root-strip__parity-trigger\s*\{[^}]*min-height:\s*1\.5rem;[^}]*min-width:\s*1\.5rem;/s,
    );
    expect(verifierCss).toMatch(
      /\.ovb-trust-root-strip__parity-tooltip\[hidden\]\s*\{[^}]*display:\s*none;/s,
    );

    const axeResults = await axe.run(verifiedRender.container);
    expect(axeResults.violations).toEqual([]);
  });

  it('expõe os 4 estados EpistemicTauState em OvbAuditConsole e valida axe-core nos temas claro e escuro', async () => {
    const cases = [
      {
        report: makeOvbReport({ ok: true, verdictKind: 'verified' }),
        tamperedReceiptIndex: null,
        expectedState: 'VERIFICADO',
        expectedLabel: 'CONFIRMADO',
      },
      {
        report: makeOvbReport({
          ok: false,
          verdictKind: 'policy_violation',
          error: 'Política violada.',
        }),
        tamperedReceiptIndex: null,
        expectedState: 'HOLD',
        expectedLabel: 'HIPÓTESE',
      },
      {
        report: makeOvbReport({ ok: false, verdictKind: 'untrusted_signer' }),
        tamperedReceiptIndex: null,
        expectedState: 'INDETERMINATE',
        expectedLabel: 'HIPÓTESE',
      },
      {
        report: makeOvbReport({
          ok: false,
          verdictKind: 'integrity_violation',
          error: 'Hash divergente.',
        }),
        tamperedReceiptIndex: 0,
        expectedState: 'NAO_DEMONSTRADO',
        expectedLabel: 'NÃO ENCONTRADO',
      },
    ] as const;

    for (const testCase of cases) {
      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <ThemeProvider>
            <OvbAuditConsole
              bundleName="amostra-auditoria.ovb"
              report={testCase.report}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={testCase.tamperedReceiptIndex}
              catalog={PT_BR}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </ThemeProvider>
        </LocaleProvider>,
      );

      const consoleEl = container.querySelector('[data-testid="ovb-audit-console"]');
      expect(consoleEl?.getAttribute('data-epistemic-tau')).toBe(testCase.expectedState);

      const badge = container.querySelector('[data-testid="ovb-epistemic-tau-badge"]');
      expect(badge?.getAttribute('data-epistemic-tau')).toBe(testCase.expectedState);
      expect(badge?.textContent).toContain(testCase.expectedLabel);
      cleanupAll();
    }

    // Valida EpistemicTauBadge nos temas claro e escuro com liveRegion ativo (SC 1.4.3 / 1.4.11 / 4.1.3)
    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);
      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <ThemeProvider>
            <div>
              <EpistemicTauBadge state="VERIFICADO" liveRegion data-testid="tau-verificado" />
              <EpistemicTauBadge state="HOLD" liveRegion data-testid="tau-hold" />
              <EpistemicTauBadge state="INDETERMINATE" liveRegion data-testid="tau-indeterminate" />
              <EpistemicTauBadge
                state="NAO_DEMONSTRADO"
                liveRegion
                data-testid="tau-nao-demonstrado"
              />
            </div>
          </ThemeProvider>
        </LocaleProvider>,
      );

      expect(container.querySelector('[data-testid="tau-verificado"]')?.getAttribute('role')).toBe(
        'status',
      );
      expect(
        container.querySelector('[data-testid="tau-indeterminate"]')?.getAttribute('role'),
      ).toBe('status');
      expect(container.querySelector('[data-testid="tau-hold"]')?.getAttribute('role')).toBe(
        'alert',
      );
      expect(
        container.querySelector('[data-testid="tau-nao-demonstrado"]')?.getAttribute('role'),
      ).toBe('alert');

      const axeResults = await axe.run(container);
      expect(axeResults.violations).toEqual([]);
      cleanupAll();
    }
  });

  it('every_top_level_tab_aria_controls_resolves_to_mounted_tabpanel_in_dom', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    expect(tabs.length).toBe(5);

    for (const tab of tabs) {
      const controlsId = tab.getAttribute('aria-controls');
      expect(controlsId).toBeTruthy();

      const panel = document.getElementById(controlsId as string);
      expect(panel).not.toBeNull();
      expect(panel?.getAttribute('role')).toBe('tabpanel');
      expect(panel?.getAttribute('aria-labelledby')).toBe(tab.id);

      const isSelected = tab.getAttribute('aria-selected') === 'true';
      expect(panel?.hidden).toBe(!isSelected);
      if (!isSelected) {
        // Montagem preguiçosa preservada: contêiner existe no DOM sem montar filhos antes da primeira visita.
        expect(panel?.childElementCount).toBe(0);
      }
    }

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });
});
