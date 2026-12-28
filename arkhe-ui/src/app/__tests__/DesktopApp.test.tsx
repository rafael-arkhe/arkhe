import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import {
  type OfflineReplicationBundle,
  OfflineReplicationVerifier,
  verifyOfflineReplicationBundle,
} from '../offline-replication-verifier';
import type { PreregSummaryCardProps } from '../PreregSummaryCard';
import { TrustRootProvider, useTrustRoots } from '../TrustRootProvider';
import type {
  AttestationReport,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from '../verify-adapter';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  verifyAttestation:
    vi.fn<(attestationJson: string, trustRootJson: string) => Promise<AttestationReport>>(),
  validateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  verifyOvbBundle: vi.fn<() => Promise<OvbVerificationReport>>(),
}));

vi.mock('../verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('../verification/OvbVerifierPanel', () => ({
  OvbVerifierPanel: () => null,
}));

vi.mock('../gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('../gguf-adapter')>('../gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => false,
    subscribeGgufFileDrop: () => () => {},
  };
});

vi.mock('../updater-adapter', async () => {
  const actual = await vi.importActual<typeof import('../updater-adapter')>('../updater-adapter');
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
  };
});

import { DesktopApp, type OfflineReplicationVerificationResult } from '../DesktopApp';

const MODEL_HASH = '11'.repeat(32);
const HARNESS_HASH = '22'.repeat(32);
const SEEDS_HASH = '33'.repeat(32);
const DIVERGENT_HARNESS_HASH = 'ff'.repeat(32);

const SAMPLE_PREREG_DIGEST = 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0';

const SAMPLE_PREREG: PreregSummaryCardProps = {
  preregDigest: SAMPLE_PREREG_DIGEST,
  protocolVersion: 'acal-prereg-v1.0',
  refutationCriteria: [
    'Refutar se a separação multi-semente sob ablação não atingir p < 0,01.',
    'Refutar se qualquer teste consumidor falhar após a remoção do acoplamento funcional.',
  ],
  signedBy: 'mldsa65:arkhe-auditoria-principal',
};

function makeOvbReport(): OvbVerificationReport {
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'aa'.repeat(32),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'bb'.repeat(32),
      computedMmrRoot: 'bb'.repeat(32),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 1,
      archiveBytes: 512,
    },
    receipts: [],
    error: null,
  };
}

function setFieldValue(el: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 15));
    });
  }
  throw new Error('Tempo limite excedido aguardando condição no DesktopApp.');
}

function TrustRootSwitcher() {
  const { createSessionProfile } = useTrustRoots();
  return (
    <button
      type="button"
      data-testid="test-switch-trust-root"
      onClick={() => {
        createSessionProfile(
          'Raiz alternativa de auditoria',
          JSON.stringify(['aa'.repeat(32)]),
          true,
        );
      }}
    >
      Trocar raiz de confiança
    </button>
  );
}

describe('DesktopApp preregistration summary card', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();

    mocks.validateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mocks.loadVerify.mockResolvedValue({
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot: (json) => mocks.validateTrustRoot(json),
      dispose: vi.fn(),
    });
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('shows_prereg_digest_and_refutation_criteria_in_summary', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp preregSummary={SAMPLE_PREREG} />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    // O bloco genérico anterior de metadados de rodada não deve mais existir no cabeçalho
    expect(container.querySelector('.ovb-header__badges')).toBeNull();
    expect(container.querySelector('[data-testid="wasm-status-badge"]')).toBeNull();

    const card = container.querySelector('[data-testid="prereg-summary-card"]');
    expect(card).not.toBeNull();
    expect(card?.getAttribute('data-prereg-state')).toBe('registered');

    // Digest SHA-256 renderizado via primitivo DigestField
    const digestField = card?.querySelector('[data-slot="digest-field"]');
    expect(digestField).not.toBeNull();
    const digestValue = card?.querySelector('[data-testid="prereg-digest-value"]');
    expect(digestValue?.textContent).toBe(SAMPLE_PREREG_DIGEST);

    // Versão do protocolo e assinatura
    expect(card?.querySelector('[data-testid="prereg-protocol-version"]')?.textContent).toBe(
      SAMPLE_PREREG.protocolVersion,
    );
    expect(card?.querySelector('[data-testid="prereg-signed-by"]')?.textContent).toBe(
      SAMPLE_PREREG.signedBy,
    );

    // Critérios de refutação legíveis em pt-BR
    const criteriaItems = Array.from(
      card?.querySelectorAll('[data-testid="prereg-refutation-criteria"] li') ?? [],
    ).map((li) => li.textContent);
    expect(criteriaItems).toEqual(SAMPLE_PREREG.refutationCriteria);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('exibe PRÉ-REGISTRO AUSENTE (EXPLORATÓRIO) em modo fail-closed quando o pré-registro está ausente', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const card = container.querySelector('[data-testid="prereg-summary-card"]');
    expect(card).not.toBeNull();
    expect(card?.getAttribute('data-prereg-state')).toBe('missing');

    const statusBadge = card?.querySelector('[data-testid="prereg-status-badge"]');
    expect(statusBadge?.textContent).toBe('PRÉ-REGISTRO AUSENTE (EXPLORATÓRIO)');
    expect(card?.querySelector('[data-slot="digest-field"]')).toBeNull();

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('sinaliza ausência de critérios objetivos de refutação em modo fail-closed quando a lista está vazia', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp
              preregSummary={{
                preregDigest: SAMPLE_PREREG_DIGEST,
                protocolVersion: 'acal-prereg-v1.0',
                refutationCriteria: [],
                signedBy: null,
              }}
            />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const card = container.querySelector('[data-testid="prereg-summary-card"]');
    expect(card?.getAttribute('data-prereg-state')).toBe('incomplete');
    expect(card?.querySelector('[data-testid="prereg-empty-criteria-notice"]')).not.toBeNull();
    expect(card?.querySelector('[data-testid="prereg-signed-by"]')?.textContent).toBe('—');
  });

  it('every_top_level_tab_aria_controls_resolves_to_mounted_tabpanel_in_dom', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    expect(tabs.length).toBe(6);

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

describe('DesktopApp offline replication bundle verifier', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Rede proibida offline'));

    mocks.validateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mocks.verifyOvbBundle.mockResolvedValue(makeOvbReport());
    mocks.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    mocks.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => mocks.verifyAttestation(a, t),
      validateTrustRoot: (j) => mocks.validateTrustRoot(j),
      verifyOvbBundle: () => mocks.verifyOvbBundle(),
      tamperOvbReceiptByte: async (bytes) =>
        new Uint8Array(bytes instanceof Uint8Array ? bytes : []),
      dispose: () => undefined,
    });
  });

  afterEach(() => {
    fetchSpy.mockRestore();
    cleanupAll();
    window.localStorage.clear();
  });

  it('verifies_third_party_replication_bundle_offline', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="nav-tab-legacy-json"]') !== null,
    );

    click(container.querySelector('[data-testid="nav-tab-legacy-json"]') as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="offline-replication-verifier"]') !== null,
    );

    const bundleTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="replication-bundle-json"]',
    );
    const modelInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-model-hash"]',
    );
    const harnessInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-harness-hash"]',
    );
    const seedsInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-seeds-hash"]',
    );
    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-replication-bundle"]',
    );

    expect(bundleTextarea).not.toBeNull();
    expect(modelInput).not.toBeNull();
    expect(harnessInput).not.toBeNull();
    expect(seedsInput).not.toBeNull();
    expect(verifyBtn).not.toBeNull();

    for (const hashInputSelector of [
      '#replication-expected-model-hash',
      '#replication-expected-harness-hash',
      '#replication-expected-seeds-hash',
    ]) {
      const hashInput = container.querySelector<HTMLInputElement>(hashInputSelector);
      expect(hashInput).not.toBeNull();
      expect(hashInput?.classList.contains('border-border-control')).toBe(true);
      expect(hashInput?.classList.contains('focus-ring')).toBe(true);
      expect(hashInput?.classList.contains('h-9')).toBe(true);
    }

    setFieldValue(modelInput as HTMLInputElement, MODEL_HASH);
    setFieldValue(harnessInput as HTMLInputElement, HARNESS_HASH);
    setFieldValue(seedsInput as HTMLInputElement, SEEDS_HASH);

    // 1. Pacote válido com assinatura válida via wasm.api e todos os hashes conferindo -> CONFIRMADO
    const validBundle: OfflineReplicationBundle = {
      bundleId: 'rep-third-party-001',
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
      attestation: {
        payload_sha256_hex: MODEL_HASH,
        signature_hex: 'cd'.repeat(64),
        signer_public_key_hex: 'ef'.repeat(32),
      },
    };
    const validBundleJson = JSON.stringify(validBundle);
    setFieldValue(bundleTextarea as HTMLTextAreaElement, validBundleJson);
    click(verifyBtn as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="offline-replication-result"]') !== null,
    );

    const validResultEl = container.querySelector('[data-testid="offline-replication-result"]');
    const validEpistemicBadge = container.querySelector(
      '[data-testid="replication-epistemic-tau"]',
    );
    expect(mocks.verifyAttestation).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="replication-tau-verdict"]')).toBeNull();
    expect(validResultEl?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(validEpistemicBadge?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(validResultEl?.getAttribute('data-tau')).toBe(
      validEpistemicBadge?.getAttribute('data-tau'),
    );
    expect(validEpistemicBadge?.textContent).toContain('CONFIRMADO');
    expect(
      container.querySelector('[data-testid="replication-promotion-status"]')?.textContent,
    ).toBe('Promoção liberada');
    expect(validResultEl?.getAttribute('data-promotion-blocked')).toBe('false');
    expect(validResultEl?.getAttribute('role')).toBe('status');
    expect(validResultEl?.getAttribute('aria-live')).toBe('polite');
    expect(validResultEl?.getAttribute('aria-atomic')).toBe('true');
    expect(container.querySelector('[data-testid="replication-mismatch-summary"]')).toBeNull();

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);

    // 2. Divergência no hash do harness -> NÃO ENCONTRADO + promoção bloqueada indicando exatamente o harness
    const divergentHarnessBundle = JSON.stringify({
      bundleId: 'rep-third-party-002',
      modelHash: MODEL_HASH,
      harnessHash: DIVERGENT_HARNESS_HASH,
      seedsHash: SEEDS_HASH,
      attestation: {
        payload_sha256_hex: MODEL_HASH,
        signature_hex: 'cd'.repeat(64),
        signer_public_key_hex: 'ef'.repeat(32),
      },
    });
    setFieldValue(bundleTextarea as HTMLTextAreaElement, divergentHarnessBundle);
    click(verifyBtn as HTMLButtonElement);

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="offline-replication-result"]')
          ?.getAttribute('data-tau') === 'NÃO ENCONTRADO',
    );

    const invalidResultEl = container.querySelector('[data-testid="offline-replication-result"]');
    const invalidEpistemicBadge = container.querySelector(
      '[data-testid="replication-epistemic-tau"]',
    );
    expect(container.querySelector('[data-testid="replication-tau-verdict"]')).toBeNull();
    expect(invalidResultEl?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(invalidEpistemicBadge?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(invalidResultEl?.getAttribute('data-tau')).toBe(
      invalidEpistemicBadge?.getAttribute('data-tau'),
    );
    expect(invalidEpistemicBadge?.textContent).toContain('NÃO ENCONTRADO');
    expect(
      container.querySelector('[data-testid="replication-promotion-status"]')?.textContent,
    ).toBe('Promoção bloqueada');
    expect(invalidResultEl?.getAttribute('data-promotion-blocked')).toBe('true');
    expect(invalidResultEl?.getAttribute('role')).toBeNull();
    expect(invalidResultEl?.getAttribute('aria-live')).toBeNull();
    expect(
      container.querySelector('[data-testid="replication-mismatch-summary"]')?.getAttribute('role'),
    ).toBe('alert');
    expect(
      container
        .querySelector('[data-testid="replication-check-model"]')
        ?.getAttribute('data-match'),
    ).toBe('true');
    expect(
      container
        .querySelector('[data-testid="replication-check-harness"]')
        ?.getAttribute('data-match'),
    ).toBe('false');
    expect(
      container
        .querySelector('[data-testid="replication-check-seeds"]')
        ?.getAttribute('data-match'),
    ).toBe('true');
    expect(
      container.querySelector('[data-testid="replication-mismatch-summary"]')?.textContent,
    ).toContain('hash do harness');

    // 3. Assinatura ausente -> NÃO ENCONTRADO com signatureStatus = missing e promoção bloqueada
    const unsignedBundle = JSON.stringify({
      bundleId: 'rep-third-party-003',
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
    });
    setFieldValue(bundleTextarea as HTMLTextAreaElement, unsignedBundle);
    click(verifyBtn as HTMLButtonElement);

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="replication-check-signature"]')
          ?.getAttribute('data-status') === 'missing',
    );

    const unsignedResultEl = container.querySelector('[data-testid="offline-replication-result"]');
    const unsignedEpistemicBadge = container.querySelector(
      '[data-testid="replication-epistemic-tau"]',
    );
    expect(container.querySelector('[data-testid="replication-tau-verdict"]')).toBeNull();
    expect(unsignedResultEl?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(unsignedEpistemicBadge?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(unsignedResultEl?.getAttribute('data-tau')).toBe(
      unsignedEpistemicBadge?.getAttribute('data-tau'),
    );
    expect(unsignedEpistemicBadge?.textContent).toContain('NÃO ENCONTRADO');
    expect(
      container.querySelector('[data-testid="replication-promotion-status"]')?.textContent,
    ).toBe('Promoção bloqueada');
    expect(
      container.querySelector('[data-testid="replication-mismatch-summary"]')?.textContent,
    ).toContain('assinatura ausente');

    const blockedAxeResults = await axe.run(container);
    expect(blockedAxeResults.violations).toEqual([]);

    // Garantia estritamente offline: nenhuma chamada de rede disparada
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('invalidates_stale_confirmation_when_replication_inputs_change', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <TrustRootSwitcher />
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="nav-tab-legacy-json"]') !== null,
    );

    click(container.querySelector('[data-testid="nav-tab-legacy-json"]') as HTMLElement);

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="offline-replication-verifier"]')
          ?.textContent?.includes('Verificação local pronta') === true,
    );

    const bundleTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="replication-bundle-json"]',
    ) as HTMLTextAreaElement;
    const modelInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-model-hash"]',
    ) as HTMLInputElement;
    const harnessInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-harness-hash"]',
    ) as HTMLInputElement;
    const seedsInput = container.querySelector<HTMLInputElement>(
      '[data-testid="replication-expected-seeds-hash"]',
    ) as HTMLInputElement;
    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-replication-bundle"]',
    ) as HTMLButtonElement;
    const switchTrustRootBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="test-switch-trust-root"]',
    ) as HTMLButtonElement;

    const validBundleJson = JSON.stringify({
      bundleId: 'rep-third-party-invalidation',
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
      attestation: {
        payload_sha256_hex: MODEL_HASH,
        signature_hex: 'cd'.repeat(64),
        signer_public_key_hex: 'ef'.repeat(32),
      },
    } satisfies OfflineReplicationBundle);

    const verifyConfirmed = async () => {
      setFieldValue(modelInput, MODEL_HASH);
      setFieldValue(harnessInput, HARNESS_HASH);
      setFieldValue(seedsInput, SEEDS_HASH);
      setFieldValue(bundleTextarea, validBundleJson);
      click(verifyBtn);
      await waitForCondition(
        () =>
          container
            .querySelector('[data-testid="offline-replication-result"]')
            ?.getAttribute('data-tau') === 'CONFIRMADO',
      );
      expect(container.querySelector('[data-testid="replication-tau-verdict"]')).toBeNull();
      expect(
        container.querySelector('[data-testid="offline-replication-stale-notice"]'),
      ).toBeNull();
    };

    const expectInvalidated = () => {
      expect(container.querySelector('[data-testid="offline-replication-result"]')).toBeNull();
      const notice = container.querySelector('[data-testid="offline-replication-stale-notice"]');
      expect(notice).not.toBeNull();
      expect(notice?.textContent?.toLowerCase()).toContain('nova verificação');
    };

    // (a) Verificação válida gera CONFIRMADO
    await verifyConfirmed();

    // (b) Edição de cada campo limpa o veredito no mesmo render e exibe aviso
    setFieldValue(bundleTextarea, `${validBundleJson} `);
    expectInvalidated();

    await verifyConfirmed();
    setFieldValue(modelInput, `${MODEL_HASH.slice(0, -1)}0`);
    expectInvalidated();

    await verifyConfirmed();
    setFieldValue(harnessInput, `${HARNESS_HASH.slice(0, -1)}0`);
    expectInvalidated();

    await verifyConfirmed();
    setFieldValue(seedsInput, `${SEEDS_HASH.slice(0, -1)}0`);
    expectInvalidated();

    // (b) Troca de trustRootJson também limpa o veredito anterior
    await verifyConfirmed();
    click(switchTrustRootBtn);
    expectInvalidated();

    // (c) Resposta atrasada de verifyAttestation iniciada antes de edição é descartada
    let resolveDelayedDesktop!: (report: AttestationReport) => void;
    mocks.verifyAttestation.mockImplementationOnce(
      () =>
        new Promise<AttestationReport>((resolve) => {
          resolveDelayedDesktop = resolve;
        }),
    );

    setFieldValue(modelInput, MODEL_HASH);
    setFieldValue(harnessInput, HARNESS_HASH);
    setFieldValue(seedsInput, SEEDS_HASH);
    setFieldValue(bundleTextarea, validBundleJson);
    click(verifyBtn);
    await flushMicrotasks();

    // Edição concorrente antes da resolução da promise atrasada
    setFieldValue(bundleTextarea, `${validBundleJson} `);
    expectInvalidated();

    await act(async () => {
      resolveDelayedDesktop({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="offline-replication-result"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="offline-replication-stale-notice"]'),
    ).not.toBeNull();

    // Garantia adicional sobre callbacks onAnnounceResult e onVerificationComplete
    cleanupAll();
    let resolveDelayedDirect!: (report: AttestationReport) => void;
    const onAnnounceResult = vi.fn();
    const onVerificationComplete = vi.fn();
    const directVerifyApi: VerifyApi = {
      verifyAttestation: vi.fn(
        () =>
          new Promise<AttestationReport>((resolve) => {
            resolveDelayedDirect = resolve;
          }),
      ),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    };

    const direct = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <OfflineReplicationVerifier
            wasm={{ kind: 'ready', api: directVerifyApi }}
            trustRootJson="[]"
            onAnnounceResult={onAnnounceResult}
            onVerificationComplete={onVerificationComplete}
          />
        </ThemeProvider>
      </LocaleProvider>,
    );

    setFieldValue(
      direct.container.querySelector<HTMLInputElement>(
        '[data-testid="replication-expected-model-hash"]',
      ) as HTMLInputElement,
      MODEL_HASH,
    );
    setFieldValue(
      direct.container.querySelector<HTMLInputElement>(
        '[data-testid="replication-expected-harness-hash"]',
      ) as HTMLInputElement,
      HARNESS_HASH,
    );
    setFieldValue(
      direct.container.querySelector<HTMLInputElement>(
        '[data-testid="replication-expected-seeds-hash"]',
      ) as HTMLInputElement,
      SEEDS_HASH,
    );
    const directBundle = direct.container.querySelector<HTMLTextAreaElement>(
      '[data-testid="replication-bundle-json"]',
    ) as HTMLTextAreaElement;
    setFieldValue(directBundle, validBundleJson);

    click(
      direct.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-verify-replication-bundle"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    // Edita antes de a verificação assíncrona resolver
    setFieldValue(directBundle, `${validBundleJson} `);

    await act(async () => {
      resolveDelayedDirect({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(direct.container.querySelector('[data-testid="offline-replication-result"]')).toBeNull();
    expect(onAnnounceResult).not.toHaveBeenCalled();
    expect(onVerificationComplete).not.toHaveBeenCalled();
  });

  it('retorna contrato OfflineReplicationVerificationResult fail-closed quando assinatura é rejeitada pelo wasm.api', async () => {
    mocks.verifyAttestation.mockResolvedValueOnce({
      ok: false,
      sha256: true,
      signature: false,
      inclusion: false,
      quorum: false,
      error: 'assinatura inválida',
    });

    const api = await mocks.loadVerify();
    const result: OfflineReplicationVerificationResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: '00'.repeat(64) },
      }),
      {
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
      },
      '{}',
      api,
    );

    expect(result.valid).toBe(false);
    expect(result.signatureStatus).toBe('invalid');
    expect(result.modelHashMatch).toBe(true);
    expect(result.harnessHashMatch).toBe(true);
    expect(result.seedsHashMatch).toBe(true);
    expect(result.tau).toBe('NÃO ENCONTRADO');
    expect(result.tau).toBe(result.epistemicState.canonicalTau);
    expect(result.promotionBlocked).toBe(true);
    expect(result.mismatchedComponents).toEqual(['signature']);

    const expectedHashes = {
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
    };
    const signedBundleJson = JSON.stringify({
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
      attestation: { signature_hex: 'cd'.repeat(64) },
    });

    const validResult = await verifyOfflineReplicationBundle(
      signedBundleJson,
      expectedHashes,
      '{}',
      api,
    );
    expect(validResult.tau).toBe('CONFIRMADO');
    expect(validResult.tau).toBe(validResult.epistemicState.canonicalTau);
    expect(validResult.promotionBlocked).toBe(false);

    const emptyResult = await verifyOfflineReplicationBundle('', expectedHashes, '{}', api);
    expect(emptyResult.tau).toBe('HIPÓTESE');
    expect(emptyResult.tau).toBe(emptyResult.epistemicState.canonicalTau);
    expect(emptyResult.promotionBlocked).toBe(true);

    const noWasmResult = await verifyOfflineReplicationBundle(
      signedBundleJson,
      expectedHashes,
      '{}',
      null,
    );
    expect(noWasmResult.tau).toBe('HIPÓTESE');
    expect(noWasmResult.tau).toBe(noWasmResult.epistemicState.canonicalTau);
    expect(noWasmResult.promotionBlocked).toBe(true);

    const unsignedResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
      }),
      expectedHashes,
      '{}',
      api,
    );
    expect(unsignedResult.tau).toBe('NÃO ENCONTRADO');
    expect(unsignedResult.tau).toBe(unsignedResult.epistemicState.canonicalTau);
    expect(unsignedResult.promotionBlocked).toBe(true);

    const divergentHashResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        modelHash: MODEL_HASH,
        harnessHash: DIVERGENT_HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'cd'.repeat(64) },
      }),
      expectedHashes,
      '{}',
      api,
    );
    expect(divergentHashResult.tau).toBe('NÃO ENCONTRADO');
    expect(divergentHashResult.tau).toBe(divergentHashResult.epistemicState.canonicalTau);
    expect(divergentHashResult.promotionBlocked).toBe(true);
  });

  it('mantém paridade result.tau === result.epistemicState.canonicalTau em todos os retornos de verifyOfflineReplicationBundle', async () => {
    const expectedHashes = {
      modelHash: MODEL_HASH,
      harnessHash: HARNESS_HASH,
      seedsHash: SEEDS_HASH,
    };
    const api = await mocks.loadVerify();

    const emptyResult = await verifyOfflineReplicationBundle('   ', expectedHashes, '{}', api);
    expect(emptyResult.tau).toBe(emptyResult.epistemicState.canonicalTau);
    expect(emptyResult.tau).toBe('HIPÓTESE');
    expect(emptyResult.promotionBlocked).toBe(true);

    const invalidJsonResult = await verifyOfflineReplicationBundle(
      '{invalid-json',
      expectedHashes,
      '{}',
      api,
    );
    expect(invalidJsonResult.tau).toBe(invalidJsonResult.epistemicState.canonicalTau);
    expect(invalidJsonResult.tau).toBe('NÃO ENCONTRADO');
    expect(invalidJsonResult.promotionBlocked).toBe(true);

    const nonObjectResult = await verifyOfflineReplicationBundle('[]', expectedHashes, '{}', api);
    expect(nonObjectResult.tau).toBe(nonObjectResult.epistemicState.canonicalTau);
    expect(nonObjectResult.tau).toBe('NÃO ENCONTRADO');
    expect(nonObjectResult.promotionBlocked).toBe(true);

    const wasmUnavailableResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'cd'.repeat(64) },
      }),
      expectedHashes,
      '{}',
      null,
    );
    expect(wasmUnavailableResult.tau).toBe(wasmUnavailableResult.epistemicState.canonicalTau);
    expect(wasmUnavailableResult.tau).toBe('HIPÓTESE');
    expect(wasmUnavailableResult.promotionBlocked).toBe(true);

    const validResult = await verifyOfflineReplicationBundle(
      JSON.stringify({
        modelHash: MODEL_HASH,
        harnessHash: HARNESS_HASH,
        seedsHash: SEEDS_HASH,
        attestation: { signature_hex: 'cd'.repeat(64) },
      }),
      expectedHashes,
      '{}',
      api,
    );
    expect(validResult.tau).toBe(validResult.epistemicState.canonicalTau);
    expect(validResult.tau).toBe('CONFIRMADO');
    expect(validResult.promotionBlocked).toBe(false);
  });
});
