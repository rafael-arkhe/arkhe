import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import {
  type OfflineReplicationBundle,
  verifyOfflineReplicationBundle,
} from '../offline-replication-verifier';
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

vi.mock('../gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('../gguf-adapter')>('../gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => false,
    subscribeGgufFileDrop: () => () => {},
  };
});

vi.mock('../updater-adapter', () => ({
  updaterRuntimeAvailable: () => false,
  checkForUpdate: vi.fn(),
  installUpdate: vi.fn(),
  relaunchApp: vi.fn(),
}));

import { DesktopApp, type OfflineReplicationVerificationResult } from '../DesktopApp';

const MODEL_HASH = '11'.repeat(32);
const HARNESS_HASH = '22'.repeat(32);
const SEEDS_HASH = '33'.repeat(32);
const DIVERGENT_HARNESS_HASH = 'ff'.repeat(32);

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

    expect(mocks.verifyAttestation).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="replication-tau-verdict"]')?.textContent).toBe(
      'CONFIRMADO',
    );
    expect(
      container
        .querySelector('[data-testid="offline-replication-result"]')
        ?.getAttribute('data-promotion-blocked'),
    ).toBe('false');
    expect(container.querySelector('[data-testid="replication-mismatch-summary"]')).toBeNull();

    // 2. Divergência no hash do harness -> BLOQUEADO indicando exatamente o harness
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
        container.querySelector('[data-testid="replication-tau-verdict"]')?.textContent ===
        'BLOQUEADO',
    );

    expect(
      container
        .querySelector('[data-testid="offline-replication-result"]')
        ?.getAttribute('data-promotion-blocked'),
    ).toBe('true');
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

    // 3. Assinatura ausente -> BLOQUEADO com signatureStatus = missing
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

    expect(container.querySelector('[data-testid="replication-tau-verdict"]')?.textContent).toBe(
      'BLOQUEADO',
    );
    expect(
      container.querySelector('[data-testid="replication-mismatch-summary"]')?.textContent,
    ).toContain('assinatura ausente');

    // Garantia estritamente offline: nenhuma chamada de rede disparada
    expect(fetchSpy).not.toHaveBeenCalled();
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
    expect(result.tau).toBe('BLOQUEADO');
    expect(result.promotionBlocked).toBe(true);
    expect(result.mismatchedComponents).toEqual(['signature']);
  });
});
