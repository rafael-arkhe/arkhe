import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle_with_trust_root,
} from '@arkhe/verify-wasm';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { LocaleProvider } from '../i18n/LocaleProvider';
import { VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
} from './trust-root-store';
import {
  type OvbBundleInput,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  readOvbBundleBytes,
} from './verify-protocol';

const require = createRequire(import.meta.url);
let wasmInitPromise: Promise<unknown> | null = null;
const observedTrustRoots: string[] = [];

function ensureWasmReady(): Promise<unknown> {
  if (!wasmInitPromise) {
    const wasmPath = require.resolve('@arkhe/verify-wasm/arkhe_verify_wasm_bg.wasm');
    const initPromise: Promise<unknown> = initWasm({ module_or_path: readFileSync(wasmPath) });
    wasmInitPromise = initPromise;
    return initPromise;
  }
  return wasmInitPromise;
}

vi.mock('./verify-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./verify-adapter')>();
  return {
    ...actual,
    loadVerify: vi.fn(async () => {
      await ensureWasmReady();
      return {
        verifyAttestation: async (attestationJson: string, trustRootJson: string) =>
          parseReport(verify_attestation(attestationJson, trustRootJson)),
        validateTrustRoot: async (trustRootJson: string) =>
          parseTrustRootValidation(validate_trust_root(trustRootJson)),
        verifyOvbBundle: async (bundleInput: OvbBundleInput, trustRootJson = '') => {
          const bundleBytes = await readOvbBundleBytes(bundleInput);
          observedTrustRoots.push(trustRootJson);
          return parseOvbReport(verify_ovb_bundle_with_trust_root(bundleBytes, trustRootJson));
        },
        tamperOvbReceiptByte: async (bundleInput: OvbBundleInput, receiptIndex: number) => {
          const bundleBytes = await readOvbBundleBytes(bundleInput);
          return tamper_ovb_receipt_byte(bundleBytes, receiptIndex);
        },
        dispose: () => undefined,
      };
    }),
  };
});

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('Aplicação OVB — validação obrigatória de trust root ponta a ponta (WASM real)', () => {
  beforeEach(() => {
    observedTrustRoots.length = 0;
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('verifica demo.ovb contra o trust root ativo e reverifica automaticamente ao trocar de perfil', async () => {
    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    // 1. Verificação inicial com o perfil padrão (inclui chave ML-DSA-65 do demo.ovb) -> 10/10 fases, 45/45 passos
    await waitForCondition(() => {
      const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return verdict?.className.includes('ovb-pill--verified') ?? false;
    });

    expect(observedTrustRoots[0]).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')?.textContent).toContain(
      '45/45',
    );

    // 2. Abre o painel de trust roots e troca para dev-local (sem a chave ML-DSA-65 de demo.ovb)
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(trigger).not.toBeNull();
    click(trigger as HTMLElement);

    const devLocalBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(devLocalBtn).not.toBeNull();
    click(devLocalBtn as HTMLElement);

    // 3. OvbVerifierPanel reverifica automaticamente contra VALID_SAMPLE_TRUST_ROOT_JSON e falha na Fase 3
    await waitForCondition(() => {
      const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return (
        (verdict?.className.includes('ovb-pill--warning') ||
          verdict?.className.includes('ovb-pill--error')) ??
        false
      );
    });

    expect(observedTrustRoots.at(-1)).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);

    // Fecha o painel e verifica restauração de foco na pill do cabeçalho
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    // 4. Abre novamente pelo botão inline no banner de signatário não confiável, restaura o perfil oficial e verifica foco
    const bannerBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(bannerBtn).not.toBeNull();
    click(bannerBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    const officialBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEFAULT_PRESET_ID}"]`,
    );
    expect(officialBtn).not.toBeNull();
    click(officialBtn as HTMLElement);

    await waitForCondition(() => {
      const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return verdict?.className.includes('ovb-pill--verified') ?? false;
    });

    expect(observedTrustRoots.at(-1)).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();

    // Mesmo após o banner ser desmontado, fechar o painel restaura o foco com segurança para a pill do cabeçalho
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });
});
