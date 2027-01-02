import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import initWasm, {
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle_with_trust_root,
} from '@arkhe/verify-wasm';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import { TRUST_ROOTS_VIEW_TEST_IDS } from './TrustRootsView';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
} from './trust-root-store';
import { VERIFIER_SHELL_TAB_TEST_IDS } from './VerifierShell';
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
  return wasmInitPromise ?? Promise.resolve();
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
import { DesktopApp } from './DesktopApp';

async function waitForCondition(predicate: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function selectProfile(container: HTMLElement, profileId: string): void {
  const select = container.querySelector<HTMLSelectElement>(
    '[data-testid="trust-root-profile-select"]',
  );
  expect(select).not.toBeNull();
  act(() => {
    if (select) {
      select.value = profileId;
      select.dispatchEvent(new Event('change', { bubbles: true }));
    }
  });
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

  for (const shell of [
    { name: 'App (web)', Component: App },
    { name: 'DesktopApp (desktop)', Component: DesktopApp },
  ]) {
    it(`${shell.name}: verifica demo.ovb contra o trust root ativo, navega para a aba Raízes de Confiança e reverifica após troca de perfil`, async () => {
      const { Component } = shell;
      const { container } = render(
        <LocaleProvider>
          <LiveAnnouncerProvider>
            <Component />
          </LiveAnnouncerProvider>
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

      // 2. Navega para a aba Raízes de Confiança (TrustRootsView) e troca para dev-local
      const trustRootsTab = container.querySelector<HTMLButtonElement>(
        `[data-testid="${TRUST_ROOTS_VIEW_TEST_IDS.tab}"]`,
      );
      expect(trustRootsTab).not.toBeNull();
      click(trustRootsTab as HTMLElement);

      await waitForCondition(
        () =>
          container.querySelector(`[data-testid="${TRUST_ROOTS_VIEW_TEST_IDS.root}"]`) !== null &&
          container.querySelector('[data-testid="trust-root-profile-select"]') !== null,
      );
      selectProfile(container, DEV_LOCAL_PRESET_ID);

      // 3. Retorna para a aba .ovb e confirma reverificação automática contra VALID_SAMPLE_TRUST_ROOT_JSON
      const ovbTab = container.querySelector<HTMLButtonElement>(
        `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS.ovb}"]`,
      );
      expect(ovbTab).not.toBeNull();
      click(ovbTab as HTMLElement);

      await waitForCondition(() => {
        const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
        return (
          observedTrustRoots.at(-1) === VALID_SAMPLE_TRUST_ROOT_JSON &&
          ((verdict?.className.includes('ovb-pill--warning') ||
            verdict?.className.includes('ovb-pill--error')) ??
            false)
        );
      });

      expect(observedTrustRoots.at(-1)).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
      expect(
        container.querySelector('[data-testid="ovb-untrusted-signer-warning"]'),
      ).not.toBeNull();

      // 4. Abre o drawer de Raízes de Confiança pelo botão inline no banner de signatário não confiável e restaura o perfil oficial
      const bannerBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
      );
      expect(bannerBtn).not.toBeNull();
      click(bannerBtn as HTMLElement);

      await waitForCondition(
        () => container.querySelector('[data-testid="trust-root-drawer"]') !== null,
      );

      const useOfficialBtn = container.querySelector<HTMLButtonElement>(
        `[data-testid="trust-root-use-${DEFAULT_PRESET_ID}"]`,
      );
      expect(useOfficialBtn).not.toBeNull();
      click(useOfficialBtn as HTMLElement);

      const closeDrawerBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-drawer-close"]',
      );
      expect(closeDrawerBtn).not.toBeNull();
      click(closeDrawerBtn as HTMLElement);

      await waitForCondition(() => {
        const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
        return (
          observedTrustRoots.at(-1) === OFFICIAL_RELEASE_TRUST_ROOT_JSON &&
          (verdict?.className.includes('ovb-pill--verified') ?? false)
        );
      });

      expect(observedTrustRoots.at(-1)).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
      expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
    });
  }
});
