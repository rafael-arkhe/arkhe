import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  VERIFIER_A11Y_TEST_IDS,
  VERIFIER_SHELL_TAB_TEST_IDS,
} from '../src/app/verification/shared-ui';
import type { VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

import { App } from '../src/app/App';
import { EN, LocaleProvider, PT_BR } from '../src/i18n';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_CSS = readFileSync(resolve(__dirname, '../src/app/verifier.css'), 'utf8');

function extractRuleBody(css: string, selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = css.match(new RegExp(`${escaped}\\s*\\{([^}]*)\\}`, 'm'));
  return match?.[1] ?? '';
}

function headingLevels(container: HTMLElement): number[] {
  return Array.from(container.querySelectorAll('h1, h2, h3, h4, h5, h6')).map((el) =>
    Number(el.tagName.slice(1)),
  );
}

function assertNoSkippedHeadings(levels: number[]): void {
  expect(levels[0]).toBe(1);
  for (let i = 1; i < levels.length; i += 1) {
    expect(levels[i] - levels[i - 1]).toBeLessThanOrEqual(1);
  }
}

describe('OVB contrast tokens, focus indicators, and responsive topbar CSS', () => {
  it('uses --border-control on .ovb-dropzone and .ovb-btn--secondary', () => {
    const dropzone = extractRuleBody(APP_CSS, '.ovb-dropzone');
    const secondaryBtn = extractRuleBody(APP_CSS, '.ovb-btn--secondary');

    expect(dropzone).toContain('var(--border-control');
    expect(secondaryBtn).toContain('var(--border-control');
  });

  it('defines :focus-visible outlines with var(--focus-ring) on interactive OVB controls', () => {
    expect(APP_CSS).toContain(':focus-visible');
    expect(APP_CSS).toContain('var(--focus-ring)');
  });
});

describe('OVB navigation clarity and heading hierarchy', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    window.localStorage.clear();
  });

  it('exposes a single explicit legacy mode tab in pt-BR and EN without redundant toggle-legacy-mode', () => {
    loadVerifyMock.mockReturnValue(new Promise<VerifyApi>(() => {}));

    const { container } = render(
      <LocaleProvider>
        <App />
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();
    const toggles = container.querySelectorAll(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
    );
    expect(toggles).toHaveLength(1);
    expect(toggles[0].textContent).toBe(PT_BR.app.ovb.navSwitchMode);

    const localeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="locale-selector"]',
    );
    expect(localeSelect).not.toBeNull();
    const valueSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
    act(() => {
      if (localeSelect) {
        valueSetter?.call(localeSelect, 'en');
        localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });

    expect(toggles[0].textContent).toBe(EN.app.ovb.navSwitchMode);
  });

  it('maintains sequential h1 -> h2 heading hierarchy in OVB mode and legacy failure state', async () => {
    const verifyAttestation = vi.fn(async () => {
      throw new Error('invalid attestation JSON');
    });
    const verifyOvbBundle = vi.fn(async () => ({
      ok: true,
      verdictKind: 'verified' as const,
      passedPhases: 10,
      totalPhases: 10,
      passedChecks: 44,
      totalChecks: 44,
      phases: [],
      receipts: [],
      error: null,
      metadata: {
        formatVersion: 2,
        bundleId: 'abcd1234',
        algorithm: 'ML-DSA-65 / BLAKE3',
        mmrRoot: 'efgh5678',
        computedMmrRoot: 'efgh5678',
        wasmDigest: null,
        policyDigest: null,
        receiptCount: 12,
        archiveBytes: 4096,
      },
    }));
    loadVerifyMock.mockResolvedValue({
      verifyAttestation,
      validateTrustRoot: vi.fn(),
      verifyOvbBundle,
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // OVB mode: Cryptographic Metadata must be an <h2>, no <h3> present
    expect(container.querySelectorAll('h3')).toHaveLength(0);
    assertNoSkippedHeadings(headingLevels(container));
    expect(
      Array.from(container.querySelectorAll('h2')).some((el) =>
        el.textContent?.includes('Metadados Criptográficos'),
      ),
    ).toBe(true);

    // Switch to legacy JSON mode and trigger a verification failure
    const modeToggle = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
    );
    expect(modeToggle).not.toBeNull();
    click(modeToggle as HTMLElement);
    await act(async () => {
      await vi.dynamicImportSettled();
    });

    let form = container.querySelector<HTMLFormElement>('form');
    for (let i = 0; i < 50 && !form; i += 1) {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
      });
      form = container.querySelector<HTMLFormElement>('form');
    }
    expect(form).not.toBeNull();
    await act(async () => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
      await Promise.resolve();
    });

    const alertCard = container.querySelector(
      `main [data-testid="${VERIFIER_A11Y_TEST_IDS.legacyFailureCard}"][role="alert"]`,
    );
    expect(alertCard).not.toBeNull();
    expect(alertCard?.querySelector('h2')).not.toBeNull();
    expect(alertCard?.querySelector('h3')).toBeNull();
    expect(container.querySelectorAll('h3')).toHaveLength(0);
    assertNoSkippedHeadings(headingLevels(container));
  });
});
