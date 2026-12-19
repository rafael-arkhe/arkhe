import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import type { TrustRootValidation, VerifyApi } from '../verify-adapter';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  validateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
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

import { DesktopApp } from '../DesktopApp';
import type { PreregSummaryCardProps } from '../PreregSummaryCard';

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

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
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
});
