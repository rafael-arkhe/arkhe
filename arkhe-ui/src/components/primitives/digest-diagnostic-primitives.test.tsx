import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import * as browserIo from '../../app/browser-io';
import { EN, LocaleProvider, PT_BR, PT_PT } from '../../i18n';
import { DiagnosticText } from './DiagnosticText';
import { DigestField } from './DigestField';
import { LiveAnnouncerProvider } from './LiveAnnouncer';
import { Digest } from './SurfacePrimitives';

const SAMPLE_HEX = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('DigestField', () => {
  afterEach(() => {
    cleanupAll();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('toggles full digest visibility with aria-pressed and passes axe', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Bundle ID"
            layout="stacked"
            prefix="blake3"
            valueTestId="digest-val"
            revealButtonTestId="digest-reveal"
            copyButtonTestId="digest-copy"
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const val = container.querySelector('[data-testid="digest-val"]');
    const revealBtn = container.querySelector<HTMLButtonElement>('[data-testid="digest-reveal"]');

    expect(val?.textContent).toBe('blake3:a1b2…8f90');
    expect(revealBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(revealBtn?.getAttribute('aria-label')).toBe(
      EN.app.ovb.revealFullValueAriaLabel('Bundle ID'),
    );

    click(revealBtn as HTMLButtonElement);
    expect(val?.textContent).toBe(SAMPLE_HEX);
    expect(revealBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(revealBtn?.getAttribute('aria-label')).toBe(
      EN.app.ovb.hideFullValueAriaLabel('Bundle ID'),
    );

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('announces copy confirmation politely without shifting focus and resets copyStatus to idle after COPY_FEEDBACK_MS', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const onCopied = vi.fn();
    const onCopyError = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Resumo SHA-256"
            layout="bar"
            prefix="sha256"
            revealable={false}
            copyButtonLabel={PT_BR.app.ggufWorkbench.copyDigestButton}
            copiedButtonLabel={PT_BR.app.ggufWorkbench.copiedDigestButton}
            announcement={PT_BR.app.ggufForm.copyDigestAnnouncement}
            valueTestId="bar-digest"
            copyButtonTestId="bar-copy"
            onCopied={onCopied}
            onCopyError={onCopyError}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const root = container.querySelector('[data-slot="digest-field"]');
    const copyBtn = container.querySelector<HTMLButtonElement>('[data-testid="bar-copy"]');
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    const assertive = container.querySelector('[data-slot="live-announcer-assertive"]');
    expect(container.querySelector('[data-testid="bar-digest"]')?.textContent).toBe(
      `sha256:${SAMPLE_HEX}`,
    );
    expect(root?.getAttribute('data-copy-status')).toBe('idle');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');

    copyBtn?.focus();
    expect(document.activeElement).toBe(copyBtn);

    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(`sha256:${SAMPLE_HEX}`);
    expect(writeText).toHaveBeenCalledWith(`sha256:${SAMPLE_HEX}`);
    expect(onCopied).toHaveBeenCalledWith(`sha256:${SAMPLE_HEX}`);
    expect(onCopyError).not.toHaveBeenCalled();
    expect(root?.getAttribute('data-copy-status')).toBe('copied');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('copied');
    expect(polite?.textContent).toBe(PT_BR.app.ggufForm.copyDigestAnnouncement);
    expect(assertive?.textContent).toBe('');
    expect(copyBtn?.textContent).toContain(PT_BR.app.ggufWorkbench.copiedDigestButton);
    expect(document.activeElement).toBe(copyBtn);

    act(() => {
      vi.advanceTimersByTime(1500);
    });
    expect(root?.getAttribute('data-copy-status')).toBe('idle');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');
  });

  it('transitions to error state, invokes onCopyError("rejected"), announces assertively, and resets after COPY_FEEDBACK_MS when clipboard write rejects', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockRejectedValue(new Error('Clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const onCopied = vi.fn();
    const onCopyError = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Policy Digest"
            layout="compact"
            copyButtonTestId="compact-copy"
            onCopied={onCopied}
            onCopyError={onCopyError}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const root = container.querySelector('[data-slot="digest-field"]');
    const copyBtn = container.querySelector<HTMLButtonElement>('[data-testid="compact-copy"]');
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    const assertive = container.querySelector('[data-slot="live-announcer-assertive"]');
    const expectedError = EN.app.ovb.copyErrorAnnouncement('Policy Digest');

    expect(root?.getAttribute('data-copy-status')).toBe('idle');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');

    copyBtn?.focus();
    expect(document.activeElement).toBe(copyBtn);

    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(writeText).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(onCopied).not.toHaveBeenCalled();
    expect(onCopyError).toHaveBeenCalledWith('rejected');
    expect(root?.getAttribute('data-copy-status')).toBe('error');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
    expect(copyBtn?.getAttribute('title')).toBe(expectedError);
    expect(assertive?.textContent).toBe(expectedError);
    expect(polite?.textContent).toBe('');
    expect(document.activeElement).toBe(copyBtn);

    act(() => {
      vi.advanceTimersByTime(1500);
    });
    expect(root?.getAttribute('data-copy-status')).toBe('idle');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('idle');
    expect(copyBtn?.getAttribute('title')).toBe(EN.app.ovb.copyDigestAriaLabel('Policy Digest'));
  });

  it('delegates to copyToClipboardResult, transitions to error state, and calls onCopyError("unavailable") when navigator.clipboard is unavailable', async () => {
    vi.useFakeTimers();
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });
    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const onCopied = vi.fn();
    const onCopyError = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Policy Digest"
            layout="stacked"
            copyButtonTestId="stacked-copy-unavailable"
            onCopied={onCopied}
            onCopyError={onCopyError}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const root = container.querySelector('[data-slot="digest-field"]');
    const copyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="stacked-copy-unavailable"]',
    );
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    const assertive = container.querySelector('[data-slot="live-announcer-assertive"]');
    const expectedError = EN.app.ovb.copyErrorAnnouncement('Policy Digest');

    copyBtn?.focus();
    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(SAMPLE_HEX);
    await expect(copyResultSpy.mock.results[0]?.value).resolves.toMatchObject({
      ok: false,
      reason: 'unavailable',
    });
    expect(onCopied).not.toHaveBeenCalled();
    expect(onCopyError).toHaveBeenCalledWith('unavailable');
    expect(root?.getAttribute('data-copy-status')).toBe('error');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
    expect(copyBtn?.getAttribute('title')).toBe(expectedError);
    expect(assertive?.textContent).toBe(expectedError);
    expect(polite?.textContent).toBe('');
    expect(document.activeElement).toBe(copyBtn);

    cleanupAll();
    expect(clearTimeoutSpy).toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(1500);
    });
  });

  it('renders custom errorAnnouncement in bar layout and cleans up feedback timer on new click and unmount', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockRejectedValue(new Error('Permission denied'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const onCopyError = vi.fn();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const customError = 'Falha controlada ao copiar resumo SHA-256.';

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Resumo SHA-256"
            layout="bar"
            prefix="sha256"
            revealable={false}
            errorAnnouncement={customError}
            copyButtonTestId="bar-copy-error"
            onCopyError={onCopyError}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const copyBtn = container.querySelector<HTMLButtonElement>('[data-testid="bar-copy-error"]');
    const root = container.querySelector('[data-slot="digest-field"]');
    const assertive = container.querySelector('[data-slot="live-announcer-assertive"]');

    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(onCopyError).toHaveBeenCalledWith('rejected');
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');
    expect(root?.getAttribute('data-copy-status')).toBe('error');
    expect(copyBtn?.textContent).toContain(customError);
    expect(assertive?.textContent).toBe(customError);

    // Second click before timer expires clears previous timer and restarts window
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(clearTimeoutSpy).toHaveBeenCalled();
    expect(copyBtn?.getAttribute('data-copy-status')).toBe('error');

    // Unmount cleans up pending timer without throwing
    cleanupAll();
    act(() => {
      vi.advanceTimersByTime(2000);
    });
  });

  it('renders placeholder without action buttons when value is empty or null', () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <DigestField
          value={null}
          label="Expected Digest"
          layout="compact"
          valueTestId="empty-digest"
          revealButtonTestId="empty-reveal"
          copyButtonTestId="empty-copy"
        />
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="empty-digest"]')?.textContent).toBe('—');
    expect(container.querySelector('[data-testid="empty-reveal"]')).toBeNull();
    expect(container.querySelector('[data-testid="empty-copy"]')).toBeNull();
  });
});

describe('DiagnosticText', () => {
  afterEach(() => {
    cleanupAll();
  });

  it.each([
    ['en', EN, 'BLAKE3 digest mismatch on receipts/04.cbor'],
    ['pt-BR', PT_BR, 'Resumo BLAKE3 divergente em receipts/04.cbor'],
    ['pt-PT', PT_PT, 'Resumo BLAKE3 divergente em receipts/04.cbor'],
  ] as const)(
    'resolves structured OVB codes in %s without wrapping localized text in LangText',
    (locale, _catalog, expectedText) => {
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <DiagnosticText
            code="OVB_DIGEST_MISMATCH"
            params={{ path: 'receipts/04.cbor' }}
            message="Canonical English fallback"
            showCode
            codeTestId="diag-code"
          />
        </LocaleProvider>,
      );

      expect(container.textContent).toContain(expectedText);
      expect(container.querySelector('[data-testid="diag-code"]')?.textContent).toBe(
        'OVB_DIGEST_MISMATCH',
      );
      expect(container.querySelector('[data-slot="lang-text"]')).toBeNull();
    },
  );

  it.each(['pt-BR', 'pt-PT'] as const)(
    'wraps raw English engine diagnostics in <LangText lang="en"> in %s while keeping prefix/suffix localized',
    async (locale) => {
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <p>
            <DiagnosticText
              message="invalid GGUF magic bytes"
              prefix="Leitura interrompida: "
              suffix=". O cabeçalho permanece disponível."
            />
          </p>
        </LocaleProvider>,
      );

      const langEl = container.querySelector('[data-slot="lang-text"]');
      expect(langEl).not.toBeNull();
      expect(langEl?.getAttribute('lang')).toBe('en');
      expect(langEl?.textContent).toBe('invalid GGUF magic bytes');
      expect(container.textContent).toBe(
        'Leitura interrompida: invalid GGUF magic bytes. O cabeçalho permanece disponível.',
      );

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    },
  );

  it('does not emit redundant <LangText lang="en"> when active locale is already en', () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <DiagnosticText message="invalid GGUF magic bytes" />
      </LocaleProvider>,
    );

    expect(container.textContent).toBe('invalid GGUF magic bytes');
    expect(container.querySelector('[data-slot="lang-text"]')).toBeNull();
  });
});

describe('Digest (SurfacePrimitives) e browser-io clipboard', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('copies digest via copyToClipboardResult/copyToClipboardSafe and announces copied state on success', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    expect(await browserIo.copyToClipboardResult(SAMPLE_HEX)).toEqual({ ok: true });
    expect(await browserIo.copyToClipboardSafe(SAMPLE_HEX)).toBe(true);
    expect(writeText).toHaveBeenCalledWith(SAMPLE_HEX);

    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const { container } = render(<Digest value={SAMPLE_HEX} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(button?.textContent).toContain('Copiado');
    expect(button?.getAttribute('aria-label')).toBe('Digest copiado');
  });

  it('transitions Digest to controlled error state via copyToClipboardResult when clipboard write rejects', async () => {
    const rejection = new Error('Clipboard permission denied');
    const writeText = vi.fn().mockRejectedValue(rejection);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    expect(await browserIo.copyToClipboardResult(SAMPLE_HEX)).toEqual({
      ok: false,
      reason: 'error',
      error: rejection,
    });
    expect(await browserIo.copyToClipboardSafe(SAMPLE_HEX)).toBe(false);

    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const onCopyError = vi.fn();
    const { container } = render(<Digest value={SAMPLE_HEX} onCopyError={onCopyError} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(onCopyError).toHaveBeenCalledWith(rejection);
    expect(button?.textContent).toContain('Tentar copiar');
    expect(button?.getAttribute('aria-label')).toBe('Falha ao copiar. Tente novamente.');
  });

  it('handles missing navigator.clipboard via copyToClipboardResult without throwing and shows controlled fallback in Digest', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    const directResult = await browserIo.copyToClipboardResult(SAMPLE_HEX);
    expect(directResult.ok).toBe(false);
    if (!directResult.ok) {
      expect(directResult.reason).toBe('unavailable');
      expect(directResult.error).toBeInstanceOf(Error);
    }
    expect(await browserIo.copyToClipboardSafe(SAMPLE_HEX)).toBe(false);

    const copyResultSpy = vi.spyOn(browserIo, 'copyToClipboardResult');
    const onCopyError = vi.fn();
    const { container } = render(<Digest value={SAMPLE_HEX} onCopyError={onCopyError} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(copyResultSpy).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(onCopyError).toHaveBeenCalledTimes(1);
    expect(onCopyError.mock.calls[0]?.[0]).toBeInstanceOf(Error);
    expect(button?.textContent).toContain('Tentar copiar');
    expect(button?.getAttribute('aria-label')).toBe('Falha ao copiar. Tente novamente.');
  });

  it('enforces absence of direct navigator.clipboard.writeText calls in the 4 migrated components', () => {
    const srcRoot = resolve(import.meta.dirname, '../..');
    const migratedComponents = [
      'app/OvbAuditConsole.tsx',
      'app/verification/LegacyAttestationPanel.tsx',
      'components/primitives/DigestField.tsx',
      'components/primitives/SurfacePrimitives.tsx',
    ];

    for (const relPath of migratedComponents) {
      const content = readFileSync(resolve(srcRoot, relPath), 'utf8');
      expect(
        content,
        `${relPath} must not call navigator.clipboard.writeText directly`,
      ).not.toMatch(/navigator\.clipboard\??\.writeText/);
      expect(content, `${relPath} must consume browser-io clipboard helper`).toMatch(
        /from ['"][^'"]*browser-io['"]/,
      );
    }

    const digestFieldSource = readFileSync(
      resolve(srcRoot, 'components/primitives/DigestField.tsx'),
      'utf8',
    );
    expect(digestFieldSource).not.toContain('copyTextToClipboard');
  });
});
