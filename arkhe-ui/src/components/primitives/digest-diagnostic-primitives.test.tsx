import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { copyToClipboardSafe } from '../../app/browser-io';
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

  it('announces copy confirmation politely without shifting focus only when clipboard succeeds', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const onCopied = vi.fn();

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
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const copyBtn = container.querySelector<HTMLButtonElement>('[data-testid="bar-copy"]');
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(container.querySelector('[data-testid="bar-digest"]')?.textContent).toBe(
      `sha256:${SAMPLE_HEX}`,
    );

    copyBtn?.focus();
    expect(document.activeElement).toBe(copyBtn);

    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(writeText).toHaveBeenCalledWith(`sha256:${SAMPLE_HEX}`);
    expect(onCopied).toHaveBeenCalledWith(`sha256:${SAMPLE_HEX}`);
    expect(polite?.textContent).toBe(PT_BR.app.ggufForm.copyDigestAnnouncement);
    expect(copyBtn?.textContent).toContain(PT_BR.app.ggufWorkbench.copiedDigestButton);
    expect(document.activeElement).toBe(copyBtn);
  });

  it('does not announce or mark copied when clipboard write fails', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('Clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const onCopied = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <DigestField
            value={SAMPLE_HEX}
            label="Policy Digest"
            layout="compact"
            copyButtonTestId="compact-copy"
            onCopied={onCopied}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const copyBtn = container.querySelector<HTMLButtonElement>('[data-testid="compact-copy"]');
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');

    click(copyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(writeText).toHaveBeenCalledWith(SAMPLE_HEX);
    expect(onCopied).not.toHaveBeenCalled();
    expect(polite?.textContent).toBe('');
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

describe('Digest (SurfacePrimitives) e copyToClipboardSafe', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('copies digest via copyToClipboardSafe and announces copied state on success', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    expect(await copyToClipboardSafe(SAMPLE_HEX)).toBe(true);
    expect(writeText).toHaveBeenCalledWith(SAMPLE_HEX);

    const { container } = render(<Digest value={SAMPLE_HEX} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(button?.textContent).toContain('Copiado');
    expect(button?.getAttribute('aria-label')).toBe('Digest copiado');
  });

  it('transitions Digest to controlled error state when navigator.clipboard.writeText rejects', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('Clipboard permission denied'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    expect(await copyToClipboardSafe(SAMPLE_HEX)).toBe(false);

    const { container } = render(<Digest value={SAMPLE_HEX} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(button?.textContent).toContain('Tentar copiar');
    expect(button?.getAttribute('aria-label')).toBe('Falha ao copiar. Tente novamente.');
  });

  it('handles missing navigator.clipboard without throwing and shows controlled fallback in Digest', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    expect(await copyToClipboardSafe(SAMPLE_HEX)).toBe(false);

    const { container } = render(<Digest value={SAMPLE_HEX} />);
    const button = container.querySelector<HTMLButtonElement>('button.digest');
    expect(button).not.toBeNull();

    click(button as HTMLButtonElement);
    await flushMicrotasks();

    expect(button?.textContent).toContain('Tentar copiar');
    expect(button?.getAttribute('aria-label')).toBe('Falha ao copiar. Tente novamente.');
  });
});
