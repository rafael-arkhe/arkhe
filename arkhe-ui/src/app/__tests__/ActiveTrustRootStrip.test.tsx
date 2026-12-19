import { LocaleProvider, PT_BR } from '@arkhe/ui';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';

import {
  ActiveTrustRootStrip,
  type EpistemicVerdictOrigin,
  resolveEpistemicVerdictOrigin,
} from '../ActiveTrustRootStrip';

const mountedRoots: Array<{ root: Root; container: HTMLDivElement }> = [];

function render(ui: ReactElement): {
  container: HTMLDivElement;
  rerender: (nextUi: ReactElement) => void;
} {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => {
    root.render(ui);
  });
  mountedRoots.push({ root, container });
  return {
    container,
    rerender(nextUi: ReactElement) {
      act(() => {
        root.render(nextUi);
      });
    },
  };
}

afterEach(() => {
  while (mountedRoots.length > 0) {
    const mounted = mountedRoots.pop();
    if (!mounted) continue;
    act(() => {
      mounted.root.unmount();
    });
    mounted.container.remove();
  }
});

const SAMPLE_TRUST_ROOT_JSON = JSON.stringify(['11'.repeat(32)]);
const SAMPLE_PREREG_DIGEST =
  'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

describe('ActiveTrustRootStrip epistemic verdict origin distinction', () => {
  it('distinguishes_exploratory_forecast_from_signed_prereg_verdict', () => {
    // 1. Fail-closed quando verdictOrigin é omitido (undefined) -> degrada para Exploratório / Não Assinado
    const { container, rerender } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    const getOriginBadge = () =>
      container.querySelector<HTMLElement>('[data-testid="epistemic-strip-verdict-origin"]');
    const getAllOriginBadges = () =>
      container.querySelectorAll<HTMLElement>('[data-testid="epistemic-strip-verdict-origin"]');

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe(
      PT_BR.trustRoots.summaryBar.exploratoryVerdictOrigin,
    );
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.textContent).not.toContain(
      PT_BR.trustRoots.summaryBar.signedPreregVerdictOrigin,
    );
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBeNull();
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 2. Origem explicitamente exploratória -> exibe Exploratório / Não Assinado
    const exploratoryOrigin: EpistemicVerdictOrigin = { kind: 'exploratory_forecast' };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={exploratoryOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 3. Fail-closed quando signatureVerified === false -> nunca exibe selo Pré-registrado Assinado
    const unverifiedPreregOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: SAMPLE_PREREG_DIGEST,
      signatureVerified: false,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={unverifiedPreregOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.textContent).not.toContain('Pré-registrado Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBeNull();
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 4. Fail-closed quando preregDigest é vazio/em branco mesmo com signatureVerified === true
    const emptyDigestOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: '   ',
      signatureVerified: true,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={emptyDigestOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe('Exploratório / Não Assinado');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('exploratory_forecast');
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(false);

    // 5. Veredito pré-registrado e assinado válido -> exibe selo mutuamente exclusivo Pré-registrado Assinado
    const signedPreregOrigin: EpistemicVerdictOrigin = {
      kind: 'signed_prereg_verdict',
      preregDigest: SAMPLE_PREREG_DIGEST,
      signatureVerified: true,
    };
    rerender(
      <LocaleProvider defaultLocale="pt-BR">
        <ActiveTrustRootStrip
          fallbackTrustRootJson={SAMPLE_TRUST_ROOT_JSON}
          verdictOrigin={signedPreregOrigin}
          testIdPrefix="epistemic-strip"
        />
      </LocaleProvider>,
    );

    expect(getAllOriginBadges().length).toBe(1);
    expect(getOriginBadge()?.textContent).toBe(
      PT_BR.trustRoots.summaryBar.signedPreregVerdictOrigin,
    );
    expect(getOriginBadge()?.textContent).toBe('Pré-registrado Assinado');
    expect(getOriginBadge()?.textContent).not.toContain('Exploratório');
    expect(getOriginBadge()?.getAttribute('data-verdict-origin')).toBe('signed_prereg_verdict');
    expect(getOriginBadge()?.getAttribute('data-prereg-digest')).toBe(SAMPLE_PREREG_DIGEST);
    expect(getOriginBadge()?.classList.contains('ovb-pill--verified')).toBe(true);
    expect(getOriginBadge()?.classList.contains('ovb-pill--warning')).toBe(false);

    // 6. Contrato puro resolveEpistemicVerdictOrigin permanece alinhado fail-closed
    expect(resolveEpistemicVerdictOrigin(undefined)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(null)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(exploratoryOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(unverifiedPreregOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(emptyDigestOrigin)).toBe('exploratory_forecast');
    expect(resolveEpistemicVerdictOrigin(signedPreregOrigin)).toBe('signed_prereg_verdict');
  });
});
