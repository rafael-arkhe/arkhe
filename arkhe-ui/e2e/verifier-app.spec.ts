import { expect, type Page, test } from '@playwright/test';
import { APP_BASE_URL } from '../playwright.config';

function isAllowedHermeticUrl(rawUrl: string): boolean {
  if (rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    return true;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  } catch {
    return false;
  }
}

async function enforceHermeticNetwork(page: Page): Promise<string[]> {
  const externalRequests: string[] = [];
  await page.route('**/*', async (route) => {
    const url = route.request().url();
    if (!isAllowedHermeticUrl(url)) {
      externalRequests.push(url);
      await route.abort('blockedbyclient');
      return;
    }
    await route.continue();
  });
  return externalRequests;
}

interface CspViolationRecord {
  effectiveDirective: string;
  violatedDirective: string;
  blockedURI: string;
  disposition: string;
  sourceFile: string;
  lineNumber: number;
}

interface TrustedTypesLikeWindow {
  trustedTypes?: {
    createPolicy: (name: string, rules: { createScriptURL: (input: string) => string }) => unknown;
  };
  Worker: typeof Worker;
}

interface InstrumentedWindow extends Window {
  __arkheCspViolations?: CspViolationRecord[];
}

async function installCspViolationCollector(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const win = window as InstrumentedWindow;
    const violations: CspViolationRecord[] = [];
    const seen = new WeakSet<Event>();
    win.__arkheCspViolations = violations;

    const recordViolation = (event: Event) => {
      if (seen.has(event)) {
        return;
      }
      seen.add(event);
      const cspEvent = event as SecurityPolicyViolationEvent;
      violations.push({
        effectiveDirective: cspEvent.effectiveDirective ?? '',
        violatedDirective: cspEvent.violatedDirective ?? '',
        blockedURI: cspEvent.blockedURI ?? '',
        disposition: cspEvent.disposition ?? '',
        sourceFile: cspEvent.sourceFile ?? '',
        lineNumber: cspEvent.lineNumber ?? 0,
      });
    };

    document.addEventListener('securitypolicyviolation', recordViolation, true);
    window.addEventListener('securitypolicyviolation', recordViolation, true);
  });
}

test.describe('Aplicação dist-app — verificação hermética de recibos sem rede externa', () => {
  test('carrega verificador WASM, inspeciona demo.ovb e verifica recibo JSON válido e adulterado offline', async ({
    page,
    browserName,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await installCspViolationCollector(page);
    const externalRequests = await enforceHermeticNetwork(page);

    const response = await page.goto(APP_BASE_URL, { waitUntil: 'domcontentloaded' });
    expect(response, 'Resposta HTTP ausente para dist-app').not.toBeNull();
    expect(response?.status(), 'dist-app retornou status HTTP de erro').toBeLessThan(400);

    const responseCsp = response?.headers()['content-security-policy'] ?? '';
    expect(
      responseCsp,
      "Header HTTP Content-Security-Policy deve exigir require-trusted-types-for 'script'",
    ).toContain("require-trusted-types-for 'script'");
    expect(
      responseCsp,
      'Header HTTP Content-Security-Policy deve restringir trusted-types a arkhe-verify-worker',
    ).toContain('trusted-types arkhe-verify-worker');

    // 1. Prontidão do runtime WASM local na aba Verificador Offline (.ovb)
    await expect(page.getByRole('main')).toBeVisible();
    await expect(page.getByTestId('wasm-status-badge')).toContainText(/pronto/i);
    await expect(
      page.getByRole('heading', { name: 'Verificação Offline Arkhe', level: 1 }),
    ).toBeVisible();
    await expect(page.getByTestId('ovb-overall-verdict')).toBeVisible();
    await expect(page.getByRole('tab', { name: /Recibos \(12\)/ })).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-arkhe-ui-verifier-ovb.png', fullPage: true });
    }

    // 2. Alterna para o verificador de atestação JSON (Ed25519 + Merkle + Quórum)
    await page.getByTestId('nav-tab-legacy-json').click();
    const loadSampleBtn = page.getByRole('button', { name: /Carregar exemplo/i });
    await expect(loadSampleBtn).toBeVisible();
    await loadSampleBtn.click();

    await page.getByRole('button', { name: /^Verificar/i }).click();
    const report = page.getByTestId('legacy-attestation-report');
    await expect(report).toBeVisible();
    await expect(page.getByTestId('legacy-verification-status')).toContainText(
      /verificada|válid|aprovad/i,
    );

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === 'chromium') {
      await page.screenshot({ path: '/tmp/e2e-arkhe-ui-verifier-json.png', fullPage: true });
    }

    // 3. Adulteração de 1 bit na prova Merkle deve degradar o veredito de modo fail-closed
    const tamperBtn = page.getByRole('button', { name: /Adulterar|Corromper|Simular/i });
    await expect(tamperBtn).toBeVisible();
    await tamperBtn.click();
    await expect(report).toBeVisible();
    await expect(page.getByTestId('legacy-verification-status')).toContainText(
      /parcial|falh|inválid|rejeitad|adultera/i,
    );

    // 4. Zero violações CSP / Trusted Types durante hidratação React 19.3 e arkhe-verify-worker
    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheCspViolations ?? [],
    );
    expect(
      cspViolations,
      `Violações CSP/Trusted Types detectadas durante execução normal: ${JSON.stringify(cspViolations)}`,
    ).toEqual([]);

    // 5. Sonda ativa de enforcement Trusted Types no realm principal e cross-realm (iframe about:blank — G15/G18)
    if (browserName === 'chromium') {
      const probe = await page.evaluate(() => {
        const mainWin = window as unknown as TrustedTypesLikeWindow;
        const hasTrustedTypes = typeof mainWin.trustedTypes?.createPolicy === 'function';

        const captureErrorName = (fn: () => void): string | null => {
          try {
            fn();
            return null;
          } catch (err) {
            if (
              err &&
              typeof err === 'object' &&
              'name' in err &&
              typeof (err as { name?: unknown }).name === 'string'
            ) {
              return (err as { name: string }).name;
            }
            return String(err);
          }
        };

        const mainRawWorkerError = captureErrorName(() => {
          new mainWin.Worker('/assets/untrusted-worker.js');
        });

        const mainRoguePolicyError = captureErrorName(() => {
          mainWin.trustedTypes?.createPolicy('rogue-policy', {
            createScriptURL: (input: string) => input,
          });
        });

        const iframe = document.createElement('iframe');
        iframe.src = 'about:blank';
        iframe.setAttribute('aria-hidden', 'true');
        document.body.appendChild(iframe);

        try {
          const frameWin = iframe.contentWindow as unknown as TrustedTypesLikeWindow | null;
          const frameDoc = iframe.contentDocument;

          const iframeRawWorkerError = captureErrorName(() => {
            if (!frameWin) {
              throw new Error('iframe.contentWindow indisponível');
            }
            new frameWin.Worker('/assets/untrusted-worker.js');
          });

          const iframeRoguePolicyError = captureErrorName(() => {
            if (!frameWin?.trustedTypes) {
              throw new Error('iframe.contentWindow.trustedTypes indisponível');
            }
            frameWin.trustedTypes.createPolicy('rogue-iframe-policy', {
              createScriptURL: (input: string) => input,
            });
          });

          const iframeInnerHtmlError = captureErrorName(() => {
            if (!frameDoc?.body) {
              throw new Error('iframe.contentDocument.body indisponível');
            }
            frameDoc.body.innerHTML = '<span>probe</span>';
          });

          return {
            hasTrustedTypes,
            mainRawWorkerError,
            mainRoguePolicyError,
            iframeRawWorkerError,
            iframeRoguePolicyError,
            iframeInnerHtmlError,
          };
        } finally {
          iframe.remove();
        }
      });

      expect(probe.hasTrustedTypes, 'Chromium deve expor window.trustedTypes').toBe(true);
      expect(
        probe.mainRawWorkerError,
        'new Worker(string) sem TrustedScriptURL deve lançar TypeError no realm principal',
      ).toBe('TypeError');
      expect(
        probe.mainRoguePolicyError,
        'trustedTypes.createPolicy não autorizado deve lançar TypeError no realm principal',
      ).toBe('TypeError');
      expect(
        probe.iframeRawWorkerError,
        'iframe about:blank não deve permitir bypass de new Worker(string) (G15/G18)',
      ).toBe('TypeError');
      expect(
        probe.iframeRoguePolicyError,
        'iframe about:blank não deve permitir criar política Trusted Types não autorizada (G15/G18)',
      ).toBe('TypeError');
      expect(
        probe.iframeInnerHtmlError,
        'iframe about:blank deve herdar require-trusted-types-for e bloquear innerHTML bruto (G15/G18)',
      ).toBe('TypeError');
    }

    expect(
      externalRequests,
      `Requisições externas bloqueadas: ${externalRequests.join(', ')}`,
    ).toEqual([]);
    expect(pageErrors, `Erros de runtime no navegador: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
