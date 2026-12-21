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

test.describe('Aplicação dist-app — verificação hermética de recibos sem rede externa', () => {
  test('carrega verificador WASM, inspeciona demo.ovb e verifica recibo JSON válido e adulterado offline', async ({
    page,
    browserName,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const externalRequests = await enforceHermeticNetwork(page);

    const response = await page.goto(APP_BASE_URL, { waitUntil: 'domcontentloaded' });
    expect(response, 'Resposta HTTP ausente para dist-app').not.toBeNull();
    expect(response?.status(), 'dist-app retornou status HTTP de erro').toBeLessThan(400);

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

    expect(
      externalRequests,
      `Requisições externas bloqueadas: ${externalRequests.join(', ')}`,
    ).toEqual([]);
    expect(pageErrors, `Erros de runtime no navegador: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
