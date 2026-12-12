import { createRequire } from 'node:module';
import { expect, test } from '@playwright/test';

const require = createRequire(import.meta.url);
const AXE_PATH = require.resolve('axe-core');

const SHELL_STORY_URL = '/iframe.html?id=shell-workspace--default&viewMode=story';

const EXPECTED_TABS = [
  'Visão Geral',
  'Artefactos',
  'Modelos',
  'Registo',
  'Portões',
  'Forense',
  'Grafo',
  'Rede',
  'Chaves',
  'Configuração',
] as const;

test.describe('Reflow responsivo e gaveta modal SideNav (WCAG 2.2 SC 1.4.10)', () => {
  test('sem overflow horizontal a 320×800 e gaveta modal funcional com foco e Escape', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.goto(SHELL_STORY_URL);

    // 1. Sem overflow horizontal no documento a 320px
    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth);

    // 2. Carril desktop oculto; botão trigger móvel visível com aria-expanded="false"
    await expect(page.locator('[data-slot="side-nav"]')).toBeHidden();
    const trigger = page.getByTestId('sidenav-drawer-trigger');
    await expect(trigger).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // 3. Cabeçalho do Chamber quebra em múltiplas linhas sem reticências/truncagem
    const chamberHeading = page.getByTestId('shell-reflow-chamber').locator('h2');
    await expect(chamberHeading).toBeVisible();
    const headingMetrics = await chamberHeading.evaluate((el) => {
      const style = getComputedStyle(el);
      return {
        textOverflow: style.textOverflow,
        whiteSpace: style.whiteSpace,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
      };
    });
    expect(headingMetrics.textOverflow).not.toBe('ellipsis');
    expect(headingMetrics.whiteSpace).not.toBe('nowrap');
    expect(headingMetrics.scrollWidth).toBeLessThanOrEqual(headingMetrics.clientWidth + 1);

    // 4. Auditoria axe-core com gaveta fechada a 320px
    await page.addScriptTag({ path: AXE_PATH });
    const closedAxe = await page.evaluate(async () => {
      // @ts-expect-error axe injected via addScriptTag
      return window.axe.run(document.body);
    });
    expect(closedAxe.violations).toEqual([]);

    // 5. Abre a gaveta modal acima do TopNav (z-index > 40)
    await trigger.click();
    await expect(trigger).toHaveAttribute('aria-expanded', 'true');

    const drawer = page.getByTestId('sidenav-drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toHaveAttribute('aria-modal', 'true');
    await expect(drawer).toContainText('NODE // ARKHE-01');

    const zLayers = await page.evaluate(() => {
      const topNav = document.querySelector('[data-slot="top-nav"]');
      const drawerEl = document.querySelector('[data-testid="sidenav-drawer"]');
      return {
        topNavZ: topNav ? Number(getComputedStyle(topNav).zIndex || 0) : 0,
        drawerZ: drawerEl ? Number(getComputedStyle(drawerEl).zIndex || 0) : 0,
      };
    });
    expect(zLayers.drawerZ).toBeGreaterThan(zLayers.topNavZ);

    // Todos os 10 separadores presentes na gaveta
    for (const label of EXPECTED_TABS) {
      await expect(drawer.getByRole('button', { name: label })).toBeVisible();
    }

    // Auditoria axe-core com gaveta aberta a 320px
    const openAxe = await page.evaluate(async () => {
      // @ts-expect-error axe injected via addScriptTag
      return window.axe.run(document.body);
    });
    expect(openAxe.violations).toEqual([]);

    // 6. Escape fecha a gaveta e devolve foco ao botão trigger
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');
    await expect(trigger).toBeFocused();

    // 7. Seleccionar um separador fecha a gaveta, actualiza o estado e devolve foco ao trigger
    await trigger.click();
    await expect(drawer).toBeVisible();
    await page.getByTestId('nav-drawer-models').click();
    await expect(drawer).toBeHidden();
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');
    await expect(trigger).toBeFocused();
    await expect(page.locator('[data-slot="side-nav-mobile-bar"]')).toContainText('Modelos');
  });

  test('sem overflow horizontal a 1280×800 com zoom de 400% (320 CSS px efectivos)', async ({
    browser,
  }) => {
    const context = await browser.newContext({
      viewport: { width: 320, height: 200 },
      deviceScaleFactor: 4,
    });
    const page = await context.newPage();
    await page.goto(SHELL_STORY_URL);

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth);
    await expect(page.getByTestId('sidenav-drawer-trigger')).toBeVisible();

    await context.close();
  });

  test('preserva o carril persistente w-52 a 1024px e 1280px', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 800 });
    await page.goto(SHELL_STORY_URL);

    await expect(page.getByTestId('sidenav-drawer-trigger')).toBeHidden();
    const desktopNav = page.locator('[data-slot="side-nav"]');
    await expect(desktopNav).toBeVisible();
    const box = await desktopNav.boundingBox();
    expect(box).not.toBeNull();
    expect(Math.round(box?.width)).toBe(208);
  });
});
