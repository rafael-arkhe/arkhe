import { createRequire } from 'node:module';
import { expect, type Locator, type Page, test } from '@playwright/test';

const require = createRequire(import.meta.url);
const AXE_PATH = require.resolve('axe-core');

const SHELL_STORY_URL = '/iframe.html?id=shell-workspace--default&viewMode=story';

async function tabUntilFocused(page: Page, target: Locator, maxTabs = 40) {
  for (let i = 0; i < maxTabs; i++) {
    await page.keyboard.press('Tab');
    const isFocused = await target.evaluate((el) => el === document.activeElement);
    if (isFocused) return;
  }
  throw new Error('Target element did not receive keyboard focus within maxTabs');
}

async function getOutlineStyle(locator: Locator) {
  return locator.evaluate((el) => {
    const s = getComputedStyle(el);
    return {
      outlineStyle: s.outlineStyle,
      outlineWidth: s.outlineWidth,
      outlineOffset: s.outlineOffset,
      outlineColor: s.outlineColor,
    };
  });
}

test.describe('Acessibilidade de foco e scroll-padding', () => {
  for (const theme of ['dark', 'light'] as const) {
    test(`todos os 6 controlos desenham contorno nativo 2px no tema ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto(SHELL_STORY_URL);

      await page.evaluate((t) => {
        document.documentElement.setAttribute('data-theme', t);
      }, theme);

      const expectedFocusColor = theme === 'dark' ? 'rgb(34, 211, 238)' : 'rgb(14, 116, 144)';
      const expectedDangerColor = theme === 'dark' ? 'rgb(251, 113, 133)' : 'rgb(190, 18, 60)';

      // 1. ModeToggle
      const modeBasic = page.getByTestId('mode-basic');
      await tabUntilFocused(page, modeBasic);
      const modeOutline = await getOutlineStyle(modeBasic);
      expect(modeOutline.outlineStyle).toBe('solid');
      expect(modeOutline.outlineWidth).toBe('2px');
      expect(modeOutline.outlineOffset).toBe('2px');
      expect(modeOutline.outlineColor).toBe(expectedFocusColor);

      // 2. TopNav search wrapper
      const searchInput = page.getByTestId('topnav-search');
      await tabUntilFocused(page, searchInput);
      const searchWrapper = searchInput.locator('..');
      const searchOutline = await getOutlineStyle(searchWrapper);
      expect(searchOutline.outlineStyle).toBe('solid');
      expect(searchOutline.outlineWidth).toBe('2px');
      expect(searchOutline.outlineOffset).toBe('2px');
      expect(searchOutline.outlineColor).toBe(expectedFocusColor);

      // 3. IconButton (in TopNav actions)
      const topNavIconBtn = page.getByRole('button', { name: 'Terminal Root' });
      await tabUntilFocused(page, topNavIconBtn);
      const iconOutline = await getOutlineStyle(topNavIconBtn);
      expect(iconOutline.outlineStyle).toBe('solid');
      expect(iconOutline.outlineWidth).toBe('2px');
      expect(iconOutline.outlineOffset).toBe('2px');
      expect(iconOutline.outlineColor).toBe(expectedFocusColor);

      // 4. SideNav tab
      const sideNavTab = page.getByTestId('nav-overview');
      await tabUntilFocused(page, sideNavTab);
      const sideNavOutline = await getOutlineStyle(sideNavTab);
      expect(sideNavOutline.outlineStyle).toBe('solid');
      expect(sideNavOutline.outlineWidth).toBe('2px');
      expect(sideNavOutline.outlineOffset).toBe('2px');
      expect(sideNavOutline.outlineColor).toBe(expectedFocusColor);

      // 5. Input (valid)
      const validInput = page.getByTestId('shell-input-valid');
      await tabUntilFocused(page, validInput);
      const validInputOutline = await getOutlineStyle(validInput);
      expect(validInputOutline.outlineStyle).toBe('solid');
      expect(validInputOutline.outlineWidth).toBe('2px');
      expect(validInputOutline.outlineOffset).toBe('2px');
      expect(validInputOutline.outlineColor).toBe(expectedFocusColor);

      // 5b. Input (aria-invalid="true") renders outline in --danger token color
      const invalidInput = page.getByTestId('shell-input-invalid');
      await tabUntilFocused(page, invalidInput);
      const invalidInputOutline = await getOutlineStyle(invalidInput);
      expect(invalidInputOutline.outlineStyle).toBe('solid');
      expect(invalidInputOutline.outlineWidth).toBe('2px');
      expect(invalidInputOutline.outlineOffset).toBe('2px');
      expect(invalidInputOutline.outlineColor).toBe(expectedDangerColor);

      // 6. Button
      const primaryBtn = page.getByTestId('shell-btn-primary');
      await tabUntilFocused(page, primaryBtn);
      const btnOutline = await getOutlineStyle(primaryBtn);
      expect(btnOutline.outlineStyle).toBe('solid');
      expect(btnOutline.outlineWidth).toBe('2px');
      expect(btnOutline.outlineOffset).toBe('2px');
      expect(btnOutline.outlineColor).toBe(expectedFocusColor);
    });
  }

  test('forced-colors: active preserva outline-style solid e outline-width 2px nos 6 controlos', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.emulateMedia({ forcedColors: 'active' });
    await page.goto(SHELL_STORY_URL);

    const targets: Array<{ focusTarget: Locator; outlineTarget: Locator }> = [
      {
        focusTarget: page.getByTestId('mode-basic'),
        outlineTarget: page.getByTestId('mode-basic'),
      },
      {
        focusTarget: page.getByTestId('topnav-search'),
        outlineTarget: page.getByTestId('topnav-search').locator('..'),
      },
      {
        focusTarget: page.getByRole('button', { name: 'Terminal Root' }),
        outlineTarget: page.getByRole('button', { name: 'Terminal Root' }),
      },
      {
        focusTarget: page.getByTestId('nav-overview'),
        outlineTarget: page.getByTestId('nav-overview'),
      },
      {
        focusTarget: page.getByTestId('shell-input-valid'),
        outlineTarget: page.getByTestId('shell-input-valid'),
      },
      {
        focusTarget: page.getByTestId('shell-input-invalid'),
        outlineTarget: page.getByTestId('shell-input-invalid'),
      },
      {
        focusTarget: page.getByTestId('shell-btn-primary'),
        outlineTarget: page.getByTestId('shell-btn-primary'),
      },
      {
        focusTarget: page.getByTestId('shell-interactive-card-btn'),
        outlineTarget: page.getByTestId('shell-interactive-card'),
      },
    ];

    for (const { focusTarget, outlineTarget } of targets) {
      await tabUntilFocused(page, focusTarget);
      const style = await getOutlineStyle(outlineTarget);
      expect(style.outlineStyle).toBe('solid');
      expect(style.outlineWidth).toBe('2px');
    }
  });

  test('Shift+Tab a partir do fundo da página mantém o controlo focado visível abaixo do TopNav fixo', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 600 });
    await page.goto(SHELL_STORY_URL);

    const scrollPaddingTop = await page.evaluate(
      () => getComputedStyle(document.documentElement).scrollPaddingTop,
    );
    expect(scrollPaddingTop).toBe('64px');

    const bottomBtn = page.getByTestId('shell-btn-bottom');
    await bottomBtn.scrollIntoViewIfNeeded();
    await bottomBtn.focus();
    await expect(bottomBtn).toBeFocused();

    // Reverse-tab upward across controls above the viewport
    const topNav = page.locator('[data-slot="top-nav"]');
    const topNavBottom = await topNav.evaluate((el) => el.getBoundingClientRect().bottom);
    expect(topNavBottom).toBeGreaterThanOrEqual(48);

    for (const testId of [
      'shell-icon-btn',
      'shell-btn-primary',
      'shell-btn-secondary',
      'shell-input-invalid',
      'shell-input-valid',
    ]) {
      await page.keyboard.press('Shift+Tab');
      const target = page.getByTestId(testId);
      await expect(target).toBeFocused();
      const rect = await target.evaluate((el) => el.getBoundingClientRect());
      expect(rect.top).toBeGreaterThanOrEqual(topNavBottom);
    }
  });

  test('ModeToggle cumpre alvo mínimo de 32px e pesquisa móvel desenha contorno nativo 2px com retorno de foco em Escape', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(SHELL_STORY_URL);

    for (const id of ['mode-basic', 'mode-expert']) {
      const box = await page.getByTestId(id).boundingBox();
      expect(box).not.toBeNull();
      expect(box?.height).toBeGreaterThanOrEqual(32);
    }

    const toggle = page.getByTestId('topnav-search-toggle');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');

    const mobileInput = page.getByTestId('topnav-mobile-search');
    await expect(mobileInput).toBeFocused();

    const mobileForm = mobileInput.locator('xpath=ancestor::form[1]');
    const mobileOutline = await getOutlineStyle(mobileForm);
    expect(mobileOutline.outlineStyle).toBe('solid');
    expect(mobileOutline.outlineWidth).toBe('2px');
    expect(mobileOutline.outlineOffset).toBe('2px');
    expect(mobileOutline.outlineColor).toBe('rgb(34, 211, 238)');

    await page.keyboard.press('Escape');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(toggle).toBeFocused();
  });

  test('abaixo de 1024px o TopNav é estático (relative), segue a ordem visual no Tab e não encobre foco no Shift+Tab', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(SHELL_STORY_URL);

    const topNavPosition = await page
      .locator('[data-slot="top-nav"]')
      .evaluate((el) => getComputedStyle(el).position);
    expect(topNavPosition).toBe('relative');

    const scrollPaddingTop = await page.evaluate(
      () => getComputedStyle(document.documentElement).scrollPaddingTop,
    );
    expect(scrollPaddingTop).not.toBe('64px');

    // Visual order matches DOM Tab order: ModeToggle sits above/before search toggle
    const modeBasic = page.getByTestId('mode-basic');
    const searchToggle = page.getByTestId('topnav-search-toggle');
    const modeBox = await modeBasic.boundingBox();
    const toggleBox = await searchToggle.boundingBox();
    expect(modeBox).not.toBeNull();
    expect(toggleBox).not.toBeNull();
    if (!modeBox || !toggleBox) {
      throw new Error('Expected modeBox and toggleBox bounding boxes');
    }
    expect(modeBox.y).toBeLessThanOrEqual(toggleBox.y);

    await tabUntilFocused(page, modeBasic);
    await tabUntilFocused(page, searchToggle);

    // Shift+Tab from bottom button never gets occluded by a sticky header
    const bottomBtn = page.getByTestId('shell-btn-bottom');
    await bottomBtn.scrollIntoViewIfNeeded();
    await bottomBtn.focus();
    await expect(bottomBtn).toBeFocused();

    await page.keyboard.press('Shift+Tab');
    const prevFocused = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el) return null;
      const rect = el.getBoundingClientRect();
      return { top: rect.top, bottom: rect.bottom };
    });
    expect(prevFocused).not.toBeNull();
    if (!prevFocused) {
      throw new Error('Expected previously focused element bounding rect');
    }
    expect(prevFocused.top).toBeGreaterThanOrEqual(0);
  });

  test('auditoria axe-core no Shell passa sem violações', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(SHELL_STORY_URL);
    await page.addScriptTag({ path: AXE_PATH });

    const results = await page.evaluate(async () => {
      // @ts-expect-error axe is injected on window by addScriptTag
      return window.axe.run(document.body);
    });

    expect(results.violations).toEqual([]);
  });
});
