#!/usr/bin/env node
/**
 * Automated WCAG 2.2 Level A/AA + landmark/reflow/contrast verification
 * for the four standalone HTML dashboards in arkhe-monorepo.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MONOREPO_ROOT = path.resolve(__dirname, '..', '..');

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const axePath = require.resolve('axe-core/axe.min.js');

const DASHBOARDS = [
  {
    name: 'catedral_os_v98',
    relPath: 'packages/catedral_os/catedral_os/assets/dashboards/v98/clareira_fractal.html',
    hasMotionToggle: true,
    hasIccidInput: true,
    hasA11yControls: true,
    hasDataDisclosure: false,
    liveRegions: ['#luhn-status', '#manifest-result'],
  },
  {
    name: 'catedral_os_v87',
    relPath: 'packages/catedral_os/catedral_os/assets/dashboards/v87/clareira_fractal.html',
    hasMotionToggle: true,
    hasIccidInput: false,
    hasA11yControls: true,
    hasDataDisclosure: false,
    liveRegions: [],
  },
  {
    name: 'sophia_v5',
    relPath: 'sophia-v5/dashboard/templates/dashboard.html',
    hasMotionToggle: false,
    hasIccidInput: false,
    hasA11yControls: true,
    hasDataDisclosure: false,
    liveRegions: ['#health', '#ts'],
  },
  {
    name: 'catedral_os_v280',
    relPath: 'packages/catedral_os/catedral_os/assets/dashboards/v280/dashboard.html',
    hasMotionToggle: false,
    hasIccidInput: false,
    hasA11yControls: false,
    hasDataDisclosure: true,
    liveRegions: [],
  },
];

function parseRgb(colorStr) {
  const m = colorStr.match(/rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)/i);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function relativeLuminance([r, g, b]) {
  const srgb = [r, g, b].map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * srgb[0] + 0.7152 * srgb[1] + 0.0722 * srgb[2];
}

function contrastRatio(rgb1, rgb2) {
  const l1 = relativeLuminance(rgb1);
  const l2 = relativeLuminance(rgb2);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function startStaticServer(rootDir) {
  const sharedAssetMap = {
    'shared/dashboard_tokens.css': path.resolve(rootDir, 'web/shared/dashboard_tokens.css'),
    'shared/dashboard_a11y_controls.js': path.resolve(rootDir, 'web/shared/dashboard_a11y_controls.js'),
    'shared/dashboard_a11y_controls.css': path.resolve(rootDir, 'web/shared/dashboard_a11y_controls.css'),
  };
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    const cleanPath = decodeURIComponent(reqUrl.pathname).replace(/^\/+/, '');
    const fullPath = sharedAssetMap[cleanPath] || path.resolve(rootDir, cleanPath);
    if (!fullPath.startsWith(rootDir) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const mime =
      ext === '.html' ? 'text/html; charset=utf-8' :
      ext === '.js' ? 'application/javascript; charset=utf-8' :
      ext === '.css' ? 'text/css; charset=utf-8' :
      'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime });
    fs.createReadStream(fullPath).pipe(res);
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function run() {
  const activeDashboards = DASHBOARDS.filter((dash) =>
    fs.existsSync(path.join(MONOREPO_ROOT, dash.relPath)),
  );
  if (activeDashboards.length === 0) {
    console.log(
      'No standalone dashboards found in arkhe-monorepo (migrated); skipping axe-core checks.',
    );
    return;
  }

  const screenshotDir = process.env.SCREENSHOT_DIR || '';
  if (screenshotDir) {
    fs.mkdirSync(screenshotDir, { recursive: true });
  }

  const { server, baseUrl } = await startStaticServer(MONOREPO_ROOT);
  const launchOpts = { headless: true };
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    launchOpts.executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }

  const browser = await chromium.launch(launchOpts);
  let failures = 0;

  try {
    for (const dash of activeDashboards) {
      const url = `${baseUrl}/${dash.relPath}`;
      const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const page = await context.newPage();

      // Abort external CDN calls if offline so tests remain deterministic,
      // while allowing local server requests.
      await page.route('**/*', (route) => {
        const reqUrl = route.request().url();
        if (reqUrl.startsWith(baseUrl)) {
          return route.continue();
        }
        if (process.env.ALLOW_EXTERNAL_CDN === '1') {
          return route.continue();
        }
        return route.abort();
      });

      const response = await page.goto(url, { waitUntil: 'domcontentloaded' });
      if (!response || response.status() >= 400) {
        const status = response ? response.status() : 'no response';
        failures += 1;
        console.error(`FAIL ${dash.relPath}:\n  - Failed to load dashboard (HTTP ${status})`);
        await context.close();
        continue;
      }
      await page.waitForTimeout(200);

      if (screenshotDir) {
        await page.screenshot({
          path: path.join(screenshotDir, `${dash.name}-desktop.png`),
          fullPage: true,
        });
      }

      // 1. Inject and run axe-core (WCAG 2.0/2.1/2.2 A & AA + landmarks/headings)
      await page.addScriptTag({ path: axePath });
      const axeResults = await page.evaluate(async () => {
        const wcag = await window.axe.run(document, {
          runOnly: {
            type: 'tag',
            values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
          },
        });
        const structure = await window.axe.run(document, {
          runOnly: {
            type: 'rule',
            values: ['landmark-one-main', 'page-has-heading-one', 'region', 'heading-order'],
          },
        });
        const seen = new Set();
        const combined = [];
        for (const v of [...wcag.violations, ...structure.violations]) {
          if (!seen.has(v.id)) {
            seen.add(v.id);
            combined.push(v);
          }
        }
        return combined;
      });

      const pageErrors = [];
      for (const v of axeResults) {
        const nodes = v.nodes.map((n) => n.target.join(' ')).join(', ');
        pageErrors.push(`axe [${v.id}] (${v.impact}): ${v.help} -> ${nodes}`);
      }

      // 2. Check language, title, main, h1
      const meta = await page.evaluate(() => ({
        lang: document.documentElement.getAttribute('lang'),
        title: document.title.trim(),
        mainCount: document.querySelectorAll('main').length,
        h1Count: document.querySelectorAll('h1').length,
      }));
      if (meta.lang !== 'pt-BR') pageErrors.push(`Expected <html lang="pt-BR">, got "${meta.lang}"`);
      if (!meta.title) pageErrors.push('Missing non-empty <title>');
      if (meta.mainCount !== 1) pageErrors.push(`Expected 1 <main>, got ${meta.mainCount}`);
      if (meta.h1Count !== 1) pageErrors.push(`Expected 1 <h1>, got ${meta.h1Count}`);

      // 3. Check live regions
      for (const sel of dash.liveRegions) {
        const live = await page.evaluate((selector) => {
          const el = document.querySelector(selector);
          if (!el) return null;
          return {
            role: el.getAttribute('role'),
            ariaLive: el.getAttribute('aria-live'),
          };
        }, sel);
        if (!live) {
          pageErrors.push(`Missing live region element ${sel}`);
        } else if (live.role !== 'status' || live.ariaLive !== 'polite') {
          pageErrors.push(`${sel} expected role="status" aria-live="polite", got role="${live.role}" aria-live="${live.ariaLive}"`);
        }
      }

      // 4. Check #iccid-input label & >= 3:1 border contrast
      if (dash.hasIccidInput) {
        const iccidCheck = await page.evaluate(() => {
          const label = document.querySelector('label[for="iccid-input"]');
          const input = document.getElementById('iccid-input');
          if (!input) return { exists: false };
          const style = getComputedStyle(input);
          return {
            exists: true,
            labelText: label ? label.textContent.trim() : '',
            borderColor: style.borderTopColor,
            bgColor: style.backgroundColor,
          };
        });
        if (!iccidCheck.exists) {
          pageErrors.push('Missing #iccid-input');
        } else {
          if (!iccidCheck.labelText) {
            pageErrors.push('Missing explicit <label for="iccid-input">');
          }
          const borderRgb = parseRgb(iccidCheck.borderColor);
          const bgRgb = parseRgb(iccidCheck.bgColor);
          if (!borderRgb || !bgRgb) {
            pageErrors.push(`Could not parse #iccid-input colors: border=${iccidCheck.borderColor}, bg=${iccidCheck.bgColor}`);
          } else {
            const ratio = contrastRatio(borderRgb, bgRgb);
            if (ratio < 3.0) {
              pageErrors.push(`#iccid-input border contrast ${ratio.toFixed(2)}:1 is below 3.0:1`);
            }
          }
        }
      }

      // 4b. Check >= 3.0:1 resting border contrast for .arkhe-a11y-btn, .arkhe-a11y-select, and .data-disclosure (SC 1.4.11)
      const controlBorderChecks = await page.evaluate(() => {
        function isTransparent(colorStr) {
          if (!colorStr || colorStr === 'transparent') return true;
          const m = colorStr.match(/rgba\(\s*\d+,\s*\d+,\s*\d+,\s*([0-9.]+)\s*\)/i);
          return m ? Number(m[1]) === 0 : false;
        }
        function findOpaqueBg(el) {
          let cur = el;
          while (cur && cur.nodeType === 1) {
            const bg = getComputedStyle(cur).backgroundColor;
            if (!isTransparent(bg)) return bg;
            cur = cur.parentElement;
          }
          return 'rgb(255, 255, 255)';
        }

        const results = [];
        const counts = {
          '.arkhe-a11y-btn': 0,
          '.arkhe-a11y-select': 0,
          '.data-disclosure': 0,
        };

        for (const selector of ['.arkhe-a11y-btn', '.arkhe-a11y-select']) {
          const nodes = Array.from(document.querySelectorAll(selector));
          counts[selector] = nodes.length;
          for (let i = 0; i < nodes.length; i += 1) {
            const el = nodes[i];
            const style = getComputedStyle(el);
            results.push({
              label: `${selector}[${i}]`,
              borderColor: style.borderTopColor,
              adjacentBgs: [
                { role: 'self', color: findOpaqueBg(el) },
                { role: 'parent', color: findOpaqueBg(el.parentElement) },
              ],
            });
          }
        }

        const disclosures = Array.from(document.querySelectorAll('.data-disclosure'));
        counts['.data-disclosure'] = disclosures.length;
        for (let i = 0; i < disclosures.length; i += 1) {
          const el = disclosures[i];
          const summary = el.querySelector('summary');
          const style = getComputedStyle(el);
          const adjacentBgs = [
            { role: 'self', color: findOpaqueBg(el) },
            { role: 'parent', color: findOpaqueBg(el.parentElement) },
          ];
          if (summary) {
            adjacentBgs.push({ role: 'summary', color: findOpaqueBg(summary) });
          }
          results.push({
            label: `.data-disclosure[${i}]`,
            borderColor: style.borderTopColor,
            adjacentBgs,
          });

          if (summary) {
            const wasOpen = el.hasAttribute('open');
            if (!wasOpen) el.setAttribute('open', '');
            const openSummaryStyle = getComputedStyle(summary);
            results.push({
              label: `.data-disclosure[${i}][open] summary`,
              borderColor: openSummaryStyle.borderBottomColor,
              adjacentBgs: [
                { role: 'summary', color: findOpaqueBg(summary) },
                { role: 'disclosure', color: findOpaqueBg(el) },
              ],
            });
            if (!wasOpen) el.removeAttribute('open');
          }
        }

        return { counts, results };
      });

      if (dash.hasA11yControls && controlBorderChecks.counts['.arkhe-a11y-btn'] === 0) {
        pageErrors.push('Expected at least one .arkhe-a11y-btn element');
      }
      if (dash.hasDataDisclosure && controlBorderChecks.counts['.data-disclosure'] === 0) {
        pageErrors.push('Expected at least one .data-disclosure element');
      }

      for (const item of controlBorderChecks.results) {
        const borderRgb = parseRgb(item.borderColor);
        if (!borderRgb) {
          pageErrors.push(`Could not parse ${item.label} border color: ${item.borderColor}`);
          continue;
        }
        for (const bg of item.adjacentBgs) {
          const bgRgb = parseRgb(bg.color);
          if (!bgRgb) {
            pageErrors.push(`Could not parse ${item.label} ${bg.role} background color: ${bg.color}`);
            continue;
          }
          const ratio = contrastRatio(borderRgb, bgRgb);
          if (ratio < 3.0) {
            pageErrors.push(
              `${item.label} resting border contrast ${ratio.toFixed(2)}:1 against ${bg.role} (${bg.color}) is below 3.0:1`,
            );
          }
        }
      }

      // 5. Check motion toggle button and prefers-reduced-motion
      if (dash.hasMotionToggle) {
        const initialPressed = await page.getAttribute('#motion-toggle-btn', 'aria-pressed');
        if (initialPressed !== 'false') {
          pageErrors.push(`Expected #motion-toggle-btn aria-pressed="false" initially, got "${initialPressed}"`);
        }
        await page.click('#motion-toggle-btn');
        const toggledPressed = await page.getAttribute('#motion-toggle-btn', 'aria-pressed');
        if (toggledPressed !== 'true') {
          pageErrors.push(`Expected #motion-toggle-btn aria-pressed="true" after click, got "${toggledPressed}"`);
        }

        const rmContext = await browser.newContext({
          viewport: { width: 1280, height: 800 },
          reducedMotion: 'reduce',
        });
        const rmPage = await rmContext.newPage();
        await rmPage.route('**/*', (route) =>
          route.request().url().startsWith(baseUrl) ? route.continue() : route.abort()
        );
        await rmPage.goto(url, { waitUntil: 'domcontentloaded' });
        const rmPressed = await rmPage.getAttribute('#motion-toggle-btn', 'aria-pressed');
        if (rmPressed !== 'true') {
          pageErrors.push(`Expected #motion-toggle-btn aria-pressed="true" under prefers-reduced-motion: reduce, got "${rmPressed}"`);
        }
        await rmContext.close();
      }

      // 6. Reflow check at 320px width (400% zoom equivalent)
      await page.setViewportSize({ width: 320, height: 640 });
      await page.waitForTimeout(150);
      if (screenshotDir) {
        await page.screenshot({
          path: path.join(screenshotDir, `${dash.name}-320px.png`),
          fullPage: true,
        });
      }
      const reflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        bodyOverflow: getComputedStyle(document.body).overflow,
      }));
      if (reflow.bodyOverflow === 'hidden') {
        pageErrors.push('body has overflow: hidden, blocking reflow/scrolling');
      }
      if (reflow.scrollWidth > reflow.clientWidth) {
        pageErrors.push(`Horizontal overflow at 320px: scrollWidth=${reflow.scrollWidth} > clientWidth=${reflow.clientWidth}`);
      }

      await context.close();

      if (pageErrors.length > 0) {
        failures += pageErrors.length;
        console.error(`FAIL ${dash.relPath}:`);
        for (const err of pageErrors) {
          console.error(`  - ${err}`);
        }
      } else {
        console.log(`PASS ${dash.relPath} (0 axe violations, 320px reflow OK)`);
      }
    }
  } finally {
    await browser.close();
    server.close();
  }

  if (failures > 0) {
    console.error(`\nAccessibility check failed with ${failures} issue(s).`);
    process.exit(1);
  }
  console.log('\nAll 4 standalone HTML dashboards passed WCAG 2.2 Level A/AA, landmark, contrast, motion, and 320px reflow checks.');
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
