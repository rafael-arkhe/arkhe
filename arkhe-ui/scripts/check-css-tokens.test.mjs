import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as checkCssTokens from './check-css-tokens.mjs';
import {
  extractCssImports,
  extractDeclaredTokens,
  extractDeclaredTokensFromFile,
  findDuplicateTopLevelClassSelectors,
  findUndefinedTokenUsages,
  validateCssFiles,
} from './check-css-tokens.mjs';
import { auditSeoOnPage, checkHtmlApp } from './check-seo-onpage.mjs';

describe('check-css-tokens static validation', () => {
  it('passes on the current arkhe-ui CSS files', () => {
    const result = validateCssFiles();
    assert.deepEqual(result.undefinedTokenErrors, []);
    assert.deepEqual(result.duplicateSelectorErrors, []);
    assert.ok(result.declaredTokensCount > 0);
    assert.ok(result.cssFilesCount >= 4);
  });

  it('extracts declared custom properties and ignores commented declarations', () => {
    const tokens = extractDeclaredTokens(`
      :root {
        --surface: #09090b;
        /* --commented-out: #ffffff; */
        --panel: #18181b;
      }
    `);
    assert.equal(tokens.has('--surface'), true);
    assert.equal(tokens.has('--panel'), true);
    assert.equal(tokens.has('--commented-out'), false);
  });

  it('flags undefined var(--*) references with accurate line numbers', () => {
    const allowed = new Set(['--surface', '--text-primary']);
    const missing = findUndefinedTokenUsages(
      [
        '.card {',
        '  background: var(--surface);',
        '  /* var(--ignored-comment) */',
        '  border-color: var(--bg-subtle, #f1f5f9);',
        '  color: var(--error, #dc2626);',
        '}',
      ].join('\n'),
      allowed,
    );

    assert.deepEqual(missing, [
      { token: '--bg-subtle', line: 4 },
      { token: '--error', line: 5 },
    ]);
  });

  it('flags duplicate top-level standalone class selectors while allowing @media overrides', () => {
    const duplicates = findDuplicateTopLevelClassSelectors(
      [
        '.ovb-tabs {',
        '  display: inline-flex;',
        '}',
        '@media (min-width: 1024px) {',
        '  .ovb-tabs {',
        '    gap: 1rem;',
        '  }',
        '}',
        '/* .ovb-tabs { display: none; } */',
        '.ovb-tabs {',
        '  display: flex;',
        '}',
      ].join('\n'),
    );

    assert.deepEqual(duplicates, [{ selector: '.ovb-tabs', lines: [1, 10] }]);
  });

  it('extracts local and package @import directives while ignoring comments and remote URLs', () => {
    const imports = extractCssImports(`
      /* @import "./ignored.css"; */
      @import "./tokens.css";
      @import '@arkhe/tokens/tokens.css';
      @import url("./extra.css") screen;
      @import "https://example.com/remote.css";
    `);

    assert.deepEqual(imports, ['./tokens.css', '@arkhe/tokens/tokens.css', './extra.css']);
  });

  it('recursively collects custom properties across cyclic local @import chains', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-css-tokens-'));
    try {
      const aPath = path.join(tmpDir, 'a.css');
      const bPath = path.join(tmpDir, 'b.css');
      writeFileSync(aPath, '@import "./b.css";\n:root { --token-a: 1px; }\n', 'utf8');
      writeFileSync(bPath, '@import "./a.css";\n:root { --token-b: 2px; }\n', 'utf8');

      const tokens = extractDeclaredTokensFromFile(aPath);
      assert.equal(tokens.has('--token-a'), true);
      assert.equal(tokens.has('--token-b'), true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('passes --slop-gate in ratchet and --strict modes with tell_score <= 25 and SLOP-G1/G2/G6 = PASS', async () => {
    const scriptPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      'check-css-tokens.mjs',
    );
    const ratchetOut = execFileSync(process.execPath, [scriptPath, '--slop-gate'], {
      encoding: 'utf8',
    });
    assert.match(ratchetOut, /\[slop:gate\] modo=ratchet status=PASS/);

    const strictOut = execFileSync(process.execPath, [scriptPath, '--slop-gate', '--strict'], {
      encoding: 'utf8',
    });
    assert.match(strictOut, /\[slop:gate\] modo=strict status=PASS/);
    assert.match(strictOut, /hard_gates_failed=\[\]/);
    const scoreMatch = strictOut.match(/tell_score=(\d+)/);
    assert.ok(scoreMatch, 'saída de --slop-gate --strict deve informar tell_score');
    assert.ok(
      Number(scoreMatch[1]) <= 25,
      `tell_score (${scoreMatch[1]}) deve ser <= 25 em modo strict`,
    );

    const craft = await import('../src/tokens/craft.ts');
    const input = checkCssTokens.buildSlopGateInput(craft);
    const strictResult = craft.evaluateSlopRatchetGate(input, { mode: 'strict' });
    assert.equal(strictResult.passed, true);
    assert.ok(strictResult.evaluation.report.tell_score <= 25);
    assert.equal(strictResult.evaluation.report.gates['SLOP-G1'], 'PASS');
    assert.equal(strictResult.evaluation.report.gates['SLOP-G2'], 'PASS');
    assert.equal(strictResult.evaluation.report.gates['SLOP-G6'], 'PASS');
  });

  it('slop:gate --strict tem 0 hard gates falhos e vendor/arkhe-tokens sem palette-violet nem --craft-chart-secondary roxo', async () => {
    const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const repoRoot = path.resolve(rootDir, '..');
    const vendorTgz = path.join(rootDir, 'vendor', 'arkhe-tokens-0.1.0.tgz');

    // (a0) Paridade estrita de integridade SHA-512 entre o tarball vendorizado e todos os package-lock.json consumidores
    const vendorHash = createHash('sha512').update(readFileSync(vendorTgz)).digest('base64');
    const expectedIntegrity = `sha512-${vendorHash}`;
    for (const lockfileRelPath of [
      'arkhe-ui/package-lock.json',
      'projects/arkhe-computer/package-lock.json',
    ]) {
      const lockfile = JSON.parse(readFileSync(path.join(repoRoot, lockfileRelPath), 'utf8'));
      const lockIntegrity = lockfile.packages?.['node_modules/@arkhe/tokens']?.integrity;
      assert.equal(
        lockIntegrity,
        expectedIntegrity,
        `${lockfileRelPath} deve sincronizar packages["node_modules/@arkhe/tokens"].integrity com arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz`,
      );
    }

    // (a) Ausência de --palette-violet- no tarball vendorizado e presença dos tokens canônicos
    const vendoredTokensCss = execFileSync('tar', ['-xOzf', vendorTgz, 'package/dist/tokens.css'], {
      encoding: 'utf8',
    });
    assert.equal(
      vendoredTokensCss.includes('--palette-violet-'),
      false,
      'vendor/arkhe-tokens-0.1.0.tgz não deve conter --palette-violet-',
    );
    const paletteDefs = new Map(
      [...vendoredTokensCss.matchAll(/(--palette-[a-z0-9-]+)\s*:\s*([^;]+);/gi)].map((m) => [
        m[1].toLowerCase(),
        m[2].trim().toLowerCase(),
      ]),
    );
    const resolvePaletteVar = (rawValue) => {
      const varMatch = /^var\(\s*(--palette-[a-z0-9-]+)\s*\)$/i.exec(rawValue);
      return varMatch ? (paletteDefs.get(varMatch[1].toLowerCase()) ?? rawValue) : rawValue;
    };
    const chartSecondaryRaw = [
      ...vendoredTokensCss.matchAll(/--craft-chart-secondary\s*:\s*([^;]+);/gi),
    ].map((m) => m[1].trim().toLowerCase());
    const chartSecondaryMatches = chartSecondaryRaw.map(resolvePaletteVar);
    assert.ok(
      chartSecondaryMatches.length >= 2,
      'vendor/arkhe-tokens-0.1.0.tgz deve declarar --craft-chart-secondary',
    );
    assert.equal(
      chartSecondaryRaw.every((val) => /^var\(--palette-craft-[a-z0-9-]+\)$/.test(val)),
      true,
      'vendor/arkhe-tokens-0.1.0.tgz deve referenciar var(--palette-craft-*) em --craft-chart-secondary',
    );
    assert.equal(
      chartSecondaryMatches.some((val) => val === '#c084fc' || val === '#6d28d9'),
      false,
      'vendor/arkhe-tokens-0.1.0.tgz não deve usar #c084fc nem #6d28d9 em --craft-chart-secondary',
    );
    assert.equal(
      chartSecondaryMatches.includes('#2dd4bf'),
      true,
      'vendor/arkhe-tokens-0.1.0.tgz deve resolver --craft-chart-secondary para #2dd4bf (tema escuro)',
    );
    assert.equal(
      chartSecondaryMatches.includes('#0f766e'),
      true,
      'vendor/arkhe-tokens-0.1.0.tgz deve resolver --craft-chart-secondary para #0f766e (tema claro)',
    );
    for (const canonicalToken of [
      '--accent-tint-bg',
      '--chart-tick-text',
      '--badge-accent-bg',
      '--arkhe-ink',
      '--arkhe-muted',
    ]) {
      assert.equal(
        vendoredTokensCss.includes(`${canonicalToken}:`),
        true,
        `vendor/arkhe-tokens-0.1.0.tgz deve declarar ${canonicalToken}`,
      );
    }

    // (b) Expansão de @import "@arkhe/tokens/tokens.css" dentro de runSlopGateCli (0 SLOP-I2)
    assert.equal(
      typeof checkCssTokens.buildSlopGateInput,
      'function',
      'check-css-tokens.mjs deve exportar buildSlopGateInput() com expansão de @import',
    );
    const craft = await import('../src/tokens/craft.ts');
    const input = checkCssTokens.buildSlopGateInput(craft);
    assert.equal(
      input.tokensCss.includes('--accent-tint-bg:'),
      true,
      'tokensCss expandido deve incluir --accent-tint-bg de @arkhe/tokens/tokens.css',
    );
    assert.equal(
      input.tokensCss.includes('--chart-tick-text:'),
      true,
      'tokensCss expandido deve incluir --chart-tick-text de @arkhe/tokens/tokens.css',
    );
    assert.equal(
      input.tokensCss.includes('--badge-accent-bg:'),
      true,
      'tokensCss expandido deve incluir --badge-accent-bg de @arkhe/tokens/tokens.css',
    );

    // (c) hardGatesFailed vazio ([]) e 0 violações SLOP-I2/I8/I11 em modo strict
    const strictResult = craft.evaluateSlopRatchetGate(input, { mode: 'strict' });
    const slopI2 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I2');
    const slopI8 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I8');
    const slopI11 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I11');
    assert.deepEqual(
      slopI2,
      [],
      'Não deve haver falsos-positivos SLOP-I2 após expansão de @import',
    );
    assert.deepEqual(slopI8, [], 'Não deve haver violações SLOP-I8 (paleta Tailwind padrão)');
    assert.deepEqual(slopI11, [], 'Não deve haver violações SLOP-I11 (modo escuro)');
    assert.deepEqual(strictResult.hardGatesFailed, []);
  });

  it('valida metadados SEO em public/{robots.txt,sitemap.xml} e index.html e exige npm run check:lhci em arkhe-ui-ci.yml', () => {
    const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const repoRoot = path.resolve(uiRoot, '..');

    const robotsPath = path.join(uiRoot, 'public', 'robots.txt');
    const sitemapPath = path.join(uiRoot, 'public', 'sitemap.xml');
    const indexPath = path.join(uiRoot, 'index.html');
    const workflowPath = path.join(repoRoot, '.github', 'workflows', 'arkhe-ui-ci.yml');

    assert.equal(existsSync(robotsPath), true, 'arkhe-ui/public/robots.txt ausente');
    assert.equal(existsSync(sitemapPath), true, 'arkhe-ui/public/sitemap.xml ausente');
    assert.equal(existsSync(indexPath), true, 'arkhe-ui/index.html ausente');
    assert.equal(existsSync(workflowPath), true, '.github/workflows/arkhe-ui-ci.yml ausente');

    const robots = readFileSync(robotsPath, 'utf8');
    assert.match(robots, /User-agent:/i, 'arkhe-ui/public/robots.txt deve declarar User-agent');
    assert.match(
      robots,
      /^\s*Sitemap:\s*https?:\/\/\S+/im,
      'arkhe-ui/public/robots.txt deve declarar diretiva Sitemap:',
    );

    const sitemap = readFileSync(sitemapPath, 'utf8');
    assert.match(sitemap, /<urlset\b/i, 'arkhe-ui/public/sitemap.xml deve declarar <urlset>');
    assert.match(
      sitemap,
      /<loc>https?:\/\/[^<]+<\/loc>/i,
      'arkhe-ui/public/sitemap.xml deve declarar <loc>',
    );

    const indexHtml = readFileSync(indexPath, 'utf8');
    assert.match(
      indexHtml,
      /<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["'][^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar <link rel="canonical">',
    );
    assert.match(
      indexHtml,
      /<meta\b[^>]*\bproperty=["']og:title["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar meta property="og:title"',
    );
    assert.match(
      indexHtml,
      /<meta\b[^>]*\bproperty=["']og:description["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar meta property="og:description"',
    );
    assert.match(
      indexHtml,
      /<meta\b[^>]*\bproperty=["']og:type["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar meta property="og:type"',
    );
    assert.match(
      indexHtml,
      /<meta\b[^>]*\bname=["']twitter:card["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar meta name="twitter:card"',
    );
    const titleMatch = indexHtml.match(/<title>([^<]+)<\/title>/i);
    assert.ok(titleMatch, 'arkhe-ui/index.html deve declarar <title>');
    assert.ok(
      titleMatch[1].trim().length > 0 && titleMatch[1].trim().length < 60,
      `arkhe-ui/index.html deve manter <title> com < 60 caracteres (atual: ${titleMatch[1].trim().length})`,
    );
    const jsonLdMatch = indexHtml.match(
      /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i,
    );
    assert.ok(
      jsonLdMatch,
      'arkhe-ui/index.html deve declarar bloco estático <script type="application/ld+json">',
    );
    const jsonLd = JSON.parse(jsonLdMatch[1].trim());
    assert.equal(
      jsonLd['@context'],
      'https://schema.org',
      'arkhe-ui/index.html: JSON-LD @context deve ser https://schema.org',
    );
    assert.equal(
      jsonLd['@type'],
      'WebApplication',
      'arkhe-ui/index.html: JSON-LD @type deve ser WebApplication',
    );
    assert.ok(
      typeof jsonLd.name === 'string' && jsonLd.name.length > 0,
      'arkhe-ui/index.html: JSON-LD deve declarar name',
    );
    assert.ok(
      typeof jsonLd.url === 'string' && jsonLd.url.startsWith('https://'),
      'arkhe-ui/index.html: JSON-LD deve declarar url',
    );

    const workflow = readFileSync(workflowPath, 'utf8');
    const verifyJobMatch = workflow.match(
      /^ {2}verify:\r?\n([\s\S]*?)(?=^ {2}[a-zA-Z0-9_-]+:\r?\n|(?![\s\S]))/m,
    );
    assert.ok(verifyJobMatch, 'Job `verify` não encontrado em .github/workflows/arkhe-ui-ci.yml');
    const verifyBody = verifyJobMatch[1]
      .split(/\r?\n/)
      .filter((line) => !/^\s*#/.test(line))
      .join('\n');

    const bundleBudgetMatch = verifyBody.match(/^[ \t]*npm run check:bundle-budget\b/m);
    const seoCheckMatch = verifyBody.match(/^[ \t]*npm run check:seo\b/m);
    const playwrightInstallMatch = verifyBody.match(/^[ \t]*run:[ \t]+npx playwright install\b/m);
    const lhciMatch = verifyBody.match(/^[ \t]*run:[ \t]+[^\r\n]*\bnpm run check:lhci\b/m);

    assert.ok(
      seoCheckMatch,
      'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve invocar `npm run check:seo`',
    );
    assert.ok(
      bundleBudgetMatch,
      'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve invocar `npm run check:bundle-budget`',
    );
    assert.ok(
      playwrightInstallMatch,
      'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve instalar os browsers do Playwright',
    );
    assert.ok(
      lhciMatch,
      'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve invocar `npm run check:lhci`',
    );
    assert.ok(
      lhciMatch.index > bundleBudgetMatch.index && lhciMatch.index > playwrightInstallMatch.index,
      'Passo `npm run check:lhci` em .github/workflows/arkhe-ui-ci.yml deve rodar após `npm run check:bundle-budget` e instalação do Playwright',
    );
  });

  it('valida gate determinístico de SEO e Web App Manifest PWA em index.html e public/manifest.webmanifest', () => {
    const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const publicDir = path.join(uiRoot, 'public');
    const indexPath = path.join(uiRoot, 'index.html');
    const manifestPath = path.join(publicDir, 'manifest.webmanifest');

    assert.equal(existsSync(indexPath), true, 'arkhe-ui/index.html ausente');
    const indexHtml = readFileSync(indexPath, 'utf8');

    const extractMetaContent = (attrName, attrValue) => {
      const escapedValue = attrValue.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const attrRe = new RegExp(`\\b${attrName}=["']${escapedValue}["']`, 'i');
      for (const match of indexHtml.matchAll(/<meta\b[^>]*>/gi)) {
        const tag = match[0];
        if (!attrRe.test(tag)) continue;
        const contentMatch = tag.match(/\bcontent=["']([^"']*)["']/i);
        return contentMatch ? contentMatch[1].trim() : null;
      }
      return null;
    };

    const titleMatch = indexHtml.match(/<title>([^<]+)<\/title>/i);
    assert.ok(titleMatch, 'arkhe-ui/index.html deve declarar <title>');
    const titleText = titleMatch[1].trim();
    assert.ok(
      titleText.length > 0 && titleText.length <= 60,
      `arkhe-ui/index.html: <title> deve ter entre 1 e 60 caracteres (atual: ${titleText.length})`,
    );

    for (const [label, attrName, attrValue] of [
      ['meta[name="description"]', 'name', 'description'],
      ['meta[property="og:description"]', 'property', 'og:description'],
      ['meta[name="twitter:description"]', 'name', 'twitter:description'],
    ]) {
      const content = extractMetaContent(attrName, attrValue);
      assert.ok(content !== null, `arkhe-ui/index.html deve declarar ${label}`);
      assert.ok(
        content.length >= 30 && content.length <= 160,
        `arkhe-ui/index.html: ${label} deve ter entre 30 e 160 caracteres (atual: ${content.length})`,
      );
    }

    assert.match(
      indexHtml,
      /<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["']https?:\/\/[^"']+["'][^>]*>/i,
      'arkhe-ui/index.html deve declarar <link rel="canonical">',
    );
    const ogTitle = extractMetaContent('property', 'og:title');
    assert.ok(ogTitle && ogTitle.length > 0, 'arkhe-ui/index.html deve declarar og:title');
    const twitterCard = extractMetaContent('name', 'twitter:card');
    assert.ok(
      twitterCard && twitterCard.length > 0,
      'arkhe-ui/index.html deve declarar twitter:card',
    );

    const jsonLdMatch = indexHtml.match(
      /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i,
    );
    assert.ok(
      jsonLdMatch,
      'arkhe-ui/index.html deve declarar <script type="application/ld+json"> válido',
    );
    let jsonLd;
    assert.doesNotThrow(() => {
      jsonLd = JSON.parse(jsonLdMatch[1].trim());
    }, 'arkhe-ui/index.html: <script type="application/ld+json"> deve conter JSON válido');
    assert.equal(jsonLd['@context'], 'https://schema.org');
    assert.ok(typeof jsonLd['@type'] === 'string' && jsonLd['@type'].length > 0);
    assert.ok(typeof jsonLd.description === 'string', 'JSON-LD deve declarar description');
    assert.ok(
      jsonLd.description.trim().length >= 30 && jsonLd.description.trim().length <= 160,
      `arkhe-ui/index.html: JSON-LD description deve ter entre 30 e 160 caracteres (atual: ${jsonLd.description.trim().length})`,
    );

    const hasManifestLink = [...indexHtml.matchAll(/<link\b[^>]*>/gi)].some(
      ([tag]) =>
        /\brel=["']manifest["']/i.test(tag) && /\bhref=["']\/manifest\.webmanifest["']/i.test(tag),
    );
    assert.equal(
      hasManifestLink,
      true,
      'arkhe-ui/index.html deve declarar <link rel="manifest" href="/manifest.webmanifest">',
    );

    assert.equal(existsSync(manifestPath), true, 'arkhe-ui/public/manifest.webmanifest ausente');
    let manifest;
    assert.doesNotThrow(() => {
      manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    }, 'arkhe-ui/public/manifest.webmanifest deve conter JSON válido');

    assert.ok(
      typeof manifest.name === 'string' && manifest.name.trim().length > 0,
      'manifest.webmanifest deve declarar name',
    );
    assert.ok(
      typeof manifest.short_name === 'string' && manifest.short_name.trim().length > 0,
      'manifest.webmanifest deve declarar short_name',
    );
    assert.equal(manifest.start_url, '/', 'manifest.webmanifest deve declarar start_url: "/"');
    assert.equal(
      manifest.display,
      'standalone',
      'manifest.webmanifest deve declarar display: "standalone"',
    );
    assert.equal(manifest.lang, 'pt-BR', 'manifest.webmanifest deve declarar lang: "pt-BR"');
    assert.match(
      String(manifest.theme_color ?? ''),
      /^#[0-9a-f]{3,8}$/i,
      'manifest.webmanifest deve declarar theme_color hexadecimal válido',
    );
    assert.match(
      String(manifest.background_color ?? ''),
      /^#[0-9a-f]{3,8}$/i,
      'manifest.webmanifest deve declarar background_color hexadecimal válido',
    );

    assert.ok(
      Array.isArray(manifest.icons) && manifest.icons.length > 0,
      'manifest.webmanifest deve declarar ao menos um ícone em icons[]',
    );
    for (const icon of manifest.icons) {
      assert.ok(
        icon && typeof icon.src === 'string' && icon.src.trim().length > 0,
        'Cada entrada em manifest.webmanifest icons[] deve declarar src',
      );
      const normalizedSrc = icon.src.replace(/^\/+/, '');
      const resolvedIconPath = path.resolve(publicDir, normalizedSrc);
      const rel = path.relative(publicDir, resolvedIconPath);
      assert.ok(
        !rel.startsWith('..') && !path.isAbsolute(rel),
        `Ícone ${icon.src} deve permanecer dentro de arkhe-ui/public/`,
      );
      assert.equal(
        existsSync(resolvedIconPath),
        true,
        `Ícone declarado em manifest.webmanifest não encontrado em disco: ${icon.src}`,
      );
    }
  });

  it('scripts/check-seo-onpage.mjs aprova arkhe-ui (API e CLI com --json) e falha fechado em violações de SEO e manifesto', () => {
    const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const result = auditSeoOnPage(uiRoot);
    assert.equal(result.appsChecked, 1, 'Deve auditar o app web arkhe-ui');
    assert.deepEqual(
      result.violations,
      [],
      `Violações de SEO on-page detectadas: ${JSON.stringify(result.violations, null, 2)}`,
    );
    assert.equal(result.ok, true);

    const scriptPath = path.join(uiRoot, 'scripts', 'check-seo-onpage.mjs');
    const cli = spawnSync(process.execPath, [scriptPath], {
      cwd: uiRoot,
      encoding: 'utf8',
    });
    assert.equal(
      cli.status,
      0,
      `scripts/check-seo-onpage.mjs falhou via CLI: ${cli.stderr || cli.stdout}`,
    );
    assert.match(cli.stdout, /\[seo-onpage\] PASS arkhe-ui \(html\) — 0 violações/);

    const cliJson = spawnSync(process.execPath, [scriptPath, '--json'], {
      cwd: uiRoot,
      encoding: 'utf8',
    });
    assert.equal(cliJson.status, 0);
    const parsedJson = JSON.parse(cliJson.stdout);
    assert.equal(parsedJson.ok, true);
    assert.equal(parsedJson.appsChecked, 1);

    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-ui-seo-neg-'));
    try {
      mkdirSync(path.join(tmpDir, 'public'), { recursive: true });
      writeFileSync(
        path.join(tmpDir, 'index.html'),
        `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${'A'.repeat(75)}</title><meta name="description" content="${'D'.repeat(183)}"><link rel="canonical" href="https://arkhe.org/"><meta property="og:title" content="T"><meta property="og:description" content="D"><meta property="og:type" content="website"><meta name="twitter:card" content="summary"></head><body></body></html>`,
        'utf8',
      );
      writeFileSync(
        path.join(tmpDir, 'public', 'robots.txt'),
        'User-agent: *\nSitemap: https://arkhe.org/sitemap.xml\n',
        'utf8',
      );
      writeFileSync(
        path.join(tmpDir, 'public', 'sitemap.xml'),
        '<urlset><url><loc>https://arkhe.org/</loc></url></urlset>\n',
        'utf8',
      );

      const neg = checkHtmlApp({
        name: 'synthetic-arkhe-ui',
        indexHtmlPath: path.join(tmpDir, 'index.html'),
        robotsPath: path.join(tmpDir, 'public', 'robots.txt'),
        sitemapPath: path.join(tmpDir, 'public', 'sitemap.xml'),
        manifestPath: path.join(tmpDir, 'public', 'manifest.webmanifest'),
        rootDir: tmpDir,
      });

      assert.equal(neg.ok, false);
      assert.ok(neg.violations.some((v) => v.code === 'SEO_TITLE_TOO_LONG'));
      assert.ok(neg.violations.some((v) => v.code === 'SEO_DESCRIPTION_LENGTH'));
      assert.ok(neg.violations.some((v) => v.code === 'SEO_MISSING_JSONLD'));
      assert.ok(neg.violations.some((v) => v.code === 'SEO_MISSING_MANIFEST_LINK'));
      assert.ok(neg.violations.some((v) => v.code === 'SEO_MISSING_MANIFEST'));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('slop:gate aplica SLOP-I29..I32 em fixtures sintéticas (ratchet net-new e --strict) sem falsos-positivos em código legítimo', async () => {
    const craft = await import('../src/tokens/craft.ts');
    const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const vendorTgz = path.join(uiRoot, 'vendor', 'arkhe-tokens-0.1.0.tgz');

    // (a) Código real do arkhe-ui deve aprovar SLOP-G7 com zero violações SLOP-I29..I32
    const realInput = checkCssTokens.buildSlopGateInput(craft);
    assert.ok(realInput.proseMetrics, 'buildSlopGateInput deve popular proseMetrics');
    assert.ok(
      realInput.proseMetrics.executableCodeLoc > realInput.proseMetrics.readmeLoc,
      'arkhe-ui deve ter código executável maior que README.md',
    );
    const realStrict = craft.evaluateSlopRatchetGate(realInput, { mode: 'strict' });
    assert.equal(realStrict.passed, true);
    assert.equal(realStrict.evaluation.report.gates['SLOP-G7'], 'PASS');
    assert.equal(realStrict.currentCounters.decorative_cosplay, 0);
    assert.equal(realStrict.currentCounters.prose_bloat, 0);
    assert.equal(realStrict.currentCounters.facade_surfaces, 0);
    assert.equal(realStrict.currentCounters.unverified_claims, 0);

    // (b) Fixture sintética com violações SLOP-I29..I32 falha em ratchet (net-new) e --strict
    const badDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-slop-2026-bad-'));
    const goodDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-slop-2026-good-'));
    try {
      mkdirSync(path.join(badDir, 'src'), { recursive: true });
      mkdirSync(path.join(badDir, 'vendor'), { recursive: true });
      writeFileSync(
        path.join(badDir, 'package.json'),
        JSON.stringify({
          name: 'synthetic-slop-app',
          dependencies: { '@arkhe/tokens': `file:${vendorTgz}` },
        }),
        'utf8',
      );
      writeFileSync(
        path.join(badDir, 'README.md'),
        [
          '# Synthetic Slop App',
          'Esta biblioteca beats Tailwind e replaces your OS com retorno anualizado de 3000% no backtest.',
          ...Array.from({ length: 120 }, (_, i) => `Linha de prosa inflada ${i + 1}.`),
        ].join('\n'),
        'utf8',
      );
      const modelOptions = Array.from(
        { length: 18 },
        (_, i) => `      <option value="m-${i + 1}">Model ${i + 1}</option>`,
      ).join('\n');
      writeFileSync(
        path.join(badDir, 'src', 'SlopLanding.tsx'),
        [
          'export function SlopLanding() {',
          '  const particleCount = 26;',
          '  return (',
          '    <section className="macos-window">',
          '      <span style={{ color: "#ff5f56" }} />',
          '      <span style={{ color: "#ffbd2e" }} />',
          '      <span style={{ color: "#27c93f" }} />',
          '      <canvas data-particles={particleCount} />',
          '      <select aria-label="Modelos" onChange={() => {}}>',
          modelOptions,
          '      </select>',
          '    </section>',
          '  );',
          '}',
        ].join('\n'),
        'utf8',
      );

      const badRatchet = checkCssTokens.evaluateTargetSlopGate(craft, badDir, { strict: false });
      assert.equal(badRatchet.passed, false, 'Fixture slop 2026 deve falhar em modo ratchet');
      assert.equal(badRatchet.evaluation.report.gates['SLOP-G7'], 'REJECTED_SUBSTANCE_SLOP');
      const badCodes = new Set(badRatchet.evaluation.violations.map((v) => v.rejectionCode));
      assert.equal(badCodes.has('REJECTED_DECORATIVE_COSPLAY'), true);
      assert.equal(badCodes.has('REJECTED_PROSE_BLOAT'), true);
      assert.equal(badCodes.has('REJECTED_FACADE_SURFACE'), true);
      assert.equal(badCodes.has('REJECTED_UNVERIFIED_CLAIM'), true);

      const badStrict = checkCssTokens.evaluateTargetSlopGate(craft, badDir, { strict: true });
      assert.equal(badStrict.passed, false, 'Fixture slop 2026 deve falhar em modo --strict');
      assert.ok(badStrict.hardGatesFailed.includes('SLOP-G7'));

      // (c) Fixture legítima sem violações passa em ratchet e --strict
      mkdirSync(path.join(goodDir, 'src'), { recursive: true });
      mkdirSync(path.join(goodDir, 'test'), { recursive: true });
      writeFileSync(
        path.join(goodDir, 'package.json'),
        JSON.stringify({
          name: 'synthetic-clean-app',
          dependencies: { '@arkhe/tokens': `file:${vendorTgz}` },
        }),
        'utf8',
      );
      writeFileSync(
        path.join(goodDir, 'README.md'),
        '# Clean App\nInterface técnica usando Tailwind CSS v4.\n',
        'utf8',
      );
      writeFileSync(
        path.join(goodDir, 'src', 'index.ts'),
        'export { StatusPanel } from "./StatusPanel";\n',
        'utf8',
      );
      writeFileSync(
        path.join(goodDir, 'src', 'styles.css'),
        [
          ':root {',
          '  --type-floor: 13px;',
          '  --space-unit: 8px;',
          '  --shape-lock-max-radii: 3;',
          '  --radius-sm: 4px;',
          '  --radius-md: 8px;',
          '  --radius-lg: 12px;',
          '  --motion-duration-instant: 90ms;',
          '  --motion-duration-fast: 140ms;',
          '  --motion-duration-base: 180ms;',
          '  --motion-ease-standard: cubic-bezier(0.2, 0, 0, 1);',
          '  --motion-ease-tactile: cubic-bezier(0.25, 1, 0.5, 1);',
          '  --motion-press-scale: 0.985;',
          '  --elevation-flat: none;',
          '  --elevation-surface: 0 1px 2px var(--arkhe-border);',
          '  --elevation-raised: 0 4px 12px var(--arkhe-border);',
          '}',
          '@media (prefers-reduced-motion: reduce) {',
          '  :root {',
          '    --motion-duration-instant: 0ms;',
          '    --motion-duration-fast: 0ms;',
          '    --motion-duration-base: 0ms;',
          '  }',
          '}',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(
        path.join(goodDir, 'src', 'StatusPanel.tsx'),
        [
          'export function StatusPanel({ onRefresh }: { onRefresh: () => void }) {',
          '  return (',
          '    <section>',
          '      <h1>Painel de Verificação</h1>',
          '      <button type="button" onClick={onRefresh}>Atualizar</button>',
          '    </section>',
          '  );',
          '}',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(
        path.join(goodDir, 'test', 'StatusPanel.test.tsx'),
        'import { StatusPanel } from "../src/StatusPanel";\nconsole.log(typeof StatusPanel);\n',
        'utf8',
      );

      const goodStrict = checkCssTokens.evaluateTargetSlopGate(craft, goodDir, { strict: true });
      assert.equal(
        goodStrict.passed,
        true,
        `Fixture legítima não deve falhar em --strict (reason=${goodStrict.reason})`,
      );
      assert.equal(goodStrict.evaluation.report.gates['SLOP-G7'], 'PASS');
    } finally {
      rmSync(badDir, { recursive: true, force: true });
      rmSync(goodDir, { recursive: true, force: true });
    }
  });

  it('slop:gate --strict reprova aria-prohibited-attr (<div>/<span> com aria-label/aria-labelledby sem role) e aprova quando role é explícito', async () => {
    const craft = await import('../src/tokens/craft.ts');
    const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const scriptPath = path.join(uiRoot, 'scripts', 'check-css-tokens.mjs');
    const vendorTgz = path.join(uiRoot, 'vendor', 'arkhe-tokens-0.1.0.tgz');

    // (a) Scanner unitário cobre <div>/<span>, aria-label/aria-labelledby, arrow functions e role proibido
    const violations = checkCssTokens.findAriaProhibitedAttrViolations(
      [
        'export function Sample() {',
        '  return (',
        '    <section>',
        '      <div className="kpi" aria-label="Resumo sem role" />',
        '      <span onClick={() => 1 > 0} aria-labelledby="heading-id">UNAVAILABLE</span>',
        '      <div role="presentation" aria-label="Role proibido" />',
        '      <div role="group" aria-label="Resumo com role" />',
        '      <div role="region" aria-labelledby="heading-id" />',
        '      <span role="status" aria-label="Estado acessível">OK</span>',
        '      {/* <div aria-label="Comentado" /> */}',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
    );
    assert.deepEqual(
      violations.map((v) => ({ tag: v.tag, line: v.line, attribute: v.attribute })),
      [
        { tag: 'div', line: 4, attribute: 'aria-label' },
        { tag: 'span', line: 5, attribute: 'aria-labelledby' },
        { tag: 'div', line: 6, attribute: 'aria-label' },
      ],
    );

    // (b) Fixture sintética: --slop-gate --strict reprova <div aria-label="..."> sem role e aprova <div role="group" aria-label="...">
    const createMinimalFixture = (prefix, componentSource) => {
      const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
      mkdirSync(path.join(dir, 'src'), { recursive: true });
      mkdirSync(path.join(dir, 'test'), { recursive: true });
      writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({
          name: prefix,
          dependencies: { '@arkhe/tokens': `file:${vendorTgz}` },
        }),
        'utf8',
      );
      writeFileSync(path.join(dir, 'README.md'), '# Aria Fixture\nTeste sintético.\n', 'utf8');
      writeFileSync(
        path.join(dir, 'src', 'index.ts'),
        'export { AriaPanel } from "./AriaPanel";\n',
        'utf8',
      );
      writeFileSync(
        path.join(dir, 'src', 'styles.css'),
        [
          ':root {',
          '  --type-floor: 13px;',
          '  --space-unit: 8px;',
          '  --shape-lock-max-radii: 3;',
          '  --radius-sm: 4px;',
          '  --radius-md: 8px;',
          '  --radius-lg: 12px;',
          '  --motion-duration-instant: 90ms;',
          '  --motion-duration-fast: 140ms;',
          '  --motion-duration-base: 180ms;',
          '  --motion-ease-standard: cubic-bezier(0.2, 0, 0, 1);',
          '  --motion-ease-tactile: cubic-bezier(0.25, 1, 0.5, 1);',
          '  --motion-press-scale: 0.985;',
          '  --elevation-flat: none;',
          '  --elevation-surface: 0 1px 2px var(--arkhe-border);',
          '  --elevation-raised: 0 4px 12px var(--arkhe-border);',
          '}',
          '@media (prefers-reduced-motion: reduce) {',
          '  :root {',
          '    --motion-duration-instant: 0ms;',
          '    --motion-duration-fast: 0ms;',
          '    --motion-duration-base: 0ms;',
          '  }',
          '}',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(path.join(dir, 'src', 'AriaPanel.tsx'), componentSource, 'utf8');
      writeFileSync(
        path.join(dir, 'test', 'AriaPanel.test.tsx'),
        'import { AriaPanel } from "../src/AriaPanel";\nconsole.log(typeof AriaPanel);\n',
        'utf8',
      );
      return dir;
    };

    const badDir = createMinimalFixture(
      'arkhe-aria-bad-',
      [
        'export function AriaPanel() {',
        '  return (',
        '    <section>',
        '      <h1>Painel</h1>',
        '      <div aria-label="Resumo operacional">OK</div>',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
    );
    const goodDir = createMinimalFixture(
      'arkhe-aria-good-',
      [
        'export function AriaPanel() {',
        '  return (',
        '    <section>',
        '      <h1>Painel</h1>',
        '      <div role="group" aria-label="Resumo operacional">OK</div>',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
    );

    try {
      const badStrict = checkCssTokens.evaluateTargetSlopGate(craft, badDir, { strict: true });
      assert.equal(badStrict.passed, false, '<div aria-label="..."> sem role deve falhar --strict');
      assert.equal(badStrict.currentCounters.aria_prohibited_attr, 1);
      assert.match(String(badStrict.reason), /aria_prohibited_attr=1 > 0/);

      const badCli = spawnSync(
        process.execPath,
        [scriptPath, '--slop-gate', '--strict', '--target', badDir],
        { encoding: 'utf8' },
      );
      assert.equal(
        badCli.status,
        1,
        'CLI --slop-gate --strict deve sair com código 1 para <div aria-label> sem role',
      );
      assert.match(badCli.stderr, /aria_prohibited_attr=1 > 0/);

      const goodStrict = checkCssTokens.evaluateTargetSlopGate(craft, goodDir, { strict: true });
      assert.equal(
        goodStrict.passed,
        true,
        `<div role="group" aria-label="..."> deve aprovar --strict (reason=${goodStrict.reason})`,
      );
      assert.equal(goodStrict.currentCounters.aria_prohibited_attr, 0);

      const goodCli = spawnSync(
        process.execPath,
        [scriptPath, '--slop-gate', '--strict', '--target', goodDir],
        { encoding: 'utf8' },
      );
      assert.equal(
        goodCli.status,
        0,
        `CLI --slop-gate --strict deve aprovar <div role="group" aria-label="...">: ${goodCli.stderr || goodCli.stdout}`,
      );
      assert.match(goodCli.stdout, /status=PASS/);
    } finally {
      rmSync(badDir, { recursive: true, force: true });
      rmSync(goodDir, { recursive: true, force: true });
    }
  });
});
