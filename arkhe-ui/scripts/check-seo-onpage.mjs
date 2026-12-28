#!/usr/bin/env node
/**
 * Verificador determinístico e fail-closed de SEO on-page para o app web `arkhe-ui`.
 *
 * Portado de `scripts/check-seo-onpage.mjs` do `arkhe-chain` com paridade literal de CLI.
 *
 * Regras verificadas:
 * - `<html lang="pt-BR">`, `<meta charset="utf-8">` e `<meta name="viewport">`
 * - `<title>` presente e <= 60 caracteres
 * - `<meta name="description">` presente e entre 30 e 160 caracteres
 * - `<link rel="canonical" href="https://...">`, OpenGraph (`og:*`) e Twitter Cards (`twitter:card`)
 * - Bloco estático JSON-LD válido (`@context: "https://schema.org"`, `@type`, `name`, `url` https, `inLanguage: "pt-BR"`)
 * - `public/robots.txt` (`User-agent` e `Sitemap`) e `public/sitemap.xml` (`<urlset>` e `<loc>` https)
 * - `<link rel="manifest" href="/manifest.webmanifest">` e `public/manifest.webmanifest` válido em `pt-BR`
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const DEFAULT_ROOT_DIR = path.resolve(__dirname, '..');

export const MAX_TITLE_LENGTH = 60;
export const MIN_DESCRIPTION_LENGTH = 30;
export const MAX_DESCRIPTION_LENGTH = 160;

function extractMetaContent(html, attrName, attrValue) {
  const escaped = attrValue.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(
    `<meta\\b[^>]*\\b${attrName}=["']${escaped}["'][^>]*\\bcontent=["']([^"']*)["'][^>]*>`,
    'i',
  );
  const re2 = new RegExp(
    `<meta\\b[^>]*\\bcontent=["']([^"']*)["'][^>]*\\b${attrName}=["']${escaped}["'][^>]*>`,
    'i',
  );
  const m = html.match(re1) || html.match(re2);
  return m ? m[1].trim() : null;
}

function validateJsonLdPayload(rawJson, appName, sourceLabel, violations) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_SYNTAX',
      message: `JSON-LD inválido: ${err instanceof Error ? err.message : String(err)}`,
    });
    return;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_ROOT',
      message: 'JSON-LD deve ser um objeto JSON.',
    });
    return;
  }

  if (parsed['@context'] !== 'https://schema.org') {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_CONTEXT',
      message: `JSON-LD deve declarar "@context": "https://schema.org" (atual: ${String(parsed['@context'])})`,
    });
  }
  if (typeof parsed['@type'] !== 'string' || parsed['@type'].trim().length === 0) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_MISSING_JSONLD_TYPE',
      message: 'JSON-LD deve declarar "@type" não vazio.',
    });
  }
  if (typeof parsed.name !== 'string' || parsed.name.trim().length === 0) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_MISSING_JSONLD_NAME',
      message: 'JSON-LD deve declarar "name" não vazio.',
    });
  }
  if (typeof parsed.url !== 'string' || !/^https:\/\/[^\s]+$/i.test(parsed.url)) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_URL',
      message: `JSON-LD deve declarar "url" com esquema https:// (atual: ${String(parsed.url)})`,
    });
  }
  if (parsed.inLanguage !== 'pt-BR') {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_LANGUAGE',
      message: `JSON-LD deve declarar "inLanguage": "pt-BR" (atual: ${String(parsed.inLanguage)})`,
    });
  }
}

function validateWebManifest(manifestPath, appName, rootDir, violations) {
  const relManifest = path.relative(rootDir, manifestPath).replace(/\\/g, '/');
  if (!fs.existsSync(manifestPath)) {
    violations.push({
      app: appName,
      file: relManifest,
      code: 'SEO_MISSING_MANIFEST',
      message: 'manifest.webmanifest ausente.',
    });
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch (err) {
    violations.push({
      app: appName,
      file: relManifest,
      code: 'SEO_INVALID_MANIFEST_SYNTAX',
      message: `manifest.webmanifest inválido: ${err instanceof Error ? err.message : String(err)}`,
    });
    return;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    violations.push({
      app: appName,
      file: relManifest,
      code: 'SEO_INVALID_MANIFEST_ROOT',
      message: 'manifest.webmanifest deve ser um objeto JSON.',
    });
    return;
  }

  for (const field of ['name', 'short_name', 'start_url', 'display']) {
    if (typeof parsed[field] !== 'string' || parsed[field].trim().length === 0) {
      violations.push({
        app: appName,
        file: relManifest,
        code: 'SEO_INVALID_MANIFEST_FIELD',
        message: `manifest.webmanifest deve declarar "${field}" não vazio.`,
      });
    }
  }

  if (parsed.lang !== 'pt-BR') {
    violations.push({
      app: appName,
      file: relManifest,
      code: 'SEO_INVALID_MANIFEST_LANGUAGE',
      message: `manifest.webmanifest deve declarar "lang": "pt-BR" (atual: ${String(parsed.lang)})`,
    });
  }

  if (
    !Array.isArray(parsed.icons) ||
    parsed.icons.length === 0 ||
    parsed.icons.some(
      (icon) =>
        !icon ||
        typeof icon !== 'object' ||
        typeof icon.src !== 'string' ||
        icon.src.trim().length === 0 ||
        typeof icon.type !== 'string' ||
        icon.type.trim().length === 0,
    )
  ) {
    violations.push({
      app: appName,
      file: relManifest,
      code: 'SEO_INVALID_MANIFEST_ICONS',
      message: 'manifest.webmanifest deve declarar ao menos um ícone com "src" e "type".',
    });
  }
}

export function checkHtmlApp({
  name,
  indexHtmlPath,
  robotsPath,
  sitemapPath,
  manifestPath,
  rootDir = DEFAULT_ROOT_DIR,
}) {
  const violations = [];
  const relIndex = path.relative(rootDir, indexHtmlPath).replace(/\\/g, '/');
  const relRobots = path.relative(rootDir, robotsPath).replace(/\\/g, '/');
  const relSitemap = path.relative(rootDir, sitemapPath).replace(/\\/g, '/');

  if (!fs.existsSync(indexHtmlPath)) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_INDEX_HTML',
      message: 'index.html ausente.',
    });
    return { app: name, type: 'html', ok: false, violations };
  }

  const html = fs.readFileSync(indexHtmlPath, 'utf8');

  if (!/<html\b[^>]*\blang=["']pt-BR["']/i.test(html)) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_LANG_PT_BR',
      message: '<html lang="pt-BR"> ausente.',
    });
  }
  if (!/<meta\b[^>]*\bcharset=["']?utf-8["']?/i.test(html)) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_CHARSET',
      message: '<meta charset="utf-8"> ausente.',
    });
  }
  if (!/<meta\b[^>]*\bname=["']viewport["']/i.test(html)) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_VIEWPORT',
      message: '<meta name="viewport"> ausente.',
    });
  }

  const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
  const title = titleMatch ? titleMatch[1].trim() : '';
  if (!title) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_TITLE',
      message: 'Tag <title> ausente ou vazia.',
    });
  } else if (title.length > MAX_TITLE_LENGTH) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_TITLE_TOO_LONG',
      message: `<title> possui ${title.length} caracteres (máximo ${MAX_TITLE_LENGTH}): "${title}"`,
    });
  }

  const description = extractMetaContent(html, 'name', 'description');
  if (!description) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_DESCRIPTION',
      message: '<meta name="description"> ausente ou vazia.',
    });
  } else if (
    description.length < MIN_DESCRIPTION_LENGTH ||
    description.length > MAX_DESCRIPTION_LENGTH
  ) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_DESCRIPTION_LENGTH',
      message: `<meta name="description"> possui ${description.length} caracteres (esperado entre ${MIN_DESCRIPTION_LENGTH} e ${MAX_DESCRIPTION_LENGTH}).`,
    });
  }

  if (
    !/<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["']https:\/\/[^"']+["'][^>]*>/i.test(html)
  ) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_CANONICAL',
      message: '<link rel="canonical" href="https://..."> ausente.',
    });
  }

  for (const prop of ['og:title', 'og:description', 'og:type']) {
    if (!extractMetaContent(html, 'property', prop)) {
      violations.push({
        app: name,
        file: relIndex,
        code: 'SEO_MISSING_OPENGRAPH',
        message: `<meta property="${prop}"> ausente.`,
      });
    }
  }
  if (!extractMetaContent(html, 'name', 'twitter:card')) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_TWITTER_CARD',
      message: '<meta name="twitter:card"> ausente.',
    });
  }

  const jsonLdMatch = html.match(
    /<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i,
  );
  if (!jsonLdMatch) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_JSONLD',
      message: 'Bloco <script type="application/ld+json"> ausente.',
    });
  } else {
    validateJsonLdPayload(jsonLdMatch[1], name, relIndex, violations);
  }

  if (manifestPath) {
    if (
      !/<link\b[^>]*\brel=["']manifest["'][^>]*\bhref=["']\/manifest\.webmanifest["'][^>]*>/i.test(
        html,
      ) &&
      !/<link\b[^>]*\bhref=["']\/manifest\.webmanifest["'][^>]*\brel=["']manifest["'][^>]*>/i.test(
        html,
      )
    ) {
      violations.push({
        app: name,
        file: relIndex,
        code: 'SEO_MISSING_MANIFEST_LINK',
        message: '<link rel="manifest" href="/manifest.webmanifest"> ausente.',
      });
    }
    validateWebManifest(manifestPath, name, rootDir, violations);
  }

  if (!fs.existsSync(robotsPath)) {
    violations.push({
      app: name,
      file: relRobots,
      code: 'SEO_MISSING_ROBOTS',
      message: 'robots.txt ausente.',
    });
  } else {
    const robots = fs.readFileSync(robotsPath, 'utf8');
    if (!/User-agent:/i.test(robots) || !/^\s*Sitemap:\s*https?:\/\/\S+/im.test(robots)) {
      violations.push({
        app: name,
        file: relRobots,
        code: 'SEO_INVALID_ROBOTS',
        message: 'robots.txt deve declarar User-agent e Sitemap.',
      });
    }
  }

  if (!fs.existsSync(sitemapPath)) {
    violations.push({
      app: name,
      file: relSitemap,
      code: 'SEO_MISSING_SITEMAP',
      message: 'sitemap.xml ausente.',
    });
  } else {
    const sitemap = fs.readFileSync(sitemapPath, 'utf8');
    if (!/<urlset\b/i.test(sitemap) || !/<loc>https?:\/\/[^<]+<\/loc>/i.test(sitemap)) {
      violations.push({
        app: name,
        file: relSitemap,
        code: 'SEO_INVALID_SITEMAP',
        message: 'sitemap.xml deve declarar <urlset> e ao menos um <loc> https://.',
      });
    }
  }

  return { app: name, type: 'html', ok: violations.length === 0, violations };
}

export function auditSeoOnPage(rootDir = DEFAULT_ROOT_DIR) {
  const htmlTargets = [
    {
      name: 'arkhe-ui',
      indexHtmlPath: path.join(rootDir, 'index.html'),
      robotsPath: path.join(rootDir, 'public', 'robots.txt'),
      sitemapPath: path.join(rootDir, 'public', 'sitemap.xml'),
      manifestPath: path.join(rootDir, 'public', 'manifest.webmanifest'),
    },
  ];

  const apps = htmlTargets.map((t) => checkHtmlApp({ ...t, rootDir }));
  const violations = apps.flatMap((a) => a.violations);
  return {
    ok: violations.length === 0,
    appsChecked: apps.length,
    apps,
    violations,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const asJson = process.argv.includes('--json');
  const result = auditSeoOnPage(DEFAULT_ROOT_DIR);
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const app of result.apps) {
      const status = app.ok ? 'PASS' : 'FAIL';
      console.log(
        `[seo-onpage] ${status} ${app.app} (${app.type}) — ${app.violations.length} violações`,
      );
      for (const v of app.violations) {
        console.error(`  - [${v.code}] ${v.file}: ${v.message}`);
      }
    }
  }
  if (!result.ok) {
    process.exit(1);
  }
}
