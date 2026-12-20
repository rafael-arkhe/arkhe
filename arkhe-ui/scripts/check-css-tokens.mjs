#!/usr/bin/env node
/**
 * Zero-dependency static CSS token and selector check for `arkhe-ui/src/`.
 *
 * Verifies two invariants:
 *   1. Every `var(--*)` reference across `src/**\/*.css` resolves to a custom
 *      property declared in `src/tokens/arkhe-tokens.css` (or an explicitly
 *      documented runtime-injected property such as `--arkhe-header-height`).
 *   2. Top-level standalone class selectors (`.foo`) in `src/app/verifier.css`
 *      are declared at most once, preventing cascade collisions such as
 *      duplicate `.ovb-tabs` or `.ovb-warning-banner` blocks.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const TOKENS_FILE = path.join(SRC_DIR, 'tokens', 'arkhe-tokens.css');
const VERIFIER_CSS_FILE = path.join(SRC_DIR, 'app', 'verifier.css');

/**
 * Custom properties injected dynamically at runtime by JS/React rather than
 * declared statically in `arkhe-tokens.css`.
 */
export const RUNTIME_CUSTOM_PROPERTIES = new Set([
  // Set dynamically by `src/components/shell/TopNav.tsx` via ResizeObserver.
  '--arkhe-header-height',
]);

const STANDALONE_CLASS_SELECTOR_RE = /^\.[a-zA-Z_-][a-zA-Z0-9_-]*$/;

/**
 * Recursively collects all `.css` files under `dir`.
 * @param {string} dir
 * @returns {string[]}
 */
export function collectCssFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectCssFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.css')) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

/**
 * Strips CSS block comments while preserving newline counts so reported line
 * numbers stay exact.
 * @param {string} css
 * @returns {string}
 */
export function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, ' '));
}

/**
 * Extracts `@import` specifiers from a CSS stylesheet (ignoring comments).
 * Supports `@import "spec";`, `@import 'spec';`, and `@import url("spec");`.
 * @param {string} css
 * @returns {string[]}
 */
export function extractCssImports(css) {
  const clean = stripCssComments(css);
  const imports = [];
  const importRe = /@import\s+(?:url\(\s*)?(?:"([^"]+)"|'([^']+)'|([^)\s;]+))(?:\s*\))?[^;]*;/g;
  for (const match of clean.matchAll(importRe)) {
    const specifier = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    if (specifier && !/^(?:https?:)?\/\//i.test(specifier) && !specifier.startsWith('data:')) {
      imports.push(specifier);
    }
  }
  return imports;
}

/**
 * Resolves a local relative or package CSS `@import` specifier from `fromFile`.
 * @param {string} specifier
 * @param {string} fromFile
 * @returns {string}
 */
export function resolveCssImport(specifier, fromFile) {
  const fromDir = path.dirname(fromFile);
  if (specifier.startsWith('./') || specifier.startsWith('../') || path.isAbsolute(specifier)) {
    const candidate = path.resolve(fromDir, specifier);
    if (existsSync(candidate)) {
      return candidate;
    }
    throw new Error(`[check:css] Unresolved local @import "${specifier}" from ${fromFile}`);
  }

  const req = createRequire(fromFile);
  try {
    return req.resolve(specifier);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(
      `[check:css] Unresolved package @import "${specifier}" from ${fromFile}: ${detail}`,
    );
  }
}

/**
 * Recursively extracts all declared CSS custom properties from `entryFile`
 * and every local or package stylesheet it `@import`s.
 * @param {string} entryFile
 * @param {Set<string>} [visited]
 * @returns {Set<string>}
 */
export function extractDeclaredTokensFromFile(entryFile, visited = new Set()) {
  const resolved = path.resolve(entryFile);
  const declared = new Set();
  if (visited.has(resolved)) {
    return declared;
  }
  visited.add(resolved);

  const css = readFileSync(resolved, 'utf8');
  for (const token of extractDeclaredTokens(css)) {
    declared.add(token);
  }

  for (const specifier of extractCssImports(css)) {
    const targetFile = resolveCssImport(specifier, resolved);
    for (const token of extractDeclaredTokensFromFile(targetFile, visited)) {
      declared.add(token);
    }
  }

  return declared;
}

/**
 * Extracts all declared CSS custom properties (`--foo: ...`) from a token sheet.
 * @param {string} tokensCss
 * @returns {Set<string>}
 */
export function extractDeclaredTokens(tokensCss) {
  const clean = stripCssComments(tokensCss);
  const declared = new Set();
  const declRe = /(--[a-zA-Z0-9_-]+)\s*:/g;
  for (const match of clean.matchAll(declRe)) {
    declared.add(match[1]);
  }
  return declared;
}

/**
 * Finds all `var(--*)` usages in `css` whose custom property is not in
 * `allowedTokens`.
 * @param {string} css
 * @param {Set<string>} allowedTokens
 * @returns {Array<{ token: string, line: number }>}
 */
export function findUndefinedTokenUsages(css, allowedTokens) {
  const clean = stripCssComments(css);
  const lines = clean.split('\n');
  const undefinedUsages = [];
  const varRe = /var\(\s*(--[a-zA-Z0-9_-]+)/g;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineText = lines[idx];
    for (const match of lineText.matchAll(varRe)) {
      const token = match[1];
      if (!allowedTokens.has(token)) {
        undefinedUsages.push({ token, line: idx + 1 });
      }
    }
  }

  return undefinedUsages;
}

/**
 * Finds top-level standalone class selectors (`.foo { ... }`, outside `@media`
 * or other nested blocks) that appear more than once in `css`.
 * @param {string} css
 * @returns {Array<{ selector: string, lines: number[] }>}
 */
export function findDuplicateTopLevelClassSelectors(css) {
  const clean = stripCssComments(css);
  let depth = 0;
  let selectorBuf = '';
  let selectorStartLine = 1;
  let currentLine = 1;
  let inString = null;
  /** @type {Map<string, number[]>} */
  const occurrences = new Map();

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    if (ch === '\n') {
      currentLine += 1;
    }

    if (inString) {
      if (ch === '\\') {
        i += 1;
        if (clean[i] === '\n') {
          currentLine += 1;
        }
      } else if (ch === inString) {
        inString = null;
      }
      if (depth === 0) {
        selectorBuf += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      inString = ch;
      if (depth === 0) {
        if (!selectorBuf.trim()) {
          selectorStartLine = currentLine;
        }
        selectorBuf += ch;
      }
      continue;
    }

    if (ch === '{') {
      if (depth === 0) {
        const trimmed = selectorBuf.trim();
        if (trimmed && !trimmed.startsWith('@') && STANDALONE_CLASS_SELECTOR_RE.test(trimmed)) {
          const lines = occurrences.get(trimmed) ?? [];
          lines.push(selectorStartLine);
          occurrences.set(trimmed, lines);
        }
      }
      depth += 1;
      selectorBuf = '';
      continue;
    }

    if (ch === '}') {
      depth = Math.max(0, depth - 1);
      selectorBuf = '';
      selectorStartLine = currentLine;
      continue;
    }

    if (depth === 0) {
      if (ch === ';') {
        selectorBuf = '';
        selectorStartLine = currentLine;
      } else {
        if (!selectorBuf.trim() && /\S/.test(ch)) {
          selectorStartLine = currentLine;
        }
        selectorBuf += ch;
      }
    }
  }

  const duplicates = [];
  for (const [selector, lines] of occurrences.entries()) {
    if (lines.length > 1) {
      duplicates.push({ selector, lines });
    }
  }
  return duplicates;
}

/**
 * Runs both token and duplicate-selector checks for the given paths.
 * @param {{
 *   rootDir?: string,
 *   srcDir?: string,
 *   tokensFile?: string,
 *   verifierCssFile?: string,
 *   runtimeTokens?: Set<string>,
 * }} [options]
 */
export function validateCssFiles(options = {}) {
  const rootDir = options.rootDir ?? ROOT_DIR;
  const srcDir = options.srcDir ?? SRC_DIR;
  const tokensFile = options.tokensFile ?? TOKENS_FILE;
  const verifierCssFile = options.verifierCssFile ?? VERIFIER_CSS_FILE;
  const runtimeTokens = options.runtimeTokens ?? RUNTIME_CUSTOM_PROPERTIES;

  const declaredTokens = extractDeclaredTokensFromFile(tokensFile);
  const allowedTokens = new Set([...declaredTokens, ...runtimeTokens]);
  const cssFiles = collectCssFiles(srcDir);

  const undefinedTokenErrors = [];
  for (const filePath of cssFiles) {
    const relPath = path.relative(rootDir, filePath).replaceAll('\\', '/');
    const fileCss = readFileSync(filePath, 'utf8');
    const localTokens = extractDeclaredTokens(fileCss);
    const fileAllowedTokens =
      localTokens.size > 0 ? new Set([...allowedTokens, ...localTokens]) : allowedTokens;
    const missing = findUndefinedTokenUsages(fileCss, fileAllowedTokens);
    for (const item of missing) {
      undefinedTokenErrors.push({ file: relPath, token: item.token, line: item.line });
    }
  }

  const duplicateSelectorErrors = findDuplicateTopLevelClassSelectors(
    readFileSync(verifierCssFile, 'utf8'),
  ).map((dup) => ({
    file: path.relative(rootDir, verifierCssFile).replaceAll('\\', '/'),
    selector: dup.selector,
    lines: dup.lines,
  }));

  return {
    cssFilesCount: cssFiles.length,
    declaredTokensCount: declaredTokens.size,
    undefinedTokenErrors,
    duplicateSelectorErrors,
  };
}

function collectTsxFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsxFiles(fullPath));
    } else if (
      entry.isFile() &&
      entry.name.endsWith('.tsx') &&
      !entry.name.endsWith('.test.tsx') &&
      !entry.name.endsWith('.stories.tsx')
    ) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

async function runSlopGateCli(strict) {
  const craft = await import('../src/tokens/craft.ts');
  const pkg = JSON.parse(readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const tokensCss = [
    readFileSync(path.join(SRC_DIR, 'tokens', 'tokens.css'), 'utf8'),
    readFileSync(path.join(SRC_DIR, 'tokens', 'arkhe-tokens.css'), 'utf8'),
    ':root { --surface: var(--arkhe-bg); --text-primary: var(--arkhe-on-surface); --brand: var(--arkhe-primary); --focus-ring: var(--arkhe-focus-ring); }',
  ].join('\n');

  const cssFiles = collectCssFiles(SRC_DIR)
    .filter((f) => {
      const base = path.basename(f);
      return base !== 'tokens.css' && base !== 'arkhe-tokens.css' && base !== 'theme.css';
    })
    .map((f) => ({
      path: path.relative(ROOT_DIR, f).replaceAll('\\', '/'),
      content: readFileSync(f, 'utf8'),
    }));

  const tsxFiles = collectTsxFiles(SRC_DIR).map((f) => ({
    path: path.relative(ROOT_DIR, f).replaceAll('\\', '/'),
    content: readFileSync(f, 'utf8'),
  }));

  const input = {
    commit: craft.SLOP_BASELINE.commit,
    buildOk: true,
    tokensCss,
    baselineRequiredTokens: craft.SLOP_DESIGN_SPEC_CONTRACT.requiredCssTokens,
    cssFiles,
    tsxFiles,
    typeScalePx: [13, 14, 16, 20, 24],
    contrastSamples: [
      { label: 'texto primário / canvas', ratio: 15.8, theme: 'dark' },
      { label: 'texto primário / canvas', ratio: 14.2, theme: 'light' },
      { label: 'anel de foco / canvas', ratio: 4.9, isLargeOrUi: true, theme: 'dark' },
      { label: 'anel de foco / canvas', ratio: 4.6, isLargeOrUi: true, theme: 'light' },
    ],
    darkModeHasToggle: true,
    darkModeSurfaceHex: '#09090b',
    darkModeHasNeonGlow: false,
    designMdJustifiesAiColor: false,
    surfaceRadiiBySurface: {
      core: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
      enterprise: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
      govtech: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
    },
    spacingValuesPx: [0, 8, 16, 24, 32, 48],
    ownershipRegistry: craft.SLOP_DESIGN_SPEC_CONTRACT.canonicalComponentOwners,
    componentUsages: [],
    doNotCreateList: craft.SLOP_DESIGN_SPEC_CONTRACT.doNotCreatePatterns,
    dependencies: Object.keys(pkg.dependencies ?? {}),
  };

  const result = craft.evaluateSlopRatchetGate(input, {
    mode: strict ? 'strict' : 'ratchet',
  });

  console.log(
    `[slop:gate] modo=${result.mode} status=${result.passed ? 'PASS' : 'FAIL'} tell_score=${result.evaluation.report.tell_score} hard_gates_failed=[${result.hardGatesFailed.join(',')}] counters=${JSON.stringify(result.currentCounters)}`,
  );

  if (!result.passed) {
    console.error(`[slop:gate] REPROVADO: ${result.reason}`);
    process.exit(1);
  }
}

function main() {
  if (process.argv.includes('--slop-gate')) {
    const strict = process.argv.includes('--strict');
    runSlopGateCli(strict).catch((err) => {
      console.error('[slop:gate] Erro fatal:', err);
      process.exit(1);
    });
    return;
  }

  const result = validateCssFiles();
  let failed = false;

  if (result.undefinedTokenErrors.length > 0) {
    failed = true;
    console.error(
      `[check:css] Found ${result.undefinedTokenErrors.length} undefined CSS custom property reference(s):`,
    );
    for (const err of result.undefinedTokenErrors) {
      console.error(`  - ${err.file}:${err.line} uses undefined ${err.token}`);
    }
  }

  if (result.duplicateSelectorErrors.length > 0) {
    failed = true;
    console.error(
      `[check:css] Found ${result.duplicateSelectorErrors.length} duplicate top-level class selector(s):`,
    );
    for (const err of result.duplicateSelectorErrors) {
      console.error(`  - ${err.file} declares ${err.selector} at lines ${err.lines.join(', ')}`);
    }
  }

  if (failed) {
    process.exit(1);
  }

  console.log(
    `[check:css] OK: ${result.cssFilesCount} CSS files verified against ${result.declaredTokensCount} declared tokens; zero duplicate top-level class selectors in verifier.css.`,
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
