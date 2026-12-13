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
import { execFileSync } from 'node:child_process';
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

const VENDORED_TOKEN_IMPORTS = new Map([
  [
    '@arkhe/tokens/tokens.css',
    { tarballPrefix: 'arkhe-tokens-', entry: 'package/dist/tokens.css' },
  ],
  [
    '@arkhe/design-system/tokens.css',
    { tarballPrefix: 'arkhe-design-system-', entry: 'package/styles/tokens.css' },
  ],
]);

/**
 * Reads a vendored `@arkhe/*` CSS entry from `vendor/*.tgz` when the package
 * is not installed in `node_modules`.
 * @param {string} specifier
 * @param {string} rootDir
 * @returns {string | null}
 */
function readVendoredCssImport(specifier, rootDir) {
  const spec = VENDORED_TOKEN_IMPORTS.get(specifier);
  if (!spec) {
    return null;
  }
  const vendorDir = path.join(rootDir, 'vendor');
  if (!existsSync(vendorDir)) {
    return null;
  }
  const tarball = readdirSync(vendorDir)
    .filter((name) => name.startsWith(spec.tarballPrefix) && name.endsWith('.tgz'))
    .sort()
    .at(-1);
  if (!tarball) {
    return null;
  }
  return execFileSync('tar', ['-xOf', path.join(vendorDir, tarball), spec.entry], {
    encoding: 'utf8',
  });
}

/**
 * Reads a CSS file and recursively expands its `@import` statements so token
 * declarations split across `./tokens.css` and `@arkhe/tokens/tokens.css` are
 * all discovered.
 * @param {string} filePath
 * @param {string} [rootDir]
 * @param {Set<string>} [seen]
 * @returns {string}
 */
export function readCssWithImports(filePath, rootDir = ROOT_DIR, seen = new Set()) {
  const absPath = path.resolve(filePath);
  if (seen.has(absPath)) {
    return '';
  }
  seen.add(absPath);

  const requireFromFile = createRequire(absPath);
  const content = readFileSync(absPath, 'utf8');
  return content.replace(/@import\s+["']([^"']+)["']\s*;/g, (_match, specifier) => {
    if (specifier.startsWith('.')) {
      return readCssWithImports(path.resolve(path.dirname(absPath), specifier), rootDir, seen);
    }
    try {
      const resolved = requireFromFile.resolve(specifier);
      return readCssWithImports(resolved, rootDir, seen);
    } catch {
      const vendored = readVendoredCssImport(specifier, rootDir);
      if (vendored !== null) {
        return vendored;
      }
      throw new Error(`Unable to resolve CSS @import "${specifier}" from ${absPath}`);
    }
  });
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

  const declaredTokens = extractDeclaredTokens(readCssWithImports(tokensFile, rootDir));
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

function main() {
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
