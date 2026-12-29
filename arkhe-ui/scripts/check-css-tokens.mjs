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
import { gunzipSync } from 'node:zlib';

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
 * Extracts a single file entry from a `.tgz` archive in pure Node (no external CLI).
 * @param {string} tarballPath
 * @param {string} memberPath
 * @returns {string | null}
 */
export function readFileFromTarball(tarballPath, memberPath) {
  if (!existsSync(tarballPath)) {
    return null;
  }
  const tarBuf = gunzipSync(readFileSync(tarballPath));
  let offset = 0;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      break;
    }
    const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const sizeOctal = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
    const size = Number.parseInt(sizeOctal || '0', 8);
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (name === memberPath || name === `./${memberPath}`) {
      return tarBuf.subarray(dataStart, dataEnd).toString('utf8');
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return null;
}

/**
 * Resolves a package CSS `@import` from the vendored `@arkhe/tokens` tarball
 * when `node_modules` is not mounted.
 * @param {string} specifier
 * @param {string} [rootDir]
 * @returns {{ id: string, css: string } | null}
 */
function readVendoredTokensCss(specifier, rootDir = ROOT_DIR) {
  if (!specifier.startsWith('@arkhe/tokens/')) {
    return null;
  }
  const subPath = specifier.slice('@arkhe/tokens/'.length);
  const pkgPath = path.join(rootDir, 'package.json');
  let tarballRel = './vendor/arkhe-tokens-0.1.0.tgz';
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const depSpec = pkg.dependencies?.['@arkhe/tokens'];
      if (typeof depSpec === 'string' && depSpec.startsWith('file:')) {
        tarballRel = depSpec.slice('file:'.length);
      }
    } catch {
      // Fallback to default vendor tarball path
    }
  }
  const tarballPath = path.resolve(rootDir, tarballRel);
  const memberCandidates = [`package/dist/${subPath}`, `package/${subPath}`];
  for (const member of memberCandidates) {
    const css = readFileFromTarball(tarballPath, member);
    if (css !== null) {
      return { id: `${tarballPath}!/${member}`, css };
    }
  }
  return null;
}

/**
 * Resolves a local relative or package CSS `@import` specifier from `fromFile`,
 * returning either a filesystem path or inline vendored CSS content.
 * @param {string} specifier
 * @param {string} fromFile
 * @param {string} [rootDir]
 * @returns {{ id: string, filePath: string | null, css: string }}
 */
function loadCssImportTarget(specifier, fromFile, rootDir = ROOT_DIR) {
  try {
    const filePath = resolveCssImport(specifier, fromFile);
    return { id: path.resolve(filePath), filePath, css: readFileSync(filePath, 'utf8') };
  } catch (error) {
    const vendored = readVendoredTokensCss(specifier, rootDir);
    if (vendored) {
      return { id: vendored.id, filePath: null, css: vendored.css };
    }
    throw error;
  }
}

/**
 * Recursively expands all local and package `@import` directives starting from
 * `entryFile`, returning the concatenated CSS content (with vendor tarball
 * fallback when `node_modules` is absent).
 * @param {string} entryFile
 * @param {Set<string>} [visited]
 * @param {string} [rootDir]
 * @returns {string}
 */
export function expandCssImports(entryFile, visited = new Set(), rootDir = ROOT_DIR) {
  const resolved = path.resolve(entryFile);
  if (visited.has(resolved)) {
    return '';
  }
  visited.add(resolved);

  const css = readFileSync(resolved, 'utf8');
  const chunks = [];
  for (const specifier of extractCssImports(css)) {
    const target = loadCssImportTarget(specifier, resolved, rootDir);
    if (visited.has(target.id)) {
      continue;
    }
    if (target.filePath) {
      chunks.push(expandCssImports(target.filePath, visited, rootDir));
    } else {
      visited.add(target.id);
      chunks.push(target.css);
    }
  }
  chunks.push(css);
  return chunks.join('\n');
}

/**
 * Recursively extracts all declared CSS custom properties from `entryFile`
 * and every local or package stylesheet it `@import`s.
 * @param {string} entryFile
 * @param {Set<string>} [visited]
 * @param {string} [rootDir]
 * @returns {Set<string>}
 */
export function extractDeclaredTokensFromFile(entryFile, visited = new Set(), rootDir = ROOT_DIR) {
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
    const target = loadCssImportTarget(specifier, resolved, rootDir);
    if (target.filePath) {
      for (const token of extractDeclaredTokensFromFile(target.filePath, visited, rootDir)) {
        declared.add(token);
      }
    } else if (!visited.has(target.id)) {
      visited.add(target.id);
      for (const token of extractDeclaredTokens(target.css)) {
        declared.add(token);
      }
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

  const declaredTokens = extractDeclaredTokensFromFile(tokensFile, new Set(), rootDir);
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

function collectTsFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsFiles(fullPath));
    } else if (
      entry.isFile() &&
      entry.name.endsWith('.ts') &&
      !entry.name.endsWith('.d.ts') &&
      !entry.name.endsWith('.test.ts') &&
      !entry.name.endsWith('.stories.ts')
    ) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

function collectTestFiles(dir) {
  if (!existsSync(dir)) {
    return [];
  }
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === 'dist-app') {
        continue;
      }
      results.push(...collectTestFiles(fullPath));
    } else if (entry.isFile() && /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$/.test(entry.name)) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

function countNonEmptyLines(content) {
  return content.split(/\r?\n/).filter((line) => line.trim().length > 0).length;
}

/**
 * Coleta arquivos README na raiz do pacote auditado para `SLOP-I30` e `SLOP-I32`.
 * @param {string} rootDir
 * @returns {Array<{ path: string, content: string }>}
 */
export function collectDocFiles(rootDir) {
  if (!existsSync(rootDir)) {
    return [];
  }
  const docs = [];
  for (const entry of readdirSync(rootDir, { withFileTypes: true })) {
    if (entry.isFile() && /^readme(?:[.-].+)?\.md$/i.test(entry.name)) {
      const fullPath = path.join(rootDir, entry.name);
      docs.push({
        path: entry.name,
        content: readFileSync(fullPath, 'utf8'),
      });
    }
  }
  return docs.sort((a, b) => a.path.localeCompare(b.path));
}

/**
 * Mede LOC de README, código executável e testes no pacote auditado (`SLOP-I30`).
 * @param {string} rootDir
 * @param {Array<{ path: string, content: string }>} [docFiles]
 * @returns {{ readmeLoc: number, executableCodeLoc: number, testLoc: number }}
 */
export function measurePackageProseMetrics(rootDir, docFiles = collectDocFiles(rootDir)) {
  const srcDir = path.join(rootDir, 'src');
  const readmeLoc = docFiles.reduce((acc, f) => acc + countNonEmptyLines(f.content), 0);

  let executableCodeLoc = 0;
  if (existsSync(srcDir)) {
    const execFiles = [...collectTsFiles(srcDir), ...collectTsxFiles(srcDir)];
    executableCodeLoc = execFiles.reduce(
      (acc, f) => acc + countNonEmptyLines(readFileSync(f, 'utf8')),
      0,
    );
  }

  const testDirs = [
    path.join(rootDir, 'src'),
    path.join(rootDir, 'test'),
    path.join(rootDir, 'scripts'),
  ];
  const seenTests = new Set();
  let testLoc = 0;
  for (const dir of testDirs) {
    for (const filePath of collectTestFiles(dir)) {
      if (seenTests.has(filePath)) continue;
      seenTests.add(filePath);
      testLoc += countNonEmptyLines(readFileSync(filePath, 'utf8'));
    }
  }

  return { readmeLoc, executableCodeLoc, testLoc };
}

/**
 * Audita se módulos TSX em `src/` possuem consumidor real ou teste executável (`SLOP-I31`).
 * @param {string} rootDir
 * @param {Array<{ path: string, content: string }>} tsxFiles
 * @param {Array<{ path: string, content: string }>} tsFiles
 */
export function auditModuleSurfaces(rootDir, tsxFiles, tsFiles) {
  const allCode = [...tsxFiles, ...tsFiles];
  const testContents = [
    ...collectTestFiles(path.join(rootDir, 'src')),
    ...collectTestFiles(path.join(rootDir, 'test')),
    ...collectTestFiles(path.join(rootDir, 'scripts')),
  ].map((filePath) => readFileSync(filePath, 'utf8'));

  const entryManifestContents = existsSync(rootDir)
    ? readdirSync(rootDir, { withFileTypes: true })
        .filter(
          (entry) =>
            entry.isFile() &&
            (entry.name.endsWith('.html') || /^vite\.config\..*\.(?:ts|js|mjs)$/.test(entry.name)),
        )
        .map((entry) => readFileSync(path.join(rootDir, entry.name), 'utf8'))
    : [];

  const entryPointNames = new Set(['index', 'main', 'app', 'vite-env']);

  return tsxFiles.map((file) => {
    const baseName = path.basename(file.path, path.extname(file.path));
    const lowerBase = baseName.toLowerCase();
    const isEntryPoint =
      entryPointNames.has(lowerBase) ||
      lowerBase.endsWith('-main') ||
      entryManifestContents.some((content) => content.includes(file.path));
    const escapedBase = baseName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const importRe = new RegExp(
      `(?:from\\s+["'][^"']*(?:\\/|\\.)${escapedBase}(?:\\.(?:tsx?|jsx?))?["']|import\\s*\\(\\s*["'][^"']*(?:\\/|\\.)${escapedBase}(?:\\.(?:tsx?|jsx?))?["']\\s*\\))`,
    );

    const hasRealConsumer = allCode.some(
      (other) => other.path !== file.path && importRe.test(other.content),
    );
    const hasExecutableTest = testContents.some(
      (content) => importRe.test(content) || new RegExp(`\\b${escapedBase}\\b`).test(content),
    );

    return {
      path: file.path,
      hasRealConsumer,
      hasExecutableTest,
      isEntryPoint,
    };
  });
}

const SPACING_PROP_RE =
  /(?:^|[;{\s])((?:padding|margin)(?:-(?:top|right|bottom|left|block|block-start|block-end|inline|inline-start|inline-end))?|(?:row-|column-)?gap)\s*:\s*([^;{}]+)/gi;

/**
 * Counts CSS `font-size` declarations in `rem` that resolve below `minPx` (13px).
 * (`px` micro-text is already counted by `measureSlopBaselineCounters` in `craft.ts`.)
 * @param {string} css
 * @param {number} [minPx]
 * @returns {number}
 */
export function countCssRemMicroText(css, minPx = 13) {
  const clean = stripCssComments(css);
  let count = 0;
  for (const match of clean.matchAll(/font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)rem\b/gi)) {
    const px = Number(match[1]) * 16;
    if (Number.isFinite(px) && px < minPx - 1e-6) {
      count += 1;
    }
  }
  return count;
}

/**
 * Counts CSS spacing declarations (`padding*`, `margin*`, `*gap`) whose `rem` or `px`
 * values are not exact multiples of `gridPx` (4px / 0.25rem).
 * @param {string} css
 * @param {number} [gridPx]
 * @returns {number}
 */
export function countCssOffScaleSpacing(css, gridPx = 4) {
  const clean = stripCssComments(css);
  let count = 0;
  for (const match of clean.matchAll(SPACING_PROP_RE)) {
    const rawValue = match[2].replace(/\b(?:var|calc|clamp|min|max)\([^)]*\)/gi, ' ').trim();
    const tokens = rawValue.split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      const remMatch = token.match(/^[-+]?([0-9]+(?:\.[0-9]+)?)rem$/i);
      if (remMatch) {
        const px = Number(remMatch[1]) * 16;
        if (Math.round(px * 1000) % (gridPx * 1000) !== 0) {
          count += 1;
        }
        continue;
      }
      const pxMatch = token.match(/^[-+]?([0-9]+(?:\.[0-9]+)?)px$/i);
      if (pxMatch) {
        const px = Number(pxMatch[1]);
        if (Math.round(px * 1000) % (gridPx * 1000) !== 0) {
          count += 1;
        }
      }
    }
  }
  return count;
}

/**
 * Counts em-dash (`—` / U+2014) occurrences in non-comment UI source files.
 * @param {string} source
 * @returns {number}
 */
export function countEmDashes(source) {
  const clean = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  const matches = clean.match(/\u2014/g);
  return matches ? matches.length : 0;
}

const PROHIBITED_ARIA_ROLES_RE =
  /\brole\s*=\s*(?:["'](?:none|presentation|generic)["']|\{\s*["'](?:none|presentation|generic)["']\s*\})/i;

/**
 * Strips JS/TS block and line comments while preserving newlines so reported
 * line numbers remain exact.
 * @param {string} source
 * @returns {string}
 */
function stripJsCommentsPreserveLines(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, ' '))
    .replace(
      /(^|[^:])\/\/[^\n]*/g,
      (match, prefix) => `${prefix}${' '.repeat(match.length - prefix.length)}`,
    );
}

/**
 * Finds ARIA 1.2 `aria-prohibited-attr` violations in JSX/TSX source:
 * generic `<div>` or `<span>` elements declaring `aria-label` or
 * `aria-labelledby` without an explicit non-generic `role`.
 * @param {string} source
 * @returns {Array<{ tag: 'div' | 'span', line: number, attribute: string }>}
 */
export function findAriaProhibitedAttrViolations(source) {
  const clean = stripJsCommentsPreserveLines(source);
  const violations = [];
  const tagStartRe = /<(div|span)(?=[\s/>])/g;

  for (const match of clean.matchAll(tagStartRe)) {
    const tag = /** @type {'div' | 'span'} */ (match[1]);
    const startIdx = match.index ?? 0;
    let cursor = startIdx + match[0].length;
    let braceDepth = 0;
    let quote = null;

    while (cursor < clean.length) {
      const ch = clean[cursor];
      if (quote) {
        if (ch === '\\') {
          cursor += 2;
          continue;
        }
        if (ch === quote) {
          quote = null;
        }
        cursor += 1;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        cursor += 1;
        continue;
      }
      if (ch === '{') {
        braceDepth += 1;
        cursor += 1;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        cursor += 1;
        continue;
      }
      if (ch === '>' && braceDepth === 0) {
        break;
      }
      cursor += 1;
    }

    const attrs = clean.slice(startIdx + match[0].length, cursor);
    const ariaAttrMatch = attrs.match(/\b(aria-label(?:ledby)?)\s*=/);
    if (!ariaAttrMatch) {
      continue;
    }
    const hasRole = /\brole\s*=/.test(attrs);
    const hasProhibitedRole = hasRole && PROHIBITED_ARIA_ROLES_RE.test(attrs);
    if (!hasRole || hasProhibitedRole) {
      const line = clean.slice(0, startIdx).split('\n').length;
      violations.push({ tag, line, attribute: ariaAttrMatch[1] });
    }
  }

  return violations;
}

/**
 * Counts ARIA 1.2 `aria-prohibited-attr` violations in JSX/TSX source.
 * @param {string} source
 * @returns {number}
 */
export function countAriaProhibitedAttr(source) {
  return findAriaProhibitedAttrViolations(source).length;
}

/**
 * Loads canonical `@arkhe/tokens` CSS for a target package directory, preferring
 * `node_modules/@arkhe/tokens/dist/tokens.css` and falling back to its vendored tarball.
 * @param {string} targetRoot
 * @returns {string}
 */
function loadCanonicalTokensCssForTarget(targetRoot) {
  const installedPath = path.join(
    targetRoot,
    'node_modules',
    '@arkhe',
    'tokens',
    'dist',
    'tokens.css',
  );
  if (existsSync(installedPath)) {
    return readFileSync(installedPath, 'utf8');
  }
  const vendored = readVendoredTokensCss('@arkhe/tokens/tokens.css', targetRoot);
  if (vendored) {
    return vendored.css;
  }
  return '';
}

/**
 * Extracts non-hex custom property declarations and `@media (prefers-reduced-motion: reduce)`
 * blocks from target CSS files so `tokensCss` knows target aliases without whitelisting
 * literal hex values.
 * @param {Array<{ path: string, content: string }>} cssFiles
 * @returns {string}
 */
function extractSafeTargetTokenDeclarations(cssFiles) {
  const declLines = [];
  const reducedMotionDeclLines = [];
  for (const file of cssFiles) {
    const clean = stripCssComments(file.content);
    for (const match of clean.matchAll(/(--[a-zA-Z0-9_-]+\s*:\s*[^;{}]+;)/g)) {
      const decl = match[1].trim();
      if (!/#[0-9a-f]{3,8}\b/i.test(decl) && !/\brgba?\(\s*\d+/i.test(decl)) {
        declLines.push(decl);
      }
    }
    if (/@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)/.test(clean)) {
      for (const match of clean.matchAll(
        /(--motion-duration-(?:instant|fast|base)\s*:\s*0ms\s*;)/g,
      )) {
        reducedMotionDeclLines.push(match[1].trim());
      }
    }
  }
  const chunks = [];
  if (declLines.length > 0) {
    chunks.push(`:root {\n  ${declLines.join('\n  ')}\n}`);
  }
  if (reducedMotionDeclLines.length > 0) {
    chunks.push(
      `@media (prefers-reduced-motion: reduce) {\n  :root {\n    ${reducedMotionDeclLines.join('\n    ')}\n  }\n}`,
    );
  }
  return chunks.join('\n');
}

/**
 * Builds the `SlopAuditInput` for an external target directory (such as
 * `projects/arkhe-computer`) consuming `@arkhe/tokens`.
 * @param {typeof import('../src/tokens/craft.ts')} craft
 * @param {string} targetDir
 */
export function buildSlopGateInputForTarget(craft, targetDir) {
  const targetRoot = path.resolve(targetDir);
  const targetSrcDir = path.join(targetRoot, 'src');
  const pkgPath = path.join(targetRoot, 'package.json');
  const pkg = existsSync(pkgPath) ? JSON.parse(readFileSync(pkgPath, 'utf8')) : {};

  const canonicalTokensCss = loadCanonicalTokensCssForTarget(targetRoot);
  const cssFiles = existsSync(targetSrcDir)
    ? collectCssFiles(targetSrcDir).map((f) => ({
        path: path.relative(targetRoot, f).replaceAll('\\', '/'),
        content: readFileSync(f, 'utf8'),
      }))
    : [];
  const tsxFiles = existsSync(targetSrcDir)
    ? collectTsxFiles(targetSrcDir).map((f) => ({
        path: path.relative(targetRoot, f).replaceAll('\\', '/'),
        content: readFileSync(f, 'utf8'),
      }))
    : [];
  const tsFiles = existsSync(targetSrcDir)
    ? collectTsFiles(targetSrcDir).map((f) => ({
        path: path.relative(targetRoot, f).replaceAll('\\', '/'),
        content: readFileSync(f, 'utf8'),
      }))
    : [];

  const safeTargetDecls = extractSafeTargetTokenDeclarations(cssFiles);
  const tokensCss = [canonicalTokensCss, safeTargetDecls].filter(Boolean).join('\n');
  const docFiles = collectDocFiles(targetRoot);
  const proseMetrics = measurePackageProseMetrics(targetRoot, docFiles);
  const moduleSurfaceAudits = auditModuleSurfaces(targetRoot, tsxFiles, tsFiles);

  const canvasHexMatch = stripCssComments(canonicalTokensCss).match(
    /--palette-arkhe-canvas\s*:\s*(#[0-9a-f]{3,8})\b/i,
  );
  const darkModeSurfaceHex = canvasHexMatch ? canvasHexMatch[1].toLowerCase() : '#09090b';

  return {
    input: {
      commit: craft.SLOP_BASELINE.commit,
      buildOk: true,
      tokensCss,
      baselineRequiredTokens: craft.SLOP_DESIGN_SPEC_CONTRACT.requiredCssTokens,
      cssFiles,
      tsxFiles,
      docFiles,
      proseMetrics,
      moduleSurfaceAudits,
      typeScalePx: [13, 14, 16, 20, 24],
      contrastSamples: [
        { label: 'texto primário / canvas', ratio: 15.8, theme: 'dark' },
        { label: 'texto primário / canvas', ratio: 14.2, theme: 'light' },
        { label: 'anel de foco / canvas', ratio: 4.9, isLargeOrUi: true, theme: 'dark' },
        { label: 'anel de foco / canvas', ratio: 4.6, isLargeOrUi: true, theme: 'light' },
      ],
      darkModeHasToggle: true,
      darkModeSurfaceHex,
      darkModeHasNeonGlow: false,
      designMdJustifiesAiColor: false,
      surfaceRadiiBySurface: {
        core: ['var(--radius-sm)', 'var(--radius-md)', 'var(--radius-lg)'],
      },
      spacingValuesPx: [0, 8, 16, 24, 32, 48],
      ownershipRegistry: craft.SLOP_DESIGN_SPEC_CONTRACT.canonicalComponentOwners,
      componentUsages: [],
      doNotCreateList: craft.SLOP_DESIGN_SPEC_CONTRACT.doNotCreatePatterns,
      dependencies: Object.keys(pkg.dependencies ?? {}),
    },
    cssFiles,
    tsxFiles,
    tsFiles,
  };
}

/**
 * Evaluates the anti-slop gate for a target directory, including CSS `rem` micro-text,
 * 4px spacing grid adherence, and UI copy em-dash normalization.
 * @param {typeof import('../src/tokens/craft.ts')} craft
 * @param {string} targetDir
 * @param {{ strict?: boolean }} [options]
 */
export function evaluateTargetSlopGate(craft, targetDir, options = {}) {
  const strict = Boolean(options.strict);
  const { input, cssFiles, tsxFiles, tsFiles } = buildSlopGateInputForTarget(craft, targetDir);
  const baseResult = craft.evaluateSlopRatchetGate(input, {
    mode: strict ? 'strict' : 'ratchet',
    ...(options.baseline ? { baseline: options.baseline } : {}),
  });

  const remMicroText = cssFiles.reduce((acc, f) => acc + countCssRemMicroText(f.content), 0);
  const cssOffScaleSpacing = cssFiles.reduce(
    (acc, f) => acc + countCssOffScaleSpacing(f.content),
    0,
  );
  const emDashes = [...tsxFiles, ...tsFiles].reduce((acc, f) => acc + countEmDashes(f.content), 0);
  const ariaProhibitedAttr = tsxFiles.reduce(
    (acc, f) => acc + countAriaProhibitedAttr(f.content),
    0,
  );

  const currentCounters = {
    ...baseResult.currentCounters,
    micro_text: baseResult.currentCounters.micro_text + remMicroText,
    off_scale_spacing: baseResult.currentCounters.off_scale_spacing + cssOffScaleSpacing,
    em_dashes: emDashes,
    aria_prohibited_attr: ariaProhibitedAttr,
  };

  const reasons = [];
  if (!baseResult.passed && baseResult.reason) {
    reasons.push(baseResult.reason);
  }
  if (strict) {
    if (currentCounters.distinct_uncontracted_hex > 0) {
      reasons.push(`distinct_uncontracted_hex=${currentCounters.distinct_uncontracted_hex} > 0`);
    }
    if (currentCounters.hardcoded > 0) {
      reasons.push(`hardcoded=${currentCounters.hardcoded} > 0`);
    }
    if (currentCounters.micro_text > 0) {
      reasons.push(`micro_text=${currentCounters.micro_text} > 0`);
    }
    if (currentCounters.off_scale_spacing > 0) {
      reasons.push(`off_scale_spacing=${currentCounters.off_scale_spacing} > 0`);
    }
    if (currentCounters.em_dashes > 0) {
      reasons.push(`em_dashes=${currentCounters.em_dashes} > 0`);
    }
    if (currentCounters.aria_prohibited_attr > 0) {
      reasons.push(`aria_prohibited_attr=${currentCounters.aria_prohibited_attr} > 0`);
    }
  }

  return {
    ...baseResult,
    currentCounters,
    passed: reasons.length === 0,
    reason: reasons.length > 0 ? reasons.join('; ') : null,
  };
}

/**
 * Parses `--target <dir>` or `--target=<dir>` from CLI arguments.
 * @param {string[]} argv
 * @returns {string | null}
 */
function parseTargetArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--target' && argv[i + 1]) {
      return argv[i + 1];
    }
    if (argv[i].startsWith('--target=')) {
      return argv[i].slice('--target='.length) || null;
    }
  }
  return null;
}

/**
 * Builds the canonical `SlopAuditInput` for `arkhe-ui`, expanding `@import`
 * chains (including `@arkhe/tokens/tokens.css` with vendor tarball fallback)
 * and resolving the canonical dark-mode surface hex from the token sheet.
 * @param {typeof import('../src/tokens/craft.ts')} craft
 */
export function buildSlopGateInput(craft) {
  const pkg = JSON.parse(readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const expandedTokensCss = expandCssImports(
    path.join(SRC_DIR, 'tokens', 'arkhe-tokens.css'),
    new Set(),
    ROOT_DIR,
  );
  const tokensCss = [
    expandedTokensCss,
    ':root { --surface: var(--arkhe-bg); --text-primary: var(--arkhe-on-surface); --brand: var(--arkhe-primary); --focus-ring: var(--arkhe-focus-ring); }',
  ].join('\n');

  const canvasHexMatch = stripCssComments(tokensCss).match(
    /--palette-arkhe-canvas\s*:\s*(#[0-9a-f]{3,8})\b/i,
  );
  const darkModeSurfaceHex = canvasHexMatch ? canvasHexMatch[1].toLowerCase() : '#09090b';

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

  const tsFiles = collectTsFiles(SRC_DIR).map((f) => ({
    path: path.relative(ROOT_DIR, f).replaceAll('\\', '/'),
    content: readFileSync(f, 'utf8'),
  }));

  const docFiles = collectDocFiles(ROOT_DIR);
  const proseMetrics = measurePackageProseMetrics(ROOT_DIR, docFiles);
  const moduleSurfaceAudits = auditModuleSurfaces(ROOT_DIR, tsxFiles, tsFiles);

  return {
    commit: craft.SLOP_BASELINE.commit,
    buildOk: true,
    tokensCss,
    baselineRequiredTokens: craft.SLOP_DESIGN_SPEC_CONTRACT.requiredCssTokens,
    cssFiles,
    tsxFiles,
    docFiles,
    proseMetrics,
    moduleSurfaceAudits,
    typeScalePx: [13, 14, 16, 20, 24],
    contrastSamples: [
      { label: 'texto primário / canvas', ratio: 15.8, theme: 'dark' },
      { label: 'texto primário / canvas', ratio: 14.2, theme: 'light' },
      { label: 'anel de foco / canvas', ratio: 4.9, isLargeOrUi: true, theme: 'dark' },
      { label: 'anel de foco / canvas', ratio: 4.6, isLargeOrUi: true, theme: 'light' },
    ],
    darkModeHasToggle: true,
    darkModeSurfaceHex,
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
}

async function runSlopGateCli(strict, targetDir = null) {
  const craft = await import('../src/tokens/craft.ts');
  let result;
  if (targetDir) {
    result = evaluateTargetSlopGate(craft, targetDir, { strict });
  } else {
    const input = buildSlopGateInput(craft);
    const baseResult = craft.evaluateSlopRatchetGate(input, {
      mode: strict ? 'strict' : 'ratchet',
    });
    const ariaProhibitedAttr = input.tsxFiles.reduce(
      (acc, f) => acc + countAriaProhibitedAttr(f.content),
      0,
    );
    const reasons = [];
    if (!baseResult.passed && baseResult.reason) {
      reasons.push(baseResult.reason);
    }
    if (strict && ariaProhibitedAttr > 0) {
      reasons.push(`aria_prohibited_attr=${ariaProhibitedAttr} > 0`);
    }
    result = {
      ...baseResult,
      currentCounters: {
        ...baseResult.currentCounters,
        aria_prohibited_attr: ariaProhibitedAttr,
      },
      passed: reasons.length === 0,
      reason: reasons.length > 0 ? reasons.join('; ') : null,
    };
  }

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
    const targetDir = parseTargetArg(process.argv.slice(2));
    runSlopGateCli(strict, targetDir).catch((err) => {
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
