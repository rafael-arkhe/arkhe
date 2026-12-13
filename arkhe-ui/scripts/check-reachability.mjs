#!/usr/bin/env node
/**
 * Zero-dependency module reachability check for `arkhe-ui/src/app/`.
 *
 * Traces static imports, side-effect imports, re-exports, dynamic `import()`,
 * and `new URL(..., import.meta.url)` edges (including Web Workers such as
 * `new Worker(new URL('./verify-worker.ts', import.meta.url))`) starting from:
 *   - `src/index.ts`
 *   - `src/app/main.tsx`
 *   - `src/app/desktop-main.tsx`
 *   - `src/**\/*.stories.{ts,tsx}`
 *
 * Fails with exit code 1 if any non-test file under `src/app/` is unreachable.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const APP_DIR = path.join(SRC_DIR, 'app');

const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);
const RESOLVE_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.json'];
const INDEX_FILES = ['index.ts', 'index.tsx', 'index.mts', 'index.js', 'index.jsx', 'index.mjs'];
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
const STORY_FILE_RE = /\.stories\.tsx?$/;

/**
 * Recursively collects all file paths under `dir`.
 * @param {string} dir
 * @returns {string[]}
 */
function walkFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(fullPath));
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

/**
 * Strips single-line (`//`) and block (`/* ... *\/`) comments while preserving
 * string and template literals so commented-out imports do not count as edges.
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  let out = '';
  let i = 0;
  const len = source.length;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < len) {
        const c = source[i];
        out += c;
        i += 1;
        if (c === '\\' && i < len) {
          out += source[i];
          i += 1;
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') {
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') {
          out += '\n';
        }
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Extracts module specifiers from a source file.
 * @param {string} filePath
 * @returns {string[]}
 */
function extractSpecifiers(filePath) {
  const ext = path.extname(filePath);
  const raw = readFileSync(filePath, 'utf8');
  const specifiers = [];

  if (ext === '.css') {
    const cssImportRe = /@import\s+(?:url\(\s*)?['"]([^'"]+)['"]/g;
    for (const match of raw.matchAll(cssImportRe)) {
      specifiers.push(match[1]);
    }
    return specifiers;
  }

  if (!CODE_EXTENSIONS.has(ext)) {
    return specifiers;
  }

  const code = stripComments(raw);
  const patterns = [
    /\bimport\s+(?:type\s+)?(?:[\w*{},\s]+?)\s+from\s+['"]([^'"]+)['"]/g,
    /(?:^|[;\n])\s*import\s+['"]([^'"]+)['"]/g,
    /\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+\w+)?|\{[^}]*\})\s+from\s+['"]([^'"]+)['"]/g,
    /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /\bnew\s+URL\s*\(\s*['"]([^'"]+)['"]\s*,\s*import\.meta\.url\s*\)/g,
  ];

  for (const pattern of patterns) {
    for (const match of code.matchAll(pattern)) {
      specifiers.push(match[1]);
    }
  }

  return specifiers;
}

/**
 * Checks whether `candidate` exists and is a regular file.
 * @param {string} candidate
 * @returns {boolean}
 */
function isExistingFile(candidate) {
  return existsSync(candidate) && statSync(candidate).isFile();
}

/**
 * Resolves a module specifier relative to `fromFile`, or returns `null` for
 * external packages.
 * @param {string} fromFile
 * @param {string} specifier
 * @returns {string | null}
 */
function resolveSpecifier(fromFile, specifier) {
  if (specifier === '@arkhe/ui') {
    const libEntry = path.join(SRC_DIR, 'index.ts');
    return isExistingFile(libEntry) ? libEntry : null;
  }

  if (!specifier.startsWith('.')) {
    return null;
  }

  const clean = specifier.split(/[?#]/, 1)[0];
  const basePath = path.resolve(path.dirname(fromFile), clean);

  if (isExistingFile(basePath)) {
    return basePath;
  }

  if (/\.[cm]?jsx?$/.test(basePath)) {
    const stem = basePath.replace(/\.[cm]?jsx?$/, '');
    for (const ext of ['.ts', '.tsx', '.mts', '.cts']) {
      const remapped = `${stem}${ext}`;
      if (isExistingFile(remapped)) {
        return remapped;
      }
    }
  }

  for (const ext of RESOLVE_EXTENSIONS) {
    const candidate = `${basePath}${ext}`;
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }

  for (const indexFile of INDEX_FILES) {
    const candidate = path.join(basePath, indexFile);
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }

  return null;
}

function main() {
  const storyEntrypoints = walkFiles(SRC_DIR)
    .filter((filePath) => STORY_FILE_RE.test(filePath))
    .sort();

  const fixedEntrypoints = [
    path.join(SRC_DIR, 'index.ts'),
    path.join(APP_DIR, 'main.tsx'),
    path.join(APP_DIR, 'desktop-main.tsx'),
  ];

  for (const entry of fixedEntrypoints) {
    if (!isExistingFile(entry)) {
      console.error(
        `[check:reachability] Missing required entrypoint: ${path.relative(ROOT_DIR, entry)}`,
      );
      process.exit(1);
    }
  }

  const entrypoints = [...fixedEntrypoints, ...storyEntrypoints];
  const visited = new Set();
  const queue = [...entrypoints];

  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || visited.has(current)) {
      continue;
    }
    visited.add(current);

    for (const specifier of extractSpecifiers(current)) {
      const resolved = resolveSpecifier(current, specifier);
      if (resolved && !visited.has(resolved)) {
        queue.push(resolved);
      }
    }
  }

  const appFiles = walkFiles(APP_DIR)
    .filter((filePath) => !TEST_FILE_RE.test(filePath) && !filePath.endsWith('.d.ts'))
    .sort();

  const unreachable = appFiles
    .filter((filePath) => !visited.has(filePath))
    .map((filePath) => path.relative(ROOT_DIR, filePath).replaceAll('\\', '/'));

  if (unreachable.length > 0) {
    console.error(
      `[check:reachability] Found ${unreachable.length} unreachable module(s) under src/app/:`,
    );
    for (const relPath of unreachable) {
      console.error(`  - ${relPath}`);
    }
    process.exit(1);
  }

  console.log(
    `[check:reachability] OK: all ${appFiles.length} production files under src/app/ are reachable from ${entrypoints.length} entrypoints (${visited.size} total modules visited).`,
  );
}

main();
