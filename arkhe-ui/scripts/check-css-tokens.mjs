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
const CRAFT_TS_FILE = path.join(SRC_DIR, 'tokens', 'craft.ts');
const VERIFIER_CSS_FILE = path.join(SRC_DIR, 'app', 'verifier.css');

const STRICT_TELL_SCORE_THRESHOLD = 25;
const REQUIRED_SLOP_TOKENS = [
  '--type-floor',
  '--space-unit',
  '--shape-lock-max-radii',
  '--radius-sm',
  '--radius-md',
  '--radius-lg',
  '--motion-duration-instant',
  '--motion-duration-fast',
  '--motion-duration-base',
];
const IGNORED_SHAPE_RADII = new Set([
  '0',
  '0px',
  '50%',
  '999px',
  '9999px',
  'var(--arkhe-radius-full)',
]);
const BASELINE_COUNTER_KEYS = [
  'hardcoded',
  'distinct_uncontracted_hex',
  'micro_text',
  'off_scale_spacing',
  'radius_scales_max',
];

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

/**
 * Recursively collects all production `.tsx` files under `dir`
 * (excluding test and Storybook files).
 * @param {string} dir
 * @returns {string[]}
 */
export function collectTsxFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsxFiles(fullPath));
    } else if (
      entry.isFile() &&
      entry.name.endsWith('.tsx') &&
      !entry.name.includes('.test.') &&
      !entry.name.includes('.stories.')
    ) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

/**
 * Reads and parses the frozen `SLOP_BASELINE` constant from `src/tokens/craft.ts`
 * so the CLI gate and TypeScript contract share a single source of truth.
 * @param {string} [craftTsFile]
 */
export function readSlopBaseline(craftTsFile = CRAFT_TS_FILE) {
  const source = readFileSync(craftTsFile, 'utf8');
  const match = source.match(
    /export const SLOP_BASELINE:\s*SlopBaseline\s*=\s*(\{[\s\S]*?\})\s*as const;/,
  );
  if (!match) {
    throw new Error(`[slop:gate] Não foi possível localizar SLOP_BASELINE em ${craftTsFile}`);
  }
  const block = match[1];
  const extractStr = (key) => {
    const m = block.match(new RegExp(`${key}:\\s*'([^']+)'`));
    if (!m) throw new Error(`[slop:gate] Campo "${key}" ausente em SLOP_BASELINE.`);
    return m[1];
  };
  const extractNum = (key) => {
    const m = block.match(new RegExp(`${key}:\\s*(\\d+)`));
    if (!m) throw new Error(`[slop:gate] Contador "${key}" ausente em SLOP_BASELINE.`);
    return Number(m[1]);
  };
  const extractStrArray = (key) => {
    const m = block.match(new RegExp(`${key}:\\s*\\[([^\\]]*)\\]`));
    if (!m) throw new Error(`[slop:gate] Lista "${key}" ausente em SLOP_BASELINE.`);
    return [...m[1].matchAll(/'([^']+)'/g)].map((item) => item[1]);
  };

  return {
    commit: extractStr('commit'),
    timestamp: extractStr('timestamp'),
    counters: {
      hardcoded: extractNum('hardcoded'),
      distinct_uncontracted_hex: extractNum('distinct_uncontracted_hex'),
      micro_text: extractNum('micro_text'),
      off_scale_spacing: extractNum('off_scale_spacing'),
      radius_scales_max: extractNum('radius_scales_max'),
    },
    hard_gates_failed: extractStrArray('hard_gates_failed'),
    score_gates_failed: extractStrArray('score_gates_failed'),
  };
}

/**
 * Finds non-semantic clickable `<div>`/`<span>` elements with `onClick=` in TSX
 * (SLOP-G5 / SLOP-I20). Ignores elements with explicit `biome-ignore lint/a11y/`
 * justification or keyboard-accessible `role="button"` + `onKeyDown`.
 * @param {string} tsx
 * @returns {Array<{ line: number, snippet: string }>}
 */
export function findNonSemanticClickableElements(tsx) {
  const failures = [];
  const tagRe = /<(?:div|span)\b[^>]*\bonClick\s*=/gi;
  for (const match of tsx.matchAll(tagRe)) {
    const idx = match.index ?? 0;
    const prefix = tsx.slice(Math.max(0, idx - 260), idx);
    const hasBiomeA11yJustification = /biome-ignore\s+lint\/a11y\//.test(prefix);
    const fullTagEnd = tsx.indexOf('>', idx);
    const fullTag = fullTagEnd === -1 ? match[0] : tsx.slice(idx, fullTagEnd + 1);
    const hasKeyboardButtonSemantics =
      /\brole=["']button["']/.test(fullTag) && /\bonKeyDown\s*=/.test(fullTag);
    if (!hasBiomeA11yJustification && !hasKeyboardButtonSemantics) {
      const line = tsx.slice(0, idx).split('\n').length;
      failures.push({
        line,
        snippet: match[0].replace(/\s+/g, ' ').slice(0, 80),
      });
    }
  }
  return failures;
}

/**
 * Scans `arkhe-ui/src/` to compute real anti-slop counters, hard gates, and Tell Score.
 * @param {{
 *   rootDir?: string,
 *   srcDir?: string,
 *   tokensFile?: string,
 *   verifierCssFile?: string,
 *   runtimeTokens?: Set<string>,
 * }} [options]
 */
export function scanSlopMetrics(options = {}) {
  const rootDir = options.rootDir ?? ROOT_DIR;
  const srcDir = options.srcDir ?? SRC_DIR;
  const tokensFile = options.tokensFile ?? TOKENS_FILE;
  const verifierCssFile = options.verifierCssFile ?? VERIFIER_CSS_FILE;
  const runtimeTokens = options.runtimeTokens ?? RUNTIME_CUSTOM_PROPERTIES;

  const cssValidation = validateCssFiles({
    rootDir,
    srcDir,
    tokensFile,
    verifierCssFile,
    runtimeTokens,
  });
  const declaredTokens = extractDeclaredTokensFromFile(tokensFile);
  const missingRequiredTokens = REQUIRED_SLOP_TOKENS.filter((token) => !declaredTokens.has(token));

  const cssFiles = collectCssFiles(srcDir);
  const tsxFiles = collectTsxFiles(srcDir);

  let hardcoded = 0;
  const distinctHex = new Set();
  let microText = 0;
  let offScaleSpacing = 0;
  let radiusScalesMax = 0;
  const g5Failures = [];

  for (const filePath of cssFiles) {
    const relPath = path.relative(rootDir, filePath).replaceAll('\\', '/');
    if (relPath.startsWith('src/tokens/') || relPath.endsWith('tokens.css')) {
      continue;
    }
    const clean = stripCssComments(readFileSync(filePath, 'utf8'));
    const hexes = clean.match(/#[0-9a-f]{3,8}\b/gi) ?? [];
    const rgbs = clean.match(/\brgba?\(\s*\d+/gi) ?? [];
    hardcoded += hexes.length + rgbs.length;
    for (const h of hexes) {
      distinctHex.add(h.toLowerCase());
    }

    for (const m of clean.matchAll(/font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px/gi)) {
      if (Number(m[1]) < 13) {
        microText += 1;
      }
    }

    for (const m of clean.matchAll(
      /(?:^|[\s;{])(?:padding|margin|gap)(?:-(?:top|right|bottom|left|inline|block))?\s*:\s*([^;]+)/gim,
    )) {
      for (const px of m[1].matchAll(/(?<![a-z0-9_-])(\d+(?:\.\d+)?)px\b/gi)) {
        const val = Number(px[1]);
        if (val > 0 && val % 8 !== 0) {
          offScaleSpacing += 1;
        }
      }
    }

    const radii = new Set(
      [...clean.matchAll(/border-radius\s*:\s*([^;]+)/gi)]
        .map((m) => m[1].trim())
        .filter((val) => val.length > 0 && !IGNORED_SHAPE_RADII.has(val)),
    );
    if (radii.size > radiusScalesMax) {
      radiusScalesMax = radii.size;
    }
  }

  for (const filePath of tsxFiles) {
    const relPath = path.relative(rootDir, filePath).replaceAll('\\', '/');
    const source = readFileSync(filePath, 'utf8');
    const clean = stripCssComments(source);

    const arb =
      clean.match(
        /\b(?:bg|text|border|p|px|py|m|mx|my|gap|rounded)-\[(?:#[0-9a-f]{3,8}|\d+px)\]/gi,
      ) ?? [];
    hardcoded += arb.length;

    for (const m of clean.matchAll(/\btext-\[([0-9]+)px\]/g)) {
      if (Number(m[1]) < 13) {
        microText += 1;
      }
    }

    for (const failure of findNonSemanticClickableElements(source)) {
      g5Failures.push({ file: relPath, line: failure.line, snippet: failure.snippet });
    }
  }

  const counters = {
    hardcoded,
    distinct_uncontracted_hex: distinctHex.size,
    micro_text: microText,
    off_scale_spacing: offScaleSpacing,
    radius_scales_max: radiusScalesMax,
  };

  const hardGatesFailed = [];
  if (missingRequiredTokens.length > 0 || cssValidation.duplicateSelectorErrors.length > 0) {
    hardGatesFailed.push('SLOP-G0');
  }
  if (cssValidation.undefinedTokenErrors.length > 0) {
    hardGatesFailed.push('SLOP-G1');
  }
  if (g5Failures.length > 0) {
    hardGatesFailed.push('SLOP-G5');
  }

  const weights = {};
  const parts = [];
  let rawTotal = 0;
  if (hardGatesFailed.includes('SLOP-G0')) {
    weights['SLOP-G0'] = 25;
    parts.push('SLOP-G0(25)');
    rawTotal += 25;
  }
  if (hardcoded > 0) {
    weights['SLOP-I1'] = 6;
    parts.push(`SLOP-I1(6)*${hardcoded}`);
    rawTotal += hardcoded * 6;
  }
  if (cssValidation.undefinedTokenErrors.length > 0) {
    weights['SLOP-I2'] = 6;
    parts.push(`SLOP-I2(6)*${cssValidation.undefinedTokenErrors.length}`);
    rawTotal += cssValidation.undefinedTokenErrors.length * 6;
  }
  if (microText > 0) {
    weights['SLOP-I4'] = 6;
    parts.push(`SLOP-I4(6)*${microText}`);
    rawTotal += microText * 6;
  }
  if (radiusScalesMax > 3) {
    weights['SLOP-I12'] = 5;
    parts.push(`SLOP-I12(5)*${radiusScalesMax - 3}`);
    rawTotal += (radiusScalesMax - 3) * 5;
  }
  if (offScaleSpacing > 0) {
    weights['SLOP-I13'] = 4;
    parts.push(`SLOP-I13(4)*${offScaleSpacing}`);
    rawTotal += offScaleSpacing * 4;
  }
  if (g5Failures.length > 0) {
    weights['SLOP-I20'] = 10;
    parts.push(`SLOP-I20(10)*${g5Failures.length}`);
    rawTotal += g5Failures.length * 10;
  }

  const tellScore = Math.min(100, Math.max(0, rawTotal));
  const tellScoreFormula = {
    weights,
    computation:
      parts.length > 0
        ? `${parts.join(' + ')} = ${rawTotal} → min(100, ${rawTotal}) = ${tellScore}`
        : '0 → min(100, 0) = 0',
    total: rawTotal,
    tell_score: tellScore,
    note: 'Normalizado em [0, 100] com teto em 100; soma determinística dos pesos das invariantes violadas.',
  };

  const scoreGatesFailed = [];
  if (hardcoded > 0) scoreGatesFailed.push('SLOP-G1');
  if (microText > 0) scoreGatesFailed.push('SLOP-G2');
  if (offScaleSpacing > 0 || radiusScalesMax > 3) scoreGatesFailed.push('SLOP-G3');
  if (tellScore > 15) scoreGatesFailed.push('SLOP-G6');

  return {
    counters,
    hard_gates_failed: hardGatesFailed,
    score_gates_failed: scoreGatesFailed,
    tell_score: tellScore,
    tell_score_formula: tellScoreFormula,
    g5Failures,
    missingRequiredTokens,
    cssValidation,
  };
}

/**
 * Evaluates the anti-slop ratchet or strict gate against the frozen baseline.
 * @param {{
 *   strict?: boolean,
 *   strictTellScoreThreshold?: number,
 *   baseline?: ReturnType<typeof readSlopBaseline>,
 *   craftTsFile?: string,
 *   rootDir?: string,
 *   srcDir?: string,
 *   tokensFile?: string,
 *   verifierCssFile?: string,
 *   runtimeTokens?: Set<string>,
 * }} [options]
 */
export function evaluateSlopGate(options = {}) {
  const mode = options.strict ? 'strict' : 'ratchet';
  const strictThreshold = options.strictTellScoreThreshold ?? STRICT_TELL_SCORE_THRESHOLD;
  const baseline = options.baseline ?? readSlopBaseline(options.craftTsFile);
  const scan = scanSlopMetrics(options);
  const regressions = [];
  const improvements = [];

  for (const key of BASELINE_COUNTER_KEYS) {
    const baseVal = baseline.counters[key];
    const currVal = scan.counters[key];
    if (currVal < baseVal) {
      improvements.push(`${key}: ${baseVal} → ${currVal}`);
    }
    if (mode === 'ratchet' && currVal > baseVal) {
      regressions.push({
        kind: 'counter',
        metric: key,
        baseline: baseVal,
        current: currVal,
        message: `Regressão líquida em "${key}": atual ${currVal} > baseline ${baseVal} (+${currVal - baseVal}).`,
      });
    }
  }

  const baselineHardGates = new Set(baseline.hard_gates_failed);
  if (mode === 'ratchet') {
    for (const gateId of scan.hard_gates_failed) {
      if (!baselineHardGates.has(gateId)) {
        regressions.push({
          kind: 'hard_gate',
          metric: gateId,
          baseline: 'PASS',
          current: 'FAIL',
          message: `Regressão de hard gate "${gateId}" fora do baseline congelado.`,
        });
      }
    }
  } else {
    for (const gateId of scan.hard_gates_failed) {
      regressions.push({
        kind: 'strict_hard_gate',
        metric: gateId,
        baseline: 'PASS',
        current: 'FAIL',
        message: `Hard gate "${gateId}" reprovado em modo strict.`,
      });
    }
    if (scan.tell_score > strictThreshold) {
      regressions.push({
        kind: 'strict_score',
        metric: 'tell_score',
        baseline: strictThreshold,
        current: scan.tell_score,
        message: `Tell Score ${scan.tell_score} excede o limiar strict (${strictThreshold}).`,
      });
    }
  }

  return {
    mode,
    passed: regressions.length === 0,
    baseline,
    ...scan,
    regressions,
    improvements,
  };
}

function runSlopGateCli(strict) {
  const result = evaluateSlopGate({ strict });
  const modeLabel = result.mode === 'strict' ? 'strict (release)' : 'ratchet (padrão)';
  console.log(
    `[slop:gate] Modo: ${modeLabel} | Baseline: ${result.baseline.commit} (${result.baseline.timestamp})`,
  );
  console.log(
    `[slop:gate] Contadores: hardcoded=${result.counters.hardcoded}/${result.baseline.counters.hardcoded}, distinct_hex=${result.counters.distinct_uncontracted_hex}/${result.baseline.counters.distinct_uncontracted_hex}, micro_text=${result.counters.micro_text}/${result.baseline.counters.micro_text}, off_scale_spacing=${result.counters.off_scale_spacing}/${result.baseline.counters.off_scale_spacing}, radius_scales_max=${result.counters.radius_scales_max}/${result.baseline.counters.radius_scales_max}`,
  );
  console.log(
    `[slop:gate] Hard gates falhos: ${result.hard_gates_failed.length === 0 ? 'nenhum (SLOP-G5: 0 falhas)' : result.hard_gates_failed.join(', ')}`,
  );
  console.log(
    `[slop:gate] Tell Score: ${result.tell_score}/100 | Fórmula: ${result.tell_score_formula.computation}`,
  );
  if (result.improvements.length > 0) {
    console.log(`[slop:gate] Melhorias frente ao baseline: ${result.improvements.join('; ')}`);
  }

  if (!result.passed) {
    console.error(`[slop:gate] FALHA (${result.regressions.length} regressão/bloqueio):`);
    for (const reg of result.regressions) {
      console.error(`  - ${reg.message}`);
    }
    for (const g5 of result.g5Failures) {
      console.error(`  - SLOP-G5 em ${g5.file}:${g5.line} (${g5.snippet})`);
    }
    process.exit(1);
  }

  console.log(`[slop:gate] PASS (${modeLabel}).`);
}

function main() {
  if (process.argv.includes('--slop-gate')) {
    runSlopGateCli(process.argv.includes('--strict'));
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
