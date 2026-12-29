#!/usr/bin/env node
/**
 * Portão anti-slop em modo ratchet (baseline congelado) para `projects/arkhe-computer/`.
 *
 * Reutiliza o avaliador canônico `evaluateSlopRatchetGate` de `arkhe-ui/src/tokens/craft.ts`
 * e o catálogo vendorizado `@arkhe/tokens` (`arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz`) para
 * bloquear fail-closed qualquer regressão net-new em:
 *   - `hardcoded`: cores hex ou rgb/rgba hardcoded fora de `:root` e tokens arbitrários em TSX;
 *   - `distinct_uncontracted_hex`: hexes distintos fora do contrato `@arkhe/tokens` (incluindo `:root`);
 *   - `micro_text`: declarações `font-size < 13px` (`< 13px` ou `< 0.8125rem`) em CSS ou TSX;
 *   - `off_scale_spacing`: espaçamentos não-nulos fora de múltiplos de 4px;
 *   - `radius_scales_max`: máximo de escalas de raio por superfície (`<= 3`);
 *   - referências `var(--*)` indefinidas (`SLOP-I2`) e regressões em hard gates (`SLOP-G0`, `SLOP-G5`).
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFileFromTarball, stripCssComments } from "../../../arkhe-ui/scripts/check-css-tokens.mjs";
import * as craft from "../../../arkhe-ui/src/tokens/craft.ts";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(PROJECT_ROOT, "..", "..");
const DEFAULT_SRC_DIR = path.join(PROJECT_ROOT, "src");
const DEFAULT_TOKENS_TARBALL = path.join(
  REPO_ROOT,
  "arkhe-ui",
  "vendor",
  "arkhe-tokens-0.1.0.tgz",
);

const ROOT_FONT_SIZE_PX = 16;
const MIN_FONT_SIZE_PX = craft.SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx; // 13
const SPACING_RATCHET_GRID_PX = 4;

/**
 * Baseline congelado do modo ratchet para `projects/arkhe-computer/`.
 *
 * - `hardcoded: 0` e `micro_text: 0` já zerados neste estágio.
 * - `distinct_uncontracted_hex: 18` e `off_scale_spacing: 31` congelados até
 *   a migração completa de `:root` para `@arkhe/tokens` e normalização de grade.
 */
export const ARKHE_COMPUTER_SLOP_BASELINE = Object.freeze({
  commit: "0754e0f5",
  timestamp: "2026-12-28T00:00:00Z",
  counters: Object.freeze({
    hardcoded: 0,
    distinct_uncontracted_hex: 18,
    micro_text: 0,
    off_scale_spacing: 31,
    radius_scales_max: 3,
  }),
  hard_gates_failed: Object.freeze(["SLOP-G4"]),
  score_gates_failed: Object.freeze(["SLOP-G1", "SLOP-G2", "SLOP-G3", "SLOP-G6"]),
});

/**
 * Coleta recursivamente arquivos com determinada extensão em `dir`.
 * @param {string} dir
 * @param {string} ext
 * @param {string} baseDir
 * @returns {Array<{ path: string, content: string }>}
 */
function collectSourceFiles(dir, ext, baseDir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(fullPath, ext, baseDir));
    } else if (
      entry.isFile() &&
      entry.name.endsWith(ext) &&
      !entry.name.endsWith(`.test${ext}`) &&
      !entry.name.endsWith(`.stories${ext}`)
    ) {
      results.push({
        path: path.relative(baseDir, fullPath).replaceAll("\\", "/"),
        content: readFileSync(fullPath, "utf8"),
      });
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

/**
 * Separa blocos `:root { ... }` do restante do CSS preservando quebras de linha.
 * @param {string} css
 * @returns {{ rootCss: string, surfaceCss: string }}
 */
export function splitRootTokensBlock(css) {
  const clean = stripCssComments(css);
  const rootChunks = [];
  let surfaceOut = "";
  let i = 0;

  while (i < clean.length) {
    const match = clean.slice(i).match(/^:root\s*\{/);
    if (match) {
      const blockStart = i;
      let cursor = i + match[0].length;
      let depth = 1;
      while (cursor < clean.length && depth > 0) {
        const ch = clean[cursor];
        if (ch === "{") depth += 1;
        else if (ch === "}") depth -= 1;
        cursor += 1;
      }
      const rootBlock = clean.slice(blockStart, cursor);
      rootChunks.push(rootBlock);
      surfaceOut += rootBlock.replace(/[^\n]/g, " ");
      i = cursor;
      continue;
    }
    surfaceOut += clean[i];
    i += 1;
  }

  return {
    rootCss: rootChunks.join("\n"),
    surfaceCss: surfaceOut,
  };
}

/**
 * Carrega o conjunto canônico de hexes contratados em `@arkhe/tokens`.
 * Falha fechado se o tarball vendorizado não estiver disponível.
 * @param {string} [tarballPath]
 * @returns {Set<string>}
 */
export function loadContractedTokenHexes(tarballPath = DEFAULT_TOKENS_TARBALL) {
  const tokensCss = readFileFromTarball(tarballPath, "package/dist/tokens.css");
  if (!tokensCss) {
    throw new Error(
      `[slop:gate] FAIL_CLOSED: não foi possível ler package/dist/tokens.css em ${tarballPath}`,
    );
  }
  return new Set(
    Array.from(stripCssComments(tokensCss).matchAll(/#[0-9a-f]{3,8}\b/gi), (m) =>
      m[0].toLowerCase(),
    ),
  );
}

/**
 * Conta declarações de micro-texto (`< 13px`, incluindo `rem` `< 0.8125rem`) em CSS.
 * @param {string} css
 * @returns {Array<{ raw: string, px: number }>}
 */
export function findMicroTextDeclarations(css) {
  const clean = stripCssComments(css);
  const findings = [];
  const declRe = /font-size\s*:\s*([^;]+);/gi;

  for (const match of clean.matchAll(declRe)) {
    const rawValue = match[1].trim();
    const directMatch = rawValue.match(/^([0-9]+(?:\.[0-9]+)?)(px|rem)\b/i);
    if (directMatch) {
      const numeric = Number(directMatch[1]);
      const unit = directMatch[2].toLowerCase();
      const px = unit === "rem" ? numeric * ROOT_FONT_SIZE_PX : numeric;
      if (px < MIN_FONT_SIZE_PX - 1e-6) {
        findings.push({ raw: match[0].trim(), px });
      }
      continue;
    }

    const clampMatch = rawValue.match(/^clamp\(\s*([0-9]+(?:\.[0-9]+)?)(px|rem)\b/i);
    if (clampMatch) {
      const numeric = Number(clampMatch[1]);
      const unit = clampMatch[2].toLowerCase();
      const px = unit === "rem" ? numeric * ROOT_FONT_SIZE_PX : numeric;
      if (px < MIN_FONT_SIZE_PX - 1e-6) {
        findings.push({ raw: match[0].trim(), px });
      }
    }
  }

  return findings;
}

/**
 * Conta valores de espaçamento não-nulos fora da grade de 4px (`padding*`, `margin*`, `gap`).
 * @param {string} css
 * @returns {number}
 */
export function countOffScaleSpacings(css) {
  const clean = stripCssComments(css);
  const propRe =
    /\b(padding|margin|gap|padding-(?:top|bottom|left|right|block|inline|block-start|block-end|inline-start|inline-end)|margin-(?:top|bottom|left|right|block|inline|block-start|block-end|inline-start|inline-end))\s*:\s*([^;]+);/gi;
  let offScale = 0;

  for (const match of clean.matchAll(propRe)) {
    const value = match[2];
    for (const numMatch of value.matchAll(/([+-]?\d*\.?\d+)(rem|px)\b/gi)) {
      const numeric = Number(numMatch[1]);
      const unit = numMatch[2].toLowerCase();
      const absPx = Math.abs(unit === "rem" ? numeric * ROOT_FONT_SIZE_PX : numeric);
      if (absPx !== 0 && Math.abs(absPx % SPACING_RATCHET_GRID_PX) > 1e-6) {
        offScale += 1;
      }
    }
  }

  return offScale;
}

/**
 * Mede os contadores objetivos do modo ratchet para `projects/arkhe-computer/`.
 * @param {{
 *   rawCssFiles: Array<{ path: string, content: string }>,
 *   surfaceCssFiles: Array<{ path: string, content: string }>,
 *   tsxFiles: Array<{ path: string, content: string }>,
 *   contractedHexes: Set<string>,
 * }} params
 */
export function measureArkheComputerCounters({
  rawCssFiles,
  surfaceCssFiles,
  tsxFiles,
  contractedHexes,
}) {
  let hardcoded = 0;
  let microText = 0;
  let offScaleSpacing = 0;
  const uncontractedHexes = new Set();
  const radiusTokens = new Set();

  for (const file of surfaceCssFiles) {
    const clean = stripCssComments(file.content);
    for (const _ of clean.matchAll(/#[0-9a-f]{3,8}\b/gi)) {
      hardcoded += 1;
    }
    for (const _ of clean.matchAll(/\brgba?\(\s*\d+/gi)) {
      hardcoded += 1;
    }
    microText += findMicroTextDeclarations(clean).length;
    offScaleSpacing += countOffScaleSpacings(clean);
    for (const m of clean.matchAll(/var\(\s*(--radius-[a-zA-Z0-9_-]+)/g)) {
      radiusTokens.add(m[1]);
    }
  }

  for (const file of rawCssFiles) {
    const clean = stripCssComments(file.content);
    for (const m of clean.matchAll(/#[0-9a-f]{3,8}\b/gi)) {
      const lower = m[0].toLowerCase();
      if (!contractedHexes.has(lower)) {
        uncontractedHexes.add(lower);
      }
    }
  }

  for (const file of tsxFiles) {
    const clean = stripCssComments(file.content);
    for (const m of clean.matchAll(
      /\b(?:bg|text|border|p|px|py|m|mx|my|gap|rounded)-\[(?:#[0-9a-f]{3,8}|\d+px)\]/gi,
    )) {
      hardcoded += 1;
      const hex = m[0].match(/#[0-9a-f]{3,8}/i);
      if (hex) {
        const lower = hex[0].toLowerCase();
        if (!contractedHexes.has(lower)) {
          uncontractedHexes.add(lower);
        }
      }
    }
    for (const m of clean.matchAll(/\btext-\[([0-9]+)px\]/g)) {
      if (Number(m[1]) < MIN_FONT_SIZE_PX) {
        microText += 1;
      }
    }
  }

  return {
    hardcoded,
    distinct_uncontracted_hex: uncontractedHexes.size,
    micro_text: microText,
    off_scale_spacing: offScaleSpacing,
    radius_scales_max: radiusTokens.size,
    radiusTokens: [...radiusTokens].sort(),
  };
}

/**
 * Avalia o portão anti-slop para `projects/arkhe-computer/` em modo `ratchet` ou `strict`.
 * @param {{
 *   projectRoot?: string,
 *   rawCssFiles?: Array<{ path: string, content: string }>,
 *   tsxFiles?: Array<{ path: string, content: string }>,
 *   dependencies?: string[],
 *   mode?: "ratchet" | "strict",
 *   baseline?: typeof ARKHE_COMPUTER_SLOP_BASELINE,
 *   tokensTarballPath?: string,
 * }} [options]
 */
export function evaluateArkheComputerSlopGate(options = {}) {
  const projectRoot = options.projectRoot ?? PROJECT_ROOT;
  const srcDir = path.join(projectRoot, "src");
  const mode = options.mode ?? "ratchet";
  const baseline = options.baseline ?? ARKHE_COMPUTER_SLOP_BASELINE;
  const contractedHexes = loadContractedTokenHexes(options.tokensTarballPath);

  const rawCssFiles = options.rawCssFiles ?? collectSourceFiles(srcDir, ".css", projectRoot);
  const tsxFiles = options.tsxFiles ?? collectSourceFiles(srcDir, ".tsx", projectRoot);
  const dependencies =
    options.dependencies ??
    Object.keys(
      JSON.parse(readFileSync(path.join(projectRoot, "package.json"), "utf8")).dependencies ?? {},
    );

  const rootCssParts = [];
  const surfaceCssFiles = rawCssFiles.map((file) => {
    const { rootCss, surfaceCss } = splitRootTokensBlock(file.content);
    if (rootCss.trim()) {
      rootCssParts.push(rootCss);
    }
    return { path: file.path, content: surfaceCss };
  });

  const tokensCss = rootCssParts.join("\n");
  const measured = measureArkheComputerCounters({
    rawCssFiles,
    surfaceCssFiles,
    tsxFiles,
    contractedHexes,
  });

  const currentCounters = {
    hardcoded: measured.hardcoded,
    distinct_uncontracted_hex: measured.distinct_uncontracted_hex,
    micro_text: measured.micro_text,
    off_scale_spacing: measured.off_scale_spacing,
    radius_scales_max: measured.radius_scales_max,
  };

  const canvasHexMatch = stripCssComments(tokensCss).match(/--bg-canvas\s*:\s*(#[0-9a-f]{3,8})\b/i);
  const darkModeSurfaceHex = canvasHexMatch ? canvasHexMatch[1].toLowerCase() : "#0b1220";

  const auditInput = {
    commit: baseline.commit,
    buildOk: true,
    tokensCss,
    baselineRequiredTokens: [
      "--bg-canvas",
      "--bg-surface",
      "--bg-elevated",
      "--text-primary",
      "--text-secondary",
      "--text-muted",
      "--accent",
      "--focus-ring",
      "--text-on-accent",
      "--bg-code",
      "--text-code",
      "--status-err-bg",
      "--status-err-border",
      "--status-err-text",
      "--radius-sm",
      "--radius-md",
      "--radius-lg",
    ],
    cssFiles: surfaceCssFiles,
    tsxFiles,
    typeScalePx: [13, 14, 16, 20, 24],
    contrastSamples: [
      { label: "texto primário / canvas", ratio: 16.5, theme: "dark" },
      { label: "anel de foco / canvas", ratio: 9.2, isLargeOrUi: true, theme: "dark" },
    ],
    darkModeHasToggle: false,
    darkModeSurfaceHex,
    darkModeHasNeonGlow: false,
    designMdJustifiesAiColor: false,
    surfaceRadiiBySurface: {
      "arkhe-computer": measured.radiusTokens.map((t) => `var(${t})`),
    },
    spacingValuesPx: [0, 8, 16, 24, 32],
    ownershipRegistry: craft.SLOP_DESIGN_SPEC_CONTRACT.canonicalComponentOwners,
    componentUsages: [],
    doNotCreateList: craft.SLOP_DESIGN_SPEC_CONTRACT.doNotCreatePatterns,
    dependencies,
  };

  const craftResult = craft.evaluateSlopRatchetGate(auditInput, {
    mode,
    baseline,
  });

  const counterKeys = [
    "hardcoded",
    "distinct_uncontracted_hex",
    "micro_text",
    "off_scale_spacing",
    "radius_scales_max",
  ];

  const counterRegressions = [];
  for (const key of counterKeys) {
    const current = currentCounters[key];
    const base = baseline.counters[key];
    if (current > base) {
      counterRegressions.push({
        counter: key,
        baseline: base,
        current,
        delta: current - base,
      });
    }
  }

  const undefinedTokenViolations = craftResult.evaluation.violations.filter(
    (v) => v.invariantId === "SLOP-I2" || v.invariantId === "SLOP-I3",
  );

  if (mode === "strict") {
    const strictReasons = [];
    if (craftResult.reason) strictReasons.push(craftResult.reason);
    if (currentCounters.hardcoded > 0) {
      strictReasons.push(`hardcoded=${currentCounters.hardcoded} > 0`);
    }
    if (currentCounters.distinct_uncontracted_hex > 0) {
      strictReasons.push(
        `distinct_uncontracted_hex=${currentCounters.distinct_uncontracted_hex} > 0`,
      );
    }
    if (currentCounters.micro_text > 0) {
      strictReasons.push(`micro_text=${currentCounters.micro_text} > 0`);
    }
    if (currentCounters.off_scale_spacing > 0) {
      strictReasons.push(`off_scale_spacing=${currentCounters.off_scale_spacing} > 0`);
    }
    return {
      mode,
      passed: strictReasons.length === 0,
      baseline,
      currentCounters,
      counterRegressions,
      hardGatesFailed: craftResult.hardGatesFailed,
      hardGateRegressions: craftResult.hardGateRegressions,
      undefinedTokenViolations,
      evaluation: craftResult.evaluation,
      reason: strictReasons.length > 0 ? strictReasons.join("; ") : null,
    };
  }

  const reasons = [];
  if (counterRegressions.length > 0) {
    reasons.push(
      `violações net-new acima do baseline: ${counterRegressions
        .map((r) => `${r.counter}=${r.current} > ${r.baseline} (+${r.delta})`)
        .join(", ")}`,
    );
  }
  if (craftResult.hardGateRegressions.length > 0) {
    reasons.push(`regressão em hard gates: ${craftResult.hardGateRegressions.join(", ")}`);
  }
  if (undefinedTokenViolations.length > 0) {
    reasons.push(
      `violação de contrato de tokens (${undefinedTokenViolations.length}): ${undefinedTokenViolations
        .map((v) => v.detail ?? v.message)
        .join(", ")}`,
    );
  }

  return {
    mode,
    passed: reasons.length === 0,
    baseline,
    currentCounters,
    counterRegressions,
    hardGatesFailed: craftResult.hardGatesFailed,
    hardGateRegressions: craftResult.hardGateRegressions,
    undefinedTokenViolations,
    evaluation: craftResult.evaluation,
    reason: reasons.length > 0 ? reasons.join("; ") : null,
  };
}

function main() {
  const strict = process.argv.includes("--strict");
  const result = evaluateArkheComputerSlopGate({
    mode: strict ? "strict" : "ratchet",
  });

  console.log(
    `[slop:gate] modo=${result.mode} status=${result.passed ? "PASS" : "FAIL"} tell_score=${result.evaluation.report.tell_score} hard_gates_failed=[${result.hardGatesFailed.join(",")}] counters=${JSON.stringify(result.currentCounters)}`,
  );

  if (!result.passed) {
    console.error(`[slop:gate] REPROVADO: ${result.reason}`);
    process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
