#!/usr/bin/env node
/**
 * CI validator for Brazilian Portuguese (pt-BR) localization across Arkhe dashboards.
 * Zero external dependencies (Node.js built-ins only).
 *
 * Usage:
 *   node arkhe-monorepo/tools/ci/check_ptbr_localization.mjs
 *   node arkhe-monorepo/tools/ci/check_ptbr_localization.mjs --files path/to/file.html
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const GLOSSARY_PATH = path.join(REPO_ROOT, "docs", "i18n", "ptbr-glossary.json");

const DEFAULT_TARGETS = [
  "arkhe-monorepo/packages/catedral_os/catedral_os/assets/dashboards/v280/dashboard.html",
  "arkhe-monorepo/sophia-v5/dashboard/templates/dashboard.html",
  "arkhe-monorepo/packages/catedral_os/catedral_os/assets/dashboards/v98/clareira_fractal.html",
  "arkhe-monorepo/packages/catedral_os/catedral_os/assets/dashboards/v87/clareira_fractal.html",
  "arkhe-monorepo/web/catedral_dashboard.html",
  "arkhe-ui/index.html",
];

const EXCLUDED_PATTERNS = [
  /(?:^|\/)THIRD_PARTY_LICENSES\.html$/i,
  /(?:^|\/)upstream\//i,
  /(?:^|\/)node_modules\//i,
];

function isExcluded(filePath) {
  const normalized = filePath.split(path.sep).join("/");
  return EXCLUDED_PATTERNS.some((re) => re.test(normalized));
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function decodeHtmlEntities(str) {
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ");
}

function extractVisibleTextAndAttrs(html) {
  // Remove comments, script, style, pre, svg, code, and material-symbols icon spans
  let stripped = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ")
    .replace(/<span\b[^>]*material-symbols[^>]*>[\s\S]*?<\/span>/gi, " ");

  const attrTexts = [];
  const attrRe = /\b(?:placeholder|title|aria-label|alt)\s*=\s*"([^"]*)"/gi;
  let m;
  while ((m = attrRe.exec(stripped)) !== null) {
    if (m[1].trim()) {
      attrTexts.push(decodeHtmlEntities(m[1]));
    }
  }

  // Strip remaining HTML tags to inspect visible text nodes
  const visibleText = decodeHtmlEntities(stripped.replace(/<[^>]+>/g, " "));
  return `${visibleText}\n${attrTexts.join("\n")}`;
}

function validateFile(filePath, glossary) {
  const violations = [];
  const html = fs.readFileSync(filePath, "utf8");

  // 1. Require <html ... lang="pt-BR">
  const htmlTagMatch = html.match(/<html\b[^>]*>/i);
  if (!htmlTagMatch) {
    violations.push({
      rule: "html-lang",
      message: "Missing <html> root element with lang=\"pt-BR\"",
    });
  } else {
    const langMatch = htmlTagMatch[0].match(/\blang\s*=\s*["']([^"']+)["']/i);
    if (!langMatch || langMatch[1] !== "pt-BR") {
      violations.push({
        rule: "html-lang",
        message: `Expected <html lang="pt-BR">, found ${langMatch ? `lang="${langMatch[1]}"` : "no lang attribute"}`,
      });
    }
  }

  const content = extractVisibleTextAndAttrs(html);

  // 2. Check forbidden European Portuguese terms (lusitanismos)
  for (const [term, replacement] of Object.entries(glossary.forbiddenPtPtTerms || {})) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "giu");
    const match = re.exec(content);
    if (match) {
      violations.push({
        rule: "pt-pt-term",
        message: `Forbidden pt-PT term "${match[0]}" found; use "${replacement}"`,
      });
    }
  }

  // 3. Check unaccented Portuguese words
  for (const [word, accented] of Object.entries(glossary.unaccentedPtWords || {})) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_-])${escapeRegex(word)}(?![\\p{L}\\p{N}_-])`, "giu");
    const match = re.exec(content);
    if (match) {
      violations.push({
        rule: "unaccented-pt",
        message: `Unaccented Portuguese word "${match[0]}" found; use "${accented}"`,
      });
    }
  }

  // 4. Check forbidden English UI labels
  for (const label of glossary.forbiddenEnglishUiLabels || []) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(label)}(?![\\p{L}\\p{N}_])`, "gu");
    const match = re.exec(content);
    if (match) {
      violations.push({
        rule: "english-ui-label",
        message: `Untranslated English UI label "${match[0]}" found`,
      });
    }
  }

  // 5. Check forbidden ACAL anthropomorphic / English confirmation regressions
  for (const forbidden of ["CONSCIÊNCIA: Fail-Closed Estrito", "[CONFIRMED]"]) {
    if (content.includes(forbidden)) {
      violations.push({
        rule: "acal-epistemic-clarity",
        message: `Forbidden string "${forbidden}" found in localized dashboard`,
      });
    }
  }

  return violations;
}

function main() {
  if (!fs.existsSync(GLOSSARY_PATH)) {
    console.error(`ERROR: Glossary not found at ${GLOSSARY_PATH}`);
    process.exit(1);
  }
  const glossary = JSON.parse(fs.readFileSync(GLOSSARY_PATH, "utf8"));

  const args = process.argv.slice(2);
  let targetFiles = [];
  const filesIdx = args.indexOf("--files");
  if (filesIdx !== -1) {
    targetFiles = args.slice(filesIdx + 1).map((f) => path.resolve(f));
  } else {
    targetFiles = DEFAULT_TARGETS.map((rel) => path.join(REPO_ROOT, rel)).filter((f) => fs.existsSync(f));
  }

  targetFiles = targetFiles.filter((f) => !isExcluded(f));

  if (targetFiles.length === 0) {
    console.error("ERROR: No HTML files resolved for pt-BR localization validation.");
    process.exit(1);
  }

  let totalViolations = 0;
  for (const filePath of targetFiles) {
    const rel = path.relative(REPO_ROOT, filePath);
    const violations = validateFile(filePath, glossary);
    if (violations.length > 0) {
      totalViolations += violations.length;
      console.error(`\n[FAIL] ${rel} (${violations.length} violation(s)):`);
      for (const v of violations) {
        console.error(`  - [${v.rule}] ${v.message}`);
      }
    }
  }

  if (totalViolations > 0) {
    console.error(`\npt-BR localization check FAILED: ${totalViolations} violation(s) across ${targetFiles.length} file(s).`);
    process.exit(1);
  }

  console.log(`pt-BR localization check PASSED: ${targetFiles.length} file(s) validated with 0 violations.`);
}

main();
