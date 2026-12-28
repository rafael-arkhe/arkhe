#!/usr/bin/env node
/**
 * CI i18n catalog validator for rafael-arkhe/arkhe.
 *
 * Verifies:
 *  1. 100% key parity across pt-BR.json, pt-PT.json, and en-US.json.
 *  2. 100% placeholder ({name}) parity across pt-BR, pt-PT, and en-US values.
 *  3. Non-empty string values for every key in all locales.
 *  4. Every catalog key referenced in Rust source files exists in all catalogs.
 *  5. Zero pt-PT prohibited terms in pt-BR.json.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..", "..");

function resolveLocalesDir() {
  if (process.env.ARKHE_L10N_LOCALES_DIR) {
    return path.resolve(process.env.ARKHE_L10N_LOCALES_DIR);
  }

  const localPath = path.join(
    REPO_ROOT,
    "safe-core-monorepo",
    "crates",
    "arkhe-l10n",
    "locales"
  );
  if (fs.existsSync(path.join(localPath, "pt-BR.json"))) {
    return localPath;
  }

  const metadataRaw = execFileSync(
    "cargo",
    ["metadata", "--format-version", "1"],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    }
  );
  const metadata = JSON.parse(metadataRaw);
  const pkg = metadata.packages?.find((p) => p.name === "arkhe-l10n");
  if (!pkg?.manifest_path) {
    throw new Error(
      "Could not locate arkhe-l10n locales directory locally or via `cargo metadata`."
    );
  }
  return path.join(path.dirname(pkg.manifest_path), "locales");
}

const LOCALES_DIR = resolveLocalesDir();
const PT_BR_PATH = path.join(LOCALES_DIR, "pt-BR.json");
const PT_PT_PATH = path.join(LOCALES_DIR, "pt-PT.json");
const EN_US_PATH = path.join(LOCALES_DIR, "en-US.json");

const PT_PT_FORBIDDEN = [
  /\bficheiros?\b/iu,
  /\butilizadores?\b/iu,
  /\becrãs?\b/iu,
  /\bdescodificad[oa]s?\b/iu,
  /\bsecç(?:ão|ões)\b/iu,
  /\bde\s+facto\b/iu,
  /\bpor\s+defeito\b/iu,
  /\bfactos?\b/iu,
  /\bactua(?:l|is)\b/iu,
  /\bactiva(?:r|s|do)?\b/iu,
  /\bincorrect[oa]s?\b/iu,
];

const SOURCE_SCAN_DIRS = [
  path.join(REPO_ROOT, "safe-core-monorepo", "crates", "arkhe-cli", "src"),
  path.join(REPO_ROOT, "safe-core-monorepo", "crates", "arkhe-verify-wasm", "src"),
  path.join(REPO_ROOT, "safe-core-monorepo", "crates", "arkhe-verify", "src"),
  path.join(REPO_ROOT, "safe-core-monorepo", "crates", "arkhe-mcp", "src"),
  path.join(REPO_ROOT, "verification", "arkhe-proof-release", "loader", "src"),
];

const CLI_L10N_FALLBACK_PATH = path.join(
  REPO_ROOT,
  "safe-core-monorepo",
  "crates",
  "arkhe-cli",
  "src",
  "cli_l10n.rs"
);

function loadCliFallbackCatalog(filePath) {
  const ptBr = {};
  const ptPt = {};
  const enUs = {};
  if (!fs.existsSync(filePath)) {
    return { ptBr, ptPt, enUs };
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const entryRe =
    /"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"\s*=>\s*\(\s*("(?:[^"\\]|\\.)*")\s*,\s*("(?:[^"\\]|\\.)*")\s*,\s*("(?:[^"\\]|\\.)*")\s*,?\s*\)/g;
  for (const m of raw.matchAll(entryRe)) {
    const [, key, ptBrLit, ptPtLit, enUsLit] = m;
    ptBr[key] = JSON.parse(ptBrLit);
    ptPt[key] = JSON.parse(ptPtLit);
    enUs[key] = JSON.parse(enUsLit);
  }
  return { ptBr, ptPt, enUs };
}

function loadCatalog(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Catalog ${filePath} must be a JSON object`);
  }
  return parsed;
}

function extractPlaceholders(value) {
  const matches = value.matchAll(/\{([a-zA-Z0-9_]+)\}/g);
  return [...new Set([...matches].map((m) => m[1]))].sort();
}

function walkRustFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkRustFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".rs")) {
      results.push(full);
    }
  }
  return results;
}

function main() {
  const violations = [];
  const ptBr = loadCatalog(PT_BR_PATH);
  const ptPt = loadCatalog(PT_PT_PATH);
  const enUs = loadCatalog(EN_US_PATH);
  const cliFallback = loadCliFallbackCatalog(CLI_L10N_FALLBACK_PATH);

  const ptKeys = new Set(Object.keys(ptBr));
  const ptPtKeys = new Set(Object.keys(ptPt));
  const enKeys = new Set(Object.keys(enUs));
  const cliFallbackKeys = new Set(Object.keys(cliFallback.ptBr));

  for (const key of ptKeys) {
    if (!enKeys.has(key)) {
      violations.push(`Key '${key}' exists in pt-BR.json but is missing from en-US.json`);
    }
    if (!ptPtKeys.has(key)) {
      violations.push(`Key '${key}' exists in pt-BR.json but is missing from pt-PT.json`);
    }
  }
  for (const key of enKeys) {
    if (!ptKeys.has(key)) {
      violations.push(`Key '${key}' exists in en-US.json but is missing from pt-BR.json`);
    }
  }
  for (const key of ptPtKeys) {
    if (!ptKeys.has(key)) {
      violations.push(`Key '${key}' exists in pt-PT.json but is missing from pt-BR.json`);
    }
  }

  function validateEntry(key, ptVal, ptPtVal, enVal, sourceLabel) {
    if (typeof ptVal !== "string" || ptVal.trim().length === 0) {
      violations.push(`${sourceLabel} pt-BR key '${key}' must be a non-empty string`);
      return;
    }
    if (typeof ptPtVal !== "string" || ptPtVal.trim().length === 0) {
      violations.push(`${sourceLabel} pt-PT key '${key}' must be a non-empty string`);
      return;
    }
    if (typeof enVal !== "string" || enVal.trim().length === 0) {
      violations.push(`${sourceLabel} en-US key '${key}' must be a non-empty string`);
      return;
    }

    const ptPh = extractPlaceholders(ptVal);
    const ptPtPh = extractPlaceholders(ptPtVal);
    const enPh = extractPlaceholders(enVal);
    if (JSON.stringify(ptPh) !== JSON.stringify(enPh)) {
      violations.push(
        `Placeholder mismatch for '${key}': pt-BR=${JSON.stringify(ptPh)} vs en-US=${JSON.stringify(enPh)}`
      );
    }
    if (JSON.stringify(ptPh) !== JSON.stringify(ptPtPh)) {
      violations.push(
        `Placeholder mismatch for '${key}': pt-BR=${JSON.stringify(ptPh)} vs pt-PT=${JSON.stringify(ptPtPh)}`
      );
    }

    const ptValWithoutPlaceholders = ptVal.replace(/\{[a-zA-Z0-9_]+\}/g, "");
    for (const pattern of PT_PT_FORBIDDEN) {
      const m = ptValWithoutPlaceholders.match(pattern);
      if (m) {
        violations.push(
          `${sourceLabel} pt-BR key '${key}' contains prohibited pt-PT term '${m[0]}'`
        );
      }
    }
  }

  for (const key of [...ptKeys].sort()) {
    validateEntry(key, ptBr[key], ptPt[key], enUs[key], "catalog");
  }
  for (const key of [...cliFallbackKeys].sort()) {
    validateEntry(
      key,
      cliFallback.ptBr[key],
      cliFallback.ptPt[key],
      cliFallback.enUs[key],
      "cli_l10n.rs"
    );
  }

  // Verify every referenced arkhe_l10n key in Rust source exists in all catalogs.
  const cliSrcDir = path.join(REPO_ROOT, "safe-core-monorepo", "crates", "arkhe-cli", "src");
  const keyCallRe =
    /(?:arkhe_l10n::|\b)t(?:_fmt)?(?:_for)?\(\s*(?:[^,"]+,\s*)?"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"/g;
  for (const dir of SOURCE_SCAN_DIRS) {
    const allowCliFallback = dir === cliSrcDir;
    for (const file of walkRustFiles(dir)) {
      const text = fs.readFileSync(file, "utf8");
      for (const m of text.matchAll(keyCallRe)) {
        const key = m[1];
        const inMain = ptKeys.has(key) && ptPtKeys.has(key) && enKeys.has(key);
        const inCliFallback = allowCliFallback && cliFallbackKeys.has(key);
        if (!inMain && !inCliFallback) {
          const rel = path.relative(REPO_ROOT, file);
          violations.push(`Referenced key '${key}' in ${rel} is missing from catalog`);
        }
      }
    }
  }

  if (violations.length > 0) {
    console.error(`i18n catalog check FAILED with ${violations.length} violation(s):`);
    for (const v of violations) {
      console.error(`  - ${v}`);
    }
    process.exit(1);
  }

  console.log(
    `i18n catalog check PASSED: ${ptKeys.size} key(s) verified with 100% pt-BR/pt-PT/en-US parity and 0 pt-PT terms in pt-BR.`
  );
}

main();
