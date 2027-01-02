#!/usr/bin/env node
/**
 * Validador sem dependências de paridade biunívoca entre os testes `#[test]` em
 * `arkhe-ui/src-tauri` e o inventário canônico
 * `projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json`.
 *
 * Uso:
 *   node scripts/check-rust-test-inventory.mjs --check-inventory
 *
 * Quando encontrar novos `#[test]` sem registro no inventário, falha fechado
 * (exit code 1) e imprime o bloco JSON pronto para revisão humana.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const DEFAULT_TAURI_REL = 'arkhe-ui/src-tauri';
const DEFAULT_INVENTORY_REL = 'projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json';

export const ALLOWED_RUST_DISPOSITIONS = new Set([
  'PORTED_WITH_EQUIVALENT_ASSERTIONS',
  'COVERED_BY_SHARED_CONFORMANCE_TEST',
  'RUST_SPECIFIC_TEST_RETAINED',
  'NOT_PORTED_WITH_JUSTIFICATION',
]);

export const ALLOWED_PORTAL_CAPABILITY_STATES = new Set([
  'AVAILABLE',
  'UNAVAILABLE',
  'LOCAL_BUILD',
]);

/**
 * Coleta recursivamente todos os arquivos `.rs` sob `dirPath`, ignorando `target/` e `node_modules/`.
 * @param {string} dirPath
 * @returns {string[]}
 */
export function collectRustFiles(dirPath) {
  const results = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'target' || entry.name === 'node_modules') {
        continue;
      }
      results.push(...collectRustFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.rs')) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

/**
 * Extrai todos os `#[test]` e `#[tokio::test]` de um arquivo fonte Rust.
 * Mantém a mesma semântica de `projects/arkhe-computer/tests/arkhe-verify.unit.test.mjs`.
 * @param {string} source
 * @param {string} relFile
 * @returns {Array<{ file: string, module: string, testName: string, line: number }>}
 */
export function extractRustTestsFromSource(source, relFile) {
  const lines = source.split(/\r?\n/);
  const found = [];
  const moduleName = path.posix.basename(relFile);

  for (let i = 0; i < lines.length; i += 1) {
    if (/^\s*#\[(?:tokio::)?test(?:\(.*\))?\]/.test(lines[i])) {
      for (let j = i + 1; j < lines.length; j += 1) {
        const match = lines[j].match(/^\s*(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(/);
        if (match) {
          found.push({
            file: relFile,
            module: moduleName,
            testName: match[1],
            line: j + 1,
          });
          break;
        }
      }
    }
  }
  return found;
}

/**
 * Varre todos os `#[test]` sob `rootDir`, normalizando caminhos relativos ao `repoRoot`.
 * @param {string} rootDir
 * @param {string} repoRoot
 */
export function scanRustTestsUnder(rootDir, repoRoot) {
  const tests = [];
  for (const rsFile of collectRustFiles(rootDir)) {
    const relFile = path.relative(repoRoot, rsFile).split(path.sep).join('/');
    const content = fs.readFileSync(rsFile, 'utf8');
    tests.push(...extractRustTestsFromSource(content, relFile));
  }
  return tests;
}

/**
 * Calcula o próximo número sequencial de ID `TAURI-NNN` a partir do inventário existente.
 * @param {Array<{ id?: string }>} inventoryTests
 * @returns {number}
 */
export function nextTauriNumericId(inventoryTests) {
  let maxId = 0;
  for (const entry of inventoryTests) {
    if (typeof entry?.id !== 'string') {
      continue;
    }
    const match = entry.id.match(/^TAURI-(\d+)$/);
    if (match) {
      const value = Number.parseInt(match[1], 10);
      if (Number.isFinite(value) && value > maxId) {
        maxId = value;
      }
    }
  }
  return maxId + 1;
}

/**
 * Monta o bloco JSON pronto para revisão humana para novos `#[test]` de `arkhe-ui/src-tauri`.
 * @param {Array<{ file: string, module: string, testName: string, line: number }>} missingTests
 * @param {number} startingNumber
 */
export function buildSuggestedTauriEntries(missingTests, startingNumber) {
  return missingTests.map((rustTest, index) => {
    const idNumber = String(startingNumber + index).padStart(3, '0');
    return {
      id: `TAURI-${idNumber}`,
      crate: 'arkhe-ui-tauri',
      file: rustTest.file,
      module: rustTest.module,
      testName: rustTest.testName,
      line: rustTest.line,
      disposition: 'RUST_SPECIFIC_TEST_RETAINED',
      secondaryDispositions: [],
      portalCapabilityState: 'LOCAL_BUILD',
      tsTarget: null,
      testTarget: null,
      justification: `REVISAR: descrever o escopo nativo Tauri de ${rustTest.testName} em ${rustTest.module} (LOCAL_BUILD).`,
    };
  });
}

/**
 * Valida a correspondência biunívoca entre `arkhe-ui/src-tauri` e `RUST-TEST-INVENTORY.json`.
 * @param {{ repoRoot?: string, tauriDir?: string, inventoryPath?: string }} [options]
 */
export function checkTauriRustInventory(options = {}) {
  const repoRoot = path.resolve(options.repoRoot ?? DEFAULT_REPO_ROOT);
  const tauriDir = path.resolve(options.tauriDir ?? path.join(repoRoot, DEFAULT_TAURI_REL));
  const inventoryPath = path.resolve(
    options.inventoryPath ?? path.join(repoRoot, DEFAULT_INVENTORY_REL),
  );

  const errors = [];

  if (!fs.existsSync(tauriDir)) {
    return {
      ok: false,
      actualCount: 0,
      inventoryCount: 0,
      expectedCount: null,
      missingTests: [],
      ghostEntries: [],
      suggestedEntries: [],
      suggestedMetrics: null,
      errors: [`Diretório Tauri não encontrado: ${tauriDir}`],
    };
  }

  if (!fs.existsSync(inventoryPath)) {
    return {
      ok: false,
      actualCount: 0,
      inventoryCount: 0,
      expectedCount: null,
      missingTests: [],
      ghostEntries: [],
      suggestedEntries: [],
      suggestedMetrics: null,
      errors: [`Inventário canônico não encontrado: ${inventoryPath}`],
    };
  }

  let inventory;
  try {
    inventory = JSON.parse(fs.readFileSync(inventoryPath, 'utf8'));
  } catch (error) {
    return {
      ok: false,
      actualCount: 0,
      inventoryCount: 0,
      expectedCount: null,
      missingTests: [],
      ghostEntries: [],
      suggestedEntries: [],
      suggestedMetrics: null,
      errors: [
        `Falha ao ler JSON de ${inventoryPath}: ${error instanceof Error ? error.message : String(error)}`,
      ],
    };
  }

  if (
    !Array.isArray(inventory?.sources) ||
    !Array.isArray(inventory?.tests) ||
    !inventory?.metrics
  ) {
    return {
      ok: false,
      actualCount: 0,
      inventoryCount: 0,
      expectedCount: null,
      missingTests: [],
      ghostEntries: [],
      suggestedEntries: [],
      suggestedMetrics: null,
      errors: ['RUST-TEST-INVENTORY.json deve conter sources[], metrics e tests[].'],
    };
  }

  const actualTauriTests = scanRustTestsUnder(tauriDir, repoRoot);
  const tauriSource = inventory.sources.find((source) => source?.crate === 'arkhe-ui-tauri');

  if (tauriSource?.path !== 'arkhe-ui/src-tauri') {
    errors.push(
      'inventory.sources deve declarar crate "arkhe-ui-tauri" com path "arkhe-ui/src-tauri".',
    );
  }

  const expectedCount = Number.isInteger(tauriSource?.expectedCount)
    ? tauriSource.expectedCount
    : null;

  if (expectedCount !== actualTauriTests.length) {
    errors.push(
      `Divergência em inventory.sources[arkhe-ui-tauri].expectedCount: esperado ${expectedCount}, encontrados ${actualTauriTests.length} #[test] em arkhe-ui/src-tauri.`,
    );
  }

  if (inventory.metrics.arkheUiTauriCount !== actualTauriTests.length) {
    errors.push(
      `Divergência em metrics.arkheUiTauriCount: declarado ${inventory.metrics.arkheUiTauriCount}, encontrados ${actualTauriTests.length}.`,
    );
  }

  const wasmCount = inventory.metrics.arkheVerifyWasmCount;
  if (
    !Number.isInteger(wasmCount) ||
    inventory.metrics.totalRustTests !== wasmCount + actualTauriTests.length ||
    inventory.metrics.accountedCount !== inventory.metrics.totalRustTests
  ) {
    errors.push(
      `Divergência em métricas agregadas: totalRustTests=${inventory.metrics.totalRustTests}, accountedCount=${inventory.metrics.accountedCount}, esperado ${Number.isInteger(wasmCount) ? wasmCount + actualTauriTests.length : 'inteiro válido'}.`,
    );
  }

  const inventoryTauriEntries = inventory.tests.filter(
    (entry) =>
      entry?.crate === 'arkhe-ui-tauri' ||
      (typeof entry?.file === 'string' && entry.file.startsWith('arkhe-ui/src-tauri/')),
  );

  const actualByKey = new Map(actualTauriTests.map((t) => [`${t.file}::${t.testName}`, t]));
  const inventoryByKey = new Map();

  for (const entry of inventoryTauriEntries) {
    const key = `${entry.file}::${entry.testName}`;
    if (inventoryByKey.has(key)) {
      errors.push(`Entrada duplicada em RUST-TEST-INVENTORY.json para arkhe-ui-tauri: ${key}`);
    } else {
      inventoryByKey.set(key, entry);
    }

    if (!ALLOWED_RUST_DISPOSITIONS.has(entry.disposition)) {
      errors.push(`Disposição inválida '${entry.disposition}' para ${key}`);
    }
    if (typeof entry.justification !== 'string' || entry.justification.trim().length === 0) {
      errors.push(`Justificativa vazia para ${key}`);
    }
    if (!ALLOWED_PORTAL_CAPABILITY_STATES.has(entry.portalCapabilityState)) {
      errors.push(`Estado de capacidade inválido '${entry.portalCapabilityState}' para ${key}`);
    }
  }

  const missingTests = [];
  for (const [key, rustTest] of actualByKey.entries()) {
    if (!inventoryByKey.has(key)) {
      missingTests.push(rustTest);
      errors.push(
        `Teste Rust real ausente em RUST-TEST-INVENTORY.json: ${key} (linha ${rustTest.line})`,
      );
    }
  }

  const ghostEntries = [];
  for (const [key, entry] of inventoryByKey.entries()) {
    if (!actualByKey.has(key)) {
      ghostEntries.push(entry);
      errors.push(
        `Entrada fantasma em RUST-TEST-INVENTORY.json sem #[test] correspondente em arkhe-ui/src-tauri: ${key}`,
      );
    }
  }

  const nextId = nextTauriNumericId(inventory.tests);
  const suggestedEntries = buildSuggestedTauriEntries(missingTests, nextId);
  const suggestedTotal = Number.isInteger(wasmCount) ? wasmCount + actualTauriTests.length : null;

  const suggestedMetrics =
    missingTests.length > 0 && Number.isInteger(suggestedTotal)
      ? {
          expectedCount: actualTauriTests.length,
          totalRustTests: suggestedTotal,
          arkheVerifyWasmCount: wasmCount,
          arkheUiTauriCount: actualTauriTests.length,
          accountedCount: suggestedTotal,
        }
      : null;

  return {
    ok: errors.length === 0,
    actualCount: actualTauriTests.length,
    inventoryCount: inventoryTauriEntries.length,
    expectedCount,
    missingTests,
    ghostEntries,
    suggestedEntries,
    suggestedMetrics,
    errors,
  };
}

/**
 * Formata o relatório legível em pt-BR (incluindo bloco JSON pronto para revisão humana).
 * @param {ReturnType<typeof checkTauriRustInventory>} result
 * @returns {string}
 */
export function formatInventoryCheckReport(result) {
  if (result.ok) {
    return `[check-rust-test-inventory] OK: correspondência biunívoca validada (${result.actualCount}/${result.actualCount} testes em arkhe-ui/src-tauri sincronizados com RUST-TEST-INVENTORY.json).`;
  }

  const lines = [
    '[check-rust-test-inventory] FALHA: divergência entre arkhe-ui/src-tauri e projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json.',
    '',
    'Erros encontrados:',
    ...result.errors.map((err) => `  - ${err}`),
  ];

  if (result.suggestedEntries.length > 0) {
    lines.push(
      '',
      'Bloco JSON sugerido para revisão humana (adicionar ao array "tests" de projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json):',
      JSON.stringify(result.suggestedEntries, null, 2),
    );
  }

  if (result.suggestedMetrics) {
    lines.push(
      '',
      'Atualização sugerida de contagens (sincronizar também os 4 relatórios Markdown em projects/arkhe-computer/docs/):',
      JSON.stringify(result.suggestedMetrics, null, 2),
    );
  }

  return lines.join('\n');
}

/**
 * Interpreta argumentos CLI.
 * @param {string[]} argv
 */
export function parseCliArgs(argv) {
  const parsed = {
    checkInventory: false,
    help: false,
    repoRoot: undefined,
    tauriDir: undefined,
    inventoryPath: undefined,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--check-inventory') {
      parsed.checkInventory = true;
    } else if (arg === '--help' || arg === '-h') {
      parsed.help = true;
    } else if (arg === '--repo-root' && argv[i + 1]) {
      parsed.repoRoot = argv[i + 1];
      i += 1;
    } else if (arg === '--tauri-dir' && argv[i + 1]) {
      parsed.tauriDir = argv[i + 1];
      i += 1;
    } else if (arg === '--inventory' && argv[i + 1]) {
      parsed.inventoryPath = argv[i + 1];
      i += 1;
    } else {
      throw new Error(`Argumento desconhecido: ${arg}`);
    }
  }

  return parsed;
}

/**
 * Ponto de entrada CLI.
 * @param {string[]} argv
 * @returns {number}
 */
export function runCli(argv) {
  let args;
  try {
    args = parseCliArgs(argv);
  } catch (error) {
    console.error(
      `[check-rust-test-inventory] ${error instanceof Error ? error.message : String(error)}`,
    );
    return 2;
  }

  if (args.help) {
    console.log(
      [
        'Uso: node scripts/check-rust-test-inventory.mjs --check-inventory [--repo-root <dir>] [--tauri-dir <dir>] [--inventory <arquivo>]',
        '',
        'Valida a correspondência biunívoca de #[test] em arkhe-ui/src-tauri contra',
        'projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json e imprime o bloco JSON',
        'pronto para revisão humana quando houver novos #[test].',
      ].join('\n'),
    );
    return 0;
  }

  const result = checkTauriRustInventory({
    repoRoot: args.repoRoot,
    tauriDir: args.tauriDir,
    inventoryPath: args.inventoryPath,
  });

  const report = formatInventoryCheckReport(result);
  if (result.ok) {
    console.log(report);
    return 0;
  }

  console.error(report);
  return 1;
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  process.exitCode = runCli(process.argv.slice(2));
}
