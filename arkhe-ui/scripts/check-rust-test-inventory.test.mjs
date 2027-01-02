import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  checkTauriRustInventory,
  formatInventoryCheckReport,
} from './check-rust-test-inventory.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.join(SCRIPT_DIR, 'check-rust-test-inventory.mjs');
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');

function makeTempFixture({ rustSource, inventoryObj }) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arkhe-tauri-inv-'));
  const tauriTestsDir = path.join(root, 'arkhe-ui', 'src-tauri', 'tests');
  const docsDir = path.join(root, 'projects', 'arkhe-computer', 'docs');
  fs.mkdirSync(tauriTestsDir, { recursive: true });
  fs.mkdirSync(docsDir, { recursive: true });

  fs.writeFileSync(path.join(tauriTestsDir, 'ipc.rs'), rustSource, 'utf8');
  const inventoryPath = path.join(docsDir, 'RUST-TEST-INVENTORY.json');
  fs.writeFileSync(inventoryPath, `${JSON.stringify(inventoryObj, null, 2)}\n`, 'utf8');

  return {
    root,
    tauriDir: path.join(root, 'arkhe-ui', 'src-tauri'),
    inventoryPath,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

function buildBaseInventory(tauriTests) {
  return {
    schema: 'arkhe.rust-test-inventory.v1',
    sources: [
      {
        crate: 'arkhe-verify-wasm',
        path: 'safe-core-monorepo/crates/arkhe-verify-wasm',
        expectedCount: 150,
      },
      {
        crate: 'arkhe-ui-tauri',
        path: 'arkhe-ui/src-tauri',
        expectedCount: tauriTests.length,
      },
    ],
    metrics: {
      totalRustTests: 150 + tauriTests.length,
      arkheVerifyWasmCount: 150,
      arkheUiTauriCount: tauriTests.length,
      accountedCount: 150 + tauriTests.length,
      'arkhe-webapp-rust-ts-parity-pct': 100,
    },
    tests: tauriTests,
  };
}

test('validação real do repositório confirma correspondência biunívoca de arkhe-ui/src-tauri', () => {
  const result = checkTauriRustInventory({ repoRoot: REPO_ROOT });
  assert.equal(result.ok, true, formatInventoryCheckReport(result));
  assert.equal(result.actualCount, 30);
  assert.equal(result.inventoryCount, 30);
  assert.deepEqual(result.missingTests, []);
  assert.deepEqual(result.ghostEntries, []);
});

test('falha fechado quando surge novo #[test] em arkhe-ui/src-tauri e imprime bloco JSON pronto para revisão humana', () => {
  const fixture = makeTempFixture({
    rustSource: [
      '#[test]',
      'fn teste_existente() {}',
      '',
      '#[test]',
      'fn novo_teste_loopback_fail_closed() {}',
      '',
    ].join('\n'),
    inventoryObj: buildBaseInventory([
      {
        id: 'TAURI-030',
        crate: 'arkhe-ui-tauri',
        file: 'arkhe-ui/src-tauri/tests/ipc.rs',
        module: 'ipc.rs',
        testName: 'teste_existente',
        line: 2,
        disposition: 'RUST_SPECIFIC_TEST_RETAINED',
        secondaryDispositions: [],
        portalCapabilityState: 'LOCAL_BUILD',
        tsTarget: null,
        testTarget: null,
        justification: 'Teste desktop Tauri existente (LOCAL_BUILD).',
      },
    ]),
  });

  try {
    const result = checkTauriRustInventory({
      repoRoot: fixture.root,
      tauriDir: fixture.tauriDir,
      inventoryPath: fixture.inventoryPath,
    });

    assert.equal(result.ok, false);
    assert.equal(result.missingTests.length, 1);
    assert.equal(result.missingTests[0].testName, 'novo_teste_loopback_fail_closed');
    assert.equal(result.suggestedEntries.length, 1);
    assert.equal(result.suggestedEntries[0].id, 'TAURI-031');
    assert.equal(result.suggestedEntries[0].line, 5);
    assert.equal(result.suggestedEntries[0].disposition, 'RUST_SPECIFIC_TEST_RETAINED');
    assert.equal(result.suggestedEntries[0].portalCapabilityState, 'LOCAL_BUILD');

    const report = formatInventoryCheckReport(result);
    assert.match(report, /Bloco JSON sugerido para revisão humana/);
    assert.match(report, /"id": "TAURI-031"/);
    assert.match(report, /"testName": "novo_teste_loopback_fail_closed"/);

    // Verifica saída real da CLI com --check-inventory (exit code 1)
    let exitCode = 0;
    let stderrText = '';
    try {
      execFileSync(
        process.execPath,
        [
          SCRIPT_PATH,
          '--check-inventory',
          '--repo-root',
          fixture.root,
          '--tauri-dir',
          fixture.tauriDir,
          '--inventory',
          fixture.inventoryPath,
        ],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
    } catch (error) {
      exitCode = error.status ?? 1;
      stderrText = String(error.stderr ?? '');
    }

    assert.equal(exitCode, 1, 'CLI deve retornar código 1 quando há #[test] não inventariado');
    assert.match(stderrText, /"id": "TAURI-031"/);
  } finally {
    fixture.cleanup();
  }
});

test('falha fechado quando há entrada fantasma no inventário sem #[test] correspondente', () => {
  const fixture = makeTempFixture({
    rustSource: '#[test]\nfn teste_real() {}\n',
    inventoryObj: buildBaseInventory([
      {
        id: 'TAURI-001',
        crate: 'arkhe-ui-tauri',
        file: 'arkhe-ui/src-tauri/tests/ipc.rs',
        module: 'ipc.rs',
        testName: 'teste_real',
        line: 2,
        disposition: 'RUST_SPECIFIC_TEST_RETAINED',
        secondaryDispositions: [],
        portalCapabilityState: 'LOCAL_BUILD',
        tsTarget: null,
        testTarget: null,
        justification: 'Teste real existente (LOCAL_BUILD).',
      },
      {
        id: 'TAURI-002',
        crate: 'arkhe-ui-tauri',
        file: 'arkhe-ui/src-tauri/tests/ipc.rs',
        module: 'ipc.rs',
        testName: 'teste_removido_fantasma',
        line: 10,
        disposition: 'RUST_SPECIFIC_TEST_RETAINED',
        secondaryDispositions: [],
        portalCapabilityState: 'LOCAL_BUILD',
        tsTarget: null,
        testTarget: null,
        justification: 'Entrada obsoleta.',
      },
    ]),
  });

  try {
    const result = checkTauriRustInventory({
      repoRoot: fixture.root,
      tauriDir: fixture.tauriDir,
      inventoryPath: fixture.inventoryPath,
    });
    assert.equal(result.ok, false);
    assert.equal(result.ghostEntries.length, 1);
    assert.equal(result.ghostEntries[0].testName, 'teste_removido_fantasma');
  } finally {
    fixture.cleanup();
  }
});

test('contrato de CI: arkhe-ui-ci.yml acopla tauri-inventory-parity ao gate obrigatório arkhe-ui-ci-gate', () => {
  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-ci.yml');
  const workflow = fs.readFileSync(workflowPath, 'utf8');

  assert.match(
    workflow,
    /tauri-affected:\s*\$\{\{\s*steps\.detect-tauri\.outputs\.affected\s*\}\}/,
    'Job changes em arkhe-ui-ci.yml deve expor output tauri-affected',
  );
  assert.match(
    workflow,
    /tauri-inventory-parity:/,
    'arkhe-ui-ci.yml deve declarar job tauri-inventory-parity',
  );
  assert.match(
    workflow,
    /npm run check:rust-inventory/,
    'Job tauri-inventory-parity deve executar npm run check:rust-inventory',
  );
  assert.match(
    workflow,
    /RES_TAURI_INVENTORY:\s*\$\{\{\s*needs\.tauri-inventory-parity\.result\s*\}\}/,
    'arkhe-ui-ci-gate deve avaliar o resultado de tauri-inventory-parity',
  );
  assert.match(
    workflow,
    /"tauri-inventory-parity:\$\{RES_TAURI_INVENTORY\}"/,
    'arkhe-ui-ci-gate deve bloquear merge quando tauri-inventory-parity falhar',
  );
});
