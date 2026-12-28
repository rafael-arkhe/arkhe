import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const UI_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(UI_ROOT, '..');
const E2E_DIR = path.join(UI_ROOT, 'e2e');
const BENCHMARK_WORKER_PATH = path.join(UI_ROOT, 'scripts', 'benchmark-worker.mjs');

const FORBIDDEN_PATTERNS = [
  {
    id: 'networkidle',
    regex: /\bnetworkidle\b/,
    reason:
      'evite waitUntil/waitForLoadState("networkidle"); prefira domcontentloaded + waitFor() em locators acessíveis',
  },
  {
    id: 'waitForTimeout',
    regex: /\bwaitForTimeout\b/,
    reason:
      'evite sleeps fixos (waitForTimeout); aguarde estado observável via waitFor() ou expect()',
  },
  {
    id: 'test.skip(',
    regex: /\btest\.skip\s*\(/,
    reason: 'test.skip( mascara regressões; remova ou resolva o teste em vez de pular',
  },
  {
    id: 'test.fixme(',
    regex: /\btest\.fixme\s*\(/,
    reason: 'test.fixme( mascara regressões; corrija o cenário em vez de adiar',
  },
];

function toPosixRelative(filePath) {
  return path.relative(REPO_ROOT, filePath).split(path.sep).join('/');
}

function discoverTargetPlaywrightFiles() {
  const files = [];
  if (existsSync(E2E_DIR)) {
    for (const entry of readdirSync(E2E_DIR, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (!entry.name.endsWith('.spec.ts')) continue;
      const fullPath = path.join(E2E_DIR, entry.name);
      files.push({ fullPath, relPosix: toPosixRelative(fullPath) });
    }
  }
  if (existsSync(BENCHMARK_WORKER_PATH)) {
    files.push({
      fullPath: BENCHMARK_WORKER_PATH,
      relPosix: toPosixRelative(BENCHMARK_WORKER_PATH),
    });
  }
  return files.sort((a, b) => a.relPosix.localeCompare(b.relPosix));
}

function extractActiveYamlJobBlock(workflowYaml, jobName) {
  const escaped = jobName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startMatch = workflowYaml.match(new RegExp(`^  ${escaped}:\\s*$`, 'm'));
  if (!startMatch || startMatch.index === undefined) return null;
  const afterStart = workflowYaml.slice(startMatch.index + startMatch[0].length);
  const nextJobMatch = afterStart.match(/\r?\n {2}[A-Za-z0-9_-]+:\s*(?:\r?\n|$)/);
  const rawBlock =
    nextJobMatch && nextJobMatch.index !== undefined
      ? afterStart.slice(0, nextJobMatch.index)
      : afterStart;
  return rawBlock
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

function scanPlaywrightSource(source, fileLabel) {
  const violations = [];
  const lines = source.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    for (const pattern of FORBIDDEN_PATTERNS) {
      if (pattern.regex.test(line)) {
        violations.push({
          file: fileLabel,
          line: idx + 1,
          rule: pattern.id,
          snippet: line.trim(),
          reason: pattern.reason,
        });
      }
    }
  }
  return violations;
}

test('detector de determinismo Playwright falha fechado para todos os padrões proibidos', () => {
  const cleanSource = [
    "await page.goto('http://127.0.0.1:6006/', { waitUntil: 'domcontentloaded' });",
    "await page.getByRole('heading', { level: 1 }).waitFor();",
  ].join('\n');
  assert.deepEqual(scanPlaywrightSource(cleanSource, 'clean.spec.ts'), []);

  const badSource = [
    "await page.goto('http://127.0.0.1:6006/', { waitUntil: 'networkidle' });",
    'await page.waitForTimeout(250);',
    "test.skip('flaky', async () => {});",
    "test.fixme('pendente', async () => {});",
  ].join('\n');
  const found = scanPlaywrightSource(badSource, 'bad.spec.ts');
  assert.deepEqual(
    found.map((item) => item.rule),
    ['networkidle', 'waitForTimeout', 'test.skip(', 'test.fixme('],
  );
  assert.deepEqual(
    found.map((item) => item.line),
    [1, 2, 3, 4],
  );
});

test('contrato test:e2e:lint está acoplado em arkhe-ui/package.json e .github/workflows/arkhe-ui-ci.yml', () => {
  const pkgPath = path.join(UI_ROOT, 'package.json');
  assert.ok(existsSync(pkgPath), 'arkhe-ui/package.json ausente');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  assert.equal(
    pkg?.scripts?.['test:e2e:lint'],
    'node --test scripts/playwright-determinism.test.mjs',
    'arkhe-ui/package.json deve declarar scripts["test:e2e:lint"] = "node --test scripts/playwright-determinism.test.mjs"',
  );

  const workflowPath = path.join(REPO_ROOT, '.github', 'workflows', 'arkhe-ui-ci.yml');
  assert.ok(existsSync(workflowPath), '.github/workflows/arkhe-ui-ci.yml ausente');
  const workflow = readFileSync(workflowPath, 'utf8');
  const verifyBody = extractActiveYamlJobBlock(workflow, 'verify');
  assert.ok(verifyBody, 'Job `verify` não encontrado em .github/workflows/arkhe-ui-ci.yml');

  const e2eLintMatch = verifyBody.match(/^[ \t]*run:[ \t]+[^\r\n]*\bnpm run test:e2e:lint\b/m);
  const playwrightTestMatch = verifyBody.match(/^[ \t]*run:[ \t]+[^\r\n]*\bnpx playwright test\b/m);
  assert.ok(
    e2eLintMatch,
    'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve invocar `npm run test:e2e:lint`',
  );
  assert.ok(
    playwrightTestMatch,
    'Job `verify` em .github/workflows/arkhe-ui-ci.yml deve invocar `npx playwright test`',
  );
  assert.ok(
    e2eLintMatch.index < playwrightTestMatch.index,
    'Passo `npm run test:e2e:lint` em .github/workflows/arkhe-ui-ci.yml deve rodar antes de `npx playwright test`',
  );
});

test('suítes Playwright e benchmark-worker não usam networkidle, waitForTimeout, test.skip ou test.fixme', () => {
  const files = discoverTargetPlaywrightFiles();
  assert.ok(
    files.length > 0,
    'Nenhum arquivo Playwright encontrado em arkhe-ui/e2e/*.spec.ts ou arkhe-ui/scripts/benchmark-worker.mjs',
  );
  assert.ok(
    files.some((f) => f.relPosix === 'arkhe-ui/scripts/benchmark-worker.mjs'),
    'Guardrail deve incluir arkhe-ui/scripts/benchmark-worker.mjs na varredura',
  );
  assert.ok(
    files.some((f) => f.relPosix === 'arkhe-ui/e2e/verifier-app.spec.ts'),
    'Guardrail deve incluir arkhe-ui/e2e/verifier-app.spec.ts na varredura',
  );

  const allViolations = [];
  for (const file of files) {
    const source = readFileSync(file.fullPath, 'utf8');
    allViolations.push(...scanPlaywrightSource(source, file.relPosix));
  }

  assert.equal(
    allViolations.length,
    0,
    `Padrões não determinísticos encontrados em Playwright (${allViolations.length} ocorrência(s)):\n` +
      allViolations
        .map((v) => `  - ${v.file}:${v.line} [${v.rule}]: ${v.snippet} (${v.reason})`)
        .join('\n'),
  );
});
