import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(PROJECT_ROOT, '..', '..');
const E2E_DIR = path.join(PROJECT_ROOT, 'e2e');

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
      if (!/\.spec\.[cm]?[jt]s$/.test(entry.name)) continue;
      const fullPath = path.join(E2E_DIR, entry.name);
      files.push({ fullPath, relPosix: toPosixRelative(fullPath) });
    }
  }
  return files.sort((a, b) => a.relPosix.localeCompare(b.relPosix));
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
    "await page.goto('http://127.0.0.1:4173/', { waitUntil: 'domcontentloaded' });",
    "await page.getByRole('heading', { level: 1 }).waitFor();",
  ].join('\n');
  assert.deepEqual(scanPlaywrightSource(cleanSource, 'clean.spec.ts'), []);

  const badSource = [
    "await page.goto('http://127.0.0.1:4173/', { waitUntil: 'networkidle' });",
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

test('contrato test:e2e:lint está acoplado em projects/arkhe-computer/package.json e .github/workflows/arkhe-computer-ci.yml', () => {
  const computerPkgPath = path.join(PROJECT_ROOT, 'package.json');
  assert.ok(existsSync(computerPkgPath), 'projects/arkhe-computer/package.json ausente');
  const computerPkg = JSON.parse(readFileSync(computerPkgPath, 'utf8'));
  assert.equal(
    computerPkg?.scripts?.['test:e2e:lint'],
    'node --test tests/playwright-determinism.test.mjs',
    'projects/arkhe-computer/package.json deve declarar scripts["test:e2e:lint"] apontando para tests/playwright-determinism.test.mjs',
  );

  const computerWorkflowPath = path.join(
    REPO_ROOT,
    '.github',
    'workflows',
    'arkhe-computer-ci.yml',
  );
  assert.ok(existsSync(computerWorkflowPath), '.github/workflows/arkhe-computer-ci.yml ausente');
  const computerWorkflow = readFileSync(computerWorkflowPath, 'utf8');
  const computerLintMatch = computerWorkflow.match(
    /^[ \t]*run:[ \t]+[^\r\n]*\bnpm run test:e2e:lint\b/m,
  );
  const computerE2eMatch = computerWorkflow.match(
    /^[ \t]*run:[ \t]+[^\r\n]*(?:\bnpm run test:e2e(?=\s|$)|\bnpx playwright test\b)/m,
  );
  assert.ok(
    computerLintMatch,
    '.github/workflows/arkhe-computer-ci.yml deve invocar `npm run test:e2e:lint`',
  );
  assert.ok(
    computerE2eMatch,
    '.github/workflows/arkhe-computer-ci.yml deve invocar `npm run test:e2e` ou `npx playwright test`',
  );
  assert.ok(
    computerLintMatch.index < computerE2eMatch.index,
    'Passo `npm run test:e2e:lint` em .github/workflows/arkhe-computer-ci.yml deve rodar antes da suíte Playwright',
  );
});

test('suíte Playwright de arkhe-computer não usa networkidle, waitForTimeout, test.skip ou test.fixme', () => {
  const files = discoverTargetPlaywrightFiles();
  assert.ok(
    files.some((f) => f.relPosix === 'projects/arkhe-computer/e2e/smoke.spec.ts'),
    'Guardrail deve incluir projects/arkhe-computer/e2e/smoke.spec.ts na varredura',
  );

  const allViolations = [];
  for (const file of files) {
    const content = readFileSync(file.fullPath, 'utf8');
    allViolations.push(...scanPlaywrightSource(content, file.relPosix));
  }

  assert.equal(
    allViolations.length,
    0,
    [
      'Violações de determinismo Playwright detectadas:',
      ...allViolations.map(
        (v) => `  - ${v.file}:${v.line} [${v.rule}] ${v.snippet}\n    -> ${v.reason}`,
      ),
    ].join('\n'),
  );
});
