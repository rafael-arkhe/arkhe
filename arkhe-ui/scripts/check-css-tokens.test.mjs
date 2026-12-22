import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as checkCssTokens from './check-css-tokens.mjs';
import {
  extractCssImports,
  extractDeclaredTokens,
  extractDeclaredTokensFromFile,
  findDuplicateTopLevelClassSelectors,
  findUndefinedTokenUsages,
  validateCssFiles,
} from './check-css-tokens.mjs';

describe('check-css-tokens static validation', () => {
  it('passes on the current arkhe-ui CSS files', () => {
    const result = validateCssFiles();
    assert.deepEqual(result.undefinedTokenErrors, []);
    assert.deepEqual(result.duplicateSelectorErrors, []);
    assert.ok(result.declaredTokensCount > 0);
    assert.ok(result.cssFilesCount >= 4);
  });

  it('extracts declared custom properties and ignores commented declarations', () => {
    const tokens = extractDeclaredTokens(`
      :root {
        --surface: #09090b;
        /* --commented-out: #ffffff; */
        --panel: #18181b;
      }
    `);
    assert.equal(tokens.has('--surface'), true);
    assert.equal(tokens.has('--panel'), true);
    assert.equal(tokens.has('--commented-out'), false);
  });

  it('flags undefined var(--*) references with accurate line numbers', () => {
    const allowed = new Set(['--surface', '--text-primary']);
    const missing = findUndefinedTokenUsages(
      [
        '.card {',
        '  background: var(--surface);',
        '  /* var(--ignored-comment) */',
        '  border-color: var(--bg-subtle, #f1f5f9);',
        '  color: var(--error, #dc2626);',
        '}',
      ].join('\n'),
      allowed,
    );

    assert.deepEqual(missing, [
      { token: '--bg-subtle', line: 4 },
      { token: '--error', line: 5 },
    ]);
  });

  it('flags duplicate top-level standalone class selectors while allowing @media overrides', () => {
    const duplicates = findDuplicateTopLevelClassSelectors(
      [
        '.ovb-tabs {',
        '  display: inline-flex;',
        '}',
        '@media (min-width: 1024px) {',
        '  .ovb-tabs {',
        '    gap: 1rem;',
        '  }',
        '}',
        '/* .ovb-tabs { display: none; } */',
        '.ovb-tabs {',
        '  display: flex;',
        '}',
      ].join('\n'),
    );

    assert.deepEqual(duplicates, [{ selector: '.ovb-tabs', lines: [1, 10] }]);
  });

  it('extracts local and package @import directives while ignoring comments and remote URLs', () => {
    const imports = extractCssImports(`
      /* @import "./ignored.css"; */
      @import "./tokens.css";
      @import '@arkhe/tokens/tokens.css';
      @import url("./extra.css") screen;
      @import "https://example.com/remote.css";
    `);

    assert.deepEqual(imports, ['./tokens.css', '@arkhe/tokens/tokens.css', './extra.css']);
  });

  it('recursively collects custom properties across cyclic local @import chains', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-css-tokens-'));
    try {
      const aPath = path.join(tmpDir, 'a.css');
      const bPath = path.join(tmpDir, 'b.css');
      writeFileSync(aPath, '@import "./b.css";\n:root { --token-a: 1px; }\n', 'utf8');
      writeFileSync(bPath, '@import "./a.css";\n:root { --token-b: 2px; }\n', 'utf8');

      const tokens = extractDeclaredTokensFromFile(aPath);
      assert.equal(tokens.has('--token-a'), true);
      assert.equal(tokens.has('--token-b'), true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('passes --slop-gate in default ratchet mode on current tree and fails --slop-gate --strict when tell_score > 25', () => {
    const scriptPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      'check-css-tokens.mjs',
    );
    const ratchetOut = execFileSync(process.execPath, [scriptPath, '--slop-gate'], {
      encoding: 'utf8',
    });
    assert.match(ratchetOut, /\[slop:gate\] modo=ratchet status=PASS/);

    let strictExitCode = 0;
    let strictStderr = '';
    try {
      execFileSync(process.execPath, [scriptPath, '--slop-gate', '--strict'], {
        encoding: 'utf8',
        stdio: 'pipe',
      });
    } catch (err) {
      strictExitCode = err.status ?? 1;
      strictStderr = String(err.stderr ?? '');
    }
    assert.equal(strictExitCode, 1);
    assert.match(strictStderr, /limiar strict \(25\)/);
  });

  it('slop:gate --strict tem 0 hard gates falhos e vendor/arkhe-tokens sem palette-violet', async () => {
    const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const vendorTgz = path.join(rootDir, 'vendor', 'arkhe-tokens-0.1.0.tgz');

    // (a) Ausência de --palette-violet- no tarball vendorizado e presença dos tokens canônicos
    const vendoredTokensCss = execFileSync('tar', ['-xOzf', vendorTgz, 'package/dist/tokens.css'], {
      encoding: 'utf8',
    });
    assert.equal(
      vendoredTokensCss.includes('--palette-violet-'),
      false,
      'vendor/arkhe-tokens-0.1.0.tgz não deve conter --palette-violet-',
    );
    for (const canonicalToken of ['--accent-tint-bg', '--chart-tick-text', '--badge-accent-bg']) {
      assert.equal(
        vendoredTokensCss.includes(`${canonicalToken}:`),
        true,
        `vendor/arkhe-tokens-0.1.0.tgz deve declarar ${canonicalToken}`,
      );
    }

    // (b) Expansão de @import "@arkhe/tokens/tokens.css" dentro de runSlopGateCli (0 SLOP-I2)
    assert.equal(
      typeof checkCssTokens.buildSlopGateInput,
      'function',
      'check-css-tokens.mjs deve exportar buildSlopGateInput() com expansão de @import',
    );
    const craft = await import('../src/tokens/craft.ts');
    const input = checkCssTokens.buildSlopGateInput(craft);
    assert.equal(
      input.tokensCss.includes('--accent-tint-bg:'),
      true,
      'tokensCss expandido deve incluir --accent-tint-bg de @arkhe/tokens/tokens.css',
    );
    assert.equal(
      input.tokensCss.includes('--chart-tick-text:'),
      true,
      'tokensCss expandido deve incluir --chart-tick-text de @arkhe/tokens/tokens.css',
    );
    assert.equal(
      input.tokensCss.includes('--badge-accent-bg:'),
      true,
      'tokensCss expandido deve incluir --badge-accent-bg de @arkhe/tokens/tokens.css',
    );

    // (c) hardGatesFailed vazio ([]) e 0 violações SLOP-I2/I8/I11 em modo strict
    const strictResult = craft.evaluateSlopRatchetGate(input, { mode: 'strict' });
    const slopI2 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I2');
    const slopI8 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I8');
    const slopI11 = strictResult.evaluation.violations.filter((v) => v.invariantId === 'SLOP-I11');
    assert.deepEqual(
      slopI2,
      [],
      'Não deve haver falsos-positivos SLOP-I2 após expansão de @import',
    );
    assert.deepEqual(slopI8, [], 'Não deve haver violações SLOP-I8 (paleta Tailwind padrão)');
    assert.deepEqual(slopI11, [], 'Não deve haver violações SLOP-I11 (modo escuro)');
    assert.deepEqual(strictResult.hardGatesFailed, []);
  });
});
