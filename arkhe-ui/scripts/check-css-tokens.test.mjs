import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  evaluateSlopGate,
  extractCssImports,
  extractDeclaredTokens,
  extractDeclaredTokensFromFile,
  findDuplicateTopLevelClassSelectors,
  findNonSemanticClickableElements,
  findUndefinedTokenUsages,
  readSlopBaseline,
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
});

describe('slop:gate ratchet & strict evaluation', () => {
  it('passes in default ratchet mode on the clean arkhe-ui tree with 0 SLOP-G5 failures', () => {
    const baseline = readSlopBaseline();
    assert.ok(baseline.commit.length > 0);
    assert.deepEqual(baseline.hard_gates_failed, []);

    const result = evaluateSlopGate({ strict: false });
    assert.equal(result.mode, 'ratchet');
    assert.equal(result.passed, true);
    assert.deepEqual(result.regressions, []);
    assert.deepEqual(result.g5Failures, []);
    assert.deepEqual(result.hard_gates_failed, []);
  });

  it('fails in --strict mode when tell_score > 25', () => {
    const result = evaluateSlopGate({ strict: true });
    assert.equal(result.mode, 'strict');
    assert.equal(result.passed, false);
    assert.ok(result.tell_score > 25);
    assert.ok(result.regressions.some((r) => r.kind === 'strict_score'));
  });

  it('fails ratchet mode when a net-new hardcoded hex or <div onClick> is introduced', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-slop-gate-'));
    try {
      const srcDir = path.join(tmpDir, 'src');
      const tokensDir = path.join(srcDir, 'tokens');
      const appDir = path.join(srcDir, 'app');
      mkdirSync(tokensDir, { recursive: true });
      mkdirSync(appDir, { recursive: true });

      const tokensFile = path.join(tokensDir, 'arkhe-tokens.css');
      const verifierCssFile = path.join(appDir, 'verifier.css');
      writeFileSync(
        tokensFile,
        `:root {
          --type-floor: 0.8125rem;
          --space-unit: 0.5rem;
          --shape-lock-max-radii: 3;
          --radius-sm: 0.25rem;
          --radius-md: 0.5rem;
          --radius-lg: 0.75rem;
          --motion-duration-instant: 90ms;
          --motion-duration-fast: 140ms;
          --motion-duration-base: 180ms;
        }\n`,
        'utf8',
      );
      writeFileSync(verifierCssFile, '.ok { border-radius: var(--radius-md); }\n', 'utf8');

      const cleanBaseline = {
        commit: 'test',
        timestamp: '2026-12-20T00:00:00Z',
        counters: {
          hardcoded: 0,
          distinct_uncontracted_hex: 0,
          micro_text: 0,
          off_scale_spacing: 0,
          radius_scales_max: 1,
        },
        hard_gates_failed: [],
        score_gates_failed: [],
      };

      const passClean = evaluateSlopGate({
        strict: false,
        baseline: cleanBaseline,
        rootDir: tmpDir,
        srcDir,
        tokensFile,
        verifierCssFile,
      });
      assert.equal(passClean.passed, true);

      // Introduz novo hex hardcoded
      writeFileSync(path.join(srcDir, 'regression.css'), '.bad { color: #ff00aa; }\n', 'utf8');
      const failHex = evaluateSlopGate({
        strict: false,
        baseline: cleanBaseline,
        rootDir: tmpDir,
        srcDir,
        tokensFile,
        verifierCssFile,
      });
      assert.equal(failHex.passed, false);
      assert.ok(failHex.regressions.some((r) => r.metric === 'hardcoded'));
      assert.ok(failHex.regressions.some((r) => r.metric === 'distinct_uncontracted_hex'));

      // Introduz <div onClick> sem semântica de botão (SLOP-G5)
      writeFileSync(
        path.join(appDir, 'BadClick.tsx'),
        'export const BadClick = () => <div onClick={() => {}}>Clique</div>;\n',
        'utf8',
      );
      const failG5 = evaluateSlopGate({
        strict: false,
        baseline: cleanBaseline,
        rootDir: tmpDir,
        srcDir,
        tokensFile,
        verifierCssFile,
      });
      assert.equal(failG5.passed, false);
      assert.ok(failG5.hard_gates_failed.includes('SLOP-G5'));
      assert.ok(failG5.regressions.some((r) => r.metric === 'SLOP-G5'));
      assert.equal(
        findNonSemanticClickableElements('<button type="button" onClick={() => {}}>OK</button>')
          .length,
        0,
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
