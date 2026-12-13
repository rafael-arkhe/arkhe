import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  extractDeclaredTokens,
  findDuplicateTopLevelClassSelectors,
  findUndefinedTokenUsages,
  readCssWithImports,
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

  it('recursively resolves relative @import statements when collecting tokens', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'arkhe-css-tokens-'));
    try {
      const basePath = path.join(dir, 'base.css');
      const entryPath = path.join(dir, 'entry.css');
      writeFileSync(basePath, ':root { --surface: #09090b; }\n', 'utf8');
      writeFileSync(entryPath, '@import "./base.css";\n:root { --panel: #18181b; }\n', 'utf8');

      const tokens = extractDeclaredTokens(readCssWithImports(entryPath, dir));
      assert.equal(tokens.has('--surface'), true);
      assert.equal(tokens.has('--panel'), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
