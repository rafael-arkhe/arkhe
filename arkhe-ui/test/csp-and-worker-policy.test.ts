import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

const UI_ROOT = resolve(import.meta.dirname, '..');
const REPO_ROOT = resolve(UI_ROOT, '..');
const VITE_APP_CONFIG_PATH = join(UI_ROOT, 'vite.config.app.ts');
const TAURI_CONF_PATH = join(UI_ROOT, 'src-tauri', 'tauri.conf.json');
const INDEX_HTML_PATH = join(UI_ROOT, 'index.html');
const DESKTOP_HTML_PATH = join(UI_ROOT, 'desktop.html');
const CATEDRAL_TEMPLATES_DIR = join(REPO_ROOT, 'i18n', 'templates', 'catedral');
const CATEDRAL_GENERATED_DASHBOARD_PATH = join(
  REPO_ROOT,
  'arkhe-monorepo',
  'web',
  'catedral_dashboard.html',
);
const SRC_DIR = join(UI_ROOT, 'src');
const CANONICAL_WORKER_HELPER_REL = 'src/lib/trusted-worker.ts';

const REQUIRED_CSP_DIRECTIVES: ReadonlyArray<readonly [string, string]> = [
  ['script-src-attr', "'none'"],
  ['object-src', "'none'"],
  ['base-uri', "'none'"],
  ['form-action', "'none'"],
  ['worker-src', "'self'"],
  ['require-trusted-types-for', "'script'"],
  ['trusted-types', 'arkhe-verify-worker'],
];

const FORBIDDEN_TRUSTED_TYPES_TOKENS = new Set([
  'allow-duplicates',
  "'allow-duplicates'",
  'trusted-types-eval',
  "'trusted-types-eval'",
  'default',
  '*',
]);

function parseCspDirectives(csp: string): Map<string, string> {
  const directives = new Map<string, string>();
  for (const rawSegment of csp.split(';')) {
    const segment = rawSegment.trim();
    if (!segment) continue;
    const [name, ...values] = segment.split(/\s+/);
    directives.set(name.toLowerCase(), values.join(' '));
  }
  return directives;
}

function assertStrictTrustedTypesPolicy(csp: string, label: string): void {
  const directives = parseCspDirectives(csp);
  expect(
    directives.get('require-trusted-types-for'),
    `${label} deve exigir require-trusted-types-for 'script'`,
  ).toBe("'script'");

  const trustedTypesRaw = directives.get('trusted-types') ?? '';
  const tokens = trustedTypesRaw.split(/\s+/).filter(Boolean);
  expect(
    tokens,
    `${label} deve restringir trusted-types apenas à política arkhe-verify-worker`,
  ).toEqual(['arkhe-verify-worker']);

  for (const token of tokens) {
    expect(
      FORBIDDEN_TRUSTED_TYPES_TOKENS.has(token.toLowerCase()),
      `${label} não deve permitir token inseguro em trusted-types: ${token}`,
    ).toBe(false);
  }
  expect(csp, `${label} não deve declarar allow-duplicates`).not.toMatch(/allow-duplicates/i);
  expect(csp, `${label} não deve declarar 'trusted-types-eval'`).not.toMatch(/trusted-types-eval/i);
}

function extractStrictAppCsp(): string {
  const source = readFileSync(VITE_APP_CONFIG_PATH, 'utf8');
  const match = source.match(/const\s+STRICT_APP_CSP\s*=\s*\n?\s*"([^"]+)"/);
  expect(match, 'STRICT_APP_CSP deve estar definido em vite.config.app.ts').not.toBeNull();
  return match?.[1] ?? '';
}

function extractTauriCsp(): string {
  const raw = readFileSync(TAURI_CONF_PATH, 'utf8');
  const doc = JSON.parse(raw) as { app?: { security?: { csp?: string } } };
  const csp = doc.app?.security?.csp;
  expect(typeof csp, 'app.security.csp deve ser uma string em tauri.conf.json').toBe('string');
  return csp ?? '';
}

function extractHtmlMetaCsp(filePath: string, fileLabel: string): string {
  const html = readFileSync(filePath, 'utf8');
  const metaMatch = html.match(
    /<meta\s+[^>]*http-equiv=(?:"Content-Security-Policy"|'Content-Security-Policy')[^>]*content="([^"]+)"[^>]*>/i,
  );
  const reverseMetaMatch = html.match(
    /<meta\s+[^>]*content="([^"]+)"[^>]*http-equiv=(?:"Content-Security-Policy"|'Content-Security-Policy')[^>]*>/i,
  );
  const content = metaMatch?.[1] ?? reverseMetaMatch?.[1] ?? '';
  expect(
    content.length,
    `${fileLabel} deve declarar <meta http-equiv="Content-Security-Policy" ...>`,
  ).toBeGreaterThan(0);
  return content;
}

function extractIndexHtmlMetaCsp(): string {
  return extractHtmlMetaCsp(INDEX_HTML_PATH, 'index.html');
}

function extractDesktopHtmlMetaCsp(): string {
  return extractHtmlMetaCsp(DESKTOP_HTML_PATH, 'desktop.html');
}

function collectSourceFiles(dir: string): string[] {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(fullPath));
    } else if (
      entry.isFile() &&
      /\.(?:ts|tsx|js|mjs)$/.test(entry.name) &&
      !/\.test\.(?:ts|tsx|js|mjs)$/.test(entry.name)
    ) {
      files.push(fullPath);
    }
  }
  return files;
}

describe('Paridade de CSP estrito entre vite.config.app.ts, index.html, desktop.html e tauri.conf.json', () => {
  it('mantém todas as diretivas obrigatórias e Trusted Types estritos no STRICT_APP_CSP canônico', () => {
    const strictCsp = extractStrictAppCsp();
    const strictDirectives = parseCspDirectives(strictCsp);
    for (const [directive, expectedValue] of REQUIRED_CSP_DIRECTIVES) {
      expect(strictDirectives.get(directive)).toBe(expectedValue);
    }
    assertStrictTrustedTypesPolicy(strictCsp, 'vite.config.app.ts');
  });

  it('alinha app.security.csp em src-tauri/tauri.conf.json às diretivas obrigatórias do STRICT_APP_CSP', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    const tauriCsp = extractTauriCsp();
    const tauriDirectives = parseCspDirectives(tauriCsp);

    for (const [directive] of REQUIRED_CSP_DIRECTIVES) {
      expect(
        tauriDirectives.get(directive),
        `tauri.conf.json deve alinhar a diretiva ${directive} ao STRICT_APP_CSP`,
      ).toBe(strictDirectives.get(directive));
    }
    assertStrictTrustedTypesPolicy(tauriCsp, 'src-tauri/tauri.conf.json');
  });

  it('alinha a meta tag CSP em index.html às diretivas obrigatórias do STRICT_APP_CSP', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    const indexCsp = extractIndexHtmlMetaCsp();
    const indexDirectives = parseCspDirectives(indexCsp);

    for (const [directive] of REQUIRED_CSP_DIRECTIVES) {
      expect(
        indexDirectives.get(directive),
        `index.html deve alinhar a diretiva ${directive} ao STRICT_APP_CSP`,
      ).toBe(strictDirectives.get(directive));
    }
    assertStrictTrustedTypesPolicy(indexCsp, 'index.html');
  });

  it('alinha a meta tag CSP em desktop.html às diretivas obrigatórias do STRICT_APP_CSP', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    const desktopCsp = extractDesktopHtmlMetaCsp();
    const desktopDirectives = parseCspDirectives(desktopCsp);

    for (const [directive] of REQUIRED_CSP_DIRECTIVES) {
      expect(
        desktopDirectives.get(directive),
        `desktop.html deve alinhar a diretiva ${directive} ao STRICT_APP_CSP`,
      ).toBe(strictDirectives.get(directive));
    }
    assertStrictTrustedTypesPolicy(desktopCsp, 'desktop.html');
  });
});

describe('Higiene DOM (sem innerHTML) e SRI obrigatório nos templates da Catedral', () => {
  function listCatedralHtmlFiles(): string[] {
    const templates = readdirSync(CATEDRAL_TEMPLATES_DIR, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith('.tpl.html'))
      .map((entry) => join(CATEDRAL_TEMPLATES_DIR, entry.name))
      .sort();
    expect(
      templates.length,
      'Deve haver templates .tpl.html em i18n/templates/catedral/',
    ).toBeGreaterThan(0);
    return [...templates, CATEDRAL_GENERATED_DASHBOARD_PATH];
  }

  it('proíbe atribuições .innerHTML = em i18n/templates/catedral/*.tpl.html e no painel gerado', () => {
    const offenders: string[] = [];

    for (const filePath of listCatedralHtmlFiles()) {
      const content = readFileSync(filePath, 'utf8');
      if (/\.innerHTML\s*=/.test(content)) {
        offenders.push(relative(REPO_ROOT, filePath).replaceAll('\\', '/'));
      }
    }

    expect(
      offenders,
      'Atribuições diretas a .innerHTML = devem ser substituídas por .textContent = ou APIs DOM seguras',
    ).toEqual([]);
  });

  it('exige integrity (SRI válido; sha384- em p5.js) e crossorigin="anonymous" em todo <script src="https://..."> da Catedral', () => {
    const offenders: string[] = [];
    const externalScriptTagPattern = /<script\b[^>]*\bsrc\s*=\s*["']https:\/\/[^"']+["'][^>]*>/gi;

    for (const filePath of listCatedralHtmlFiles()) {
      const content = readFileSync(filePath, 'utf8');
      const matches = content.match(externalScriptTagPattern) ?? [];
      for (const tag of matches) {
        const isP5 = /p5\.min\.js/i.test(tag);
        const hasValidIntegrity = isP5
          ? /\bintegrity\s*=\s*["']sha384-[A-Za-z0-9+/=]{64}["']/i.test(tag)
          : /\bintegrity\s*=\s*["']sha(?:256|384|512)-[A-Za-z0-9+/=]{43,88}["']/i.test(tag);
        const hasCrossoriginAnonymous = /\bcrossorigin\s*=\s*["']anonymous["']/i.test(tag);
        if (!hasValidIntegrity || !hasCrossoriginAnonymous) {
          offenders.push(`${relative(REPO_ROOT, filePath).replaceAll('\\', '/')}: ${tag}`);
        }
      }
    }

    expect(
      offenders,
      'Todo <script src="https://..."> nos templates da Catedral deve declarar integrity (sha384- em p5.js) e crossorigin="anonymous"',
    ).toEqual([]);
  });

  it('exige <meta http-equiv="Content-Security-Policy"> com script-src-attr, object-src e base-uri em none no painel da Catedral', () => {
    const catedralTemplatePath = join(CATEDRAL_TEMPLATES_DIR, 'catedral_dashboard.tpl.html');
    const targets: ReadonlyArray<readonly [string, string]> = [
      [catedralTemplatePath, 'i18n/templates/catedral/catedral_dashboard.tpl.html'],
      [CATEDRAL_GENERATED_DASHBOARD_PATH, 'arkhe-monorepo/web/catedral_dashboard.html'],
    ];

    const requiredCatedralDirectives: ReadonlyArray<readonly [string, string]> = [
      ['default-src', "'self'"],
      ['script-src-attr', "'none'"],
      ['object-src', "'none'"],
      ['base-uri', "'none'"],
      ['form-action', "'none'"],
    ];

    const extractedCsps: string[] = [];
    for (const [filePath, label] of targets) {
      const csp = extractHtmlMetaCsp(filePath, label);
      const directives = parseCspDirectives(csp);
      for (const [directive, expectedValue] of requiredCatedralDirectives) {
        expect(
          directives.get(directive),
          `${label} deve declarar ${directive} ${expectedValue} no <meta http-equiv="Content-Security-Policy">`,
        ).toBe(expectedValue);
      }
      extractedCsps.push(csp);
    }

    expect(
      extractedCsps[1],
      'arkhe-monorepo/web/catedral_dashboard.html deve refletir exatamente o <meta> CSP do template fonte',
    ).toBe(extractedCsps[0]);
  });
});

describe('Centralização de Web Workers fora de chamadas diretas new Worker(', () => {
  it('não permite chamadas diretas new Worker( em src/ fora do helper canônico src/lib/trusted-worker.ts', () => {
    const offenders: string[] = [];

    for (const filePath of collectSourceFiles(SRC_DIR)) {
      const relPath = relative(UI_ROOT, filePath).replaceAll('\\', '/');
      if (relPath === CANONICAL_WORKER_HELPER_REL) {
        continue;
      }
      const content = readFileSync(filePath, 'utf8');
      if (/\bnew\s+Worker\s*\(/.test(content)) {
        offenders.push(relPath);
      }
    }

    expect(
      offenders,
      `Chamadas diretas a new Worker( devem ser substituídas por ${CANONICAL_WORKER_HELPER_REL}`,
    ).toEqual([]);
  });
});

describe('Política TrustedScriptURL arkhe-verify-worker', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('aceita apenas URLs same-origin terminadas em verify-worker.js ou verify-worker.ts (via política Trusted Types)', async () => {
    const createPolicy = vi.fn(
      (name: string, rules: { createScriptURL: (input: string) => string }) => ({
        name,
        createScriptURL: (input: string) => {
          const validated = rules.createScriptURL(input);
          return {
            __brand: 'TrustedScriptURL',
            toString: () => validated,
          };
        },
      }),
    );
    vi.stubGlobal('trustedTypes', { createPolicy });

    const { VERIFY_WORKER_POLICY_NAME, resolveVerifyWorkerScriptUrl } = await import(
      '../src/lib/trusted-worker'
    );

    expect(VERIFY_WORKER_POLICY_NAME).toBe('arkhe-verify-worker');

    const baseOrigin = 'https://arkhe.local';
    const jsUrl = resolveVerifyWorkerScriptUrl('/assets/verify-worker.js', baseOrigin);
    const hashedJsUrl = resolveVerifyWorkerScriptUrl(
      'https://arkhe.local/assets/verify-worker-abc123.js',
      baseOrigin,
    );
    const tsUrl = resolveVerifyWorkerScriptUrl(
      '/src/app/verify-worker.ts?worker_file&type=module',
      baseOrigin,
    );

    expect(createPolicy).toHaveBeenCalledTimes(1);
    expect(createPolicy).toHaveBeenCalledWith('arkhe-verify-worker', {
      createScriptURL: expect.any(Function),
    });
    expect(String(jsUrl)).toBe('https://arkhe.local/assets/verify-worker.js');
    expect(String(hashedJsUrl)).toBe('https://arkhe.local/assets/verify-worker-abc123.js');
    expect(String(tsUrl)).toBe(
      'https://arkhe.local/src/app/verify-worker.ts?worker_file&type=module',
    );
  });

  it('rejeita origens externas, blob: arbitrário, data: e scripts não autorizados com TypeError', async () => {
    const createPolicy = vi.fn(
      (name: string, rules: { createScriptURL: (input: string) => string }) => ({
        name,
        createScriptURL: (input: string) => rules.createScriptURL(input),
      }),
    );
    vi.stubGlobal('trustedTypes', { createPolicy });

    const { resolveVerifyWorkerScriptUrl } = await import('../src/lib/trusted-worker');
    const baseOrigin = 'https://arkhe.local';

    const rejectedUrls = [
      'https://evil.example/assets/verify-worker.js',
      '//evil.example/assets/verify-worker.js',
      'blob:https://arkhe.local/550e8400-e29b-41d4-a716-446655440000',
      'data:text/javascript,postMessage("pwn")',
      'javascript:alert(1)',
      'file:///app/arkhe/arkhe-ui/src/app/verify-worker.ts',
      'https://arkhe.local/assets/other-worker.js',
      'https://arkhe.local/assets/evil-verify-worker.js',
      'https://arkhe.local/assets/verify-worker.js.evil.js',
      '',
    ];

    for (const candidate of rejectedUrls) {
      expect(
        () => resolveVerifyWorkerScriptUrl(candidate, baseOrigin),
        `URL maliciosa ou fora da allowlist deve lançar TypeError: ${candidate}`,
      ).toThrow(TypeError);
    }
  });

  it('mantém a mesma allowlist same-origin em webviews sem API Trusted Types', async () => {
    vi.stubGlobal('trustedTypes', undefined);

    const { resolveVerifyWorkerScriptUrl } = await import('../src/lib/trusted-worker');
    const baseOrigin = 'https://arkhe.local';

    expect(resolveVerifyWorkerScriptUrl('/assets/verify-worker.js', baseOrigin)).toBe(
      'https://arkhe.local/assets/verify-worker.js',
    );
    expect(() =>
      resolveVerifyWorkerScriptUrl('https://evil.example/verify-worker.js', baseOrigin),
    ).toThrow(TypeError);
    expect(() => resolveVerifyWorkerScriptUrl('blob:https://arkhe.local/1234', baseOrigin)).toThrow(
      TypeError,
    );
    expect(() => resolveVerifyWorkerScriptUrl('data:text/javascript,1', baseOrigin)).toThrow(
      TypeError,
    );
  });

  it('createVerifyWorker instancia Worker do tipo module usando o TrustedScriptURL da política arkhe-verify-worker', async () => {
    const createdScriptUrls: unknown[] = [];
    const createPolicy = vi.fn(
      (name: string, rules: { createScriptURL: (input: string) => string }) => ({
        name,
        createScriptURL: (input: string) => {
          const validated = rules.createScriptURL(input);
          const trusted = {
            __brand: 'TrustedScriptURL',
            toString: () => validated,
          };
          createdScriptUrls.push(trusted);
          return trusted;
        },
      }),
    );

    const workerCalls: Array<{ scriptUrl: unknown; options: WorkerOptions | undefined }> = [];
    class StubWorker {
      constructor(scriptUrl: unknown, options?: WorkerOptions) {
        workerCalls.push({ scriptUrl, options });
      }
      postMessage() {}
      terminate() {}
      addEventListener() {}
      removeEventListener() {}
    }

    vi.stubGlobal('trustedTypes', { createPolicy });
    vi.stubGlobal('Worker', StubWorker);

    const { createVerifyWorker } = await import('../src/lib/trusted-worker');
    createVerifyWorker();

    expect(createPolicy).toHaveBeenCalledWith('arkhe-verify-worker', {
      createScriptURL: expect.any(Function),
    });
    expect(workerCalls).toHaveLength(1);
    expect(workerCalls[0]?.scriptUrl).toBe(createdScriptUrls[0]);
    expect(workerCalls[0]?.options).toEqual({ type: 'module' });
  });
});
