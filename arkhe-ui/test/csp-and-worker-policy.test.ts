import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

const UI_ROOT = resolve(import.meta.dirname, '..');
const VITE_APP_CONFIG_PATH = join(UI_ROOT, 'vite.config.app.ts');
const TAURI_CONF_PATH = join(UI_ROOT, 'src-tauri', 'tauri.conf.json');
const DESKTOP_HTML_PATH = join(UI_ROOT, 'desktop.html');
const SRC_DIR = join(UI_ROOT, 'src');
const CANONICAL_WORKER_HELPER_REL = 'src/lib/trusted-worker.ts';

const REQUIRED_CSP_DIRECTIVES: ReadonlyArray<readonly [string, string]> = [
  ['script-src-attr', "'none'"],
  ['object-src', "'none'"],
  ['base-uri', "'none'"],
  ['form-action', "'none'"],
  ['worker-src', "'self'"],
];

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

function extractDesktopHtmlMetaCsp(): string {
  const html = readFileSync(DESKTOP_HTML_PATH, 'utf8');
  const metaMatch = html.match(
    /<meta\s+[^>]*http-equiv=(?:"Content-Security-Policy"|'Content-Security-Policy')[^>]*content="([^"]+)"[^>]*>/i,
  );
  const reverseMetaMatch = html.match(
    /<meta\s+[^>]*content="([^"]+)"[^>]*http-equiv=(?:"Content-Security-Policy"|'Content-Security-Policy')[^>]*>/i,
  );
  const content = metaMatch?.[1] ?? reverseMetaMatch?.[1] ?? '';
  expect(
    content.length,
    'desktop.html deve declarar <meta http-equiv="Content-Security-Policy" ...>',
  ).toBeGreaterThan(0);
  return content;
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

describe('Paridade de CSP estrito entre vite.config.app.ts, tauri.conf.json e desktop.html', () => {
  it('mantém todas as diretivas obrigatórias no STRICT_APP_CSP canônico', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    for (const [directive, expectedValue] of REQUIRED_CSP_DIRECTIVES) {
      expect(strictDirectives.get(directive)).toBe(expectedValue);
    }
  });

  it('alinha app.security.csp em src-tauri/tauri.conf.json às diretivas obrigatórias do STRICT_APP_CSP', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    const tauriDirectives = parseCspDirectives(extractTauriCsp());

    for (const [directive] of REQUIRED_CSP_DIRECTIVES) {
      expect(
        tauriDirectives.get(directive),
        `tauri.conf.json deve alinhar a diretiva ${directive} ao STRICT_APP_CSP`,
      ).toBe(strictDirectives.get(directive));
    }
  });

  it('alinha a meta tag CSP em desktop.html às diretivas obrigatórias do STRICT_APP_CSP', () => {
    const strictDirectives = parseCspDirectives(extractStrictAppCsp());
    const desktopDirectives = parseCspDirectives(extractDesktopHtmlMetaCsp());

    for (const [directive] of REQUIRED_CSP_DIRECTIVES) {
      expect(
        desktopDirectives.get(directive),
        `desktop.html deve alinhar a diretiva ${directive} ao STRICT_APP_CSP`,
      ).toBe(strictDirectives.get(directive));
    }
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
