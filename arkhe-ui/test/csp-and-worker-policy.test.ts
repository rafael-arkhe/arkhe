import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { build, resolveConfig } from 'vite';
import { afterEach, describe, expect, it, vi } from 'vitest';

const UI_ROOT = resolve(import.meta.dirname, '..');
const REPO_ROOT = resolve(UI_ROOT, '..');
const VITE_APP_CONFIG_PATH = join(UI_ROOT, 'vite.config.app.ts');
const PACKAGE_JSON_PATH = join(UI_ROOT, 'package.json');
const VERCEL_CONFIG_PATH = join(UI_ROOT, 'vercel.json');
const CLOUDFLARE_HEADERS_PATH = join(UI_ROOT, 'public', '_headers');
const DIST_APP_DIR = join(UI_ROOT, 'dist-app');
const DIST_APP_HEADERS_PATH = join(DIST_APP_DIR, '_headers');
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

  it('endurece src-tauri/capabilities/desktop.json com local=true, sem remote e janela restrita a main (SA-I13)', () => {
    const desktopCapPath = join(UI_ROOT, 'src-tauri', 'capabilities', 'desktop.json');
    const desktopCap = JSON.parse(readFileSync(desktopCapPath, 'utf8')) as {
      local?: unknown;
      remote?: unknown;
      windows?: unknown;
      permissions?: unknown;
    };

    expect(desktopCap.local).toBe(true);
    expect(desktopCap.remote).toBeUndefined();
    expect(desktopCap.windows).toEqual(['main']);
    expect(Array.isArray(desktopCap.permissions)).toBe(true);
    const perms = desktopCap.permissions as string[];
    expect(perms.some((p) => p.includes('*'))).toBe(false);
    expect(perms.some((p) => p.startsWith('http:') || p.startsWith('shell:'))).toBe(false);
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

interface VercelHeaderEntry {
  key?: unknown;
  value?: unknown;
}

interface VercelHeaderRule {
  source?: unknown;
  headers?: unknown;
}

interface VercelRewriteRule {
  source?: unknown;
  destination?: unknown;
}

interface VercelConfigDocument {
  buildCommand?: unknown;
  outputDirectory?: unknown;
  routes?: unknown;
  rewrites?: unknown;
  headers?: unknown;
}

const REQUIRED_DEPLOY_SECURITY_HEADERS: ReadonlyArray<readonly [string, string]> = [
  ['x-content-type-options', 'nosniff'],
  ['x-frame-options', 'DENY'],
  ['referrer-policy', 'strict-origin-when-cross-origin'],
  ['strict-transport-security', 'max-age=63072000; includeSubDomains; preload'],
];

const REQUIRED_PERMISSIONS_POLICY_TOKENS: readonly string[] = [
  'camera=()',
  'microphone=()',
  'geolocation=()',
];

function parseCloudflareHeaders(raw: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  let currentRoute: string | null = null;

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const isIndented = /^[ \t]+/.test(rawLine);
    if (!isIndented) {
      currentRoute = trimmed;
      if (!sections.has(currentRoute)) {
        sections.set(currentRoute, new Map<string, string>());
      }
      continue;
    }

    if (currentRoute === null) {
      throw new Error(`Linha de cabeçalho sem rota associada em _headers: ${trimmed}`);
    }

    const separatorIdx = trimmed.indexOf(':');
    if (separatorIdx <= 0) {
      throw new Error(`Cabeçalho malformado em _headers: ${trimmed}`);
    }

    const key = trimmed.slice(0, separatorIdx).trim().toLowerCase();
    const value = trimmed.slice(separatorIdx + 1).trim();
    sections.get(currentRoute)?.set(key, value);
  }

  return sections;
}

function assertDeployCspParity(csp: string, strictAppCsp: string, label: string): void {
  expect(
    csp,
    `${label} deve manter paridade estrita com STRICT_APP_CSP de vite.config.app.ts`,
  ).toBe(strictAppCsp);

  const directives = parseCspDirectives(csp);
  const scriptSrcTokens = (directives.get('script-src') ?? '').split(/\s+/).filter(Boolean);
  expect(
    scriptSrcTokens,
    `${label} deve permitir 'self' e 'wasm-unsafe-eval' em script-src para o verificador WASM`,
  ).toEqual(expect.arrayContaining(["'self'", "'wasm-unsafe-eval'"]));
  expect(directives.get('frame-ancestors'), `${label} deve bloquear frame-ancestors`).toBe(
    "'none'",
  );

  for (const [directive, expectedValue] of REQUIRED_CSP_DIRECTIVES) {
    expect(directives.get(directive), `${label} deve declarar ${directive} ${expectedValue}`).toBe(
      expectedValue,
    );
  }

  assertStrictTrustedTypesPolicy(csp, label);
}

function assertRequiredDeployHeaders(
  headers: Map<string, string>,
  strictAppCsp: string,
  label: string,
): void {
  const csp = headers.get('content-security-policy') ?? '';
  expect(csp.length, `${label} deve declarar Content-Security-Policy`).toBeGreaterThan(0);
  assertDeployCspParity(csp, strictAppCsp, label);

  for (const [headerName, expectedValue] of REQUIRED_DEPLOY_SECURITY_HEADERS) {
    expect(headers.get(headerName), `${label} deve declarar ${headerName}: ${expectedValue}`).toBe(
      expectedValue,
    );
  }

  const permissionsPolicy = headers.get('permissions-policy') ?? '';
  expect(
    permissionsPolicy.length,
    `${label} deve declarar Permissions-Policy restritiva`,
  ).toBeGreaterThan(0);
  expect(
    permissionsPolicy,
    `${label} não deve liberar permissões com wildcard em Permissions-Policy`,
  ).not.toContain('*');
  for (const token of REQUIRED_PERMISSIONS_POLICY_TOKENS) {
    expect(permissionsPolicy, `${label} deve desabilitar ${token} em Permissions-Policy`).toContain(
      token,
    );
  }
}

function validateVercelConfigPayload(rawJson: string, strictAppCsp: string): void {
  const parsed = JSON.parse(rawJson) as VercelConfigDocument;
  expect(parsed && typeof parsed === 'object' && !Array.isArray(parsed)).toBe(true);
  expect('routes' in parsed, 'vercel.json não deve usar a propriedade legada routes').toBe(false);
  expect(
    parsed.buildCommand,
    'vercel.json deve configurar buildCommand como npm run build:app',
  ).toBe('npm run build:app');
  expect(parsed.outputDirectory, 'vercel.json deve configurar outputDirectory como dist-app').toBe(
    'dist-app',
  );

  expect(Array.isArray(parsed.rewrites), 'vercel.json deve declarar rewrites SPA').toBe(true);
  const rewrites = (parsed.rewrites ?? []) as VercelRewriteRule[];
  const hasSpaRewrite = rewrites.some(
    (rule) =>
      typeof rule.source === 'string' &&
      rule.source.startsWith('/') &&
      rule.destination === '/index.html',
  );
  expect(hasSpaRewrite, 'vercel.json deve incluir rewrite SPA para /index.html').toBe(true);

  expect(Array.isArray(parsed.headers), 'vercel.json deve declarar cabeçalhos de segurança').toBe(
    true,
  );
  const headerRules = (parsed.headers ?? []) as VercelHeaderRule[];
  const catchAllRule = headerRules.find((rule) => rule.source === '/(.*)');
  expect(
    catchAllRule,
    'vercel.json deve declarar regra de cabeçalhos de segurança para /(.*)',
  ).toBeDefined();

  const headerMap = new Map<string, string>();
  for (const entry of (catchAllRule?.headers ?? []) as VercelHeaderEntry[]) {
    if (typeof entry.key === 'string' && typeof entry.value === 'string') {
      headerMap.set(entry.key.toLowerCase(), entry.value);
    }
  }
  assertRequiredDeployHeaders(headerMap, strictAppCsp, 'arkhe-ui/vercel.json');
}

function validateCloudflareHeadersPayload(
  rawHeaders: string,
  strictAppCsp: string,
  label: string,
): void {
  const sections = parseCloudflareHeaders(rawHeaders);
  const catchAllHeaders = sections.get('/*');
  expect(catchAllHeaders, `${label} deve declarar seção global /*`).toBeDefined();
  assertRequiredDeployHeaders(catchAllHeaders ?? new Map<string, string>(), strictAppCsp, label);
}

describe('Contrato de deploy web dedicado (Vercel e Cloudflare Pages/Workers)', () => {
  it('valida arkhe-ui/vercel.json com buildCommand, outputDirectory dist-app, rewrites SPA sem routes legado e paridade estrita de CSP/headers', () => {
    expect(existsSync(VERCEL_CONFIG_PATH), 'arkhe-ui/vercel.json deve existir').toBe(true);
    const strictAppCsp = extractStrictAppCsp();
    const rawJson = readFileSync(VERCEL_CONFIG_PATH, 'utf8');
    validateVercelConfigPayload(rawJson, strictAppCsp);
  });

  it('valida arkhe-ui/public/_headers com os mesmos headers de segurança e paridade estrita de CSP para Cloudflare Pages/Workers', () => {
    expect(existsSync(CLOUDFLARE_HEADERS_PATH), 'arkhe-ui/public/_headers deve existir').toBe(true);
    const strictAppCsp = extractStrictAppCsp();
    const rawHeaders = readFileSync(CLOUDFLARE_HEADERS_PATH, 'utf8');
    validateCloudflareHeadersPayload(rawHeaders, strictAppCsp, 'arkhe-ui/public/_headers');
  });

  it('garante que o build de produção de vite.config.app.ts (npm run build:app) emite _headers em dist-app/_headers com todas as diretivas críticas', async () => {
    const pkg = JSON.parse(readFileSync(PACKAGE_JSON_PATH, 'utf8')) as {
      scripts?: Record<string, string>;
    };
    expect(pkg.scripts?.['build:app']).toContain('vite build --config vite.config.app.ts');

    const resolvedConfig = await resolveConfig(
      { configFile: VITE_APP_CONFIG_PATH, mode: 'production' },
      'build',
    );
    expect(resolvedConfig.build.outDir).toBe('dist-app');
    expect(resolvedConfig.publicDir).toBe(join(UI_ROOT, 'public'));
    expect(resolvedConfig.build.copyPublicDir).toBe(true);

    const strictAppCsp = extractStrictAppCsp();
    const sourceHeaders = readFileSync(CLOUDFLARE_HEADERS_PATH, 'utf8');

    const tempRoot = mkdtempSync(join(tmpdir(), 'arkhe-ui-deploy-headers-'));
    try {
      const probeHtmlPath = join(tempRoot, 'index.html');
      const probeOutDir = join(tempRoot, 'dist-app');
      writeFileSync(
        probeHtmlPath,
        '<!doctype html><html lang="pt-BR"><head><title>Probe</title></head><body></body></html>',
        'utf8',
      );

      await build({
        configFile: false,
        logLevel: 'silent',
        root: tempRoot,
        publicDir: resolvedConfig.publicDir,
        build: {
          outDir: probeOutDir,
          emptyOutDir: true,
          copyPublicDir: resolvedConfig.build.copyPublicDir,
          rollupOptions: {
            input: probeHtmlPath,
          },
        },
      });

      const emittedHeadersPath = join(probeOutDir, '_headers');
      expect(
        existsSync(emittedHeadersPath),
        'Build Vite de vite.config.app.ts deve emitir _headers no diretório de saída dist-app/',
      ).toBe(true);
      const emittedHeaders = readFileSync(emittedHeadersPath, 'utf8');
      expect(emittedHeaders).toBe(sourceHeaders);
      validateCloudflareHeadersPayload(emittedHeaders, strictAppCsp, 'dist-app/_headers (emitido)');
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }

    if (existsSync(DIST_APP_DIR)) {
      expect(
        existsSync(DIST_APP_HEADERS_PATH),
        'dist-app/_headers deve existir após npm run build:app',
      ).toBe(true);
      const distHeaders = readFileSync(DIST_APP_HEADERS_PATH, 'utf8');
      expect(distHeaders).toBe(sourceHeaders);
      validateCloudflareHeadersPayload(distHeaders, strictAppCsp, 'arkhe-ui/dist-app/_headers');
    }
  });

  it('falha fechado (fail-closed) se vercel.json reintroduzir routes legado ou enfraquecer diretivas críticas de CSP/headers', () => {
    const strictAppCsp = extractStrictAppCsp();
    const validRaw = readFileSync(VERCEL_CONFIG_PATH, 'utf8');
    const validDoc = JSON.parse(validRaw) as VercelConfigDocument;

    const withLegacyRoutes = JSON.stringify({
      ...validDoc,
      routes: [{ src: '/(.*)', dest: '/index.html' }],
    });
    expect(() => validateVercelConfigPayload(withLegacyRoutes, strictAppCsp)).toThrow();

    const withoutWasmEval = validRaw.replace(" 'wasm-unsafe-eval'", '');
    expect(() => validateVercelConfigPayload(withoutWasmEval, strictAppCsp)).toThrow();

    const withoutTrustedTypes = validRaw.replace('; trusted-types arkhe-verify-worker', '');
    expect(() => validateVercelConfigPayload(withoutTrustedTypes, strictAppCsp)).toThrow();

    const withoutHsts = validRaw.replace(
      'max-age=63072000; includeSubDomains; preload',
      'max-age=0',
    );
    expect(() => validateVercelConfigPayload(withoutHsts, strictAppCsp)).toThrow();
  });

  it('falha fechado (fail-closed) se _headers remover ou enfraquecer diretivas críticas de CSP ou cabeçalhos de segurança', () => {
    const strictAppCsp = extractStrictAppCsp();
    const validHeaders = readFileSync(CLOUDFLARE_HEADERS_PATH, 'utf8');

    const withoutWorkerSrc = validHeaders.replace("worker-src 'self'; ", '');
    expect(() =>
      validateCloudflareHeadersPayload(withoutWorkerSrc, strictAppCsp, 'mutado'),
    ).toThrow();

    const withoutFrameDeny = validHeaders.replace(
      'X-Frame-Options: DENY',
      'X-Frame-Options: SAMEORIGIN',
    );
    expect(() =>
      validateCloudflareHeadersPayload(withoutFrameDeny, strictAppCsp, 'mutado'),
    ).toThrow();

    const withoutCatchAll = validHeaders.replace('/*', '/assets/*');
    expect(() =>
      validateCloudflareHeadersPayload(withoutCatchAll, strictAppCsp, 'mutado'),
    ).toThrow();
  });
});
