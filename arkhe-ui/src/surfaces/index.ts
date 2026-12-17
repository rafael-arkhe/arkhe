import type { MessageCatalog } from '../i18n/types';

export type ArkheSurfaceId = 'core' | 'enterprise' | 'govtech';

export interface ArkheSurfaceLink {
  readonly id: ArkheSurfaceId;
  readonly name: string;
  readonly description: string;
  readonly href: string;
}

export type ResolvedSurfaceUrls = Record<ArkheSurfaceId, string | null>;

export interface SurfaceUrlOverrides {
  core?: string | null;
  enterprise?: string | null;
  govtech?: string | null;
}

export interface ResolveSurfaceUrlsOptions {
  readonly allowLocalhostFallback?: boolean;
  readonly hostname?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export interface GetArkheSurfacesOptions extends ResolveSurfaceUrlsOptions {
  readonly surfaces?: MessageCatalog['surfaces'];
}

export const SURFACES: readonly ArkheSurfaceId[] = Object.freeze(['core', 'enterprise', 'govtech']);

export const DEFAULT_SURFACE_URLS: Readonly<Record<ArkheSurfaceId, string>> = Object.freeze({
  core: 'http://127.0.0.1:3003',
  enterprise: 'http://127.0.0.1:3004',
  govtech: 'http://127.0.0.1:3012',
});

const DEFAULT_SURFACE_COPY: MessageCatalog['surfaces'] = {
  core: {
    name: 'Arkhe-Intra Core',
    description: 'Núcleo de documentos e evidências',
  },
  enterprise: {
    name: 'Arkhe Enterprise',
    description: 'Governança e conformidade corporativa',
  },
  govtech: {
    name: 'Arkhe GovTech',
    description: 'Conformidade e operações públicas',
  },
};

const LOCALHOST_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

const SURFACE_ENV_KEYS: Readonly<Record<ArkheSurfaceId, readonly [string, string]>> = Object.freeze(
  {
    core: ['NEXT_PUBLIC_ARKHE_CORE_URL', 'VITE_ARKHE_CORE_URL'],
    enterprise: ['NEXT_PUBLIC_ARKHE_ENTERPRISE_URL', 'VITE_ARKHE_ENTERPRISE_URL'],
    govtech: ['NEXT_PUBLIC_ARKHE_GOVTECH_URL', 'VITE_ARKHE_GOVTECH_URL'],
  },
);

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

function normalizeUrl(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimTrailingSlash(trimmed);
}

/**
 * Verifica se o hostname corresponde a um ambiente local (loopback).
 */
export function isLocalhostHostname(hostname: string | undefined): boolean {
  if (!hostname) return false;
  const normalized = hostname.trim().toLowerCase();
  return LOCALHOST_HOSTNAMES.has(normalized) || normalized.endsWith('.localhost');
}

function readRuntimeEnv(
  explicitEnv?: Readonly<Record<string, string | undefined>>,
): Readonly<Record<string, string | undefined>> {
  if (explicitEnv) return explicitEnv;
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const metaEnv = (import.meta as ImportMeta & { env?: Record<string, string | undefined> }).env;
  if (proc?.env && metaEnv) {
    return { ...metaEnv, ...proc.env };
  }
  return proc?.env ?? metaEnv ?? {};
}

function resolveHostname(explicitHostname?: string): string | undefined {
  if (typeof explicitHostname === 'string') return explicitHostname;
  if (typeof window !== 'undefined' && typeof window.location?.hostname === 'string') {
    return window.location.hostname;
  }
  return undefined;
}

/**
 * Resolve a superfície Arkhe a partir de um caminho de rota.
 */
export function resolveSurfaceFromPathname(pathname: string): ArkheSurfaceId {
  const normalized = pathname.trim().toLowerCase();
  if (normalized === '/enterprise' || normalized.startsWith('/enterprise/')) {
    return 'enterprise';
  }
  if (normalized === '/govtech' || normalized.startsWith('/govtech/')) {
    return 'govtech';
  }
  return 'core';
}

/**
 * Resolve as URLs base das três aplicações web independentes do ecossistema Arkhe.
 * Lê NEXT_PUBLIC_ARKHE_*_URL e VITE_ARKHE_*_URL quando nenhum override explícito é informado.
 * Mantém fallback de loopback (127.0.0.1) somente em localhost ou quando habilitado explicitamente;
 * fora de localhost, superfícies não configuradas retornam `null`.
 */
export function resolveSurfaceUrls(
  overrides: SurfaceUrlOverrides = {},
  options: ResolveSurfaceUrlsOptions = {},
): ResolvedSurfaceUrls {
  const env = readRuntimeEnv(options.env);
  const allowLocalhostFallback =
    typeof options.allowLocalhostFallback === 'boolean'
      ? options.allowLocalhostFallback
      : isLocalhostHostname(resolveHostname(options.hostname));

  const resolveSingle = (id: ArkheSurfaceId): string | null => {
    if (overrides[id] === null) return null;
    const explicit = normalizeUrl(overrides[id]);
    if (explicit) return explicit;
    const [nextKey, viteKey] = SURFACE_ENV_KEYS[id];
    const fromEnv = normalizeUrl(env[nextKey]) ?? normalizeUrl(env[viteKey]);
    if (fromEnv) return fromEnv;
    return allowLocalhostFallback ? DEFAULT_SURFACE_URLS[id] : null;
  };

  return {
    core: resolveSingle('core'),
    enterprise: resolveSingle('enterprise'),
    govtech: resolveSingle('govtech'),
  };
}

export function getArkheSurfaces(
  overrides?: SurfaceUrlOverrides,
  options?: GetArkheSurfacesOptions,
): readonly ArkheSurfaceLink[] {
  const urls = resolveSurfaceUrls(overrides, options);
  const copy = options?.surfaces ?? DEFAULT_SURFACE_COPY;
  const links: ArkheSurfaceLink[] = [];
  for (const id of SURFACES) {
    const href = urls[id];
    if (!href) continue;
    links.push({
      id,
      name: copy[id].name,
      description: copy[id].description,
      href,
    });
  }
  return links;
}
