import type { MessageCatalog } from '../i18n/types';

export type ArkheSurfaceId = 'core' | 'enterprise' | 'govtech';

export interface ArkheSurfaceLink {
  readonly id: ArkheSurfaceId;
  readonly name: string;
  readonly description: string;
  readonly href: string;
}

export interface SurfaceDescriptions {
  readonly core: string;
  readonly enterprise: string;
  readonly govtech: string;
}

export interface SurfaceUrlOverrides {
  core?: string | null;
  enterprise?: string | null;
  govtech?: string | null;
}

export interface ResolveSurfaceUrlsOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export interface GetArkheSurfacesOptions extends ResolveSurfaceUrlsOptions {
  readonly surfaces?: MessageCatalog['surfaces'];
  readonly descriptions?: Partial<SurfaceDescriptions>;
}

export type ResolvedSurfaceUrls = Partial<Record<ArkheSurfaceId, string>>;

export const SURFACES: readonly ArkheSurfaceId[] = Object.freeze(['core', 'enterprise', 'govtech']);

export const USF_STUDIO_MODE_PARAM = 'mode=usf-studio';

/**
 * Constrói a URL canônica do modo **USF P7 · Unified Studio** (`?mode=usf-studio`),
 * preservando eventuais parâmetros de consulta existentes e aceitando visão opcional.
 */
export function buildUsfStudioUrl(baseUrl = '', view?: string): string {
  const trimmedBase = baseUrl.trim();
  const [pathPart, queryPart = ''] = trimmedBase.split('?');
  const params = new URLSearchParams(queryPart);
  params.set('mode', 'usf-studio');
  if (view && view.trim() !== '') {
    params.set('usfView', view.trim());
  }
  const serialized = params.toString();
  return `${pathPart}?${serialized}`;
}

/**
 * Verifica se a query string aponta explicitamente para o modo `usf-studio`.
 */
export function isUsfStudioSearch(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get('mode') === 'usf-studio';
}

export const DEFAULT_SURFACE_DESCRIPTIONS: Readonly<SurfaceDescriptions> = Object.freeze({
  core: 'Núcleo de documentos e evidências',
  enterprise: 'Governança e conformidade corporativa',
  govtech: 'Conformidade e operações públicas',
});

const DEFAULT_SURFACE_COPY: MessageCatalog['surfaces'] = {
  core: {
    name: 'Arkhe-Intra Core',
    description: DEFAULT_SURFACE_DESCRIPTIONS.core,
  },
  enterprise: {
    name: 'Arkhe Enterprise',
    description: DEFAULT_SURFACE_DESCRIPTIONS.enterprise,
  },
  govtech: {
    name: 'Arkhe GovTech',
    description: DEFAULT_SURFACE_DESCRIPTIONS.govtech,
  },
};

const LOCALHOST_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const RFC6761_LOCALHOST_SUBDOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+localhost$/;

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

function normalizeUrl(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed === '' ? undefined : trimTrailingSlash(trimmed);
}

/**
 * Verifica se o hostname corresponde a um ambiente local (loopback).
 */
export function isLocalhostHostname(hostname: string | undefined): boolean {
  if (!hostname) return false;
  const normalized = hostname.trim().toLowerCase();
  return LOCALHOST_HOSTNAMES.has(normalized) || RFC6761_LOCALHOST_SUBDOMAIN_RE.test(normalized);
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
 * Resolve as URLs base das aplicações web configuradas do ecossistema Arkhe.
 * Retorna apenas superfícies com override explícito ou variáveis de ambiente
 * `NEXT_PUBLIC_ARKHE_*_URL` / `VITE_ARKHE_*_URL`.
 */
export function resolveSurfaceUrls(
  overrides: SurfaceUrlOverrides = {},
  options: ResolveSurfaceUrlsOptions = {},
): ResolvedSurfaceUrls {
  const env = readRuntimeEnv(options.env);
  const resolved: ResolvedSurfaceUrls = {};
  for (const id of SURFACES) {
    if (overrides[id] === null) continue;
    const explicit = normalizeUrl(overrides[id]);
    const [nextKey, viteKey] = SURFACE_ENV_KEYS[id];
    const raw = explicit ?? normalizeUrl(env[nextKey]) ?? normalizeUrl(env[viteKey]);
    if (raw) {
      resolved[id] = raw;
    }
  }
  return resolved;
}

function isGetArkheSurfacesOptions(
  value: GetArkheSurfacesOptions | Partial<SurfaceDescriptions> | undefined,
): value is GetArkheSurfacesOptions {
  if (!value) return false;
  return 'surfaces' in value || 'descriptions' in value || 'env' in value;
}

export function getArkheSurfaces(
  overrides?: SurfaceUrlOverrides,
  optionsOrDescriptions?: GetArkheSurfacesOptions | Partial<SurfaceDescriptions>,
): readonly ArkheSurfaceLink[] {
  const options = isGetArkheSurfacesOptions(optionsOrDescriptions)
    ? optionsOrDescriptions
    : undefined;
  const descriptions = options
    ? options.descriptions
    : (optionsOrDescriptions as Partial<SurfaceDescriptions> | undefined);
  const urls = resolveSurfaceUrls(overrides, options);
  const copy = options?.surfaces ?? DEFAULT_SURFACE_COPY;
  const links: ArkheSurfaceLink[] = [];
  for (const id of SURFACES) {
    const href = urls[id];
    if (!href) continue;
    links.push({
      id,
      name: copy[id].name,
      description: descriptions?.[id] ?? copy[id].description,
      href,
    });
  }
  return links;
}
