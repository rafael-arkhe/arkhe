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
  core?: string;
  enterprise?: string;
  govtech?: string;
}

export type ResolvedSurfaceUrls = Partial<Record<ArkheSurfaceId, string>>;

export const SURFACES: readonly ArkheSurfaceId[] = Object.freeze(['core', 'enterprise', 'govtech']);

export const DEFAULT_SURFACE_DESCRIPTIONS: Readonly<SurfaceDescriptions> = Object.freeze({
  core: 'Núcleo de documentos e evidências',
  enterprise: 'Governança e conformidade corporativa',
  govtech: 'Conformidade e operações públicas',
});

const SURFACE_NAMES: Readonly<Record<ArkheSurfaceId, string>> = Object.freeze({
  core: 'Arkhe-Intra Core',
  enterprise: 'Arkhe Enterprise',
  govtech: 'Arkhe GovTech',
});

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

function readConfiguredEnvUrl(nextKey: string, viteKey: string): string | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const procEnv = proc?.env ?? {};
  const metaEnv =
    (import.meta as { env?: Record<string, string | undefined> }).env ??
    ({} as Record<string, string | undefined>);
  const candidate =
    procEnv[nextKey] ?? procEnv[viteKey] ?? metaEnv[viteKey] ?? metaEnv[nextKey] ?? undefined;
  const trimmed = candidate?.trim();
  return trimmed ? trimmed : undefined;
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
export function resolveSurfaceUrls(overrides: SurfaceUrlOverrides = {}): ResolvedSurfaceUrls {
  const resolved: ResolvedSurfaceUrls = {};
  for (const id of SURFACES) {
    const [nextKey, viteKey] = SURFACE_ENV_KEYS[id];
    const override = overrides[id]?.trim();
    const raw = override || readConfiguredEnvUrl(nextKey, viteKey);
    if (raw) {
      resolved[id] = trimTrailingSlash(raw);
    }
  }
  return resolved;
}

export function getArkheSurfaces(
  overrides?: SurfaceUrlOverrides,
  descriptions?: Partial<SurfaceDescriptions>,
): readonly ArkheSurfaceLink[] {
  const urls = resolveSurfaceUrls(overrides);
  const links: ArkheSurfaceLink[] = [];
  for (const id of SURFACES) {
    const href = urls[id];
    if (!href) continue;
    links.push({
      id,
      name: SURFACE_NAMES[id],
      description: descriptions?.[id] ?? DEFAULT_SURFACE_DESCRIPTIONS[id],
      href,
    });
  }
  return links;
}
