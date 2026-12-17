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

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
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
 * Lê NEXT_PUBLIC_ARKHE_*_URL quando nenhum override explícito é informado.
 */
export function resolveSurfaceUrls(
  overrides: SurfaceUrlOverrides = {},
): Record<ArkheSurfaceId, string> {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const env = proc?.env ?? {};
  return {
    core: trimTrailingSlash(
      overrides.core || env.NEXT_PUBLIC_ARKHE_CORE_URL || DEFAULT_SURFACE_URLS.core,
    ),
    enterprise: trimTrailingSlash(
      overrides.enterprise ||
        env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
        DEFAULT_SURFACE_URLS.enterprise,
    ),
    govtech: trimTrailingSlash(
      overrides.govtech || env.NEXT_PUBLIC_ARKHE_GOVTECH_URL || DEFAULT_SURFACE_URLS.govtech,
    ),
  };
}

export function getArkheSurfaces(overrides?: SurfaceUrlOverrides): readonly ArkheSurfaceLink[] {
  const urls = resolveSurfaceUrls(overrides);
  return [
    {
      id: 'core',
      name: 'Arkhe-Intra Core',
      description: 'Núcleo de documentos e evidências',
      href: urls.core,
    },
    {
      id: 'enterprise',
      name: 'Arkhe Enterprise',
      description: 'Governança e conformidade corporativa',
      href: urls.enterprise,
    },
    {
      id: 'govtech',
      name: 'Arkhe GovTech',
      description: 'Conformidade e operações públicas',
      href: urls.govtech,
    },
  ];
}
