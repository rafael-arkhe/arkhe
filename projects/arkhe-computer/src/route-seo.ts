export const SITE_ORIGIN = "https://arkhe.computer";

export interface RouteSeoEntry {
  readonly path: string;
  readonly navLabel: string;
  readonly title: string;
  readonly description: string;
  readonly canonical: string | null;
  readonly robots: "index, follow" | "noindex, nofollow";
  readonly changefreq: "daily" | "weekly" | "monthly";
  readonly priority: string;
}

export const ROUTE_SEO_ENTRIES: readonly RouteSeoEntry[] = [
  {
    path: "/",
    navLabel: "Início",
    title: "Arkhe Computer | Portal Verificável do Ecossistema Arkhe",
    description:
      "Portal oficial arkhe.computer: arquitetura verificável dos 5 repositórios do ecossistema Arkhe (USF P7, Checklist AGI 48/48, AGIEVM, PQC, Arkhe-OS e RBB).",
    canonical: `${SITE_ORIGIN}/`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "1.0",
  },
  {
    path: "/platform",
    navLabel: "Plataforma",
    title: "Plataforma e Camadas Arquiteturais | Arkhe Computer",
    description:
      "Visão estrutural das 5 camadas arquiteturais do ecossistema Arkhe, de provas formais Lean 4 até interoperabilidade institucional na RBB.",
    canonical: `${SITE_ORIGIN}/platform`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.9",
  },
  {
    path: "/system",
    navLabel: "Sistema",
    title: "Substrato Soberano e Sistema | Arkhe Computer",
    description:
      "Integração entre o núcleo constitucional rafael-arkhe/arkhe, o sistema operacional soberano arkhe-os e a pesquisa empírica em quadratic-agi.",
    canonical: `${SITE_ORIGIN}/system`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.8",
  },
  {
    path: "/chain",
    navLabel: "Chain",
    title: "Arkhe-Chain, AGIEVM e PQC | Arkhe Computer",
    description:
      "Consenso, AGIEVM, criptografia pós-quântica (PQC), Checklist AGI Verificável 48/48 (100%) e transparência operacional em Rattle M1-A.",
    canonical: `${SITE_ORIGIN}/chain`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.9",
  },
  {
    path: "/usf",
    navLabel: "USF P7",
    title: "Painel Verificável USF P7 (F0–F12) | Arkhe Computer",
    description:
      "Matriz normativa AC-01..AC-16 (UsfAcMatrixTelemetryV1), 25/25 laboratórios reais LAB-01..LAB-25 e fronteira fail-closed somente leitura.",
    canonical: `${SITE_ORIGIN}/usf`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.9",
  },
  {
    path: "/governance",
    navLabel: "Governança",
    title: "Governança e Garantia (Workbench) | Arkhe Computer",
    description:
      "Validação determinística fail-closed para AACA, RED-ARKHE P9–P12 e Model Registry L2 com disciplina tau e digest RFC 8785 JCS.",
    canonical: `${SITE_ORIGIN}/governance`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.9",
  },
  {
    path: "/lab",
    navLabel: "Lab",
    title: "Experiment Lab e Cognitive Runtime | Arkhe Computer",
    description:
      "Auditoria determinística fail-closed para protocolos ACAL multi-seed, traços ASM de working memory e linhagem Data Foundry com digest RFC 8785 JCS.",
    canonical: `${SITE_ORIGIN}/lab`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.9",
  },
  {
    path: "/network",
    navLabel: "Rede",
    title: "Rede e Conectividade (Browser Node P6) | Arkhe Computer",
    description:
      "Painel verificável do Browser Node P6 com identidade DID:key Ed25519 não-extraível em IndexedDB, relays P2 autenticados e métricas reais sem mocks.",
    canonical: `${SITE_ORIGIN}/network`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.8",
  },
  {
    path: "/verify",
    navLabel: "Verificar",
    title: "Verificação Fail-Closed Devnet | Arkhe Computer",
    description:
      "Inspeção determinística de artefatos via /api/chain-inspect e verificação somente leitura restrita à Solana Devnet via /api/verify e /api/rpc.",
    canonical: `${SITE_ORIGIN}/verify`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.8",
  },
  {
    path: "/creator",
    navLabel: "Creator",
    title: "Arkhe Creator (PROPOSED · Devnet) | Arkhe Computer",
    description:
      "Preparação e revisão pré-assinatura para Solana Devnet com fronteira explícita de capacidade, sem custódia server-side e zero transações simuladas.",
    canonical: `${SITE_ORIGIN}/creator`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.7",
  },
  {
    path: "/developers",
    navLabel: "Desenvolvedores",
    title: "Desenvolvedores e APIs Públicas | Arkhe Computer",
    description:
      "Contratos públicos de API serverless v2 do portal arkhe.computer com política fail-closed, limites de confiança e cabeçalhos de segurança estritos.",
    canonical: `${SITE_ORIGIN}/developers`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.8",
  },
  {
    path: "/docs",
    navLabel: "Documentação",
    title: "Documentação e Limites de Confiança | Arkhe Computer",
    description:
      "Documentação técnica dos limites de confiança, contratos de API v2 e garantias fail-closed do ecossistema verificável Arkhe Computer.",
    canonical: `${SITE_ORIGIN}/docs`,
    robots: "index, follow",
    changefreq: "weekly",
    priority: "0.8",
  },
  {
    path: "/status",
    navLabel: "Status",
    title: "Status Operacional e Gates | Arkhe Computer",
    description:
      "Saúde operacional da plataforma arkhe.computer, estado dos 5 repositórios conectados e situação atual dos gates de release.",
    canonical: `${SITE_ORIGIN}/status`,
    robots: "index, follow",
    changefreq: "daily",
    priority: "0.8",
  },
] as const;

export const NOT_FOUND_ROUTE_SEO: RouteSeoEntry = {
  path: "/404",
  navLabel: "Não encontrada",
  title: "Página não encontrada (404) | Arkhe Computer",
  description:
    "A rota solicitada não faz parte do portal verificável arkhe.computer. Retorne à página inicial para explorar os repositórios e APIs.",
  canonical: null,
  robots: "noindex, nofollow",
  changefreq: "monthly",
  priority: "0.1",
};

export interface RouteSeoMetadata {
  readonly title: string;
  readonly description: string;
  readonly canonical: string | null;
  readonly robots: "index, follow" | "noindex, nofollow";
}

function toRouteSeoMetadata(entry: RouteSeoEntry): RouteSeoMetadata {
  return {
    title: entry.title,
    description: entry.description,
    canonical: entry.canonical,
    robots: entry.robots,
  };
}

export const ROUTE_SEO_MAP: Readonly<Record<string, RouteSeoEntry>> = Object.fromEntries(
  ROUTE_SEO_ENTRIES.map((entry) => [entry.path, entry]),
);

export const ROUTE_SEO_METADATA: Readonly<Record<string, RouteSeoMetadata>> = Object.fromEntries(
  ROUTE_SEO_ENTRIES.map((entry) => [entry.path, toRouteSeoMetadata(entry)]),
);

export const NOT_FOUND_SEO_METADATA: RouteSeoMetadata = toRouteSeoMetadata(NOT_FOUND_ROUTE_SEO);

export function normalizeRoutePath(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  const trimmed = pathname.trim();
  const withLeadingSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const withoutIndexHtml = withLeadingSlash.replace(/\/index\.html$/i, "") || "/";
  return withoutIndexHtml.replace(/\/+$/, "") || "/";
}

export function getRouteSeo(pathname: string): RouteSeoEntry {
  const normalized = normalizeRoutePath(pathname);
  return ROUTE_SEO_MAP[normalized] ?? NOT_FOUND_ROUTE_SEO;
}

export function resolveRouteSeoMetadata(pathname: string): RouteSeoMetadata {
  const normalized = normalizeRoutePath(pathname);
  return ROUTE_SEO_METADATA[normalized] ?? NOT_FOUND_SEO_METADATA;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function replaceRequiredTag(
  html: string,
  pattern: RegExp,
  replacement: string,
  tagLabel: string,
): string {
  if (!pattern.test(html)) {
    throw new Error(`FAIL_CLOSED: tag obrigatória ausente no template HTML (${tagLabel}).`);
  }
  return html.replace(pattern, () => replacement);
}

export function renderRouteSeoHtml(templateHtml: string, seo: RouteSeoEntry): string {
  const safeTitle = escapeHtml(seo.title);
  const safeDescription = escapeHtml(seo.description);
  const safeRobots = escapeHtml(seo.robots);
  const safeCanonical = seo.canonical ? escapeHtml(seo.canonical) : null;

  let output = templateHtml;

  output = replaceRequiredTag(
    output,
    /<title>[\s\S]*?<\/title>/i,
    `<title>${safeTitle}</title>`,
    "<title>",
  );
  output = replaceRequiredTag(
    output,
    /<meta\b[^>]*\bname=["']description["'][^>]*\/?>/i,
    `<meta name="description" content="${safeDescription}" />`,
    'meta[name="description"]',
  );
  const robotsTag = `<meta name="robots" content="${safeRobots}" />`;
  const robotsPattern = /<meta\b[^>]*\bname=["']robots["'][^>]*\/?>/i;
  if (robotsPattern.test(output)) {
    output = output.replace(robotsPattern, () => robotsTag);
  } else {
    output = replaceRequiredTag(
      output,
      /(<meta\b[^>]*\bname=["']description["'][^>]*\/?>)/i,
      `<meta name="description" content="${safeDescription}" />\n    ${robotsTag}`,
      'meta[name="description"]',
    );
  }

  const canonicalPattern = /[ \t]*<link\b[^>]*\brel=["']canonical["'][^>]*\/?>\r?\n?/i;
  if (safeCanonical !== null) {
    output = replaceRequiredTag(
      output,
      /<link\b[^>]*\brel=["']canonical["'][^>]*\/?>/i,
      `<link rel="canonical" href="${safeCanonical}" />`,
      'link[rel="canonical"]',
    );
  } else {
    output = output.replace(canonicalPattern, "");
  }
  output = replaceRequiredTag(
    output,
    /<meta\b[^>]*\bproperty=["']og:title["'][^>]*\/?>/i,
    `<meta property="og:title" content="${safeTitle}" />`,
    'meta[property="og:title"]',
  );
  output = replaceRequiredTag(
    output,
    /<meta\b[^>]*\bproperty=["']og:description["'][^>]*\/?>/i,
    `<meta property="og:description" content="${safeDescription}" />`,
    'meta[property="og:description"]',
  );
  const ogUrlPattern = /[ \t]*<meta\b[^>]*\bproperty=["']og:url["'][^>]*\/?>\r?\n?/i;
  if (safeCanonical !== null) {
    output = replaceRequiredTag(
      output,
      /<meta\b[^>]*\bproperty=["']og:url["'][^>]*\/?>/i,
      `<meta property="og:url" content="${safeCanonical}" />`,
      'meta[property="og:url"]',
    );
  } else {
    output = output.replace(ogUrlPattern, "");
  }
  output = replaceRequiredTag(
    output,
    /<meta\b[^>]*\bname=["']twitter:title["'][^>]*\/?>/i,
    `<meta name="twitter:title" content="${safeTitle}" />`,
    'meta[name="twitter:title"]',
  );
  output = replaceRequiredTag(
    output,
    /<meta\b[^>]*\bname=["']twitter:description["'][^>]*\/?>/i,
    `<meta name="twitter:description" content="${safeDescription}" />`,
    'meta[name="twitter:description"]',
  );

  const jsonLdPattern =
    /(<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>)([\s\S]*?)(<\/script>)/i;
  const jsonLdMatch = output.match(jsonLdPattern);
  if (!jsonLdMatch) {
    throw new Error(
      'FAIL_CLOSED: tag obrigatória ausente no template HTML (script[type="application/ld+json"]).',
    );
  }
  const parsedJsonLd = JSON.parse(jsonLdMatch[2]) as Record<string, unknown>;
  const updatedJsonLd: Record<string, unknown> = {
    ...parsedJsonLd,
    "@context": "https://schema.org",
    "@type": seo.path === "/" ? "WebSite" : "WebPage",
    name: seo.path === "/" ? "Arkhe Computer" : seo.title,
    inLanguage: "pt-BR",
    description: seo.description,
  };
  if (seo.canonical !== null) {
    updatedJsonLd.url = seo.canonical;
  } else {
    delete updatedJsonLd.url;
  }
  const serializedJsonLd = JSON.stringify(updatedJsonLd, null, 2).replace(/</g, "\\u003c");
  output = output.replace(
    jsonLdPattern,
    () => `${jsonLdMatch[1]}\n      ${serializedJsonLd}\n    ${jsonLdMatch[3]}`,
  );

  return output;
}

function upsertMetaTag(
  selector: string,
  attrName: "name" | "property",
  attrValue: string,
  content: string,
): void {
  if (!document.head) return;
  let element = document.querySelector<HTMLMetaElement>(selector);
  if (!element) {
    element = document.createElement("meta");
    element.setAttribute(attrName, attrValue);
    document.head.appendChild(element);
  }
  element.setAttribute("content", content);
}

export function applyRouteSeoToDocument(pathname: string): RouteSeoEntry {
  const seo = getRouteSeo(pathname);
  if (typeof document === "undefined" || !document.head) {
    return seo;
  }

  document.title = seo.title;

  upsertMetaTag('meta[name="description"]', "name", "description", seo.description);
  upsertMetaTag('meta[name="robots"]', "name", "robots", seo.robots);
  upsertMetaTag('meta[property="og:title"]', "property", "og:title", seo.title);
  upsertMetaTag('meta[property="og:description"]', "property", "og:description", seo.description);
  upsertMetaTag('meta[name="twitter:title"]', "name", "twitter:title", seo.title);
  upsertMetaTag('meta[name="twitter:description"]', "name", "twitter:description", seo.description);

  const ogUrlMeta = document.querySelector<HTMLMetaElement>('meta[property="og:url"]');
  if (seo.canonical !== null) {
    upsertMetaTag('meta[property="og:url"]', "property", "og:url", seo.canonical);
  } else if (ogUrlMeta) {
    ogUrlMeta.remove();
  }

  const canonicalLink = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  if (seo.canonical !== null) {
    if (canonicalLink) {
      canonicalLink.setAttribute("href", seo.canonical);
    } else {
      const link = document.createElement("link");
      link.setAttribute("rel", "canonical");
      link.setAttribute("href", seo.canonical);
      document.head.appendChild(link);
    }
  } else if (canonicalLink) {
    canonicalLink.remove();
  }

  return seo;
}
