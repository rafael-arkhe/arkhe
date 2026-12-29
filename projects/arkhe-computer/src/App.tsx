import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ArkheArchitectureResponse,
  ArkheCapabilityRegistry,
  ArkheCapabilityStatus,
  ArkheCapabilitySurfaceId,
  ArkheChainResponse,
  ArkheOverviewResponse,
  ArkheStatusResponse,
} from "../lib/contracts";
import { ApiExplorer } from "./components/ApiExplorer";
import { ArkheVerifyWorkbench } from "./components/ArkheVerifyWorkbench";
import { CreatorPanel } from "./components/CreatorPanel";
import { DevnetVerifyForm } from "./components/DevnetVerifyForm";
import { EcosystemPanel, type BackendHydrationState } from "./components/EcosystemPanel";
import { UsfPanel } from "./components/UsfPanel";
import { VerificationPanel } from "./components/VerificationPanel";
import { SNAPSHOT_UPDATED_AT, TRUST_BOUNDARIES } from "./data/snapshot";
import { applyRouteSeoToDocument, normalizeRoutePath } from "./route-seo";

const NAV_ITEMS = [
  { path: "/", label: "Início" },
  { path: "/platform", label: "Plataforma" },
  { path: "/system", label: "Sistema" },
  { path: "/chain", label: "Chain" },
  { path: "/usf", label: "USF P7" },
  { path: "/verify", label: "Verificar" },
  { path: "/creator", label: "Creator" },
  { path: "/developers", label: "Desenvolvedores" },
  { path: "/docs", label: "Documentação" },
  { path: "/status", label: "Status" },
] as const;

export type PublicRoutePath = (typeof NAV_ITEMS)[number]["path"];

export interface RouteSeoMetadata {
  readonly title: string;
  readonly description: string;
  readonly canonical: string | null;
  readonly robots: "index, follow" | "noindex, follow" | "noindex, nofollow";
}

export const SITE_ORIGIN = "https://arkhe.computer";

export const ROUTE_SEO_METADATA: Record<PublicRoutePath, RouteSeoMetadata> = {
  "/": {
    title: "Arkhe Computer: Portal Verificável do Ecossistema Arkhe",
    description:
      "Portal oficial arkhe.computer: arquitetura verificável dos 5 repositórios do ecossistema Arkhe (USF P7, Checklist AGI 48/48, AGIEVM, PQC, Arkhe-OS e RBB).",
    canonical: `${SITE_ORIGIN}/`,
    robots: "index, follow",
  },
  "/platform": {
    title: "Plataforma e Camadas Arquiteturais | Arkhe Computer",
    description:
      "Visão estrutural das 5 camadas integradas do ecossistema Arkhe: provas formais Lean 4, USF P7, Arkhe-OS, AGIEVM e Rede Blockchain Brasil.",
    canonical: `${SITE_ORIGIN}/platform`,
    robots: "index, follow",
  },
  "/system": {
    title: "Sistema Soberano e Contenção C | Arkhe Computer",
    description:
      "Integração entre o núcleo constitucional rafael-arkhe/arkhe, o sistema operacional soberano arkhe-os e a pesquisa empírica em quadratic-agi.",
    canonical: `${SITE_ORIGIN}/system`,
    robots: "index, follow",
  },
  "/chain": {
    title: "Arkhe Chain: AGIEVM, PQC e Gates | Arkhe Computer",
    description:
      "Consenso, Checklist AGI Verificável 48/48 (100%), roteador PQC SignatureVerifierRouter, Firecracker/Landlock P0 e gates de release da Arkhe Chain.",
    canonical: `${SITE_ORIGIN}/chain`,
    robots: "index, follow",
  },
  "/usf": {
    title: "USF P7: Painel Verificável F0-F12 | Arkhe Computer",
    description:
      "Universal Systems Foundry: matriz normativa AC-01..AC-16, 25/25 laboratórios reais LAB-01..LAB-25 e telemetria fail-closed somente leitura.",
    canonical: `${SITE_ORIGIN}/usf`,
    robots: "index, follow",
  },
  "/verify": {
    title: "Verificação Fail-Closed Devnet | Arkhe Computer",
    description:
      "Inspeção determinística de artefatos via /api/chain-inspect e verificação somente leitura restrita à Solana Devnet via /api/verify e /api/rpc.",
    canonical: `${SITE_ORIGIN}/verify`,
    robots: "index, follow",
  },
  "/creator": {
    title: "Arkhe Creator (PROPOSED · Devnet) | Arkhe Computer",
    description:
      "Preparação e revisão pré-assinatura para Solana Devnet com fronteira explícita de capacidade, sem custódia server-side e zero transações simuladas.",
    canonical: `${SITE_ORIGIN}/creator`,
    robots: "index, follow",
  },
  "/developers": {
    title: "Desenvolvedores e APIs Fail-Closed | Arkhe Computer",
    description:
      "Contratos públicos de API v2, explorador interativo de endpoints serverless, política fail-closed e limites de confiança de arkhe.computer.",
    canonical: `${SITE_ORIGIN}/developers`,
    robots: "index, follow",
  },
  "/docs": {
    title: "Documentação e Limites de Confiança | Arkhe Computer",
    description:
      "Referência técnica dos contratos públicos, cabeçalhos de segurança estritos, limites de confiança e esquema versionado v2 do portal Arkhe.",
    canonical: `${SITE_ORIGIN}/docs`,
    robots: "index, follow",
  },
  "/status": {
    title: "Status Operacional e Gates Atuais | Arkhe Computer",
    description:
      "Saúde operacional da plataforma arkhe.computer, capacidades serverless, 5 repositórios conectados e estado atual dos gates de release.",
    canonical: `${SITE_ORIGIN}/status`,
    robots: "index, follow",
  },
};

export const NOT_FOUND_SEO_METADATA: RouteSeoMetadata = {
  title: "Página não encontrada (404) | Arkhe Computer",
  description:
    "A rota solicitada não existe no portal arkhe.computer. Retorne à página inicial para consultar a arquitetura verificável do ecossistema Arkhe.",
  canonical: null,
  robots: "noindex, nofollow",
};

export function resolveRouteSeoMetadata(pathname: string): RouteSeoMetadata {
  const normalized = normalizePath(pathname);
  if (normalized in ROUTE_SEO_METADATA) {
    return ROUTE_SEO_METADATA[normalized as PublicRoutePath];
  }
  if (normalized === "/creator") {
    return {
      title: "Arkhe Creator (PROPOSED) | Arkhe Computer",
      description:
        "Rota /creator em estado explícito PROPOSED: fluxo de criação e assinatura em Solana Devnet ainda em especificação, sem controles mortos.",
      canonical: `${SITE_ORIGIN}/creator`,
      robots: "noindex, follow",
    };
  }
  return NOT_FOUND_SEO_METADATA;
}

function normalizePath(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  const withoutIndexHtml = pathname.trim().replace(/\/index\.html$/i, "") || "/";
  return withoutIndexHtml.replace(/\/+$/, "") || "/";
}

function upsertMetaTag(
  selector: string,
  attrName: "name" | "property",
  attrValue: string,
  content: string,
): void {
  let tag = document.head.querySelector<HTMLMetaElement>(selector);
  if (!tag) {
    tag = document.createElement("meta");
    tag.setAttribute(attrName, attrValue);
    document.head.appendChild(tag);
  }
  tag.setAttribute("content", content);
}

function syncDocumentHead(meta: RouteSeoMetadata): void {
  if (typeof document === "undefined" || !document.head) {
    return;
  }

  document.title = meta.title;
  upsertMetaTag('meta[name="description"]', "name", "description", meta.description);
  upsertMetaTag('meta[name="robots"]', "name", "robots", meta.robots);

  const existingCanonical = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  if (meta.canonical) {
    if (existingCanonical) {
      existingCanonical.setAttribute("href", meta.canonical);
    } else {
      const link = document.createElement("link");
      link.setAttribute("rel", "canonical");
      link.setAttribute("href", meta.canonical);
      document.head.appendChild(link);
    }
  } else if (existingCanonical) {
    existingCanonical.remove();
  }

  upsertMetaTag('meta[property="og:title"]', "property", "og:title", meta.title);
  upsertMetaTag('meta[property="og:description"]', "property", "og:description", meta.description);
  if (meta.canonical) {
    upsertMetaTag('meta[property="og:url"]', "property", "og:url", meta.canonical);
  }
  upsertMetaTag('meta[name="twitter:title"]', "name", "twitter:title", meta.title);
  upsertMetaTag('meta[name="twitter:description"]', "name", "twitter:description", meta.description);
}

interface BackendResource<T> {
  state: BackendHydrationState;
  data: T | null;
  error: string | null;
}

const INITIAL_RESOURCE = {
  state: "loading" as BackendHydrationState,
  data: null,
  error: null,
};

async function fetchAuthoritativeJson<T extends { schema?: string }>(
  url: string,
  expectedSchema: string,
  signal: AbortSignal,
): Promise<{ ok: true; data: T } | { ok: false; reason: string; degraded?: boolean }> {
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    return {
      ok: false,
      reason: `Navegador offline ao consultar ${url}; estado fail-closed UNAVAILABLE.`,
    };
  }
  try {
    const response = await fetch(url, { method: "GET", signal });
    const contentType = response.headers.get("content-type") || "";
    if (!response.ok || !contentType.includes("application/json")) {
      return {
        ok: false,
        reason: `${url} indisponível (HTTP ${response.status}, ${contentType || "sem JSON"}).`,
      };
    }
    const json = (await response.json()) as T;
    if (!json || json.schema !== expectedSchema) {
      return {
        ok: false,
        reason: `Schema inesperado retornado por ${url} (esperado ${expectedSchema}).`,
      };
    }
    return { ok: true, data: json };
  } catch (error) {
    if (signal.aborted) {
      return { ok: false, reason: "ABORTED" };
    }
    const detail = error instanceof Error && error.message ? error.message : "falha de rede";
    return {
      ok: false,
      reason: `Erro de rede ao consultar ${url} (${detail}).`,
    };
  }
}

function capabilityBadgeClass(status: ArkheCapabilityStatus): string {
  switch (status) {
    case "AVAILABLE":
      return "badge-ok";
    case "UNAVAILABLE":
      return "badge-error";
    case "DEGRADED":
    case "PROPOSED":
    case "UNKNOWN":
      return "badge-warn";
    case "LOCAL_BUILD":
    default:
      return "badge-info";
  }
}

export function App() {
  const [route, setRoute] = useState<string>(() => normalizeRoutePath(window.location.pathname));
  const [overviewRes, setOverviewRes] =
    useState<BackendResource<ArkheOverviewResponse>>(INITIAL_RESOURCE);
  const [architectureRes, setArchitectureRes] =
    useState<BackendResource<ArkheArchitectureResponse>>(INITIAL_RESOURCE);
  const [chainRes, setChainRes] = useState<BackendResource<ArkheChainResponse>>(INITIAL_RESOURCE);
  const [statusRes, setStatusRes] =
    useState<BackendResource<ArkheStatusResponse>>(INITIAL_RESOURCE);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const onPopState = () => setRoute(normalizeRoutePath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    applyRouteSeoToDocument(route);
    syncDocumentHead(resolveRouteSeoMetadata(route));
  }, [route]);

  const hydrateBackend = useCallback(async (activeRoute: string) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const needOverview = activeRoute === "/" || activeRoute === "/developers" || activeRoute === "/docs";
    const needArchitecture = activeRoute === "/platform" || activeRoute === "/system";
    const needChain = activeRoute === "/" || activeRoute === "/chain" || activeRoute === "/status";
    const needStatus =
      activeRoute === "/" ||
      activeRoute === "/status" ||
      activeRoute === "/creator" ||
      activeRoute === "/verify" ||
      activeRoute === "/chain";

    if (needOverview) setOverviewRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needArchitecture) setArchitectureRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needChain) setChainRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needStatus) setStatusRes((prev) => ({ ...prev, state: "loading", error: null }));

    const tasks: Array<Promise<void>> = [];

    if (needOverview) {
      tasks.push(
        fetchAuthoritativeJson<ArkheOverviewResponse>(
          "/api/overview",
          "arkhe.overview.v2",
          controller.signal,
        ).then((res) => {
          if (controller.signal.aborted) return;
          if (res.ok) {
            setOverviewRes({ state: "live", data: res.data, error: null });
          } else if (res.reason !== "ABORTED") {
            setOverviewRes({ state: "unavailable", data: null, error: res.reason });
          }
        }),
      );
    }

    if (needArchitecture) {
      tasks.push(
        fetchAuthoritativeJson<ArkheArchitectureResponse>(
          "/api/architecture?view=full",
          "arkhe.architecture.v2",
          controller.signal,
        ).then((res) => {
          if (controller.signal.aborted) return;
          if (res.ok) {
            setArchitectureRes({ state: "live", data: res.data, error: null });
          } else if (res.reason !== "ABORTED") {
            setArchitectureRes({ state: "unavailable", data: null, error: res.reason });
          }
        }),
      );
    }

    if (needChain) {
      tasks.push(
        fetchAuthoritativeJson<ArkheChainResponse>(
          "/api/chain",
          "arkhe.chain.v2",
          controller.signal,
        ).then((res) => {
          if (controller.signal.aborted) return;
          if (res.ok) {
            setChainRes({ state: "live", data: res.data, error: null });
          } else if (res.reason !== "ABORTED") {
            setChainRes({ state: "unavailable", data: null, error: res.reason });
          }
        }),
      );
    }

    if (needStatus) {
      tasks.push(
        fetchAuthoritativeJson<ArkheStatusResponse>(
          "/api/status",
          "arkhe.status.v2",
          controller.signal,
        ).then((res) => {
          if (controller.signal.aborted) return;
          if (res.ok) {
            setStatusRes({
              state: res.data.status === "ok" ? "live" : "degraded",
              data: res.data,
              error:
                res.data.status === "degraded"
                  ? "GET /api/status retornou status: degraded (RPC Solana Devnet inacessível)."
                  : null,
            });
          } else if (res.reason !== "ABORTED") {
            setStatusRes({ state: "unavailable", data: null, error: res.reason });
          }
        }),
      );
    }

    await Promise.all(tasks);
  }, []);

  useEffect(() => {
    void hydrateBackend(route);
    return () => {
      abortRef.current?.abort();
    };
  }, [route, hydrateBackend]);

  useEffect(() => {
    const onOffline = () => {
      const msg = "Navegador offline; autoridade de backend degradada fail-closed para UNAVAILABLE.";
      setOverviewRes({ state: "unavailable", data: null, error: msg });
      setArchitectureRes({ state: "unavailable", data: null, error: msg });
      setChainRes({ state: "unavailable", data: null, error: msg });
      setStatusRes({ state: "unavailable", data: null, error: msg });
    };
    const onOnline = () => {
      void hydrateBackend(route);
    };
    window.addEventListener("offline", onOffline);
    window.addEventListener("online", onOnline);
    return () => {
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("online", onOnline);
    };
  }, [route, hydrateBackend]);

  function navigate(targetPath: string) {
    const next = normalizeRoutePath(targetPath);
    if (next !== route) {
      window.history.pushState({}, "", next);
      setRoute(next);
    }
  }

  function renderCapabilitiesSection(capabilities: ArkheCapabilityRegistry | null) {
    return (
      <section className="section" aria-labelledby="capabilities-heading">
        <div className="section-header">
          <h2 id="capabilities-heading">Registro de Capacidades (Autoridade de Backend)</h2>
          <p className="section-subtitle">
            {statusRes.state === "live" || statusRes.state === "degraded"
              ? `Derivado de GET /api/status (status global: ${statusRes.data?.status ?? "degraded"}).`
              : statusRes.state === "loading"
                ? "Consultando GET /api/status..."
                : "Backend /api/status indisponível (UNAVAILABLE)."}
          </p>
        </div>

        {!capabilities ? (
          <div className="card" role="status">
            <div className="card-title-row">
              <h3>Registro de capacidades indisponível</h3>
              <span className="badge badge-error">
                {statusRes.state === "loading" ? "UNKNOWN" : "UNAVAILABLE"}
              </span>
            </div>
            <p>
              {statusRes.error ??
                "Sem resposta JSON autoritativa de GET /api/status. Nenhuma capacidade é presumida como AVAILABLE offline."}
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Superfície</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Rota</th>
                  <th scope="col">Justificativa Verificável</th>
                </tr>
              </thead>
              <tbody>
                {(
                  [
                    "home",
                    "verify_blake3",
                    "verify_solana_devnet",
                    "creator_solana_devnet",
                    "chain_workbench",
                    "usf_telemetry",
                    "developer_portal",
                    "docs",
                  ] as readonly ArkheCapabilitySurfaceId[]
                ).map((surfaceId) => {
                  const entry = capabilities[surfaceId];
                  if (!entry) return null;
                  return (
                    <tr key={surfaceId}>
                      <td>
                        <code>{surfaceId}</code>
                      </td>
                      <td>
                        <span
                          className={`badge ${capabilityBadgeClass(entry.status)}`}
                          data-capability-surface={surfaceId}
                          data-capability-status={entry.status}
                        >
                          {entry.status}
                        </span>
                      </td>
                      <td>
                        <code>{entry.route}</code>
                      </td>
                      <td>{entry.justification}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  function renderHero(eyebrow: string, title: string, description: string) {
    const liveOverview = overviewRes.data;
    const liveStatus = statusRes.data;
    const liveChain = chainRes.data;
    const liveArch = architectureRes.data;

    const repoCount =
      liveOverview?.ecosystem.connectedRepositoriesCount ??
      liveArch?.repositoriesCount ??
      liveStatus?.architecture.repositoriesCount ??
      null;
    const agiChecklist =
      liveOverview?.arkheChain.agiChecklist ??
      liveChain?.spec.agiChecklist ??
      liveStatus?.arkheChain.agiChecklist ??
      null;
    const rattleM1A =
      liveOverview?.arkheChain.rattleM1A ??
      liveChain?.spec.rattleM1A ??
      liveStatus?.arkheChain.rattleM1A ??
      null;
    const endpointsCount = liveOverview?.endpoints.length ?? null;
    const isAnyLoading =
      overviewRes.state === "loading" &&
      statusRes.state === "loading" &&
      chainRes.state === "loading" &&
      architectureRes.state === "loading";

    return (
      <section className="hero" aria-labelledby="page-heading">
        <p className="hero-eyebrow">{eyebrow}</p>
        <h1 id="page-heading">{title}</h1>
        <p>{description}</p>
        <div className="kpi-grid">
          <div className="kpi-card">
            <p className="kpi-label">Repositórios conectados</p>
            <p className="kpi-value">
              {repoCount !== null
                ? `${repoCount} canônicos`
                : isAnyLoading
                  ? "Consultando..."
                  : "UNAVAILABLE"}
            </p>
            <p className="kpi-sub">
              {repoCount !== null ? "Autoridade: backend ao vivo" : "Sem resposta do backend"}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Checklist AGI Verificável</p>
            <p className="kpi-value">
              {agiChecklist
                ? `${agiChecklist.passed}/${agiChecklist.total} (${agiChecklist.percentage})`
                : isAnyLoading
                  ? "Consultando..."
                  : "UNAVAILABLE"}
            </p>
            <p className="kpi-sub">
              {agiChecklist
                ? `O-06: ${agiChecklist.o06Status} · freeze_gate: ${agiChecklist.freezeGate}`
                : "Aguardando backend autoritativo"}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Rattle M1-A</p>
            <p className="kpi-value">
              {rattleM1A
                ? rattleM1A.status
                : isAnyLoading
                  ? "Consultando..."
                  : "UNAVAILABLE"}
            </p>
            <p className="kpi-sub">
              {rattleM1A ? `Execução: ${rattleM1A.execution}` : "Fail-closed (sem dados vivos)"}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Saúde /api/status</p>
            <p className="kpi-value">
              {liveStatus
                ? liveStatus.status === "ok"
                  ? "AVAILABLE (ok)"
                  : "DEGRADED"
                : endpointsCount !== null
                  ? `${endpointsCount} endpoints`
                  : isAnyLoading
                    ? "Consultando..."
                    : "UNAVAILABLE"}
            </p>
            <p className="kpi-sub">
              {liveStatus
                ? `Devnet RPC: ${liveStatus.arkheChain.devnetRpc.reachable ? "online" : "offline_fallback"}`
                : "Fail-closed · CSP estrita"}
            </p>
          </div>
        </div>
      </section>
    );
  }

  function renderRouteContent() {
    switch (route) {
      case "/":
        return (
          <>
            {renderHero(
              "arkhe.computer · ecossistema verificável",
              "Infraestrutura Constitucional de IA, Provas Formais e Blockchain",
              "Portal unificado dos 5 repositórios conectados aos loops do ecossistema Arkhe: provas Lean 4, USF P7, Checklist AGI 48/48, AGIEVM, PQC, Arkhe-OS, Quadratic-AGI e RBB.",
            )}
            <EcosystemPanel
              repositories={overviewRes.data?.ecosystem.repositories ?? null}
              checkedAt={overviewRes.data?.checkedAt ?? null}
              sourceState={overviewRes.state}
              errorMessage={overviewRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
            <VerificationPanel
              chainData={chainRes.data}
              statusData={statusRes.data}
              milestones={overviewRes.data?.architecture.recentMilestones ?? null}
              sourceState={chainRes.state === "live" ? statusRes.state === "degraded" ? "degraded" : "live" : chainRes.state}
              errorMessage={chainRes.error ?? statusRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
            <ApiExplorer />
          </>
        );

      case "/platform":
        return (
          <>
            {renderHero(
              "arkhe.computer · plataforma",
              "Camadas Arquiteturais do Ecossistema Arkhe",
              "Visão estrutural das 5 camadas integradas desde provas formais Lean 4 até interoperabilidade institucional na Rede Blockchain Brasil.",
            )}
            <section className="section" aria-labelledby="layers-heading">
              <div className="section-header">
                <h2 id="layers-heading">Camadas da Arquitetura</h2>
                <p className="section-subtitle">
                  {architectureRes.state === "live"
                    ? "Hidratado ao vivo de GET /api/architecture."
                    : architectureRes.state === "loading"
                      ? "Consultando GET /api/architecture..."
                      : "Backend /api/architecture indisponível (UNAVAILABLE)."}
                </p>
              </div>
              {architectureRes.state === "unavailable" || architectureRes.state === "degraded" ? (
                <div className="usf-degraded-alert" role="alert">
                  <div className="usf-degraded-alert-body">
                    <strong>Backend UNAVAILABLE:</strong>{" "}
                    {architectureRes.error ??
                      "Não foi possível hidratar camadas arquiteturais de GET /api/architecture."}
                  </div>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void hydrateBackend(route)}
                  >
                    Tentar novamente
                  </button>
                </div>
              ) : null}
              {architectureRes.data?.layers ? (
                <div className="card-grid">
                  {architectureRes.data.layers.map((layer) => (
                    <article key={layer.id} className="card">
                      <div className="card-title-row">
                        <h3>{layer.name}</h3>
                        <span className="badge badge-info">{layer.verificationStatus}</span>
                      </div>
                      <p>{layer.description}</p>
                      <div className="meta-row">
                        <span>repos: {layer.repositories.join(", ")}</span>
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <div className="card" role="status">
                  <div className="card-title-row">
                    <h3>Camadas aguardando autoridade de backend</h3>
                    <span className="badge badge-error">
                      {architectureRes.state === "loading" ? "UNKNOWN" : "UNAVAILABLE"}
                    </span>
                  </div>
                  <p>
                    As camadas arquiteturais são carregadas exclusivamente de{" "}
                    <code>GET /api/architecture</code> (invariante I-07).
                  </p>
                </div>
              )}
            </section>
            <EcosystemPanel
              repositories={architectureRes.data?.repositories ?? null}
              sourceState={architectureRes.state}
              errorMessage={architectureRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
          </>
        );

      case "/system":
        return (
          <>
            {renderHero(
              "arkhe.computer · sistema",
              "Substrato Soberano, Contenção C & Quadratic-AGI",
              "Integração entre o núcleo constitucional em rafael-arkhe/arkhe, o sistema operacional soberano arkhe-os e a pesquisa empírica em quadratic-agi.",
            )}
            <EcosystemPanel
              repositories={architectureRes.data?.repositories ?? null}
              sourceState={architectureRes.state}
              errorMessage={architectureRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
          </>
        );

      case "/chain":
        return (
          <>
            {renderHero(
              "arkhe.computer · arkhe-chain",
              "Consenso, AGIEVM, PQC & Gates de Release",
              "Checklist AGI Verificável 48/48 (100%), SignatureVerifierRouter/PqStarkVerifierAdapter, Firecracker/Landlock P0 e transparência total em Rattle M1-A.",
            )}
            <section
              className="usf-authority-banner"
              aria-labelledby="chain-workbench-status-heading"
            >
              <div className="card-title-row">
                <h2 id="chain-workbench-status-heading">
                  Workbench Interativo de Inspeção: PROPOSED
                </h2>
                <span className="badge badge-warn">PROPOSED · UI EM ENTREGA</span>
              </div>
              <p>
                A inspeção interativa de artefatos via navegador nesta rota{" "}
                <code>/chain</code> encontra-se no estado <strong>PROPOSED</strong> até a
                entrega dedicada da interface. O contrato de backend fail-closed{" "}
                <code>POST /api/chain-inspect</code> (com validação obrigatória por{" "}
                <code>kind</code> e digest RFC 8785 JCS) está{" "}
                <strong>AVAILABLE</strong> via{" "}
                <a
                  href="/developers"
                  onClick={(e) => {
                    e.preventDefault();
                    navigate("/developers");
                  }}
                >
                  Developer Portal
                </a>
                .
              </p>
              <div className="meta-row usf-authority-meta">
                <span>workbench (/chain): PROPOSED</span>
                <span>POST /api/chain-inspect: AVAILABLE</span>
                <span>portal: /developers</span>
              </div>
            </section>
            <VerificationPanel
              chainData={chainRes.data}
              statusData={statusRes.data}
              sourceState={chainRes.state}
              errorMessage={chainRes.error ?? statusRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
          </>
        );

      case "/usf":
        return (
          <>
            {renderHero(
              "arkhe.computer · usf p7 (fases f0-f12)",
              "Universal Systems Foundry: Painel Verificável USF P7",
              "Matriz normativa AC-01..AC-16 (UsfAcMatrixTelemetryV1), 25/25 laboratórios reais LAB-01..LAB-25, Checklist AGI Verificável 48/48 (100%, O-06: VERIFIED) e fronteira fail-closed somente leitura.",
            )}
            <UsfPanel />
          </>
        );

      case "/verify":
        return (
          <>
            {renderHero(
              "arkhe.computer · verificação fail-closed",
              "Inspeção de Artefatos e Verificação Solana Devnet",
              "Hashing local BLAKE3 com recibos persistentes, separação explícita de camadas criptográficas e verificação somente leitura na Solana Devnet via /api/verify e /api/rpc.",
            )}
            <ArkheVerifyWorkbench />
            <DevnetVerifyForm />
            <ApiExplorer initialPath="/api/verify" />
          </>
        );

      case "/developers":
      case "/docs": {
        const trustBoundaries = overviewRes.data?.trustBoundaries ?? TRUST_BOUNDARIES;
        return (
          <>
            {renderHero(
              "arkhe.computer · desenvolvedores & documentação",
              "Contratos Públicos de API e Limites de Confiança",
              "Todos os endpoints operam sob política fail-closed, cabeçalhos de segurança estritos e esquema versionado v2.",
            )}
            <section className="section" aria-labelledby="trust-heading">
              <div className="section-header">
                <h2 id="trust-heading">Limites de Confiança (Trust Boundaries)</h2>
              </div>
              <div className="card-grid">
                {trustBoundaries.map((tb) => (
                  <article key={tb.id} className="card">
                    <h3>{tb.scope}</h3>
                    <p>{tb.guarantee}</p>
                    <p>
                      <strong>Comportamento fail-closed:</strong> {tb.failClosedBehavior}
                    </p>
                  </article>
                ))}
              </div>
            </section>
            <ApiExplorer />
          </>
        );
      }

      case "/status":
        return (
          <>
            {renderHero(
              "arkhe.computer · status operacional",
              "Saúde da Plataforma e Gates Atuais",
              "Resumo contínuo das capacidades serverless, 5 repositórios conectados e estado dos gates de release.",
            )}
            {renderCapabilitiesSection(statusRes.data?.capabilities ?? null)}
            <VerificationPanel
              chainData={chainRes.data}
              statusData={statusRes.data}
              sourceState={statusRes.state}
              errorMessage={statusRes.error ?? chainRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
          </>
        );

      case "/creator":
        return (
          <>
            {renderHero(
              "arkhe.computer · creator (PROPOSED · solana devnet)",
              "Arkhe Creator: Preparação e Revisão Pré-Assinatura",
              "Estado da capacidade: PROPOSED. Fluxo explícito e auditável para preparação pré-assinatura na Solana Devnet com carteira externa compatível, sem custódia server-side e zero transações simuladas.",
            )}
            <div className="not-found-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => navigate("/verify")}
              >
                Ir para Verificação Devnet
              </button>{" "}
              <button
                type="button"
                className="btn"
                onClick={() => navigate("/status")}
              >
                Ver Status e Capacidades
              </button>
            </div>
            <CreatorPanel
              statusData={statusRes.data}
              backendState={statusRes.state}
              backendError={statusRes.error}
              onRetryBackend={() => void hydrateBackend(route)}
            />
          </>
        );

      default:
        return (
          <section className="hero" aria-labelledby="not-found-heading">
            <p className="hero-eyebrow">HTTP 404</p>
            <h1 id="not-found-heading">Página não encontrada</h1>
            <p>
              A rota <code>{route}</code> não faz parte do portal <code>arkhe.computer</code>.
            </p>
            <div className="not-found-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => navigate("/")}
              >
                Voltar para o início
              </button>
            </div>
          </section>
        );
    }
  }

  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">
        Pular para o conteúdo principal
      </a>

      <header className="site-header">
        <div className="container header-inner">
          <a
            href="/"
            className="brand"
            onClick={(e) => {
              e.preventDefault();
              navigate("/");
            }}
          >
            <span className="brand-mark" aria-hidden="true">
              A
            </span>
            <span>arkhe.computer</span>
          </a>

          <nav aria-label="Navegação principal">
            <ul className="nav-list">
              {NAV_ITEMS.map((item) => {
                const isActive = route === item.path;
                return (
                  <li key={item.path}>
                    <a
                      href={item.path}
                      className="nav-link"
                      aria-current={isActive ? "page" : undefined}
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(item.path);
                      }}
                    >
                      {item.label}
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>
        </div>
      </header>

      <main id="main-content" className="main-content">
        <div className="container">{renderRouteContent()}</div>
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <span>
            Arkhe Computer · Snapshot de contrato {SNAPSHOT_UPDATED_AT} · Conformidade WCAG 2.2 AA
          </span>
          <span>
            <a href="/api/spec">/api/spec</a> · <a href="/api/overview">/api/overview</a> ·{" "}
            <a href="/api/usf">/api/usf</a> · <a href="/api/status">/api/status</a>
          </span>
        </div>
      </footer>
    </div>
  );
}
