import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ArkheApiSpec,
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
import { ChainWorkbench } from "./components/ChainWorkbench";
import { CreatorPanel } from "./components/CreatorPanel";
import { DevnetVerifyForm } from "./components/DevnetVerifyForm";
import { EcosystemPanel, type BackendHydrationState } from "./components/EcosystemPanel";
import { ExperimentLabWorkbench } from "./components/ExperimentLabWorkbench";
import { GovernanceWorkbench } from "./components/GovernanceWorkbench";
import { UsfPanel } from "./components/UsfPanel";
import { VerificationPanel } from "./components/VerificationPanel";
import { NetworkPage } from "./app/network/page";
import { SNAPSHOT_UPDATED_AT, TRUST_BOUNDARIES } from "./data/snapshot";
import { applyRouteSeoToDocument, normalizeRoutePath } from "./route-seo";

const PRIMARY_NAV_ITEMS = [
  { path: "/", label: "Início" },
  { path: "/platform", label: "Plataforma" },
  { path: "/system", label: "Sistema" },
  { path: "/chain", label: "Chain" },
  { path: "/usf", label: "USF P7" },
  { path: "/governance", label: "Governança" },
  { path: "/lab", label: "Lab" },
  { path: "/network", label: "Rede" },
  { path: "/verify", label: "Verificar" },
] as const;

const SECONDARY_NAV_ITEMS = [
  { path: "/creator", label: "Creator" },
  { path: "/developers", label: "Desenvolvedores" },
  { path: "/docs", label: "Documentação" },
  { path: "/status", label: "Status" },
] as const;

const NAV_ITEMS = [...PRIMARY_NAV_ITEMS, ...SECONDARY_NAV_ITEMS] as const;

export type PublicRoutePath = (typeof NAV_ITEMS)[number]["path"];

export {
  NOT_FOUND_SEO_METADATA,
  ROUTE_SEO_METADATA,
  SITE_ORIGIN,
  resolveRouteSeoMetadata,
  type RouteSeoMetadata,
} from "./route-seo";

type ThemePreference = "system" | "light" | "dark";

const THEME_STORAGE_KEY = "arkhe-computer-theme";
const SYSTEM_REPO_IDS = new Set(["arkhe", "arkhe-os", "quadratic-agi"]);

const TAU_DISCIPLINE_ROWS: ReadonlyArray<{
  readonly technical: string;
  readonly ptBr: string;
  readonly meaning: string;
}> = [
  {
    technical: "VERIFIED",
    ptBr: "CONFIRMADO",
    meaning: "Verificado com evidência criptográfica e janela de frescor válida.",
  },
  {
    technical: "IMPLEMENTED",
    ptBr: "DERIVADO",
    meaning: "Implementado em código/contrato, aguardando confirmação independente em produção.",
  },
  {
    technical: "DECLARED",
    ptBr: "REPORTADO",
    meaning: "Declarado em especificação ou metadados sem execução verificada.",
  },
  {
    technical: "HOLD / FAIL_CLOSED_EXPIRED / FAIL_CLOSED_INVALID",
    ptBr: "HIPÓTESE",
    meaning: "Estado degradado fail-closed quando telemetria expira, falha ou está offline.",
  },
  {
    technical: "FAIL_CLOSED_MISSING",
    ptBr: "NÃO ENCONTRADO",
    meaning: "Evidência ou artefato obrigatório ausente; nunca promovido silenciosamente.",
  },
];

function readSavedTheme(): ThemePreference {
  if (typeof window === "undefined") {
    return "system";
  }
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") {
      return saved;
    }
  } catch {
    return "system";
  }
  return "system";
}

function applyThemePreference(theme: ThemePreference): void {
  if (typeof document === "undefined") {
    return;
  }
  if (theme === "light" || theme === "dark") {
    document.documentElement.setAttribute("data-theme", theme);
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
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
  const [theme, setTheme] = useState<ThemePreference>(() => readSavedTheme());
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [overviewRes, setOverviewRes] =
    useState<BackendResource<ArkheOverviewResponse>>(INITIAL_RESOURCE);
  const [architectureRes, setArchitectureRes] =
    useState<BackendResource<ArkheArchitectureResponse>>(INITIAL_RESOURCE);
  const [chainRes, setChainRes] = useState<BackendResource<ArkheChainResponse>>(INITIAL_RESOURCE);
  const [statusRes, setStatusRes] =
    useState<BackendResource<ArkheStatusResponse>>(INITIAL_RESOURCE);
  const [specRes, setSpecRes] = useState<BackendResource<ArkheApiSpec>>(INITIAL_RESOURCE);

  const abortRef = useRef<AbortController | null>(null);
  const disclosureRef = useRef<HTMLLIElement | null>(null);
  const disclosureButtonRef = useRef<HTMLButtonElement | null>(null);
  const isSecondaryRouteActive = SECONDARY_NAV_ITEMS.some((item) => item.path === route);

  useEffect(() => {
    const onPopState = () => {
      setRoute(normalizeRoutePath(window.location.pathname));
      setMoreMenuOpen(false);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (!moreMenuOpen) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMoreMenuOpen(false);
        disclosureButtonRef.current?.focus();
      }
    };
    const onPointerDown = (event: PointerEvent) => {
      if (disclosureRef.current && !disclosureRef.current.contains(event.target as Node)) {
        setMoreMenuOpen(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [moreMenuOpen]);

  useEffect(() => {
    applyRouteSeoToDocument(route);
  }, [route]);

  useEffect(() => {
    applyThemePreference(theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Storage may be unavailable in restricted contexts; theme still applies in-memory.
    }
  }, [theme]);

  const hydrateBackend = useCallback(async (activeRoute: string) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const needOverview =
      activeRoute === "/" || activeRoute === "/developers" || activeRoute === "/docs";
    const needArchitecture = activeRoute === "/platform" || activeRoute === "/system";
    const needChain = activeRoute === "/" || activeRoute === "/chain" || activeRoute === "/status";
    const needStatus =
      activeRoute === "/" ||
      activeRoute === "/status" ||
      activeRoute === "/lab" ||
      activeRoute === "/creator" ||
      activeRoute === "/verify" ||
      activeRoute === "/chain";
    const needSpec = activeRoute === "/developers" || activeRoute === "/docs";

    if (needOverview) setOverviewRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needArchitecture) setArchitectureRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needChain) setChainRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needStatus) setStatusRes((prev) => ({ ...prev, state: "loading", error: null }));
    if (needSpec) setSpecRes((prev) => ({ ...prev, state: "loading", error: null }));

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

    if (needSpec) {
      tasks.push(
        fetchAuthoritativeJson<ArkheApiSpec>(
          "/api/spec",
          "arkhe.spec.v2",
          controller.signal,
        ).then((res) => {
          if (controller.signal.aborted) return;
          if (res.ok) {
            setSpecRes({ state: "live", data: res.data, error: null });
          } else if (res.reason !== "ABORTED") {
            setSpecRes({ state: "unavailable", data: null, error: res.reason });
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
      setSpecRes({ state: "unavailable", data: null, error: msg });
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
    setMoreMenuOpen(false);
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
                    "governance_workbench",
                    "experiment_lab",
                    "network_browser_node",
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
    const endpointsCount = liveOverview?.endpoints.length ?? specRes.data?.endpoints.length ?? null;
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

  function renderTrustBoundariesSection() {
    const trustBoundaries =
      specRes.data?.trustBoundaries ?? overviewRes.data?.trustBoundaries ?? TRUST_BOUNDARIES;
    return (
      <section className="section" aria-labelledby="trust-heading">
        <div className="section-header">
          <h2 id="trust-heading">Limites de Confiança (Trust Boundaries)</h2>
          <p className="section-subtitle">
            Contratos de segurança servidos por <code>GET /api/spec</code>.
          </p>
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
              sourceState={
                chainRes.state === "live"
                  ? statusRes.state === "degraded"
                    ? "degraded"
                    : "live"
                  : chainRes.state
              }
              errorMessage={chainRes.error ?? statusRes.error}
              onRetry={() => void hydrateBackend(route)}
            />
            <ApiExplorer endpoints={overviewRes.data?.endpoints} />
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

      case "/system": {
        const systemRepos = architectureRes.data
          ? architectureRes.data.repositories.filter((repo) => SYSTEM_REPO_IDS.has(repo.id))
          : null;
        const systemLayers = architectureRes.data
          ? architectureRes.data.layers.filter((layer) =>
              layer.repositories.some((slug) =>
                ["rafael-arkhe/arkhe", "rafael-arkhe/arkhe-os", "rafael-arkhe/quadratic-agi"].includes(
                  slug,
                ),
              ),
            )
          : [];
        return (
          <>
            {renderHero(
              "arkhe.computer · sistema",
              "Substrato Soberano, Contenção C & Quadratic-AGI",
              "Integração entre o núcleo constitucional em rafael-arkhe/arkhe, o sistema operacional soberano arkhe-os e a pesquisa empírica em quadratic-agi.",
            )}
            {systemLayers.length > 0 && (
              <section className="section" aria-labelledby="system-layers-heading">
                <div className="section-header">
                  <h2 id="system-layers-heading">Camadas do Substrato Soberano</h2>
                  <p className="section-subtitle">
                    Recorte focado no núcleo constitucional, sistema operacional soberano e cognição
                    empírica via <code>GET /api/architecture</code>.
                  </p>
                </div>
                <div className="card-grid">
                  {systemLayers.map((layer) => (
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
              </section>
            )}
            <EcosystemPanel
              repositories={systemRepos}
              sourceState={architectureRes.state}
              errorMessage={architectureRes.error}
              onRetry={() => void hydrateBackend(route)}
              title="Repositórios do Substrato Soberano (3 Canônicos)"
              subtitle="Filtrado exclusivamente para rafael-arkhe/arkhe, rafael-arkhe/arkhe-os e rafael-arkhe/quadratic-agi."
            />
          </>
        );
      }

      case "/chain":
        return (
          <>
            {renderHero(
              "arkhe.computer · arkhe-chain",
              "Consenso, AGIEVM, PQC & Gates de Release",
              "Checklist AGI Verificável 48/48 (100%), SignatureVerifierRouter/PqStarkVerifierAdapter, Firecracker/Landlock P0 e transparência total em Rattle M1-A.",
            )}
            <ChainWorkbench />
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

      case "/governance":
        return (
          <>
            {renderHero(
              "arkhe.computer · governança & garantia",
              "Governance & Assurance Workbench",
              "Inspeção estrutural determinística fail-closed para AACA & Claims (disciplina tau), sondas RED-ARKHE P9–P12 e Model Registry (L2) com digest RFC 8785 JCS.",
            )}
            <GovernanceWorkbench />
          </>
        );

      case "/lab":
        return (
          <>
            {renderHero(
              "arkhe.computer · cognitive runtime & experiment lab",
              "Cognitive Runtime, Experiment Lab e Data Foundry",
              "Auditoria determinística fail-closed para protocolos ACAL multi-seed, traços ASM de working memory e linhagem Data Foundry com digest RFC 8785 JCS.",
            )}
            <ExperimentLabWorkbench />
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

      case "/developers": {
        const liveEndpoints = specRes.data?.endpoints ?? overviewRes.data?.endpoints ?? [];
        return (
          <>
            {renderHero(
              "arkhe.computer · desenvolvedores",
              "Catálogo de Endpoints e Explorador de APIs",
              "Contratos públicos dos 12 endpoints serverless v2 com validação estrita de mesma origem, limites de tamanho e política fail-closed.",
            )}
            <section className="section" aria-labelledby="dev-endpoints-heading">
              <div className="section-header">
                <h2 id="dev-endpoints-heading">Catálogo Público de Endpoints (GET /api/spec)</h2>
                <p className="section-subtitle">
                  Inclui o coletor <code>POST /api/csp-report</code> documentado como{" "}
                  <code>DEGRADED</code> (log estruturado sem persistência em banco).
                </p>
              </div>
              {specRes.state === "loading" && liveEndpoints.length === 0 ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Consultando especificação pública em GET /api/spec…
                </div>
              ) : specRes.error && liveEndpoints.length === 0 ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao carregar GET /api/spec:</strong> {specRes.error}
                  </div>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void hydrateBackend(route)}
                  >
                    Tentar novamente
                  </button>
                </div>
              ) : (
                <div className="table-wrap section-block" tabIndex={0}>
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Endpoint</th>
                        <th scope="col">Método</th>
                        <th scope="col">Fronteira</th>
                        <th scope="col">Descrição &amp; Notas</th>
                      </tr>
                    </thead>
                    <tbody>
                      {liveEndpoints.map((ep) => (
                        <tr key={ep.path}>
                          <td>
                            <code>{ep.path}</code>
                          </td>
                          <td>
                            <span className="badge badge-info">{ep.method}</span>
                          </td>
                          <td>
                            <span
                              className={`badge ${ep.dataBoundary === "DEGRADED" ? "badge-warn" : "badge-ok"}`}
                            >
                              {ep.dataBoundary ?? "AVAILABLE"}
                            </span>
                          </td>
                          <td>
                            <div>{ep.description}</div>
                            {ep.persistenceNote && (
                              <div className="meta-row">
                                <span>{ep.persistenceNote}</span>
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <ApiExplorer endpoints={liveEndpoints} />
            {renderTrustBoundariesSection()}

            <section className="section" aria-labelledby="dev-curl-heading">
              <div className="section-header">
                <h2 id="dev-curl-heading">Exemplos Reproduzíveis (curl)</h2>
              </div>
              <pre className="code-panel" tabIndex={0}>
                <code>
                  {[
                    "# 1. Saúde operacional e registro de capacidades",
                    "curl -s https://arkhe.computer/api/status | jq .",
                    "",
                    "# 2. Inspeção estrutural fail-closed de artefato anchor",
                    'curl -s -X POST https://arkhe.computer/api/chain-inspect \\',
                    '  -H "Content-Type: application/json" \\',
                    '  -d \'{"kind":"anchor","payload":{"id":"anchor-1","epoch":48,"network":"devnet"}}\' | jq .',
                  ].join("\n")}
                </code>
              </pre>
            </section>
          </>
        );
      }

      case "/docs": {
        return (
          <>
            {renderHero(
              "arkhe.computer · documentação",
              "Contratos Públicos de API e Limites de Confiança",
              "Referência normativa dos limites de confiança, modelo fail-closed, disciplina epistêmica tau e fronteiras de escopo do portal público.",
            )}
            {renderTrustBoundariesSection()}

            <section className="section" aria-labelledby="tau-heading">
              <div className="section-header">
                <h2 id="tau-heading">Disciplina Epistêmica tau (pt-BR)</h2>
                <p className="section-subtitle">
                  Mapeamento canônico entre estados técnicos de telemetria e rótulos exibidos ao
                  operador.
                </p>
              </div>
              <div className="table-wrap" tabIndex={0}>
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Estado Técnico</th>
                      <th scope="col">Rótulo Canônico (pt-BR)</th>
                      <th scope="col">Garantia Fail-Closed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {TAU_DISCIPLINE_ROWS.map((row) => (
                      <tr key={row.technical}>
                        <td>
                          <code>{row.technical}</code>
                        </td>
                        <td>
                          <strong>{row.ptBr}</strong>
                        </td>
                        <td>{row.meaning}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        );
      }

      case "/status":
        return (
          <>
            {renderHero(
              "arkhe.computer · status operacional",
              "Saúde da Plataforma e Gates Atuais",
              "Leitura ao vivo de GET /api/status com disponibilidade/latência do RPC Solana Devnet, registro de capacidades serverless e gates de release.",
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

      case "/network":
        return <NetworkPage />;

      case "/creator": {
        const creatorCapStatus =
          statusRes.data?.capabilities?.creator_solana_devnet?.status ??
          (statusRes.state === "loading" ? "UNKNOWN" : "UNAVAILABLE");
        return (
          <>
            {renderHero(
              "arkhe.computer · creator · solana devnet",
              "Arkhe Creator: Preparação e Revisão Pré-Assinatura",
              `Estado da capacidade: ${creatorCapStatus}. Fluxo real na Solana Devnet (Memo v2) com revisão pré-assinatura obrigatória, assinatura exclusiva na carteira externa, verificação via POST /api/verify e zero custódia server-side.`,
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
      }

      default:
        return (
          <section className="hero" aria-labelledby="not-found-heading">
            <p className="hero-eyebrow">HTTP 404 · noindex, nofollow</p>
            <h1 id="not-found-heading">Página não encontrada</h1>
            <p>
              A rota <code>{route}</code> não faz parte do portal verificável{" "}
              <code>arkhe.computer</code>. Utilize uma das rotas canônicas abaixo para continuar:
            </p>
            <div className="not-found-actions">
              <button type="button" className="btn btn-primary" onClick={() => navigate("/")}>
                Voltar para o início
              </button>
              <button type="button" className="btn" onClick={() => navigate("/status")}>
                Status operacional
              </button>
              <button type="button" className="btn" onClick={() => navigate("/verify")}>
                Verificar artefatos
              </button>
              <button type="button" className="btn" onClick={() => navigate("/developers")}>
                Desenvolvedores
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

          <div className="header-controls">
            <nav aria-label="Navegação principal">
              <ul className="nav-list">
                {PRIMARY_NAV_ITEMS.map((item) => {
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
                <li
                  ref={disclosureRef}
                  className="nav-disclosure"
                  onBlur={(e) => {
                    if (
                      moreMenuOpen &&
                      !e.currentTarget.contains(e.relatedTarget as Node | null)
                    ) {
                      setMoreMenuOpen(false);
                    }
                  }}
                >
                  <button
                    ref={disclosureButtonRef}
                    type="button"
                    className={`nav-disclosure-toggle${isSecondaryRouteActive ? " nav-disclosure-active" : ""}`}
                    aria-expanded={moreMenuOpen}
                    aria-controls="nav-secondary-menu"
                    onClick={() => setMoreMenuOpen((open) => !open)}
                  >
                    <span>Mais</span>
                    <span className="nav-disclosure-caret" aria-hidden="true">
                      ▾
                    </span>
                  </button>
                  <ul
                    id="nav-secondary-menu"
                    className="nav-disclosure-menu"
                    hidden={!moreMenuOpen}
                  >
                    {SECONDARY_NAV_ITEMS.map((item) => {
                      const isActive = route === item.path;
                      return (
                        <li key={item.path}>
                          <a
                            href={item.path}
                            className="nav-disclosure-link"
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
                </li>
              </ul>
            </nav>

            <select
              aria-label="Tema da interface"
              className="theme-select"
              value={theme}
              onChange={(e) => setTheme(e.target.value as ThemePreference)}
            >
              <option value="system">Tema: Sistema</option>
              <option value="light">Tema: Claro</option>
              <option value="dark">Tema: Escuro</option>
            </select>
          </div>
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
