import { useCallback, useEffect, useState } from "react";
import type {
  ArkheApiSpec,
  ArkheArchitectureResponse,
  ArkheChainResponse,
  ArkheOverviewResponse,
  ArkheStatusResponse,
} from "../lib/contracts";
import { ApiExplorer } from "./components/ApiExplorer";
import { DevnetVerifyForm } from "./components/DevnetVerifyForm";
import { EcosystemPanel } from "./components/EcosystemPanel";
import { UsfPanel } from "./components/UsfPanel";
import { VerificationPanel } from "./components/VerificationPanel";
import {
  isArchitectureResponse,
  isChainResponse,
  isOverviewResponse,
  isSpecResponse,
  isStatusResponse,
  PUBLIC_ENDPOINTS_FALLBACK,
  SNAPSHOT_UPDATED_AT,
} from "./data/snapshot";
import { applyRouteSeoToDocument, normalizeRoutePath } from "./route-seo";

const NAV_ITEMS = [
  { path: "/", label: "Início" },
  { path: "/platform", label: "Plataforma" },
  { path: "/system", label: "Sistema" },
  { path: "/chain", label: "Chain" },
  { path: "/usf", label: "USF P7" },
  { path: "/verify", label: "Verificar" },
  { path: "/developers", label: "Desenvolvedores" },
  { path: "/docs", label: "Documentação" },
  { path: "/status", label: "Status" },
] as const;

export type PublicRoutePath = (typeof NAV_ITEMS)[number]["path"];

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

interface ApiResourceState<T> {
  readonly data: T | null;
  readonly loading: boolean;
  readonly error: string | null;
  readonly retry: () => void;
}

function useApiResource<T>(
  url: string,
  enabled: boolean,
  validate: (value: unknown) => value is T,
): ApiResourceState<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadToken, setReloadToken] = useState<number>(0);

  const retry = useCallback(() => {
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    const controller = new AbortController();
    let active = true;

    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(url, {
          method: "GET",
          signal: controller.signal,
        });
        const contentType = res.headers.get("content-type") || "";
        if (!res.ok || !contentType.includes("application/json")) {
          throw new Error(`HTTP ${res.status} (${contentType || "sem JSON"})`);
        }
        const json: unknown = await res.json();
        if (!validate(json)) {
          throw new Error(`Schema inválido retornado por ${url}.`);
        }
        if (active) {
          setData(json);
          setError(null);
        }
      } catch (err) {
        if (controller.signal.aborted || !active) {
          return;
        }
        const message =
          err instanceof Error && err.message
            ? err.message
            : `Falha ao consultar ${url} (fail-closed).`;
        setError(message);
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    void load();
    return () => {
      active = false;
      controller.abort();
    };
  }, [url, enabled, validate, reloadToken]);

  return { data, loading, error, retry };
}

export function App() {
  const [route, setRoute] = useState<string>(() => normalizeRoutePath(window.location.pathname));
  const [theme, setTheme] = useState<ThemePreference>(() => readSavedTheme());

  useEffect(() => {
    const onPopState = () => setRoute(normalizeRoutePath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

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

  const needsOverview =
    route === "/" ||
    route === "/platform" ||
    route === "/system" ||
    route === "/chain" ||
    route === "/usf" ||
    route === "/verify" ||
    route === "/developers" ||
    route === "/docs" ||
    route === "/status";
  const needsArchitecture = route === "/platform" || route === "/system" || route === "/status";
  const needsChain = route === "/" || route === "/chain" || route === "/status";
  const needsSpec = route === "/" || route === "/developers" || route === "/docs" || route === "/verify";
  const needsStatus = route === "/status";

  const overview = useApiResource<ArkheOverviewResponse>(
    "/api/overview",
    needsOverview,
    isOverviewResponse,
  );
  const architecture = useApiResource<ArkheArchitectureResponse>(
    "/api/architecture",
    needsArchitecture,
    isArchitectureResponse,
  );
  const chain = useApiResource<ArkheChainResponse>("/api/chain", needsChain, isChainResponse);
  const spec = useApiResource<ArkheApiSpec>("/api/spec", needsSpec, isSpecResponse);
  const status = useApiResource<ArkheStatusResponse>("/api/status", needsStatus, isStatusResponse);

  function navigate(targetPath: string) {
    const next = normalizeRoutePath(targetPath);
    if (next !== route) {
      window.history.pushState({}, "", next);
      setRoute(next);
    }
  }

  function renderHero(eyebrow: string, title: string, description: string) {
    const repoCount = overview.data
      ? `${overview.data.ecosystem.connectedRepositoriesCount} canônicos`
      : overview.loading
        ? "Carregando…"
        : "Indisponível (HOLD)";
    const checklistValue = overview.data
      ? `${overview.data.arkheChain.agiChecklist.passed}/${overview.data.arkheChain.agiChecklist.total} (${overview.data.arkheChain.agiChecklist.percentage})`
      : overview.loading
        ? "Carregando…"
        : "Indisponível";
    const checklistSub = overview.data
      ? `O-06: ${overview.data.arkheChain.agiChecklist.o06Status} · freeze_gate: ${overview.data.arkheChain.agiChecklist.freezeGate}`
      : "Consultando GET /api/overview";
    const rattleStatus = overview.data
      ? overview.data.arkheChain.rattleM1A.status
      : overview.loading
        ? "Carregando…"
        : "HOLD";
    const rattleSub = overview.data
      ? `Execução: ${overview.data.arkheChain.rattleM1A.execution}`
      : "Sem maquiagem de gate";
    const endpointsCount = overview.data
      ? `${overview.data.endpoints.length} endpoints`
      : `${PUBLIC_ENDPOINTS_FALLBACK.length} endpoints`;

    return (
      <section className="hero" aria-labelledby="page-heading">
        <p className="hero-eyebrow">{eyebrow}</p>
        <h1 id="page-heading">{title}</h1>
        <p>{description}</p>
        <div className="kpi-grid">
          <div className="kpi-card">
            <p className="kpi-label">Repositórios conectados</p>
            <p className="kpi-value">{repoCount}</p>
            <p className="kpi-sub">
              {overview.data ? `GET /api/overview · ${SNAPSHOT_UPDATED_AT}` : "Fonte: GET /api/overview"}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Checklist AGI Verificável</p>
            <p className="kpi-value">{checklistValue}</p>
            <p className="kpi-sub">{checklistSub}</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Rattle M1-A</p>
            <p className="kpi-value">{rattleStatus}</p>
            <p className="kpi-sub">{rattleSub}</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">APIs Serverless</p>
            <p className="kpi-value">{endpointsCount}</p>
            <p className="kpi-sub">Fail-closed · CSP estrita</p>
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
              repositories={overview.data?.ecosystem.repositories ?? []}
              loading={overview.loading}
              error={overview.error}
              onRetry={overview.retry}
              checkedAt={overview.data?.checkedAt ?? null}
            />
            <VerificationPanel
              chainSpec={chain.data?.spec ?? null}
              gates={chain.data?.filteredGates}
              loading={chain.loading}
              error={chain.error}
              onRetry={chain.retry}
            />
            <ApiExplorer endpoints={spec.data?.endpoints ?? overview.data?.endpoints} />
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
                <h2 id="layers-heading">Camadas da Arquitetura (GET /api/architecture)</h2>
              </div>
              {architecture.loading && !architecture.data ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Carregando camadas arquiteturais de GET /api/architecture…
                </div>
              ) : architecture.error && !architecture.data ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao carregar camadas arquiteturais:</strong> {architecture.error}
                  </div>
                  <button type="button" className="btn" onClick={architecture.retry}>
                    Tentar novamente
                  </button>
                </div>
              ) : (architecture.data?.layers.length ?? 0) === 0 ? (
                <div className="api-state-box" role="status">
                  Nenhuma camada arquitetural retornada.
                </div>
              ) : (
                <div className="card-grid">
                  {architecture.data?.layers.map((layer) => (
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
              )}
            </section>
            <EcosystemPanel
              repositories={architecture.data?.repositories ?? []}
              loading={architecture.loading}
              error={architecture.error}
              onRetry={architecture.retry}
            />
          </>
        );

      case "/system": {
        const systemRepos = (architecture.data?.repositories ?? []).filter((repo) =>
          SYSTEM_REPO_IDS.has(repo.id),
        );
        const systemLayers = (architecture.data?.layers ?? []).filter((layer) =>
          layer.repositories.some((slug) =>
            ["rafael-arkhe/arkhe", "rafael-arkhe/arkhe-os", "rafael-arkhe/quadratic-agi"].includes(
              slug,
            ),
          ),
        );
        return (
          <>
            {renderHero(
              "arkhe.computer · sistema",
              "Substrato Soberano, Contenção C & Quadratic-AGI",
              "Integração entre o núcleo constitucional em rafael-arkhe/arkhe, o sistema operacional soberano arkhe-os e a pesquisa empírica em quadratic-agi.",
            )}
            <section className="section" aria-labelledby="system-layers-heading">
              <div className="section-header">
                <h2 id="system-layers-heading">Camadas do Substrato Soberano</h2>
                <p className="section-subtitle">
                  Recorte focado no núcleo constitucional, sistema operacional soberano e cognição
                  empírica via <code>GET /api/architecture</code>.
                </p>
              </div>
              {architecture.loading && !architecture.data ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Consultando substrato em GET /api/architecture…
                </div>
              ) : architecture.error && !architecture.data ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao carregar substrato do sistema:</strong> {architecture.error}
                  </div>
                  <button type="button" className="btn" onClick={architecture.retry}>
                    Tentar novamente
                  </button>
                </div>
              ) : (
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
              )}
            </section>
            <EcosystemPanel
              repositories={systemRepos}
              loading={architecture.loading}
              error={architecture.error}
              onRetry={architecture.retry}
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
            <VerificationPanel
              chainSpec={chain.data?.spec ?? null}
              gates={chain.data?.filteredGates}
              loading={chain.loading}
              error={chain.error}
              onRetry={chain.retry}
            />
          </>
        );

      case "/usf":
        return (
          <>
            {renderHero(
              "arkhe.computer · usf p7 (fases f0–f12)",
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
              "Validação determinística via /api/chain-inspect e verificação somente leitura restrita à Solana Devnet via /api/verify e /api/rpc.",
            )}
            <DevnetVerifyForm />
            <ApiExplorer initialPath="/api/verify" />
          </>
        );

      case "/developers": {
        const liveEndpoints = spec.data?.endpoints ?? [];
        return (
          <>
            {renderHero(
              "arkhe.computer · desenvolvedores",
              "Catálogo de Endpoints e Explorador de APIs",
              "Contratos públicos dos 10 endpoints serverless v2 com validação estrita de mesma origem, limites de tamanho e política fail-closed.",
            )}
            <section className="section" aria-labelledby="dev-endpoints-heading">
              <div className="section-header">
                <h2 id="dev-endpoints-heading">Catálogo Público de Endpoints (GET /api/spec)</h2>
                <p className="section-subtitle">
                  Inclui o coletor <code>POST /api/csp-report</code> documentado como{" "}
                  <code>DEGRADED</code> (log estruturado sem persistência em banco).
                </p>
              </div>
              {spec.loading && liveEndpoints.length === 0 ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Consultando especificação pública em GET /api/spec…
                </div>
              ) : spec.error && liveEndpoints.length === 0 ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao carregar GET /api/spec:</strong> {spec.error}
                  </div>
                  <button type="button" className="btn" onClick={spec.retry}>
                    Tentar novamente
                  </button>
                </div>
              ) : (
                <div className="table-wrap section-block">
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
                              {ep.dataBoundary ?? "LIVE"}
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

            <section className="section" aria-labelledby="dev-curl-heading">
              <div className="section-header">
                <h2 id="dev-curl-heading">Exemplos Reproduzíveis (curl)</h2>
              </div>
              <pre className="code-panel">
                <code>
                  {[
                    "# 1. Saúde operacional e registro de capacidades",
                    "curl -s https://arkhe.computer/api/status | jq .",
                    "",
                    "# 2. Inspeção estrutural fail-closed de artefato anchor",
                    'curl -s -X POST https://arkhe.computer/api/chain-inspect \\',
                    '  -H "Content-Type: application/json" \\',
                    '  -d \'{"kind":"anchor","payload":{"id":"anchor-1","epoch":48,"network":"devnet","merkleRoot":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}\' | jq .',
                  ].join("\n")}
                </code>
              </pre>
            </section>
          </>
        );
      }

      case "/docs": {
        const trustBoundaries = spec.data?.trustBoundaries ?? [];
        return (
          <>
            {renderHero(
              "arkhe.computer · documentação",
              "Documentação, Limites de Confiança e Disciplina tau",
              "Referência normativa dos limites de confiança, modelo fail-closed, disciplina epistêmica tau e fronteiras de escopo do portal público.",
            )}
            <section className="section" aria-labelledby="trust-heading">
              <div className="section-header">
                <h2 id="trust-heading">Limites de Confiança (Trust Boundaries)</h2>
                <p className="section-subtitle">
                  Contratos de segurança servidos por <code>GET /api/spec</code>.
                </p>
              </div>
              {spec.loading && trustBoundaries.length === 0 ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Carregando limites de confiança de GET /api/spec…
                </div>
              ) : spec.error && trustBoundaries.length === 0 ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao carregar limites de confiança:</strong> {spec.error}
                  </div>
                  <button type="button" className="btn" onClick={spec.retry}>
                    Tentar novamente
                  </button>
                </div>
              ) : (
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
              )}
            </section>

            <section className="section" aria-labelledby="tau-heading">
              <div className="section-header">
                <h2 id="tau-heading">Disciplina Epistêmica tau (pt-BR)</h2>
                <p className="section-subtitle">
                  Mapeamento canônico entre estados técnicos de telemetria e rótulos exibidos ao
                  operador.
                </p>
              </div>
              <div className="table-wrap">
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

            <section className="section" aria-labelledby="scope-note-heading">
              <div className="card">
                <h2 id="scope-note-heading">Fronteira de Escopo do Portal Público</h2>
                <p>
                  Este portal serverless somente leitura (<code>arkhe.computer</code>) cobre
                  exclusivamente as 9 rotas públicas canônicas e os 10 endpoints documentados em{" "}
                  <code>/api/spec</code>. Rotas como <code>/creator</code>, <code>/research</code> e{" "}
                  <code>/evidence/</code> pertencem ao portal legado externo e estão explicitamente
                  fora do escopo deste deploy.
                </p>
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
            <section className="section" aria-labelledby="live-status-heading">
              <div className="section-header">
                <h2 id="live-status-heading">Telemetria ao Vivo da Plataforma (GET /api/status)</h2>
                <p className="section-subtitle">
                  Sem mascaramento de disponibilidade: estado real de <code>devnetRpc</code> e
                  fronteiras das capacidades serverless.
                </p>
              </div>

              {status.loading && !status.data ? (
                <div className="api-state-box" role="status" aria-live="polite">
                  Consultando saúde operacional em GET /api/status…
                </div>
              ) : status.error && !status.data ? (
                <div className="api-state-box api-state-error" role="alert">
                  <div>
                    <strong>Falha ao consultar GET /api/status:</strong> {status.error}
                  </div>
                  <button type="button" className="btn" onClick={status.retry}>
                    Tentar novamente
                  </button>
                </div>
              ) : status.data ? (
                <>
                  <div className="card-grid section-block">
                    <article className="card">
                      <div className="card-title-row">
                        <h3>Serviço Serverless</h3>
                        <span className="badge badge-ok">{status.data.status}</span>
                      </div>
                      <p>
                        Schema <code>{status.data.schema}</code> · serviço{" "}
                        <code>{status.data.platform.service}</code> · versão{" "}
                        <code>{status.data.platform.version}</code>.
                      </p>
                      <div className="meta-row">
                        <span>verificado em: {status.data.checkedAt}</span>
                      </div>
                    </article>

                    <article className="card">
                      <div className="card-title-row">
                        <h3>Solana Devnet RPC</h3>
                        <span
                          className={`badge ${status.data.arkheChain.devnetRpc.reachable ? "badge-ok" : "badge-warn"}`}
                        >
                          {status.data.arkheChain.devnetRpc.reachable
                            ? "Disponível"
                            : status.data.arkheChain.devnetRpc.mode}
                        </span>
                      </div>
                      <p>
                        Modo: <code>{status.data.arkheChain.devnetRpc.mode}</code> · Latência:{" "}
                        <strong>
                          {status.data.arkheChain.devnetRpc.latencyMs !== null
                            ? `${status.data.arkheChain.devnetRpc.latencyMs} ms`
                            : "N/A (skipLive/offline)"}
                        </strong>
                      </p>
                      <div className="meta-row">
                        <span>rede: {status.data.arkheChain.devnetRpc.network}</span>
                      </div>
                    </article>
                  </div>

                  <div className="table-wrap section-block">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">Capacidade</th>
                          <th scope="col">Endpoint</th>
                          <th scope="col">Estado</th>
                          <th scope="col">Persistência &amp; Fronteira</th>
                        </tr>
                      </thead>
                      <tbody>
                        {status.data.platform.capabilitiesRegistry.map((cap) => (
                          <tr key={cap.id}>
                            <td>
                              <strong>{cap.id}</strong>
                            </td>
                            <td>
                              <code>{cap.endpoint}</code>
                            </td>
                            <td>
                              <span
                                className={`badge ${
                                  cap.status === "AVAILABLE" || cap.status === "READ_ONLY"
                                    ? "badge-ok"
                                    : cap.status === "DEGRADED"
                                      ? "badge-warn"
                                      : "badge-error"
                                }`}
                              >
                                {cap.status}
                              </span>
                            </td>
                            <td>
                              <div>{cap.summary}</div>
                              <div className="meta-row">
                                <span>persistência: {cap.persistence}</span>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : null}
            </section>

            <VerificationPanel
              chainSpec={chain.data?.spec ?? null}
              gates={chain.data?.filteredGates}
              milestones={architecture.data?.recentMilestones ?? []}
              loading={chain.loading}
              error={chain.error}
              onRetry={chain.retry}
            />
          </>
        );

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
                Catálogo de APIs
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
            Arkhe Computer · Contratos públicos v2 ({SNAPSHOT_UPDATED_AT}) · Conformidade WCAG 2.2 AA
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
