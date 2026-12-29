import { useEffect, useState } from "react";
import { ApiExplorer } from "./components/ApiExplorer";
import { ArkheVerifyWorkbench } from "./components/ArkheVerifyWorkbench";
import { DevnetVerifyForm } from "./components/DevnetVerifyForm";
import { EcosystemPanel } from "./components/EcosystemPanel";
import { UsfPanel } from "./components/UsfPanel";
import { VerificationPanel } from "./components/VerificationPanel";
import {
  ARCHITECTURE_LAYERS,
  CHAIN_SPEC,
  CONNECTED_REPOSITORIES,
  PUBLIC_ENDPOINTS,
  SNAPSHOT_UPDATED_AT,
  TRUST_BOUNDARIES,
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
export function App() {
  const [route, setRoute] = useState<string>(() => normalizeRoutePath(window.location.pathname));

  useEffect(() => {
    const onPopState = () => setRoute(normalizeRoutePath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    applyRouteSeoToDocument(route);
    syncDocumentHead(resolveRouteSeoMetadata(route));
  }, [route]);

  function navigate(targetPath: string) {
    const next = normalizeRoutePath(targetPath);
    if (next !== route) {
      window.history.pushState({}, "", next);
      setRoute(next);
    }
  }

  function renderHero(eyebrow: string, title: string, description: string) {
    return (
      <section className="hero" aria-labelledby="page-heading">
        <p className="hero-eyebrow">{eyebrow}</p>
        <h1 id="page-heading">{title}</h1>
        <p>{description}</p>
        <div className="kpi-grid">
          <div className="kpi-card">
            <p className="kpi-label">Repositórios conectados</p>
            <p className="kpi-value">{CONNECTED_REPOSITORIES.length} canônicos</p>
            <p className="kpi-sub">Snapshot {SNAPSHOT_UPDATED_AT}</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Checklist AGI Verificável</p>
            <p className="kpi-value">
              {CHAIN_SPEC.agiChecklist.passed}/{CHAIN_SPEC.agiChecklist.total} ({CHAIN_SPEC.agiChecklist.percentage})
            </p>
            <p className="kpi-sub">
              O-06: {CHAIN_SPEC.agiChecklist.o06Status} · freeze_gate: {CHAIN_SPEC.agiChecklist.freezeGate}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Rattle M1-A</p>
            <p className="kpi-value">{CHAIN_SPEC.rattleM1A.status}</p>
            <p className="kpi-sub">Execução: {CHAIN_SPEC.rattleM1A.execution}</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">APIs Serverless</p>
            <p className="kpi-value">{PUBLIC_ENDPOINTS.length} endpoints</p>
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
            <EcosystemPanel />
            <VerificationPanel />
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
              </div>
              <div className="card-grid">
                {ARCHITECTURE_LAYERS.map((layer) => (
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
            <EcosystemPanel />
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
            <EcosystemPanel />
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
            <VerificationPanel />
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
              "Hashing local BLAKE3 com recibos persistentes, separação explícita de camadas criptográficas e verificação somente leitura na Solana Devnet via /api/verify e /api/rpc.",
            )}
            <ArkheVerifyWorkbench />
            <DevnetVerifyForm />
            <ApiExplorer initialPath="/api/verify" />
          </>
        );

      case "/developers":
      case "/docs":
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
                {TRUST_BOUNDARIES.map((tb) => (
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

      case "/status":
        return (
          <>
            {renderHero(
              "arkhe.computer · status operacional",
              "Saúde da Plataforma e Gates Atuais",
              "Resumo contínuo das capacidades serverless, 5 repositórios conectados e estado dos gates de release.",
            )}
            <VerificationPanel />
          </>
        );

      case "/creator":
        return (
          <>
            <section className="hero" aria-labelledby="page-heading">
              <p className="hero-eyebrow">arkhe.computer · creator</p>
              <div className="card-title-row">
                <h1 id="page-heading">Arkhe Creator</h1>
                <span className="badge badge-warn" role="status">
                  PROPOSED
                </span>
              </div>
              <p>
                Estado da capacidade: <strong>PROPOSED</strong>. O fluxo de criação, revisão pré-assinatura
                e registro em Solana Devnet ainda está em fase de especificação e contrato. Nenhum controle
                simulado ou botão sem backend é exibido nesta rota.
              </p>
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
            </section>

            <section className="section" aria-labelledby="creator-contract-heading">
              <div className="section-header">
                <h2 id="creator-contract-heading">Contrato de Verdade Funcional</h2>
              </div>
              <div className="card-grid">
                <article className="card">
                  <div className="card-title-row">
                    <h3>Escopo Proposto</h3>
                    <span className="badge badge-warn">PROPOSED</span>
                  </div>
                  <p>
                    Integração futura com carteira Solana Devnet, revisão explícita antes da assinatura e
                    rastreabilidade verificável de transações confirmadas na rede.
                  </p>
                </article>
                <article className="card">
                  <div className="card-title-row">
                    <h3>Fronteira Fail-Closed Atual</h3>
                    <span className="badge badge-info">SOMENTE LEITURA</span>
                  </div>
                  <p>
                    Enquanto o contrato de escrita não estiver implementado e testado ponta a ponta, o
                    portal permanece estritamente somente leitura em Solana Devnet via <code>/verify</code>{" "}
                    e <code>/api/status</code>.
                  </p>
                </article>
              </div>
            </section>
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
            Arkhe Computer · Snapshot verificado {SNAPSHOT_UPDATED_AT} · Conformidade WCAG 2.2 AA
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
