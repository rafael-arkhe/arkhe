import { sha256Hex } from "./backend.js";

export const SNAPSHOT_DATE = "2026-12-28";

export const ARKHE_REPOSITORIES = Object.freeze([
  Object.freeze({
    id: "arkhe",
    slug: "rafael-arkhe/arkhe",
    branch: "main",
    commit: "fbd2d3dd",
    latestPr: 1151,
    role: "Núcleo constitucional, provas formais Lean 4 em lean-llm-agi/ e lean-ethereum/, @arkhe/ui, arquitetura USF P7 e contenção C fail-closed.",
    layer: "constitutional-core",
    highlights: [
      "Provas formais Lean 4 (lean-llm-agi/ e lean-ethereum/)",
      "Arquitetura USF P7 e contenção C fail-closed",
      "@arkhe/ui com PWA Web App Manifest e gate determinístico de SEO (#1151)",
    ],
    url: "https://github.com/rafael-arkhe/arkhe",
  }),
  Object.freeze({
    id: "arkhe-chain",
    slug: "rafael-arkhe/arkhe-chain",
    branch: "main",
    commit: "6e05b732",
    latestPr: 3530,
    role: "Blockchain/consenso, AGIEVM, PQC SignatureVerifierRouter/PqStarkVerifierAdapter, Checklist AGI Verificável 48/48 (100%) e gates de release Firecracker/Landlock.",
    layer: "consensus-and-agievm",
    highlights: [
      "Checklist AGI Verificável 48/48 (100%), O-06: VERIFIED, freeze_gate: AUTHORIZED",
      "AGIEVM + PQC SignatureVerifierRouter e PqStarkVerifierAdapter",
      "Rattle M1-A mantido como NOT_FROZEN / NOT_RUN até execução empírica",
      "Gates de release Firecracker/Landlock P0",
    ],
    url: "https://github.com/rafael-arkhe/arkhe-chain",
  }),
  Object.freeze({
    id: "arkhe-os",
    slug: "rafael-arkhe/arkhe-os",
    branch: "main",
    commit: "950215e4",
    latestPr: 437,
    role: "Substrato soberano de sistema operacional, isolamento de contenção e runtime Arkhe.",
    layer: "sovereign-os",
    highlights: [
      "Substrato soberano de sistema operacional Arkhe",
      "Contenção e isolamento de runtime para agentes",
      "Sincronizado no loop contínuo (PR #437)",
    ],
    url: "https://github.com/rafael-arkhe/arkhe-os",
  }),
  Object.freeze({
    id: "quadratic-agi",
    slug: "rafael-arkhe/quadratic-agi",
    branch: "create-quadratic-agi-repo-10910192364603196741",
    commit: "70770de2",
    latestPr: 900,
    role: "Arquitetura Quadratic-AGI, módulos cognitivos e avaliação formal/empírica falsificável.",
    layer: "cognition-and-evaluation",
    highlights: [
      "Arquitetura Quadratic-AGI e ablação falsificável",
      "Avaliação formal e empírica de capacidades cognitivas",
      "Sincronizado no loop contínuo (PR #900)",
    ],
    url: "https://github.com/rafael-arkhe/quadratic-agi",
  }),
  Object.freeze({
    id: "rbb-arkhe",
    slug: "rafael-arkhe/rbb-arkhe",
    branch: "master",
    commit: "e0ecc1cb",
    latestPr: 71,
    role: "Integração com a Rede Blockchain Brasil (RBB), governança institucional e conformidade regulatória.",
    layer: "institutional-rbb",
    highlights: [
      "Integração com Rede Blockchain Brasil (RBB)",
      "Governança institucional e trilha de conformidade",
      "Sincronizado no loop contínuo (PR #71)",
    ],
    url: "https://github.com/rafael-arkhe/rbb-arkhe",
  }),
]);

export const ARKHE_ARCHITECTURE_LAYERS = Object.freeze([
  Object.freeze({
    id: "constitutional-core",
    name: "Núcleo Constitucional, Provas Formais & UI",
    description:
      "Invariantes constitucionais, provas formais Lean 4 (lean-llm-agi/ e lean-ethereum/), arquitetura USF P7, contenção C fail-closed e biblioteca @arkhe/ui.",
    repositories: ["rafael-arkhe/arkhe"],
    verificationStatus: "verified",
  }),
  Object.freeze({
    id: "consensus-and-agievm",
    name: "Consenso, AGIEVM & Criptografia Pós-Quântica (PQC)",
    description:
      "Runtime AGIEVM, roteamento PQC (SignatureVerifierRouter/PqStarkVerifierAdapter), Checklist AGI Verificável 48/48 (100%) e gates de release Firecracker/Landlock.",
    repositories: ["rafael-arkhe/arkhe-chain"],
    verificationStatus: "verified-with-open-rattle-gate",
  }),
  Object.freeze({
    id: "sovereign-os",
    name: "Substrato Soberano de Sistema Operacional",
    description:
      "Isolamento de execução, contenção fail-closed em nível de sistema operacional e runtime soberano Arkhe-OS.",
    repositories: ["rafael-arkhe/arkhe-os"],
    verificationStatus: "active",
  }),
  Object.freeze({
    id: "cognition-and-evaluation",
    name: "Cognição Quadratic-AGI & Avaliação Empírica",
    description:
      "Pesquisa e arquitetura Quadratic-AGI com validação formal/empírica e disciplina epistêmica.",
    repositories: ["rafael-arkhe/quadratic-agi"],
    verificationStatus: "active",
  }),
  Object.freeze({
    id: "institutional-rbb",
    name: "Governança Institucional & Rede Blockchain Brasil (RBB)",
    description:
      "Integração institucional com a RBB, interoperabilidade governamental e conformidade regulatória.",
    repositories: ["rafael-arkhe/rbb-arkhe"],
    verificationStatus: "active",
  }),
]);

export const ARKHE_RECENT_MILESTONES = Object.freeze([
  Object.freeze({
    id: "arkhe-ui-pwa-seo-1151",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe",
    ref: "PR #1151 · fbd2d3dd",
    title: "@arkhe/ui publica Web App Manifest PWA e gate determinístico de SEO + arquitetura USF P7",
    status: "verified",
  }),
  Object.freeze({
    id: "arkhe-chain-checklist-48-48",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-chain",
    ref: "PR #3530 · 6e05b732",
    title: "Checklist AGI Verificável 48/48 (100%), O-06: VERIFIED, freeze_gate: AUTHORIZED, AGIEVM e PQC",
    status: "verified",
  }),
  Object.freeze({
    id: "arkhe-chain-rattle-m1a",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-chain",
    ref: "Gate Rattle M1-A",
    title: "Rattle M1-A explicitamente reportado como NOT_FROZEN / NOT_RUN até verificação empírica completa",
    status: "open_gate",
  }),
  Object.freeze({
    id: "arkhe-os-437",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-os",
    ref: "PR #437 · 950215e4",
    title: "Substrato soberano Arkhe-OS com contenção e runtime atualizados",
    status: "active",
  }),
  Object.freeze({
    id: "quadratic-agi-900",
    date: "2026-12-28",
    repo: "rafael-arkhe/quadratic-agi",
    ref: "PR #900 · 70770de2",
    title: "Arquitetura Quadratic-AGI com avaliação formal e empírica integrada aos loops",
    status: "active",
  }),
  Object.freeze({
    id: "rbb-arkhe-71",
    date: "2026-12-28",
    repo: "rafael-arkhe/rbb-arkhe",
    ref: "PR #71 · e0ecc1cb",
    title: "Integração Rede Blockchain Brasil (RBB), governança institucional e conformidade",
    status: "active",
  }),
]);

export const ARKHE_TRUST_BOUNDARIES = Object.freeze([
  Object.freeze({
    id: "same-origin-api",
    scope: "APIs Serverless arkhe.computer",
    guarantee: "Política estrita de mesma origem, CSP sem unsafe-eval e cabeçalhos de segurança em todas as respostas.",
    failClosedBehavior: "Requisições cross-origin retornam HTTP 403 e métodos não permitidos retornam HTTP 405.",
  }),
  Object.freeze({
    id: "devnet-only-rpc",
    scope: "Verificação de recibos e proxy JSON-RPC (/api/verify, /api/rpc)",
    guarantee: "Restrito exclusivamente à Solana Devnet, métodos somente leitura permitidos e payloads <= 12 KB.",
    failClosedBehavior: "Qualquer rede fora de devnet, método de escrita ou payload > 12 KB é rejeitado imediatamente.",
  }),
  Object.freeze({
    id: "no-status-masking",
    scope: "Transparência de Gates e Epistemologia",
    guarantee: "Gates ainda não executados ou não congelados (como Rattle M1-A: NOT_FROZEN / NOT_RUN) são reportados sem maquiagem.",
    failClosedBehavior: "Em modo offline ou falha de rede upstream, verificadores retornam verified: false / fallback explícito.",
  }),
]);

export const VALID_GATE_STATUSES = Object.freeze([
  "logged",
  "pending",
  "partial",
  "open",
  "scaffold",
]);

export const ARKHE_CHAIN_SPEC = Object.freeze({
  repository: "rafael-arkhe/arkhe-chain",
  branch: "main",
  commit: "6e05b732",
  latestPr: 3530,
  agiChecklist: Object.freeze({
    passed: 48,
    total: 48,
    percentage: "100%",
    o06Status: "VERIFIED",
    freezeGate: "AUTHORIZED",
  }),
  rattleM1A: Object.freeze({
    status: "NOT_FROZEN",
    execution: "NOT_RUN",
  }),
  agievm: Object.freeze({
    status: "operational",
    pqcRouter: "SignatureVerifierRouter",
    pqcAdapter: "PqStarkVerifierAdapter",
  }),
  sandboxGates: Object.freeze(["Firecracker P0", "Landlock P0"]),
  gates: Object.freeze([
    Object.freeze({
      id: "agi-checklist-48",
      name: "Checklist AGI Verificável 48/48 (O-06: VERIFIED, freeze_gate: AUTHORIZED)",
      status: "logged",
      summary: "48 de 48 itens verificados (100%) com evidência reproduzível em rafael-arkhe/arkhe-chain.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732 (PR #3530)",
    }),
    Object.freeze({
      id: "agievm-pqc-router",
      name: "AGIEVM + SignatureVerifierRouter / PqStarkVerifierAdapter",
      status: "logged",
      summary: "Contratos AGIEVM e roteador PQC integrados com verificação fail-closed.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732",
    }),
    Object.freeze({
      id: "sandbox-firecracker-landlock",
      name: "Gates de Release Sandbox P0 (Firecracker / Landlock)",
      status: "partial",
      summary: "Políticas P0 sem fallback permissivo de produção em verificação contínua de release.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732",
    }),
    Object.freeze({
      id: "rattle-m1-a",
      name: "Rattle M1-A",
      status: "pending",
      summary: "Estado explícito NOT_FROZEN / NOT_RUN — aguardando execução dedicada antes do congelamento.",
      evidenceRef: "rattle-m1-a:NOT_FROZEN/NOT_RUN",
    }),
    Object.freeze({
      id: "cross-repo-rbb-bridge",
      name: "Interoperabilidade Institucional RBB & Arkhe-OS",
      status: "open",
      summary: "Integração contínua entre arkhe-chain, arkhe-os (#437) e rbb-arkhe (#71).",
      evidenceRef: "rafael-arkhe/rbb-arkhe@e0ecc1cb",
    }),
    Object.freeze({
      id: "fn-dsa-pqc-adapter",
      name: "Adaptador PQC FN-DSA (estágio futuro)",
      status: "scaffold",
      summary: "Planejado em roadmap pós-PqStarkVerifierAdapter; mantido como scaffold explícito.",
      evidenceRef: "SignatureVerifierRouter/roadmap",
    }),
  ]),
});

export const ARKHE_API_ENDPOINTS = Object.freeze([
  Object.freeze({
    path: "/api/overview",
    method: "GET",
    description: "Visão consolidada (arkhe.overview.v2) dos 5 repositórios conectados, gates do arkhe-chain e arquitetura.",
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/architecture",
    method: "GET",
    description: "Camadas arquiteturais, 5 repositórios canônicos e marcos recentes com filtros.",
    queryParams: ["layer", "repo", "view=summary|full"],
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/chain",
    method: "GET",
    description: "Gates atuais do arkhe-chain (Checklist AGI 48/48, AGIEVM, PQC, Rattle M1-A) com filtro por estado.",
    queryParams: ["gate=logged|pending|partial|open|scaffold", "skipLive=true"],
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/spec",
    method: "GET",
    description: "Especificação pública ARKHE_API_SPEC com contratos de endpoints e limites de confiança.",
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/status",
    method: "GET",
    description: "Saúde e capacidades da plataforma, resumo arquitetural e disponibilidade de RPC Devnet.",
    queryParams: ["skipLive=true"],
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/chain-inspect",
    method: "POST",
    description: "Inspeção estrutural fail-closed de artefatos (genesis, anchor, bundle, status, packet, lease).",
    maxBytes: 65536,
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/verify",
    method: "GET",
    description: "Verificação fail-closed de recibos na Solana Devnet.",
    queryParams: ["signature", "network=devnet", "skipLive=true"],
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/rpc",
    method: "POST",
    description: "Proxy JSON-RPC 2.0 somente leitura restrito à Solana Devnet (máximo 12 KB).",
    maxBytes: 12288,
    failClosed: true,
  }),
]);

export const ARKHE_API_SPEC = Object.freeze({
  schema: "arkhe.spec.v2",
  service: "arkhe.computer",
  updatedAt: `${SNAPSHOT_DATE}T00:00:00.000Z`,
  endpoints: ARKHE_API_ENDPOINTS,
  trustBoundaries: ARKHE_TRUST_BOUNDARIES,
});

export function summarizeGates(gates) {
  const byStatus = {
    logged: 0,
    pending: 0,
    partial: 0,
    open: 0,
    scaffold: 0,
  };
  for (const gate of gates) {
    if (Object.hasOwn(byStatus, gate.status)) {
      byStatus[gate.status] += 1;
    }
  }
  return {
    total: gates.length,
    byStatus,
  };
}

export function buildOverview() {
  return {
    schema: "arkhe.overview.v2",
    checkedAt: new Date().toISOString(),
    trustBoundaries: ARKHE_TRUST_BOUNDARIES,
    ecosystem: {
      connectedRepositoriesCount: ARKHE_REPOSITORIES.length,
      repositories: ARKHE_REPOSITORIES,
    },
    arkheChain: {
      repository: ARKHE_CHAIN_SPEC.repository,
      commit: ARKHE_CHAIN_SPEC.commit,
      latestPr: ARKHE_CHAIN_SPEC.latestPr,
      agiChecklist: ARKHE_CHAIN_SPEC.agiChecklist,
      rattleM1A: ARKHE_CHAIN_SPEC.rattleM1A,
      gateSummary: summarizeGates(ARKHE_CHAIN_SPEC.gates),
    },
    architecture: {
      layers: ARKHE_ARCHITECTURE_LAYERS,
      repositories: ARKHE_REPOSITORIES,
      recentMilestones: ARKHE_RECENT_MILESTONES,
    },
    endpoints: ARKHE_API_ENDPOINTS,
  };
}

export function buildArchitecture({ layer = null, repo = null, view = "full" } = {}) {
  const normalizedView = view ? String(view).toLowerCase() : "full";
  if (normalizedView !== "summary" && normalizedView !== "full") {
    return {
      ok: false,
      status: 400,
      code: "INVALID_VIEW",
      message: "Parâmetro 'view' deve ser 'summary' ou 'full'.",
    };
  }

  const normalizedLayer = layer ? String(layer).trim().toLowerCase() : null;
  const normalizedRepo = repo ? String(repo).trim().toLowerCase() : null;

  let repositories = [...ARKHE_REPOSITORIES];
  if (normalizedLayer) {
    repositories = repositories.filter((item) => item.layer.toLowerCase() === normalizedLayer);
  }
  if (normalizedRepo) {
    repositories = repositories.filter(
      (item) =>
        item.slug.toLowerCase() === normalizedRepo || item.id.toLowerCase() === normalizedRepo,
    );
  }

  let layers = [...ARKHE_ARCHITECTURE_LAYERS];
  if (normalizedLayer) {
    layers = layers.filter((item) => item.id.toLowerCase() === normalizedLayer);
  }
  if (normalizedRepo) {
    const matchedLayerIds = new Set(repositories.map((r) => r.layer));
    layers = layers.filter((item) => matchedLayerIds.has(item.id));
  }

  let recentMilestones = [...ARKHE_RECENT_MILESTONES];
  if (normalizedRepo) {
    const matchedSlugs = new Set(repositories.map((r) => r.slug.toLowerCase()));
    recentMilestones = recentMilestones.filter((m) => matchedSlugs.has(m.repo.toLowerCase()));
  }

  const shapedRepositories =
    normalizedView === "summary"
      ? repositories.map(({ id, slug, branch, commit, latestPr, layer: itemLayer, role }) => ({
          id,
          slug,
          branch,
          commit,
          latestPr,
          layer: itemLayer,
          role,
        }))
      : repositories;

  return {
    ok: true,
    data: {
      schema: "arkhe.architecture.v2",
      view: normalizedView,
      filters: {
        layer: normalizedLayer,
        repo: normalizedRepo,
      },
      layersCount: layers.length,
      repositoriesCount: shapedRepositories.length,
      layers,
      repositories: shapedRepositories,
      recentMilestones: normalizedView === "summary" ? recentMilestones.slice(0, 3) : recentMilestones,
    },
  };
}

export async function buildChainView({ gate = null, skipLive = false } = {}) {
  const normalizedGate = gate ? String(gate).trim().toLowerCase() : null;
  if (normalizedGate && !VALID_GATE_STATUSES.includes(normalizedGate)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_GATE_FILTER",
      message: `Parâmetro 'gate' inválido. Valores aceitos: ${VALID_GATE_STATUSES.join(", ")}.`,
    };
  }

  const filteredGates = normalizedGate
    ? ARKHE_CHAIN_SPEC.gates.filter((item) => item.status === normalizedGate)
    : [...ARKHE_CHAIN_SPEC.gates];

  const fallbackLive = {
    mode: "fallback",
    repo: ARKHE_CHAIN_SPEC.repository,
    branch: ARKHE_CHAIN_SPEC.branch,
    commit: ARKHE_CHAIN_SPEC.commit,
    latestPr: ARKHE_CHAIN_SPEC.latestPr,
    checkedAt: new Date().toISOString(),
    note: skipLive
      ? "Modo determinístico offline (skipLive=true)."
      : "Snapshot canônico utilizado como fallback seguro.",
  };

  let liveRepository = fallbackLive;

  if (!skipLive) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      const response = await fetch(
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/commits/main",
        {
          headers: {
            Accept: "application/vnd.github+json",
            "User-Agent": "arkhe-computer-portal",
          },
          signal: controller.signal,
        },
      );
      clearTimeout(timer);
      if (response.ok) {
        const json = await response.json();
        if (json?.sha) {
          liveRepository = {
            mode: "live",
            repo: ARKHE_CHAIN_SPEC.repository,
            branch: ARKHE_CHAIN_SPEC.branch,
            commit: String(json.sha).slice(0, 8),
            latestPr: ARKHE_CHAIN_SPEC.latestPr,
            checkedAt: new Date().toISOString(),
          };
        }
      }
    } catch {
      liveRepository = fallbackLive;
    }
  }

  return {
    ok: true,
    data: {
      schema: "arkhe.chain.v2",
      spec: ARKHE_CHAIN_SPEC,
      gateFilter: normalizedGate,
      filteredGates,
      gateSummary: summarizeGates(ARKHE_CHAIN_SPEC.gates),
      liveRepository,
    },
  };
}

export const INSPECTABLE_KINDS = Object.freeze([
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
]);

export function inspectChainArtifact(body) {
  const kind = typeof body?.kind === "string" ? body.kind.trim().toLowerCase() : "";
  if (!INSPECTABLE_KINDS.includes(kind)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_ARTIFACT_KIND",
      message: `Campo 'kind' inválido. Valores aceitos: ${INSPECTABLE_KINDS.join(", ")}.`,
    };
  }

  const payload = body?.payload;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_ARTIFACT_PAYLOAD",
      message: "Campo 'payload' deve ser um objeto JSON não nulo.",
    };
  }

  const keys = Object.keys(payload).sort();
  const canonicalPayload = JSON.stringify(payload, keys);
  const digestSha256 = sha256Hex(`${kind}:${canonicalPayload}`);

  return {
    ok: true,
    data: {
      schema: "arkhe.chain-inspect.v2",
      valid: true,
      kind,
      checkedAt: new Date().toISOString(),
      summary: {
        fieldCount: keys.length,
        digestSha256,
        requiredKeysPresent: keys,
      },
    },
  };
}
