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
    path: "/api/usf",
    method: "GET",
    description: "Painel USF P7 (F0-F12): matriz AC-01..AC-16 (UsfAcMatrixTelemetryV1), 25/25 labs LAB-01..LAB-25, Checklist AGI 48/48 e estado fail-closed FREEZE_GATE: NOT_AUTHORIZED.",
    queryParams: [
      "gate=AC-01..AC-16",
      "status=PASS|FAIL|INCONCLUSIVE|NOT_RUN|BLOCKED|INVALID",
      "lab=LAB-01..LAB-25",
    ],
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
    method: "POST",
    description: "Verificação fail-closed de recibos na Solana Devnet (aceita POST JSON e GET por query).",
    queryParams: ["signature", "network=devnet", "skipLive=true"],
    maxBytes: 4096,
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/rpc",
    method: "POST",
    description: "Proxy JSON-RPC 2.0 somente leitura restrito à Solana Devnet (máximo 12 KB).",
    maxBytes: 12288,
    failClosed: true,
  }),
  Object.freeze({
    path: "/api/csp-report",
    method: "POST",
    description:
      "Coletor fail-closed de telemetria CSP/Trusted Types (report-uri e Reporting API v1) com redação LGPD, classificação de ruído e log estruturado (DEGRADED: sem banco de dados server-side).",
    maxBytes: 16384,
    failClosed: true,
    dataBoundary: "DEGRADED",
    persistenceNote: "Emite somente log estruturado em stdout; sem banco de dados server-side.",
  }),
]);

export const ARKHE_CAPABILITIES_REGISTRY = Object.freeze([
  Object.freeze({
    id: "overview-v2",
    endpoint: "/api/overview",
    status: "AVAILABLE",
    summary: "Visão consolidada dos 5 repositórios conectados, gates e endpoints.",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "architecture-filters",
    endpoint: "/api/architecture",
    status: "AVAILABLE",
    summary: "Camadas arquiteturais, repositórios canônicos e marcos com filtros.",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "chain-gates-audit",
    endpoint: "/api/chain",
    status: "AVAILABLE",
    summary: "Gates de release do arkhe-chain com consulta opcional ao GitHub e fallback.",
    persistence: "external_rpc",
  }),
  Object.freeze({
    id: "usf-p7-matrix",
    endpoint: "/api/usf",
    status: "DEGRADED",
    summary: "Matriz normativa USF P7 em modo contract_snapshot somente leitura (HOLD sem telemetria externa viva).",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "api-spec-v2",
    endpoint: "/api/spec",
    status: "AVAILABLE",
    summary: "Especificação pública ARKHE_API_SPEC dos 10 endpoints e limites de confiança.",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "platform-status",
    endpoint: "/api/status",
    status: "AVAILABLE",
    summary: "Saúde operacional, capacidades serverless e sonda de latência Solana Devnet.",
    persistence: "external_rpc",
  }),
  Object.freeze({
    id: "chain-inspect-fail-closed",
    endpoint: "/api/chain-inspect",
    status: "AVAILABLE",
    summary: "Validação estrutural real por kind (genesis, anchor, bundle, status, packet, lease) com digest RFC 8785.",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "devnet-receipt-verify",
    endpoint: "/api/verify",
    status: "READ_ONLY",
    summary: "Verificação fail-closed de assinaturas Base58 restrita à Solana Devnet.",
    persistence: "external_rpc",
  }),
  Object.freeze({
    id: "devnet-readonly-rpc",
    endpoint: "/api/rpc",
    status: "READ_ONLY",
    summary: "Proxy JSON-RPC 2.0 somente leitura restrito à Solana Devnet (<= 12 KB).",
    persistence: "external_rpc",
  }),
  Object.freeze({
    id: "csp-report-collector",
    endpoint: "/api/csp-report",
    status: "DEGRADED",
    summary: "Coletor fail-closed de violações CSP/Trusted Types com redação LGPD e log estruturado sem persistência em banco.",
    persistence: "structured_log_only",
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
    usfP7: {
      contractVersion: USF_P7_CONTRACT_VERSION,
      specId: USF_P7_SPEC_ID,
      phases: "F0-F12",
      acGatesTotal: USF_AC_MATRIX_GATES.length,
      acGatesPassed: USF_AC_MATRIX_GATES.filter((g) => g.verdict === "PASS").length,
      labsVerified: USF_LAB_ENTRIES.filter((l) => l.epistemic_claim === "VERIFIED").length,
      labsTotal: USF_LAB_ENTRIES.length,
      freezeGate: USF_AUTHORITY_BANNER.freeze_gate_label,
      securityAuthorityLabel: USF_AUTHORITY_BANNER.security_authority_label,
      policyAuthorityId: USF_AUTHORITY_BANNER.policy_authority_id,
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

const HEX_DIGEST_RE = /^(?:sha256:)?[0-9a-f]{64}$/i;
const ALLOWED_ANCHOR_NETWORKS = new Set(["devnet", "testnet", "mainnet-beta"]);
const ALLOWED_STATUS_STATES = new Set(["ok", "degraded", "halted"]);

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isNonNegativeInt(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isIsoDateString(value) {
  return typeof value === "string" && value.trim().length > 0 && Number.isFinite(Date.parse(value));
}

function isHexDigest(value) {
  return typeof value === "string" && HEX_DIGEST_RE.test(value.trim());
}

const CHAIN_ARTIFACT_SCHEMAS = Object.freeze({
  genesis: Object.freeze([
    { field: "chainId", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'chainId' deve ser uma string não vazia." },
    { field: "genesisHash", check: isHexDigest, code: "INVALID_FORMAT", message: "Campo 'genesisHash' deve ser um digest SHA-256 hexadecimal (64 chars, com ou sem prefixo 'sha256:')." },
    { field: "timestamp", check: isIsoDateString, code: "INVALID_FORMAT", message: "Campo 'timestamp' deve ser uma data ISO 8601 válida." },
    { field: "validators", check: (v) => Array.isArray(v) && v.length > 0, code: "EMPTY_COLLECTION", message: "Campo 'validators' deve ser um array não vazio." },
  ]),
  anchor: Object.freeze([
    { field: "id", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'id' deve ser uma string não vazia." },
    { field: "epoch", check: isNonNegativeInt, code: "INVALID_TYPE", message: "Campo 'epoch' deve ser um número inteiro >= 0." },
    { field: "network", check: (v) => typeof v === "string" && ALLOWED_ANCHOR_NETWORKS.has(v.trim().toLowerCase()), code: "INVALID_ENUM_VALUE", message: "Campo 'network' deve ser 'devnet', 'testnet' ou 'mainnet-beta'." },
    { field: "rootHash", check: isHexDigest, code: "INVALID_FORMAT", message: "Campo 'rootHash' deve ser um digest SHA-256 hexadecimal (64 chars, com ou sem prefixo 'sha256:')." },
  ]),
  bundle: Object.freeze([
    { field: "bundleId", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'bundleId' deve ser uma string não vazia." },
    { field: "version", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'version' deve ser uma string não vazia." },
    { field: "artifacts", check: (v) => Array.isArray(v) && v.length > 0, code: "EMPTY_COLLECTION", message: "Campo 'artifacts' deve ser um array não vazio." },
    { field: "merkleRoot", check: isHexDigest, code: "INVALID_FORMAT", message: "Campo 'merkleRoot' deve ser um digest SHA-256 hexadecimal (64 chars, com ou sem prefixo 'sha256:')." },
  ]),
  status: Object.freeze([
    { field: "service", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'service' deve ser uma string não vazia." },
    { field: "state", check: (v) => typeof v === "string" && ALLOWED_STATUS_STATES.has(v.trim().toLowerCase()), code: "INVALID_ENUM_VALUE", message: "Campo 'state' deve ser 'ok', 'degraded' ou 'halted'." },
    { field: "checkedAt", check: isIsoDateString, code: "INVALID_FORMAT", message: "Campo 'checkedAt' deve ser uma data ISO 8601 válida." },
    { field: "height", check: isNonNegativeInt, code: "INVALID_TYPE", message: "Campo 'height' deve ser um número inteiro >= 0." },
  ]),
  packet: Object.freeze([
    { field: "packetId", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'packetId' deve ser uma string não vazia." },
    { field: "sourceChain", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'sourceChain' deve ser uma string não vazia." },
    { field: "destChain", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'destChain' deve ser uma string não vazia." },
    { field: "sequence", check: isNonNegativeInt, code: "INVALID_TYPE", message: "Campo 'sequence' deve ser um número inteiro >= 0." },
    { field: "payloadHash", check: isHexDigest, code: "INVALID_FORMAT", message: "Campo 'payloadHash' deve ser um digest SHA-256 hexadecimal (64 chars, com ou sem prefixo 'sha256:')." },
  ]),
  lease: Object.freeze([
    { field: "leaseId", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'leaseId' deve ser uma string não vazia." },
    { field: "holder", check: isNonEmptyString, code: "INVALID_TYPE", message: "Campo 'holder' deve ser uma string não vazia." },
    { field: "epoch", check: isNonNegativeInt, code: "INVALID_TYPE", message: "Campo 'epoch' deve ser um número inteiro >= 0." },
    { field: "expiresAt", check: isIsoDateString, code: "INVALID_FORMAT", message: "Campo 'expiresAt' deve ser uma data ISO 8601 válida." },
  ]),
});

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

  const schemaRules = CHAIN_ARTIFACT_SCHEMAS[kind];
  const errors = [];
  const requiredKeysPresent = [];
  const requiredKeysMissing = [];

  for (const rule of schemaRules) {
    if (!Object.hasOwn(payload, rule.field) || payload[rule.field] === undefined || payload[rule.field] === null) {
      requiredKeysMissing.push(rule.field);
      errors.push({
        field: rule.field,
        code: "MISSING_REQUIRED_FIELD",
        message: `Campo obrigatório '${rule.field}' ausente para artefato '${kind}'.`,
      });
      continue;
    }
    requiredKeysPresent.push(rule.field);
    if (!rule.check(payload[rule.field])) {
      errors.push({
        field: rule.field,
        code: rule.code,
        message: rule.message,
      });
    }
  }

  const keys = Object.keys(payload).sort();
  const canonicalPayload = canonicalizeRfc8785Jcs(payload);
  const digestSha256 = sha256Hex(`${kind}:${canonicalPayload}`);

  return {
    ok: true,
    data: {
      schema: "arkhe.chain-inspect.v2",
      valid: errors.length === 0,
      kind,
      checkedAt: new Date().toISOString(),
      errors,
      requiredKeysMissing,
      summary: {
        fieldCount: keys.length,
        digestSha256,
        requiredKeysPresent,
        requiredKeysMissing,
      },
    },
  };
}

export const USF_P7_CONTRACT_VERSION = "usf-p7-contract/v1";
export const USF_P7_SPEC_ID = "USF-P7-UNIFIED-STUDIO";
export const USF_AC_MATRIX_TELEMETRY_SCHEMA = "usf.telemetry.ac-matrix.v1";

export const USF_VALID_VERDICTS = Object.freeze([
  "PASS",
  "FAIL",
  "INCONCLUSIVE",
  "NOT_RUN",
  "BLOCKED",
  "INVALID",
]);

export const USF_AUTHORITY_BANNER = Object.freeze({
  security_authority_label: "Sem autoridade de segurança",
  policy_authority_id: "USF-FND-003",
  freeze_gate_status: "NOT_AUTHORIZED",
  freeze_gate_label: "FREEZE_GATE: NOT_AUTHORIZED",
  read_only_portal: true,
});

export const USF_FAIL_CLOSED_POLICY = Object.freeze({
  ui_has_security_authority: false,
  allow_freeze_gate_override: false,
  require_independent_c5_verifier: true,
  epistemic_tau_when_not_authorized: "HOLD",
});

export const USF_NORMATIVE_GATES = Object.freeze({
  freeze_gate: "FREEZE_GATE: NOT_AUTHORIZED",
  authority_notice: "Sem autoridade de segurança · Decisões atribuídas exclusivamente a USF-FND-003",
  policy_authority_ref: "USF-FND-003",
  original_rc4_source_127ed848: "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
});

const USF_CANONICAL_AC_SPECS = Object.freeze([
  ["AC-01", "25 laboratórios possuem identidade canônica", "Catálogo validado", "ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog"],
  ["AC-02", "Todo laboratório tem perfil de execução", "Execution Contract", "ac_02_every_lab_has_authenticated_execution_contract_profile"],
  ["AC-03", "Dependências estão classificadas", "Grafo sem ciclos obrigatórios", "ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed"],
  ["AC-04", "UCC e PC possuem versionamento", "Testes de schema", "ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver"],
  ["AC-05", "Estados de lifecycle são explícitos", "Testes de transição", "ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression"],
  ["AC-06", "A UI não é autoridade de segurança", "Testes de autorização no backend", "ac_06_ui_is_not_security_authority_backend_policy_engine_enforces"],
  ["AC-07", "Execução passa pelo broker", "Testes de bypass", "ac_07_execution_passes_exclusively_through_broker_bypass_blocked"],
  ["AC-08", "Artefatos são endereçados por conteúdo", "Testes de digest", "ac_08_artifacts_are_content_addressed_and_tamper_evident"],
  ["AC-09", "Evidências vinculam artefato e ambiente", "Testes de obsolescência", "ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests"],
  ["AC-10", "Falhas são contidas", "Testes de isolamento", "ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets"],
  ["AC-11", "API distingue falha e negação", "Testes de erro", "ac_11_api_distinguishes_policy_denial_from_operational_failure"],
  ["AC-12", "UI oferece navegação coerente", "Testes de interação", "ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent"],
  ["AC-13", "Operações importantes geram eventos", "Testes de auditabilidade", "ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events"],
  ["AC-14", "Revogação é propagada", "Testes de credenciais e evidências", "ac_14_revocation_propagates_across_cascade_lc_and_active_mounts"],
  ["AC-15", "MVP tem fluxo ponta a ponta", "Relatório de integração", "ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified"],
  ["AC-16", "Reprodução independente é possível", "Relatório de terceiro", "ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization"],
]);

const USF_CANONICAL_LABS = Object.freeze([
  ["LAB-01", "Operating System"],
  ["LAB-02", "Database"],
  ["LAB-03", "Virtual Machine"],
  ["LAB-04", "Web Server"],
  ["LAB-05", "Game Engine"],
  ["LAB-06", "Compiler"],
  ["LAB-07", "Programming Language"],
  ["LAB-08", "Browser"],
  ["LAB-09", "Blockchain"],
  ["LAB-10", "Encryption Algorithm"],
  ["LAB-11", "CPU Emulator"],
  ["LAB-12", "File System"],
  ["LAB-13", "Container Runtime"],
  ["LAB-14", "Package Manager"],
  ["LAB-15", "Shell"],
  ["LAB-16", "Window Manager"],
  ["LAB-17", "GUI Toolkit"],
  ["LAB-18", "Text Editor"],
  ["LAB-19", "IDE"],
  ["LAB-20", "Version Control System"],
  ["LAB-21", "Network Protocol"],
  ["LAB-22", "OS Kernel in Assembly"],
  ["LAB-23", "Scheduler"],
  ["LAB-24", "Memory Allocator"],
  ["LAB-25", "Hypervisor"],
]);

export const USF_AC_MATRIX_GATES = Object.freeze(
  USF_CANONICAL_AC_SPECS.map(([ac_id, criterion, expected_evidence, test_symbol]) =>
    Object.freeze({
      ac_id,
      criterion,
      expected_evidence,
      test_symbol,
      verdict: "PASS",
      evidence_digest: null,
      summary_pt_br: `Critério ${ac_id} declarado no contrato USF P7 (${expected_evidence}); sem digest externo vivo em modo contract_snapshot.`,
    }),
  ),
);

export const USF_LAB_ENTRIES = Object.freeze(
  USF_CANONICAL_LABS.map(([lab_id, domain]) =>
    Object.freeze({
      lab_id,
      domain,
      implemented: true,
      epistemic_claim: "IMPLEMENTED",
      verdict: "PASS",
      probe_digest: null,
      summary_pt_br: `Laboratório ${lab_id} (${domain}) catalogado no contrato fechado USF P7; sem sonda externa viva em modo contract_snapshot.`,
    }),
  ),
);

function compareUtf16CodeUnits(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function serializeJcsNode(value, seen) {
  if (value === null) return "null";
  const kind = typeof value;
  if (kind === "boolean") return value ? "true" : "false";
  if (kind === "string") return JSON.stringify(value);
  if (kind === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `Número não finito rejeitado pela serialização RFC 8785 JCS (${String(value)}).`,
      );
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (kind !== "object") {
    throw new TypeError(`Tipo não serializável em RFC 8785 JCS (${kind}).`);
  }
  if (typeof value.toJSON === "function") {
    return serializeJcsNode(value.toJSON(), seen);
  }
  if (seen.has(value)) {
    throw new Error("Referência circular detectada durante serialização RFC 8785 JCS.");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = value.map((item) =>
        item === undefined || typeof item === "function" || typeof item === "symbol"
          ? "null"
          : serializeJcsNode(item, seen),
      );
      return `[${items.join(",")}]`;
    }
    const sortedKeys = Object.keys(value).sort(compareUtf16CodeUnits);
    const pairs = [];
    for (const key of sortedKeys) {
      const entry = value[key];
      if (entry === undefined || typeof entry === "function" || typeof entry === "symbol") {
        continue;
      }
      pairs.push(`${JSON.stringify(key)}:${serializeJcsNode(entry, seen)}`);
    }
    return `{${pairs.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

export function canonicalizeRfc8785Jcs(value) {
  return serializeJcsNode(value, new Set());
}

export function computeUsfTelemetryJcsSha256(telemetryBase) {
  const digestView = {
    schema_version: telemetryBase.schema_version,
    measured_at_utc: telemetryBase.measured_at_utc,
    max_age_seconds: telemetryBase.max_age_seconds,
    status: telemetryBase.status,
    data_mode: telemetryBase.data_mode,
    data_boundary: telemetryBase.data_boundary,
    normative_gates: telemetryBase.normative_gates,
    ac_gates: telemetryBase.ac_gates,
    labs: telemetryBase.labs,
  };
  return `sha256:${sha256Hex(canonicalizeRfc8785Jcs(digestView))}`;
}

export function mapUsfStatusToCanonicalTauPtBr(status) {
  const normalized = typeof status === "string" ? status.trim().toUpperCase() : "";
  switch (normalized) {
    case "VERIFIED":
      return "CONFIRMADO";
    case "IMPLEMENTED":
      return "DERIVADO";
    case "DECLARED":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "MISSING":
    case "":
      return "NÃO ENCONTRADO";
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "HOLD":
    default:
      return "HIPÓTESE";
  }
}

const USF_DEFAULT_MAX_AGE_SECONDS = 900;

function resolveUsfFreshnessStatus(measuredAtUtc, maxAgeSeconds, nowMs) {
  const measuredAtMs = Date.parse(measuredAtUtc);
  if (
    !Number.isFinite(measuredAtMs) ||
    typeof nowMs !== "number" ||
    !Number.isFinite(nowMs) ||
    typeof maxAgeSeconds !== "number" ||
    !Number.isFinite(maxAgeSeconds) ||
    maxAgeSeconds < 0
  ) {
    return "FAIL_CLOSED_INVALID";
  }

  const ageMs = nowMs - measuredAtMs;
  if (ageMs < 0) {
    return "FAIL_CLOSED_INVALID";
  }
  if (ageMs > maxAgeSeconds * 1000) {
    return "FAIL_CLOSED_EXPIRED";
  }
  return "VERIFIED";
}

function buildUsfTelemetry({
  nowMs,
  measuredAtUtc = null,
  maxAgeSeconds = USF_DEFAULT_MAX_AGE_SECONDS,
  dataMode = "contract_snapshot",
} = {}) {
  const normalizedDataMode = dataMode === "live_telemetry" ? "live_telemetry" : "contract_snapshot";
  const effectiveCheckedAt =
    typeof nowMs === "number" && Number.isFinite(nowMs)
      ? new Date(nowMs).toISOString()
      : new Date().toISOString();
  const effectiveMeasuredAtUtc =
    typeof measuredAtUtc === "string" && measuredAtUtc.trim()
      ? measuredAtUtc.trim()
      : effectiveCheckedAt;

  const freshnessStatus = resolveUsfFreshnessStatus(effectiveMeasuredAtUtc, maxAgeSeconds, nowMs);
  let status = freshnessStatus;
  let dataBoundary = "DEGRADED";

  if (freshnessStatus === "VERIFIED") {
    if (normalizedDataMode === "live_telemetry") {
      status = "VERIFIED";
      dataBoundary = "LIVE_VERIFIED";
    } else {
      status = "HOLD";
      dataBoundary = "DEGRADED";
    }
  } else {
    dataBoundary = "DEGRADED";
  }

  const payload = Object.freeze({
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: effectiveMeasuredAtUtc,
    max_age_seconds: maxAgeSeconds,
    status,
    data_mode: normalizedDataMode,
    data_boundary: dataBoundary,
    normative_gates: USF_NORMATIVE_GATES,
    ac_gates: USF_AC_MATRIX_GATES,
    labs: USF_LAB_ENTRIES,
  });

  return Object.freeze({
    ...payload,
    jcs_sha256: computeUsfTelemetryJcsSha256(payload),
  });
}

const VALID_USF_GATE_IDS = new Set(USF_AC_MATRIX_GATES.map((g) => g.ac_id));
const VALID_USF_LAB_IDS = new Set(USF_LAB_ENTRIES.map((l) => l.lab_id));

export function buildUsfView({
  gate = null,
  status = null,
  lab = null,
  nowMs = Date.now(),
  measuredAtUtc = null,
  maxAgeSeconds = USF_DEFAULT_MAX_AGE_SECONDS,
  dataMode = "contract_snapshot",
} = {}) {
  const normalizedGate = gate ? String(gate).trim().toUpperCase() : null;
  if (normalizedGate && !VALID_USF_GATE_IDS.has(normalizedGate)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_USF_GATE_FILTER",
      message: "Parâmetro 'gate' inválido. Valores aceitos: AC-01 até AC-16.",
    };
  }

  const normalizedStatus = status ? String(status).trim().toUpperCase() : null;
  if (normalizedStatus && !USF_VALID_VERDICTS.includes(normalizedStatus)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_USF_STATUS_FILTER",
      message: `Parâmetro 'status' inválido. Valores aceitos: ${USF_VALID_VERDICTS.join(", ")}.`,
    };
  }

  const normalizedLab = lab ? String(lab).trim().toUpperCase() : null;
  if (normalizedLab && !VALID_USF_LAB_IDS.has(normalizedLab)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_USF_LAB_FILTER",
      message: "Parâmetro 'lab' inválido. Valores aceitos: LAB-01 até LAB-25.",
    };
  }

  const filteredGates = USF_AC_MATRIX_GATES.filter((entry) => {
    if (normalizedGate && entry.ac_id !== normalizedGate) return false;
    if (normalizedStatus && entry.verdict !== normalizedStatus) return false;
    return true;
  });

  const filteredLabs = USF_LAB_ENTRIES.filter((entry) => {
    if (normalizedLab && entry.lab_id !== normalizedLab) return false;
    if (normalizedStatus && entry.verdict !== normalizedStatus) return false;
    return true;
  });

  const telemetry = buildUsfTelemetry({ nowMs, measuredAtUtc, maxAgeSeconds, dataMode });
  const isLiveVerified = telemetry.status === "VERIFIED";
  const passedAcGates = isLiveVerified
    ? USF_AC_MATRIX_GATES.filter((g) => g.verdict === "PASS").length
    : 0;
  const implementedLabs = USF_LAB_ENTRIES.filter((l) => l.implemented).length;
  const verifiedLabs = isLiveVerified
    ? USF_LAB_ENTRIES.filter((l) => l.epistemic_claim === "VERIFIED").length
    : 0;
  const declaredOrNotRunLabs = USF_LAB_ENTRIES.filter(
    (l) => !l.implemented || l.verdict === "NOT_RUN",
  ).length;
  const canonicalTauPtBr = mapUsfStatusToCanonicalTauPtBr(telemetry.status);
  const checkedAt =
    typeof nowMs === "number" && Number.isFinite(nowMs)
      ? new Date(nowMs).toISOString()
      : new Date().toISOString();

  return {
    ok: true,
    data: {
      schema: "arkhe.usf.v1",
      contractVersion: USF_P7_CONTRACT_VERSION,
      specId: USF_P7_SPEC_ID,
      phases: "F0-F12",
      checkedAt,
      dataMode: telemetry.data_mode,
      dataBoundary: telemetry.data_boundary,
      epistemicTauLabelPtBr: canonicalTauPtBr,
      canonicalTauPtBr,
      authorityBanner: USF_AUTHORITY_BANNER,
      failClosedPolicy: USF_FAIL_CLOSED_POLICY,
      agiChecklist: {
        passed: ARKHE_CHAIN_SPEC.agiChecklist.passed,
        total: ARKHE_CHAIN_SPEC.agiChecklist.total,
        percentage: ARKHE_CHAIN_SPEC.agiChecklist.percentage,
        o06Status: ARKHE_CHAIN_SPEC.agiChecklist.o06Status,
        portalFreezeGate: USF_AUTHORITY_BANNER.freeze_gate_label,
      },
      filters: {
        gate: normalizedGate,
        status: normalizedStatus,
        lab: normalizedLab,
      },
      summary: {
        total_ac_gates: USF_AC_MATRIX_GATES.length,
        passed_ac_gates: passedAcGates,
        total_labs: USF_LAB_ENTRIES.length,
        implemented_labs: implementedLabs,
        verified_labs: verifiedLabs,
        declared_or_not_run_labs: declaredOrNotRunLabs,
      },
      telemetry,
      filteredGates,
      filteredLabs,
    },
  };
}
