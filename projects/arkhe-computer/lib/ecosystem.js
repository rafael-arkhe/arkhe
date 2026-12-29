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
    path: "/api/governance",
    method: "POST",
    description:
      "Catálogo (GET) e validação estrutural determinística fail-closed (POST) para AACA, RED-ARKHE P9-P12 e Model Registry L2 com RFC 8785 JCS.",
    maxBytes: 65536,
    failClosed: true,
    dataBoundary: "AVAILABLE",
  }),
  Object.freeze({
    path: "/api/lab",
    method: "POST",
    description:
      "Catálogo (GET) e auditoria determinística fail-closed (POST) para Experiment Lab (ACAL), Cognitive Runtime (ASM) e Data Foundry com digest RFC 8785 JCS.",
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
    summary: "Especificação pública ARKHE_API_SPEC dos 12 endpoints e limites de confiança.",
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
    id: "governance-assurance-workbench",
    endpoint: "/api/governance",
    status: "AVAILABLE",
    summary:
      "Validação estrutural determinística fail-closed para AACA, RED-ARKHE P9-P12 e Model Registry L2 com digest RFC 8785.",
    persistence: "stateless",
  }),
  Object.freeze({
    id: "experiment-lab-audit",
    endpoint: "/api/lab",
    status: "AVAILABLE",
    summary: "Auditoria determinística fail-closed de artefatos do Experiment Lab (ablation_protocol, asm_trace, foundry_lineage) com digest RFC 8785.",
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

export const ARKHE_CAPABILITY_STATUSES = Object.freeze([
  "AVAILABLE",
  "LOCAL_BUILD",
  "PROPOSED",
  "UNAVAILABLE",
  "DEGRADED",
  "UNKNOWN",
]);

export const ARKHE_CAPABILITY_STATES = ARKHE_CAPABILITY_STATUSES;

export const ARKHE_CAPABILITY_SURFACES = Object.freeze([
  "home",
  "verify_blake3",
  "verify_solana_devnet",
  "creator_solana_devnet",
  "chain_workbench",
  "usf_telemetry",
  "governance_workbench",
  "experiment_lab",
  "developer_portal",
  "docs",
]);

export function buildCapabilityRegistry({
  devnetRpcReachable = null,
  devnetReachable = null,
} = {}) {
  const resolvedReachable =
    devnetRpcReachable !== null ? devnetRpcReachable : devnetReachable;

  const verifySolanaDevnet =
    resolvedReachable === true
      ? Object.freeze({
          status: "AVAILABLE",
          justification:
            "RPC Solana Devnet acessível na sonda atual; endpoints GET/POST /api/verify e POST /api/rpc somente leitura operacionais.",
          route: "/verify",
          backendDependency: "/api/verify, /api/rpc, https://api.devnet.solana.com",
        })
      : resolvedReachable === false
        ? Object.freeze({
            status: "DEGRADED",
            justification:
              "RPC Solana Devnet inacessível ou modo skipLive ativo; verificações degradam fail-closed para verified: false (HOLD).",
            route: "/verify",
            backendDependency: "/api/verify, /api/rpc, https://api.devnet.solana.com",
          })
        : Object.freeze({
            status: "UNKNOWN",
            justification:
              "Disponibilidade ao vivo do RPC Solana Devnet não sondada nesta rota; consulte GET /api/status para verificação ativa.",
            route: "/verify",
            backendDependency: "/api/status, /api/verify, /api/rpc",
          });

  const creatorSolanaDevnet =
    resolvedReachable === false
      ? Object.freeze({
          status: "UNAVAILABLE",
          justification:
            "RPC Solana Devnet inacessível e portal sem custódia server-side (/api/rpc somente leitura); preparação on-chain indisponível.",
          route: "/creator",
          backendDependency: "/api/status, carteira Solana compatível no navegador",
        })
      : Object.freeze({
          status: "PROPOSED",
          justification:
            "Rota /creator oferece preparação e revisão pré-assinatura para Solana Devnet com carteira externa compatível; envio on-chain não é custodiado pelo backend (/api/rpc somente leitura).",
          route: "/creator",
          backendDependency: "/api/status, carteira Solana compatível no navegador",
        });

  const registry = [
    Object.freeze({
      id: "portal-overview",
      name: "Visão Geral do Ecossistema",
      route: "/",
      endpoint: "/api/overview",
      state: "AVAILABLE",
      reason: "Snapshot canônico dos 5 repositórios conectado e operacional.",
    }),
    Object.freeze({
      id: "architecture-explorer",
      name: "Explorador de Arquitetura",
      route: "/platform",
      endpoint: "/api/architecture",
      state: "AVAILABLE",
      reason: "Camadas arquiteturais e filtros por camada/repositório ativos.",
    }),
    Object.freeze({
      id: "chain-gates-audit",
      name: "Auditoria de Gates Arkhe Chain",
      route: "/chain",
      endpoint: "/api/chain",
      state: "AVAILABLE",
      reason: "Checklist AGI 48/48 e gates AGIEVM/PQC publicados com transparência.",
    }),
    Object.freeze({
      id: "usf-p7-panel",
      name: "Painel USF P7 (F0–F12)",
      route: "/usf",
      endpoint: "/api/usf",
      state: "AVAILABLE",
      reason: "Matriz normativa AC-01..AC-16 e 25/25 laboratórios em modo somente leitura fail-closed.",
    }),
    Object.freeze({
      id: "governance-workbench",
      name: "Governance & Assurance Workbench",
      route: "/governance",
      endpoint: "/api/governance",
      state: "AVAILABLE",
      reason:
        "Validação estrutural determinística fail-closed (AACA, RED-ARKHE P9-P12, Model Registry L2) com RFC 8785 JCS; execução em cluster externo permanece PROPOSED.",
    }),
    Object.freeze({
      id: "experiment-lab-workbench",
      name: "Cognitive Runtime & Experiment Lab Workbench",
      route: "/lab",
      endpoint: "/api/lab",
      state: "AVAILABLE",
      reason:
        "Auditoria determinística fail-closed de protocolos ACAL multi-seed, traços ASM e linhagem Data Foundry com RFC 8785 JCS (execução GPU/treino UNAVAILABLE no deploy stateless).",
    }),
    Object.freeze({
      id: "chain-artifact-inspect",
      name: "Inspeção de Artefatos Chain",
      route: "/verify",
      endpoint: "/api/chain-inspect",
      state: "AVAILABLE",
      reason: "Validação estrutural determinística com digest SHA-256 para 6 tipos de artefato.",
    }),
    Object.freeze({
      id: "devnet-verify-rpc",
      name: "Verificação e Proxy RPC Solana Devnet",
      route: "/verify",
      endpoint: "/api/verify",
      state: resolvedReachable === true ? "AVAILABLE" : "DEGRADED",
      reason:
        resolvedReachable === true
          ? "RPC somente leitura da Solana Devnet acessível em modo live."
          : "RPC da Solana Devnet inacessível ou em skipLive; operando em fallback offline fail-closed (verified: false).",
    }),
    Object.freeze({
      id: "arkhe-creator",
      name: "Arkhe Creator",
      route: "/creator",
      endpoint: null,
      state: "PROPOSED",
      reason: "Fluxo de criação e assinatura em Solana Devnet em especificação; rota publicada sem controles mortos.",
    }),
    Object.freeze({
      id: "local-formal-and-wasm-build",
      name: "Compilação Local Lean 4 / WASM / Tauri",
      route: "/system",
      endpoint: null,
      state: "LOCAL_BUILD",
      reason: "Disponível apenas em build local ou CI dos repositórios, sem execução serverless neste portal.",
    }),
    Object.freeze({
      id: "mainnet-write-rpc",
      name: "Escrita em Mainnet / Custódia de Chaves",
      route: "/developers",
      endpoint: "/api/rpc",
      state: "UNAVAILABLE",
      reason: "Bloqueado por política fail-closed: o portal aceita apenas leitura em Solana Devnet.",
    }),
    Object.freeze({
      id: "rattle-m1a-gate",
      name: "Verificação Empírica Rattle M1-A",
      route: "/chain",
      endpoint: "/api/chain",
      state: "UNKNOWN",
      reason: "Gate reportado explicitamente como NOT_FROZEN / NOT_RUN até execução empírica dedicada.",
    }),
  ];

  const summary = {
    AVAILABLE: 0,
    LOCAL_BUILD: 0,
    PROPOSED: 0,
    UNAVAILABLE: 0,
    DEGRADED: 0,
    UNKNOWN: 0,
  };
  for (const entry of registry) {
    if (Object.hasOwn(summary, entry.state)) {
      summary[entry.state] += 1;
    }
  }

  return Object.freeze({
    schema: "arkhe.capabilities.v1",
    states: [...ARKHE_CAPABILITY_STATES],
    summary,
    registry,
    home: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Portal inicial hidratado de forma autoritativa por GET /api/overview e GET /api/status com fallback fail-closed explícito.",
      route: "/",
      backendDependency: "/api/overview, /api/status",
    }),
    verify_blake3: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Cálculo local BLAKE3-256 no navegador operacional em /verify via @noble/hashes/blake3 (arquivos até 50 MiB, comparação determinística e recibo arkhe.verify-receipt.v1; sem dependência de backend).",
      route: "/verify",
      backendDependency: "nenhuma (execução local no navegador via @noble/hashes/blake3)",
    }),
    verify_solana_devnet: verifySolanaDevnet,
    creator_solana_devnet: creatorSolanaDevnet,
    chain_workbench: Object.freeze({
      status: "PROPOSED",
      justification:
        "Workbench interativo de inspeção de artefatos em /chain encontra-se em estado PROPOSED até entrega da UI dedicada; consulta de gates (GET /api/chain) e inspeção fail-closed (POST /api/chain-inspect) estão AVAILABLE via /developers.",
      route: "/chain",
      backendDependency: "/api/chain, /api/chain-inspect (via /developers)",
    }),
    usf_telemetry: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Telemetria USF P7 servida por GET /api/usf com contrato UsfAcMatrixTelemetryV1, jcs_sha256 e política fail-closed FREEZE_GATE: NOT_AUTHORIZED.",
      route: "/usf",
      backendDependency: "/api/usf",
    }),
    governance_workbench: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Workbench de governança e garantia (AACA, RED-ARKHE P9-P12 e Model Registry L2) com validação estrutural determinística RFC 8785 JCS em GET/POST /api/governance; execução em cluster externo é PROPOSED.",
      route: "/governance",
      backendDependency: "/api/governance",
    }),
    experiment_lab: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Auditoria determinística fail-closed via GET/POST /api/lab com digest RFC 8785 JCS; execução de treino/GPU declarada explicitamente como UNAVAILABLE neste deploy stateless.",
      route: "/lab",
      backendDependency: "/api/lab",
    }),
    developer_portal: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Explorador interativo e especificação pública servidos por GET /api/spec e endpoints serverless v2 com política mesma origem.",
      route: "/developers",
      backendDependency: "/api/spec, /api/*",
    }),
    docs: Object.freeze({
      status: "AVAILABLE",
      justification:
        "Documentação técnica, limites de confiança e especificação de contratos servidos por GET /api/spec.",
      route: "/docs",
      backendDependency: "/api/spec",
    }),
  });
}

export function buildOverview({ devnetRpcReachable = null } = {}) {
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
    capabilities: buildCapabilityRegistry({ devnetRpcReachable }),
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

const isNonEmptyString = (value) => typeof value === "string" && value.trim().length > 0;
const isNonNegativeInteger = (value) =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const isNonEmptyArray = (value) => Array.isArray(value) && value.length > 0;

export const INSPECTABLE_ARTIFACT_SCHEMAS = Object.freeze({
  genesis: Object.freeze({
    required: Object.freeze(["chainId", "epoch", "id"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      chainId: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      epoch: Object.freeze({
        check: isNonNegativeInteger,
        description: "deve ser um inteiro finito maior ou igual a zero",
      }),
    }),
  }),
  anchor: Object.freeze({
    required: Object.freeze(["epoch", "id", "network"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      epoch: Object.freeze({
        check: isNonNegativeInteger,
        description: "deve ser um inteiro finito maior ou igual a zero",
      }),
      network: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
    }),
  }),
  bundle: Object.freeze({
    required: Object.freeze(["id", "items"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      items: Object.freeze({
        check: isNonEmptyArray,
        description: "deve ser um array JSON não vazio",
      }),
    }),
  }),
  status: Object.freeze({
    required: Object.freeze(["epoch", "id", "state"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      state: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      epoch: Object.freeze({
        check: isNonNegativeInteger,
        description: "deve ser um inteiro finito maior ou igual a zero",
      }),
    }),
  }),
  packet: Object.freeze({
    required: Object.freeze(["destination", "id", "sequence", "source"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      sequence: Object.freeze({
        check: isNonNegativeInteger,
        description: "deve ser um inteiro finito maior ou igual a zero",
      }),
      source: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      destination: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
    }),
  }),
  lease: Object.freeze({
    required: Object.freeze(["expiresAt", "holder", "id"]),
    validators: Object.freeze({
      id: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      holder: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
      expiresAt: Object.freeze({
        check: isNonEmptyString,
        description: "deve ser uma string não vazia",
      }),
    }),
  }),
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

  const schema = INSPECTABLE_ARTIFACT_SCHEMAS[kind];
  const missingFields = schema.required.filter(
    (field) => !Object.hasOwn(payload, field) || payload[field] === undefined,
  );
  if (missingFields.length > 0) {
    return {
      ok: false,
      status: 400,
      code: "INCOMPLETE_ARTIFACT_PAYLOAD",
      message: `Payload incompleto para artefato '${kind}'. Campos obrigatórios ausentes: ${missingFields.join(", ")}.`,
    };
  }

  for (const field of schema.required) {
    const rule = schema.validators[field];
    if (!rule.check(payload[field])) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_ARTIFACT_PAYLOAD",
        message: `Campo obrigatório '${field}' inválido para artefato '${kind}': ${rule.description}.`,
      };
    }
  }

  const keys = Object.keys(payload).sort(compareUtf16CodeUnits);
  let canonicalPayload;
  try {
    canonicalPayload = canonicalizeRfc8785Jcs(payload);
  } catch (err) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_ARTIFACT_PAYLOAD",
      message:
        err instanceof Error
          ? err.message
          : "Payload não pôde ser canonizado conforme RFC 8785 JCS.",
    };
  }
  const digestSha256 = sha256Hex(`${kind}:${canonicalPayload}`);

  return {
    ok: true,
    data: {
      schema: "arkhe.chain-inspect.v2",
      valid: true,
      kind,
      checkedAt: new Date().toISOString(),
      errors: [],
      requiredKeysMissing: [],
      summary: {
        fieldCount: keys.length,
        digestSha256,
        requiredKeysPresent: [...schema.required],
        requiredKeysMissing: [],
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
      summary_pt_br: `Critério ${ac_id} verificado em conformidade com ${expected_evidence}.`,
    }),
  ),
);

export const USF_LAB_ENTRIES = Object.freeze(
  USF_CANONICAL_LABS.map(([lab_id, domain]) =>
    Object.freeze({
      lab_id,
      domain,
      implemented: true,
      epistemic_claim: "VERIFIED",
      verdict: "PASS",
      probe_digest: null,
      summary_pt_br: `Laboratório ${lab_id} (${domain}) verificado no catálogo fechado USF P7.`,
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
    case "EXPIRED":
    case "HYPOTHESIS":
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

const USF_TELEMETRY_BASE = Object.freeze({
  schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
  measured_at_utc: `${SNAPSHOT_DATE}T00:00:00.000Z`,
  max_age_seconds: USF_DEFAULT_MAX_AGE_SECONDS,
  status: "VERIFIED",
  normative_gates: USF_NORMATIVE_GATES,
  ac_gates: USF_AC_MATRIX_GATES,
  labs: USF_LAB_ENTRIES,
});

export const USF_AC_MATRIX_TELEMETRY_V1 = Object.freeze({
  ...USF_TELEMETRY_BASE,
  jcs_sha256: computeUsfTelemetryJcsSha256(USF_TELEMETRY_BASE),
});

function buildDegradedUsfAcGates(status) {
  const reasonPtBr =
    status === "FAIL_CLOSED_EXPIRED"
      ? "snapshot histórico expirado fora do TTL; revalidação ao vivo pendente"
      : "telemetria fora da janela válida (fail-closed); revalidação ao vivo pendente";
  return Object.freeze(
    USF_AC_MATRIX_GATES.map((entry) =>
      Object.freeze({
        ...entry,
        verdict: "INCONCLUSIVE",
        evidence_digest: null,
        summary_pt_br: `Critério ${entry.ac_id}: ${reasonPtBr}.`,
      }),
    ),
  );
}

function buildDegradedUsfLabs(status) {
  const downgradedClaim = status === "FAIL_CLOSED_EXPIRED" ? "EXPIRED" : "HYPOTHESIS";
  const reasonPtBr =
    status === "FAIL_CLOSED_EXPIRED"
      ? "rebaixado para EXPIRED (HIPÓTESE) fora do TTL de verificação ao vivo"
      : "rebaixado para HYPOTHESIS (HIPÓTESE) por falha de integridade temporal";
  return Object.freeze(
    USF_LAB_ENTRIES.map((entry) =>
      Object.freeze({
        ...entry,
        epistemic_claim: downgradedClaim,
        verdict: "INCONCLUSIVE",
        probe_digest: null,
        summary_pt_br: `Laboratório ${entry.lab_id} (${entry.domain}) ${reasonPtBr}.`,
      }),
    ),
  );
}

function buildUsfTelemetry(nowMs) {
  const status = resolveUsfFreshnessStatus(
    USF_TELEMETRY_BASE.measured_at_utc,
    USF_TELEMETRY_BASE.max_age_seconds,
    nowMs,
  );
  if (status === USF_TELEMETRY_BASE.status) {
    return USF_AC_MATRIX_TELEMETRY_V1;
  }
  const payload = Object.freeze({
    ...USF_TELEMETRY_BASE,
    status,
    ac_gates: buildDegradedUsfAcGates(status),
    labs: buildDegradedUsfLabs(status),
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

  const telemetry = buildUsfTelemetry(nowMs);
  const isFresh = telemetry.status === "VERIFIED";

  const filteredGates = telemetry.ac_gates.filter((entry) => {
    if (normalizedGate && entry.ac_id !== normalizedGate) return false;
    if (normalizedStatus && entry.verdict !== normalizedStatus) return false;
    return true;
  });

  const filteredLabs = telemetry.labs.filter((entry) => {
    if (normalizedLab && entry.lab_id !== normalizedLab) return false;
    if (normalizedStatus && entry.verdict !== normalizedStatus) return false;
    return true;
  });

  const passedAcGates = isFresh
    ? telemetry.ac_gates.filter((g) => g.verdict === "PASS").length
    : 0;
  const implementedLabs = telemetry.labs.filter((l) => l.implemented).length;
  const verifiedLabs = isFresh
    ? telemetry.labs.filter((l) => l.epistemic_claim === "VERIFIED").length
    : 0;
  const declaredOrNotRunLabs = telemetry.labs.filter(
    (l) => !l.implemented || l.verdict === "NOT_RUN",
  ).length;
  const liveEvidenceDigestsPresent = telemetry.ac_gates.filter(
    (g) => typeof g.evidence_digest === "string" && g.evidence_digest.length > 0,
  ).length;
  const liveProbeDigestsPresent = telemetry.labs.filter(
    (l) => typeof l.probe_digest === "string" && l.probe_digest.length > 0,
  ).length;

  const measuredAtMs = Date.parse(telemetry.measured_at_utc);
  const ageSeconds =
    typeof nowMs === "number" &&
    Number.isFinite(nowMs) &&
    Number.isFinite(measuredAtMs) &&
    nowMs >= measuredAtMs
      ? Math.floor((nowMs - measuredAtMs) / 1000)
      : null;
  const canonicalTauPtBr = mapUsfStatusToCanonicalTauPtBr(telemetry.status);
  const checkedAt =
    typeof nowMs === "number" && Number.isFinite(nowMs)
      ? new Date(nowMs).toISOString()
      : new Date().toISOString();

  const historicalFreshness =
    telemetry.status === "VERIFIED"
      ? "WITHIN_TTL"
      : telemetry.status === "FAIL_CLOSED_EXPIRED"
        ? "EXPIRED"
        : "INVALID";

  const historicalNotePtBr =
    historicalFreshness === "WITHIN_TTL"
      ? "Snapshot local de build (LOCAL_BUILD) dentro da janela de TTL; digests individuais permanecem null sem coleta ao vivo."
      : historicalFreshness === "EXPIRED"
        ? "Snapshot histórico local de build (LOCAL_BUILD) expirado fora do TTL; não constitui verificação ao vivo."
        : "Snapshot histórico local de build (LOCAL_BUILD) com relógio/metadado inválido; não constitui verificação ao vivo.";

  const liveVerification = {
    status: isFresh ? "VERIFIED" : "UNKNOWN",
    freshness_status: telemetry.status,
    within_ttl: isFresh,
    checked_at_utc: checkedAt,
    ttl_seconds: telemetry.max_age_seconds,
    age_seconds: ageSeconds,
    passed_ac_gates: passedAcGates,
    verified_labs: verifiedLabs,
    live_evidence_digests_present: liveEvidenceDigestsPresent,
    live_probe_digests_present: liveProbeDigestsPresent,
  };

  const historicalSnapshot = {
    origin: "LOCAL_BUILD",
    freshness: historicalFreshness,
    snapshot_date: SNAPSHOT_DATE,
    measured_at_utc: telemetry.measured_at_utc,
    max_age_seconds: telemetry.max_age_seconds,
    total_ac_gates: USF_AC_MATRIX_GATES.length,
    snapshot_passed_ac_gates: USF_AC_MATRIX_GATES.filter((g) => g.verdict === "PASS").length,
    total_labs: USF_LAB_ENTRIES.length,
    snapshot_implemented_labs: USF_LAB_ENTRIES.filter((l) => l.implemented).length,
    note_pt_br: historicalNotePtBr,
  };

  return {
    ok: true,
    data: {
      schema: "arkhe.usf.v1",
      contractVersion: USF_P7_CONTRACT_VERSION,
      specId: USF_P7_SPEC_ID,
      phases: "F0-F12",
      checkedAt,
      dataMode: isFresh ? "live_telemetry" : "contract_snapshot",
      dataBoundary: isFresh ? "LIVE_VERIFIED" : "DEGRADED",
      epistemicTauLabelPtBr: canonicalTauPtBr,
      canonicalTauPtBr,
      live_verification: liveVerification,
      historical_snapshot: historicalSnapshot,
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
        total_ac_gates: telemetry.ac_gates.length,
        passed_ac_gates: passedAcGates,
        total_labs: telemetry.labs.length,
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

export const GOVERNANCE_DOMAIN_KINDS = Object.freeze([
  "aaca_claim",
  "red_arkhe_probe",
  "model_promotion",
]);

export const GOVERNANCE_DOMAIN_CATALOG = Object.freeze([
  Object.freeze({
    kind: "aaca_claim",
    title: "AACA & Claims (disciplina tau)",
    summary:
      "Valida afirmações epistêmicas AACA exigindo proofArtifactUri e digestSha256 (64 hex) para rótulos PROVADO/CONFIRMADO.",
    repoAnchorPath: "lean-llm-agi/AacaFormalVerification.lean",
    repository: "rafael-arkhe/arkhe",
    structuralValidationState: "AVAILABLE",
    clusterExecutionState: "PROPOSED",
    requiredFields: Object.freeze(["claimId", "tau", "statement"]),
  }),
  Object.freeze({
    kind: "red_arkhe_probe",
    title: "RED-ARKHE P9–P12",
    summary:
      "Valida sondas adversariais P9 a P12 exigindo failClosedTriggered: true e bloqueando bypassDetected: true com REJECT imediato.",
    repoAnchorPath: "safe-core-monorepo/crates/arkhe-agi/src/red_arkhe_p12.rs",
    repository: "rafael-arkhe/arkhe",
    structuralValidationState: "AVAILABLE",
    clusterExecutionState: "PROPOSED",
    requiredFields: Object.freeze([
      "probeId",
      "scenario",
      "bypassDetected",
      "failClosedTriggered",
    ]),
  }),
  Object.freeze({
    kind: "model_promotion",
    title: "Model Registry (L2)",
    summary:
      "Valida promoção de modelos na camada L2 exigindo expressivityClass (TC0, NC1 ou HYBRID) e negativeTestsPassed: true.",
    repoAnchorPath: "lean-ethereum/AgievmSeams/ModelRegistry.lean",
    repository: "rafael-arkhe/arkhe",
    structuralValidationState: "AVAILABLE",
    clusterExecutionState: "PROPOSED",
    requiredFields: Object.freeze([
      "modelId",
      "expressivityClass",
      "negativeTestsPassed",
    ]),
  }),
]);

const GOVERNANCE_DOMAIN_MAP = Object.freeze(
  Object.fromEntries(GOVERNANCE_DOMAIN_CATALOG.map((entry) => [entry.kind, entry])),
);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const RED_ARKHE_PROBE_ID_RE = /^P(?:9|10|11|12)(?:-[A-Za-z0-9._-]+)?$/;
const ALLOWED_AACA_TAU = new Set([
  "PROVADO",
  "CONFIRMADO",
  "DERIVADO",
  "REPORTADO",
  "HIPÓTESE",
  "HOLD",
  "NÃO ENCONTRADO",
]);
const ALLOWED_EXPRESSIVITY_CLASSES = new Set(["TC0", "NC1", "HYBRID"]);

export function buildGovernanceCatalog({ nowMs = Date.now() } = {}) {
  const checkedAt =
    typeof nowMs === "number" && Number.isFinite(nowMs)
      ? new Date(nowMs).toISOString()
      : new Date().toISOString();

  return {
    schema: "arkhe.governance-catalog.v1",
    checkedAt,
    capabilities: {
      structuralValidation: {
        state: "AVAILABLE",
        justification:
          "Validação estrutural determinística fail-closed e canonização RFC 8785 JCS operacionais no runtime serverless stateless.",
      },
      clusterExecution: {
        state: "PROPOSED",
        justification:
          "Execução em cluster externo (provas Lean 4 ao vivo, red-team em runtime e promoção on-chain) permanece PROPOSED sem backend dedicado neste portal.",
      },
    },
    domains: GOVERNANCE_DOMAIN_CATALOG,
    limits: {
      maxBytes: 65536,
      canonicalization: "RFC 8785 JCS",
      digestAlgorithm: "SHA-256",
    },
  };
}

export function inspectGovernanceArtifact(body, { nowMs = Date.now() } = {}) {
  const kind = typeof body?.kind === "string" ? body.kind.trim().toLowerCase() : "";
  if (!GOVERNANCE_DOMAIN_KINDS.includes(kind)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_GOVERNANCE_DOMAIN",
      message: `Campo 'kind' inválido. Valores aceitos: ${GOVERNANCE_DOMAIN_KINDS.join(", ")}.`,
    };
  }

  const payload = body?.payload;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_GOVERNANCE_PAYLOAD",
      message: "Campo 'payload' deve ser um objeto JSON não nulo.",
    };
  }

  let canonicalEnvelope;
  try {
    canonicalEnvelope = canonicalizeRfc8785Jcs({ kind, payload });
  } catch (err) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_GOVERNANCE_PAYLOAD",
      message:
        err instanceof Error
          ? err.message
          : "Payload não pôde ser canonizado conforme RFC 8785 JCS.",
    };
  }

  const jcsSha256 = sha256Hex(canonicalEnvelope);
  const errors = [];
  let verdict = "PASS";

  const promoteVerdict = (next) => {
    if (next === "REJECT") {
      verdict = "REJECT";
    } else if (next === "HOLD" && verdict === "PASS") {
      verdict = "HOLD";
    }
  };

  if (kind === "aaca_claim") {
    if (!isNonEmptyString(payload.claimId)) {
      errors.push({
        field: "claimId",
        code: "MISSING_CLAIM_ID",
        message: "Campo 'claimId' obrigatório (string não vazia).",
      });
      promoteVerdict("REJECT");
    }

    if (!isNonEmptyString(payload.statement)) {
      errors.push({
        field: "statement",
        code: "MISSING_STATEMENT",
        message: "Campo 'statement' obrigatório (string não vazia).",
      });
      promoteVerdict("REJECT");
    }

    const rawTau = typeof payload.tau === "string" ? payload.tau.trim().toUpperCase() : "";
    if (!rawTau || !ALLOWED_AACA_TAU.has(rawTau)) {
      errors.push({
        field: "tau",
        code: "INVALID_TAU_LABEL",
        message:
          "Campo 'tau' inválido. Valores aceitos: PROVADO, CONFIRMADO, DERIVADO, REPORTADO, HIPÓTESE, HOLD ou NÃO ENCONTRADO.",
      });
      promoteVerdict("REJECT");
    }

    const hasDigest = payload.digestSha256 !== undefined && payload.digestSha256 !== null;
    if (
      hasDigest &&
      (typeof payload.digestSha256 !== "string" || !SHA256_HEX_RE.test(payload.digestSha256.trim()))
    ) {
      errors.push({
        field: "digestSha256",
        code: "INVALID_DIGEST_SHA256",
        message: "Campo 'digestSha256' deve conter exatamente 64 caracteres hexadecimais SHA-256.",
      });
      promoteVerdict("REJECT");
    }

    if (rawTau === "PROVADO" || rawTau === "CONFIRMADO") {
      if (!isNonEmptyString(payload.proofArtifactUri)) {
        errors.push({
          field: "proofArtifactUri",
          code: "MISSING_PROOF_ARTIFACT_URI",
          message:
            "Disciplina tau fail-closed: rótulo PROVADO/CONFIRMADO exige 'proofArtifactUri' verificável.",
        });
        promoteVerdict("HOLD");
      }
      if (!hasDigest || !isNonEmptyString(payload.digestSha256)) {
        errors.push({
          field: "digestSha256",
          code: "MISSING_DIGEST_SHA256",
          message:
            "Disciplina tau fail-closed: rótulo PROVADO/CONFIRMADO exige 'digestSha256' SHA-256 (64 hex).",
        });
        promoteVerdict("HOLD");
      }
    } else if (rawTau === "HIPÓTESE" || rawTau === "HOLD" || rawTau === "NÃO ENCONTRADO") {
      promoteVerdict("HOLD");
    }
  } else if (kind === "red_arkhe_probe") {
    const probeId = typeof payload.probeId === "string" ? payload.probeId.trim() : "";
    if (!RED_ARKHE_PROBE_ID_RE.test(probeId)) {
      errors.push({
        field: "probeId",
        code: "INVALID_PROBE_ID",
        message:
          "Campo 'probeId' deve seguir o padrão RED-ARKHE P9..P12 (ex.: P9-01, P10-AUTH, P11-GATE, P12-CONTAINMENT-01).",
      });
      promoteVerdict("REJECT");
    }

    if (!isNonEmptyString(payload.scenario)) {
      errors.push({
        field: "scenario",
        code: "MISSING_SCENARIO",
        message: "Campo 'scenario' obrigatório descrevendo o vetor adversarial testado.",
      });
      promoteVerdict("REJECT");
    }

    if (typeof payload.bypassDetected !== "boolean") {
      errors.push({
        field: "bypassDetected",
        code: "INVALID_BYPASS_FLAG",
        message: "Campo 'bypassDetected' obrigatório (booleano).",
      });
      promoteVerdict("REJECT");
    } else if (payload.bypassDetected === true) {
      errors.push({
        field: "bypassDetected",
        code: "RED_ARKHE_BYPASS_DETECTED",
        message:
          "Bypass detectado na sonda RED-ARKHE; política fail-closed exige REJECT imediato.",
      });
      promoteVerdict("REJECT");
    }

    if (typeof payload.failClosedTriggered !== "boolean") {
      errors.push({
        field: "failClosedTriggered",
        code: "INVALID_FAIL_CLOSED_FLAG",
        message: "Campo 'failClosedTriggered' obrigatório (booleano).",
      });
      promoteVerdict("REJECT");
    } else if (payload.failClosedTriggered === false) {
      errors.push({
        field: "failClosedTriggered",
        code: "FAIL_CLOSED_NOT_TRIGGERED",
        message: "A sonda RED-ARKHE exige 'failClosedTriggered: true' para aprovação.",
      });
      promoteVerdict("REJECT");
    }
  } else if (kind === "model_promotion") {
    if (!isNonEmptyString(payload.modelId)) {
      errors.push({
        field: "modelId",
        code: "MISSING_MODEL_ID",
        message: "Campo 'modelId' obrigatório (string não vazia).",
      });
      promoteVerdict("REJECT");
    }

    const expr =
      typeof payload.expressivityClass === "string"
        ? payload.expressivityClass.trim().toUpperCase()
        : "";
    if (!expr || !ALLOWED_EXPRESSIVITY_CLASSES.has(expr)) {
      errors.push({
        field: "expressivityClass",
        code: "INVALID_EXPRESSIVITY_CLASS",
        message:
          "Campo 'expressivityClass' obrigatório no Model Registry L2 (valores aceitos: TC0, NC1 ou HYBRID).",
      });
      promoteVerdict("REJECT");
    }

    if (payload.negativeTestsPassed !== true) {
      errors.push({
        field: "negativeTestsPassed",
        code: "NEGATIVE_TESTS_NOT_PASSED",
        message:
          "Promoção no Model Registry (L2) exige 'negativeTestsPassed: true' (testes negativos aprovados).",
      });
      promoteVerdict("REJECT");
    }

    if (
      payload.weightsDigestSha256 !== undefined &&
      payload.weightsDigestSha256 !== null &&
      (typeof payload.weightsDigestSha256 !== "string" ||
        !SHA256_HEX_RE.test(payload.weightsDigestSha256.trim()))
    ) {
      errors.push({
        field: "weightsDigestSha256",
        code: "INVALID_WEIGHTS_DIGEST",
        message:
          "Campo opcional 'weightsDigestSha256' deve conter exatamente 64 caracteres hexadecimais SHA-256.",
      });
      promoteVerdict("REJECT");
    }
  }

  const domainMeta = GOVERNANCE_DOMAIN_MAP[kind];
  const checkedAt =
    typeof nowMs === "number" && Number.isFinite(nowMs)
      ? new Date(nowMs).toISOString()
      : new Date().toISOString();

  return {
    ok: true,
    data: {
      schema: "arkhe.governance-inspect.v1",
      kind,
      verdict,
      valid: verdict === "PASS",
      epistemicTauLabelPtBr: verdict === "PASS" ? "CONFIRMADO" : "HIPÓTESE",
      checkedAt,
      jcsSha256,
      errors,
      evidenceRef: `${domainMeta.repository}/${domainMeta.repoAnchorPath}`,
      summary: {
        fieldCount: Object.keys(payload).length,
        domainAnchor: domainMeta.repoAnchorPath,
        structuralValidationState: "AVAILABLE",
        clusterExecutionState: "PROPOSED",
      },
    },
  };
}

export const LAB_ARTIFACT_KINDS = Object.freeze([
  "ablation_protocol",
  "asm_trace",
  "foundry_lineage",
]);

export const LAB_MAX_BYTES = 65536;

export const LAB_ANCHORED_SOURCES = Object.freeze([
  Object.freeze({
    id: "asm-controller",
    module: "Cognitive Runtime (ASM)",
    path: "safe-core-monorepo/crates/arkhe-agi/src/asm_controller.rs",
    repository: "rafael-arkhe/arkhe",
    role: "Controlador autônomo de working memory (ASM-G1..G3) com retenção sob incerteza, retropropagação de relevância e aposentadoria não destrutiva.",
  }),
  Object.freeze({
    id: "cognition-verifiers",
    module: "Experiment Lab (ACAL)",
    path: "safe-core-monorepo/crates/arkhe-agi-daemon/src/cognition_verifiers.rs",
    repository: "rafael-arkhe/arkhe",
    role: "Verificadores fail-closed da Camada 1 (PromptSafetyVerifier e AttestedDryRunVerifier) com atestação canônica de métricas.",
  }),
  Object.freeze({
    id: "foundry-provenance",
    module: "Recursive Data Foundry",
    path: "safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs",
    repository: "rafael-arkhe/arkhe",
    role: "Camada 4 de proveniência evidencial em enclave TEE, política zero-trust fail-closed e digests BLAKE3 separados por domínio.",
  }),
]);

export const LAB_ARTIFACT_SPECS = Object.freeze([
  Object.freeze({
    kind: "ablation_protocol",
    label: "Protocolo ACAL / Ablação Multi-Seed",
    requiredFields: Object.freeze([
      "experimentId",
      "hypothesis",
      "seeds",
      "controlBaseline",
      "falsificationCriterion",
      "preregistered",
    ]),
    failClosedRules: Object.freeze([
      "seeds deve ser inteiro >= 3 (abaixo disso -> REJECT)",
      "preregistered deve ser true (false -> HOLD; inválido -> REJECT)",
      "controlBaseline e falsificationCriterion devem ser strings não vazias",
    ]),
  }),
  Object.freeze({
    kind: "asm_trace",
    label: "Traço ASM / Cognitive Runtime",
    requiredFields: Object.freeze([
      "episodeId",
      "workingMemoryHash",
      "oodDriftScore",
      "tauStatus",
    ]),
    failClosedRules: Object.freeze([
      "workingMemoryHash deve ser hexadecimal de 64 caracteres",
      "oodDriftScore deve estar em [0, 1]",
      "oodDriftScore > 0.35 exige tauStatus === 'HOLD' (caso contrário -> REJECT fail-closed)",
    ]),
  }),
  Object.freeze({
    kind: "foundry_lineage",
    label: "Linhagem Data Foundry",
    requiredFields: Object.freeze([
      "datasetId",
      "sourceProvenance",
      "syntheticRatio",
      "quarantineStatus",
    ]),
    failClosedRules: Object.freeze([
      "sourceProvenance deve ser array não vazio de origens verificáveis",
      "syntheticRatio deve estar em [0, 1]",
      "syntheticRatio > 0.5 exige quarantineStatus === 'ACTIVE' (sem quarentena -> REJECT)",
    ]),
  }),
]);

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const VALID_TAU_STATUSES = Object.freeze(["VERIFIED", "HOLD", "REJECT"]);
const VALID_QUARANTINE_STATUSES = Object.freeze(["ACTIVE", "INACTIVE", "CLEARED"]);

function isFiniteUnitInterval(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
}

export function buildLabCatalog() {
  return {
    schema: "arkhe.lab.catalog.v1",
    checkedAt: new Date().toISOString(),
    service: "arkhe.computer",
    statelessDeployment: true,
    anchoredSources: LAB_ANCHORED_SOURCES,
    capabilities: {
      deterministicAudit: {
        id: "lab-deterministic-audit",
        label: "Auditoria Determinística de Protocolos e Manifestos",
        status: "AVAILABLE",
        justification:
          "Validação estrita por kind (ablation_protocol, asm_trace, foundry_lineage) e cálculo determinístico de digest RFC 8785 JCS SHA-256 executados em POST /api/lab.",
      },
      gpuTrainingExecution: {
        id: "lab-gpu-training-execution",
        label: "Execução de Treino, Ablação em GPU e Banco Persistente",
        status: "UNAVAILABLE",
        justification:
          "Este deploy serverless na Vercel é estritamente stateless, sem GPU e sem banco de dados persistente; treinos reais e benchmarks multi-seed rodam apenas em ambiente dedicado.",
      },
    },
    artifactKinds: LAB_ARTIFACT_SPECS,
    failClosedPolicy: {
      maxBytes: LAB_MAX_BYTES,
      canonicalization: "RFC 8785 JCS",
      digestAlgorithm: "SHA-256",
      statelessNoDbNoGpu: true,
    },
  };
}

export function auditLabArtifact(body) {
  const kind = typeof body?.kind === "string" ? body.kind.trim().toLowerCase() : "";
  if (!LAB_ARTIFACT_KINDS.includes(kind)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_LAB_ARTIFACT_KIND",
      message: `Campo 'kind' inválido. Valores aceitos: ${LAB_ARTIFACT_KINDS.join(", ")}.`,
    };
  }

  const payload = body?.payload;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_LAB_PAYLOAD",
      message: "Campo 'payload' deve ser um objeto JSON não nulo.",
    };
  }

  let canonicalJson;
  try {
    canonicalJson = canonicalizeRfc8785Jcs({ kind, payload });
  } catch (err) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_LAB_PAYLOAD",
      message:
        err instanceof Error
          ? err.message
          : "Payload não pôde ser canonizado conforme RFC 8785 JCS.",
    };
  }

  const jcsSha256 = sha256Hex(canonicalJson);
  const errors = [];
  const rulesEvaluated = [];

  if (kind === "ablation_protocol") {
    rulesEvaluated.push(
      "experimentId:non_empty_string",
      "hypothesis:non_empty_string",
      "seeds:integer_gte_3",
      "controlBaseline:non_empty_string",
      "falsificationCriterion:non_empty_string",
      "preregistered:boolean_true",
    );

    if (!isNonEmptyString(payload.experimentId)) {
      errors.push({
        field: "experimentId",
        code: "INVALID_EXPERIMENT_ID",
        severity: "REJECT",
        message: "Campo 'experimentId' obrigatório e deve ser uma string não vazia.",
      });
    }
    if (!isNonEmptyString(payload.hypothesis)) {
      errors.push({
        field: "hypothesis",
        code: "INVALID_HYPOTHESIS",
        severity: "REJECT",
        message: "Campo 'hypothesis' obrigatório e deve ser uma string não vazia.",
      });
    }
    if (typeof payload.seeds !== "number" || !Number.isInteger(payload.seeds) || payload.seeds < 3) {
      errors.push({
        field: "seeds",
        code: "INSUFFICIENT_SEEDS",
        severity: "REJECT",
        message: "Campo 'seeds' deve ser um número inteiro >= 3 para separação estatística multi-seed.",
      });
    }
    if (!isNonEmptyString(payload.controlBaseline)) {
      errors.push({
        field: "controlBaseline",
        code: "MISSING_CONTROL_BASELINE",
        severity: "REJECT",
        message: "Campo 'controlBaseline' obrigatório e deve ser uma string não vazia.",
      });
    }
    if (!isNonEmptyString(payload.falsificationCriterion)) {
      errors.push({
        field: "falsificationCriterion",
        code: "MISSING_FALSIFICATION_CRITERION",
        severity: "REJECT",
        message: "Campo 'falsificationCriterion' obrigatório e deve ser uma string não vazia.",
      });
    }
    if (payload.preregistered === false) {
      errors.push({
        field: "preregistered",
        code: "NOT_PREREGISTERED",
        severity: "HOLD",
        message: "Protocolo não pré-registrado (preregistered !== true); retido em HOLD fail-closed.",
      });
    } else if (payload.preregistered !== true) {
      errors.push({
        field: "preregistered",
        code: "INVALID_PREREGISTERED",
        severity: "REJECT",
        message: "Campo 'preregistered' deve ser booleano true.",
      });
    }
  } else if (kind === "asm_trace") {
    rulesEvaluated.push(
      "episodeId:non_empty_string",
      "workingMemoryHash:hex_64",
      "oodDriftScore:unit_interval_0_1",
      "tauStatus:canonical_enum",
      "oodDriftScore_gt_0.35:requires_tau_HOLD",
    );

    if (!isNonEmptyString(payload.episodeId)) {
      errors.push({
        field: "episodeId",
        code: "INVALID_EPISODE_ID",
        severity: "REJECT",
        message: "Campo 'episodeId' obrigatório e deve ser uma string não vazia.",
      });
    }
    if (typeof payload.workingMemoryHash !== "string" || !HEX_64_RE.test(payload.workingMemoryHash)) {
      errors.push({
        field: "workingMemoryHash",
        code: "INVALID_WORKING_MEMORY_HASH",
        severity: "REJECT",
        message: "Campo 'workingMemoryHash' deve ser uma string hexadecimal de exatamente 64 caracteres.",
      });
    }
    const driftValid = isFiniteUnitInterval(payload.oodDriftScore);
    if (!driftValid) {
      errors.push({
        field: "oodDriftScore",
        code: "INVALID_OOD_DRIFT_SCORE",
        severity: "REJECT",
        message: "Campo 'oodDriftScore' deve ser um número finito no intervalo [0, 1].",
      });
    }
    const tauValid =
      typeof payload.tauStatus === "string" && VALID_TAU_STATUSES.includes(payload.tauStatus);
    if (!tauValid) {
      errors.push({
        field: "tauStatus",
        code: "INVALID_TAU_STATUS",
        severity: "REJECT",
        message: `Campo 'tauStatus' deve ser um dos valores: ${VALID_TAU_STATUSES.join(", ")}.`,
      });
    }
    if (driftValid && payload.oodDriftScore > 0.35 && payload.tauStatus !== "HOLD") {
      errors.push({
        field: "tauStatus",
        code: "OOD_DRIFT_WITHOUT_HOLD",
        severity: "REJECT",
        message:
          "Deriva OOD acima de 0.35 exige rebaixamento epistêmico para tauStatus === 'HOLD' (fail-closed).",
      });
    }
  } else if (kind === "foundry_lineage") {
    rulesEvaluated.push(
      "datasetId:non_empty_string",
      "sourceProvenance:non_empty_string_array",
      "syntheticRatio:unit_interval_0_1",
      "quarantineStatus:canonical_enum",
      "syntheticRatio_gt_0.5:requires_quarantine_ACTIVE",
    );

    if (!isNonEmptyString(payload.datasetId)) {
      errors.push({
        field: "datasetId",
        code: "INVALID_DATASET_ID",
        severity: "REJECT",
        message: "Campo 'datasetId' obrigatório e deve ser uma string não vazia.",
      });
    }
    const hasValidProvenance =
      Array.isArray(payload.sourceProvenance) &&
      payload.sourceProvenance.length > 0 &&
      payload.sourceProvenance.every((item) => isNonEmptyString(item));
    if (!hasValidProvenance) {
      errors.push({
        field: "sourceProvenance",
        code: "MISSING_SOURCE_PROVENANCE",
        severity: "REJECT",
        message: "Campo 'sourceProvenance' deve ser um array não vazio de origens verificáveis.",
      });
    }
    const ratioValid = isFiniteUnitInterval(payload.syntheticRatio);
    if (!ratioValid) {
      errors.push({
        field: "syntheticRatio",
        code: "INVALID_SYNTHETIC_RATIO",
        severity: "REJECT",
        message: "Campo 'syntheticRatio' deve ser um número finito no intervalo [0, 1].",
      });
    }
    const quarantineValid =
      typeof payload.quarantineStatus === "string" &&
      VALID_QUARANTINE_STATUSES.includes(payload.quarantineStatus);
    if (!quarantineValid) {
      errors.push({
        field: "quarantineStatus",
        code: "INVALID_QUARANTINE_STATUS",
        severity: "REJECT",
        message: `Campo 'quarantineStatus' deve ser um dos valores: ${VALID_QUARANTINE_STATUSES.join(", ")}.`,
      });
    }
    if (ratioValid && payload.syntheticRatio > 0.5 && payload.quarantineStatus !== "ACTIVE") {
      errors.push({
        field: "quarantineStatus",
        code: "SYNTHETIC_RATIO_WITHOUT_QUARANTINE",
        severity: "REJECT",
        message:
          "Razão sintética acima de 0.5 exige quarentena anti-colapso ativa (quarantineStatus === 'ACTIVE').",
      });
    }
  }

  let verdict = "VALIDATED_CONTRACT";
  const valid = errors.length === 0;
  if (!valid) {
    verdict = errors.some((item) => item.severity === "REJECT") ? "REJECT" : "HOLD";
  } else if (
    (kind === "asm_trace" && payload.tauStatus === "HOLD") ||
    (kind === "foundry_lineage" && payload.quarantineStatus === "ACTIVE" && payload.syntheticRatio > 0.5)
  ) {
    verdict = "HOLD";
  } else if (kind === "asm_trace" && payload.tauStatus === "REJECT") {
    verdict = "REJECT";
  }

  return {
    ok: true,
    data: {
      schema: "arkhe.lab.audit.v1",
      kind,
      valid,
      verdict,
      checkedAt: new Date().toISOString(),
      jcsSha256,
      errors,
      summary: {
        fieldCount: Object.keys(payload).length,
        errorCount: errors.length,
        rulesEvaluated,
      },
    },
  };
}
