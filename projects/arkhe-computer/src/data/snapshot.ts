import type {
  ArkheArchitectureLayer,
  ArkheChainGate,
  ArkheChainSpec,
  ArkheEndpointSpec,
  ArkheMilestone,
  ArkheRepository,
  ArkheTrustBoundary,
  ArkheUsfResponse,
  UsfAcGateId,
  UsfEvidenceVerdict,
} from "../../lib/contracts";

export const SNAPSHOT_UPDATED_AT = "2026-12-28";

export const CONNECTED_REPOSITORIES: ArkheRepository[] = [
  {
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
  },
  {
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
  },
  {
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
  },
  {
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
  },
  {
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
  },
];

export const ARCHITECTURE_LAYERS: ArkheArchitectureLayer[] = [
  {
    id: "constitutional-core",
    name: "Núcleo Constitucional, Provas Formais & UI",
    description:
      "Invariantes constitucionais, provas formais Lean 4 (lean-llm-agi/ e lean-ethereum/), arquitetura USF P7, contenção C fail-closed e biblioteca @arkhe/ui.",
    repositories: ["rafael-arkhe/arkhe"],
    verificationStatus: "verified",
  },
  {
    id: "consensus-and-agievm",
    name: "Consenso, AGIEVM & Criptografia Pós-Quântica (PQC)",
    description:
      "Runtime AGIEVM, roteamento PQC (SignatureVerifierRouter/PqStarkVerifierAdapter), Checklist AGI Verificável 48/48 (100%) e gates de release Firecracker/Landlock.",
    repositories: ["rafael-arkhe/arkhe-chain"],
    verificationStatus: "verified-with-open-rattle-gate",
  },
  {
    id: "sovereign-os",
    name: "Substrato Soberano de Sistema Operacional",
    description:
      "Isolamento de execução, contenção fail-closed em nível de sistema operacional e runtime soberano Arkhe-OS.",
    repositories: ["rafael-arkhe/arkhe-os"],
    verificationStatus: "active",
  },
  {
    id: "cognition-and-evaluation",
    name: "Cognição Quadratic-AGI & Avaliação Empírica",
    description:
      "Pesquisa e arquitetura Quadratic-AGI com validação formal/empírica e disciplina epistêmica.",
    repositories: ["rafael-arkhe/quadratic-agi"],
    verificationStatus: "active",
  },
  {
    id: "institutional-rbb",
    name: "Governança Institucional & Rede Blockchain Brasil (RBB)",
    description:
      "Integração institucional com a RBB, interoperabilidade governamental e conformidade regulatória.",
    repositories: ["rafael-arkhe/rbb-arkhe"],
    verificationStatus: "active",
  },
];

export const CHAIN_SPEC: ArkheChainSpec = {
  repository: "rafael-arkhe/arkhe-chain",
  branch: "main",
  commit: "6e05b732",
  latestPr: 3530,
  agiChecklist: {
    passed: 48,
    total: 48,
    percentage: "100%",
    o06Status: "VERIFIED",
    freezeGate: "AUTHORIZED",
  },
  rattleM1A: {
    status: "NOT_FROZEN",
    execution: "NOT_RUN",
  },
  agievm: {
    status: "operational",
    pqcRouter: "SignatureVerifierRouter",
    pqcAdapter: "PqStarkVerifierAdapter",
  },
  sandboxGates: ["Firecracker P0", "Landlock P0"],
  gates: [
    {
      id: "agi-checklist-48",
      name: "Checklist AGI Verificável 48/48 (O-06: VERIFIED, freeze_gate: AUTHORIZED)",
      status: "logged",
      summary: "48 de 48 itens verificados (100%) com evidência reproduzível em rafael-arkhe/arkhe-chain.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732 (PR #3530)",
    },
    {
      id: "agievm-pqc-router",
      name: "AGIEVM + SignatureVerifierRouter / PqStarkVerifierAdapter",
      status: "logged",
      summary: "Contratos AGIEVM e roteador PQC integrados com verificação fail-closed.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732",
    },
    {
      id: "sandbox-firecracker-landlock",
      name: "Gates de Release Sandbox P0 (Firecracker / Landlock)",
      status: "partial",
      summary: "Políticas P0 sem fallback permissivo de produção em verificação contínua de release.",
      evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732",
    },
    {
      id: "rattle-m1-a",
      name: "Rattle M1-A",
      status: "pending",
      summary: "Estado explícito NOT_FROZEN / NOT_RUN: aguardando execução dedicada antes do congelamento.",
      evidenceRef: "rattle-m1-a:NOT_FROZEN/NOT_RUN",
    },
    {
      id: "cross-repo-rbb-bridge",
      name: "Interoperabilidade Institucional RBB & Arkhe-OS",
      status: "open",
      summary: "Integração contínua entre arkhe-chain, arkhe-os (#437) e rbb-arkhe (#71).",
      evidenceRef: "rafael-arkhe/rbb-arkhe@e0ecc1cb",
    },
    {
      id: "fn-dsa-pqc-adapter",
      name: "Adaptador PQC FN-DSA (estágio futuro)",
      status: "scaffold",
      summary: "Planejado em roadmap pós-PqStarkVerifierAdapter; mantido como scaffold explícito.",
      evidenceRef: "SignatureVerifierRouter/roadmap",
    },
  ],
};

export const RECENT_MILESTONES: ArkheMilestone[] = [
  {
    id: "arkhe-ui-pwa-seo-1151",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe",
    ref: "PR #1151 · fbd2d3dd",
    title: "@arkhe/ui publica Web App Manifest PWA e gate determinístico de SEO + arquitetura USF P7",
    status: "verified",
  },
  {
    id: "arkhe-chain-checklist-48-48",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-chain",
    ref: "PR #3530 · 6e05b732",
    title: "Checklist AGI Verificável 48/48 (100%), O-06: VERIFIED, freeze_gate: AUTHORIZED, AGIEVM e PQC",
    status: "verified",
  },
  {
    id: "arkhe-chain-rattle-m1a",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-chain",
    ref: "Gate Rattle M1-A",
    title: "Rattle M1-A explicitamente reportado como NOT_FROZEN / NOT_RUN até verificação empírica completa",
    status: "open_gate",
  },
  {
    id: "arkhe-os-437",
    date: "2026-12-28",
    repo: "rafael-arkhe/arkhe-os",
    ref: "PR #437 · 950215e4",
    title: "Substrato soberano Arkhe-OS com contenção e runtime atualizados",
    status: "active",
  },
  {
    id: "quadratic-agi-900",
    date: "2026-12-28",
    repo: "rafael-arkhe/quadratic-agi",
    ref: "PR #900 · 70770de2",
    title: "Arquitetura Quadratic-AGI com avaliação formal e empírica integrada aos loops",
    status: "active",
  },
  {
    id: "rbb-arkhe-71",
    date: "2026-12-28",
    repo: "rafael-arkhe/rbb-arkhe",
    ref: "PR #71 · e0ecc1cb",
    title: "Integração Rede Blockchain Brasil (RBB), governança institucional e conformidade",
    status: "active",
  },
];

export const TRUST_BOUNDARIES: ArkheTrustBoundary[] = [
  {
    id: "same-origin-api",
    scope: "APIs Serverless arkhe.computer",
    guarantee: "Política estrita de mesma origem, CSP sem unsafe-eval e cabeçalhos de segurança em todas as respostas.",
    failClosedBehavior: "Requisições cross-origin retornam HTTP 403 e métodos não permitidos retornam HTTP 405.",
  },
  {
    id: "devnet-only-rpc",
    scope: "Verificação de recibos e proxy JSON-RPC (/api/verify, /api/rpc)",
    guarantee: "Restrito exclusivamente à Solana Devnet, métodos somente leitura permitidos e payloads <= 12 KB.",
    failClosedBehavior: "Qualquer rede fora de devnet, método de escrita ou payload > 12 KB é rejeitado imediatamente.",
  },
  {
    id: "no-status-masking",
    scope: "Transparência de Gates e Epistemologia",
    guarantee: "Gates ainda não executados ou não congelados (como Rattle M1-A: NOT_FROZEN / NOT_RUN) são reportados sem maquiagem.",
    failClosedBehavior: "Em modo offline ou falha de rede upstream, verificadores retornam verified: false / fallback explícito.",
  },
];

export const PUBLIC_ENDPOINTS: ArkheEndpointSpec[] = [
  {
    path: "/api/overview",
    method: "GET",
    description: "Visão consolidada (arkhe.overview.v2) dos 5 repositórios conectados, gates do arkhe-chain e arquitetura.",
    failClosed: true,
  },
  {
    path: "/api/architecture",
    method: "GET",
    description: "Camadas arquiteturais, 5 repositórios canônicos e marcos recentes com filtros.",
    queryParams: ["layer", "repo", "view=summary|full"],
    failClosed: true,
  },
  {
    path: "/api/chain",
    method: "GET",
    description: "Gates atuais do arkhe-chain (Checklist AGI 48/48, AGIEVM, PQC, Rattle M1-A) com filtro por estado.",
    queryParams: ["gate=logged|pending|partial|open|scaffold", "skipLive=true"],
    failClosed: true,
  },
  {
    path: "/api/usf",
    method: "GET",
    description:
      "Painel USF P7 (F0-F12): matriz AC-01..AC-16 (UsfAcMatrixTelemetryV1), 25/25 labs LAB-01..LAB-25, Checklist AGI 48/48 e estado fail-closed FREEZE_GATE: NOT_AUTHORIZED.",
    queryParams: [
      "gate=AC-01..AC-16",
      "status=PASS|FAIL|INCONCLUSIVE|NOT_RUN|BLOCKED|INVALID",
      "lab=LAB-01..LAB-25",
    ],
    failClosed: true,
  },
  {
    path: "/api/spec",
    method: "GET",
    description: "Especificação pública ARKHE_API_SPEC com contratos de endpoints e limites de confiança.",
    failClosed: true,
  },
  {
    path: "/api/status",
    method: "GET",
    description: "Saúde e capacidades da plataforma, resumo arquitetural e disponibilidade de RPC Devnet.",
    queryParams: ["skipLive=true"],
    failClosed: true,
  },
  {
    path: "/api/chain-inspect",
    method: "POST",
    description: "Inspeção estrutural fail-closed de artefatos (genesis, anchor, bundle, status, packet, lease).",
    maxBytes: 65536,
    failClosed: true,
  },
  {
    path: "/api/verify",
    method: "POST",
    description: "Verificação fail-closed de recibos na Solana Devnet (aceita POST JSON e GET por query).",
    queryParams: ["signature", "network=devnet", "skipLive=true"],
    maxBytes: 4096,
    failClosed: true,
  },
  {
    path: "/api/rpc",
    method: "POST",
    description: "Proxy JSON-RPC 2.0 somente leitura restrito à Solana Devnet (máximo 12 KB).",
    maxBytes: 12288,
    failClosed: true,
  },
  {
    path: "/api/csp-report",
    method: "POST",
    description:
      "Coletor fail-closed de telemetria CSP/Trusted Types (report-uri e Reporting API v1) com redação LGPD.",
    maxBytes: 16384,
    failClosed: true,
  },
];

export const GATE_LABELS: Record<ArkheChainGate["status"], string> = {
  logged: "Registrado",
  pending: "Pendente",
  partial: "Parcial",
  open: "Aberto",
  scaffold: "Scaffold",
};

const USF_AC_SPECS: ReadonlyArray<readonly [UsfAcGateId, string, string, string]> = [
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
];

const USF_LAB_SPECS: ReadonlyArray<readonly [string, string]> = [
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
];

const USF_GATE_EVIDENCE_DIGESTS: readonly string[] = [
  "sha256:52588f7a290df19eb13e359fc158319003a227e3736d82c06b272115eafca464",
  "sha256:290da7323416fb912be82d03731041c013ff493c89a65fa46d9a1839e8ba1502",
  "sha256:8d082b75cd4e98b368072579e0684c49967a181de88a5d037cf078c8a262aad9",
  "sha256:1e8256f159c09feca9bace367c5ad3f09fd36901a8e744fdbab8a227d877b073",
  "sha256:697d09191f52db14f24b0cb1b3589c6409c0d7861d92fa5f8004314a3bcbe1ce",
  "sha256:09f40c4df9ffd061ef588a3d58503c9751f2e15348a64af2c4243dafe2acc051",
  "sha256:05453948e30284937663d6f5ea4cb6cd8866c310553852ce16810ab7d1db3c79",
  "sha256:ed93d611a5fc6c518e06de7196a242126d32c82b03ee6f37d5cd8f62aea89aeb",
  "sha256:b0bab38e1638f098eb5433c967893439ee96badbd6f9df44fa50bcbcc72e619b",
  "sha256:73d266c5c1ce093c61b80e47d838920959609e955d038a01e1188f5d3f8c0f3e",
  "sha256:af389a06d9adcd71a6c99e9234def7428bc104f3a69a0d071949a6baf03a0bfa",
  "sha256:0478b4228ba4a3c574baff5894f092eb97780aa70971b038f76f6888f0d6c91b",
  "sha256:fdf0989d890e71f6a954b896ab380866c188bd54ea705accda6c821754547108",
  "sha256:d8d0e9b0955c6f0ad1d04cbaebdf1edf6f3883a7794b4c23f88f628977781b42",
  "sha256:8aaf81e96e76911ff1071a5014427aad9541428afab7f45a591695ad9ba29d14",
  "sha256:42edbd0459b740b9f1f53a203717565c60b5a8dd60d665d3c0823fa16bbc8ca3",
];

const USF_LAB_PROBE_DIGESTS: readonly string[] = [
  "sha256:dad6c2b130c3cc9254bf8a5d46eea44aa66f62c1df72c7f083c21bc5b5b88bcf",
  "sha256:c4553fba3382d4dc1195094f7ee90462841f2f26d0d67f7a8b76ee13243f16f6",
  "sha256:f2586844446a7bfb764abb58a91e0ff535c230c4cadc8cc288773885e7620b13",
  "sha256:3ffdbc9f5c19e3078012e2858c18350e0600d2cef0ab308484e5182e20cb9876",
  "sha256:76a61cddc08fb1086b6eeb5d86e765b27bf87e5ede03258a77ccd6fc12eed366",
  "sha256:8a38366d5e43e7dc193808debab3abaef3e7f89dd84712bd0679754721a9ef1c",
  "sha256:9a52b5edb278b48980ce93b434a5c2c9cf597300c7845447a151de9b5b37bcb6",
  "sha256:cd573180b5cb2c4fe16a4e71ef05c2a19872bbf0d69894cf2c1992169ddb159e",
  "sha256:e857fb7159c0d7625785d7b593a211afc4770184b68e20433434c1b995684573",
  "sha256:ea83e4fd76a92ca6555c1f2a0dd6a05884e5e35d32ecbaba98d74b58bcb55a0e",
  "sha256:bb981282373693d272b14281c9da51c14d37e9e2eb83519556ce6d72f24eeaa5",
  "sha256:8020ff9d73226f1c9659cf73356bfb392c586210ef83bd5f7fb5093552580fb2",
  "sha256:d2b473abae60753ae38383b3b66a00903cf630a590abcb39a65916b28b9859b8",
  "sha256:d29a46351dde0ce6aa813e40b27c8224b4f2194910487add68d9cbf59c863099",
  "sha256:ce099d0bb0ceff6015055a0dffdbdacbc54957ba5b56c4cbfd26d5df9a7942fb",
  "sha256:14750440a4b820589d92154c3524c4c8b7b2c789784226ad4f4037887018ac3d",
  "sha256:8118e85bcd67c6488fb9a980129b639d0a350ae851eeb4a2d5ecbbb54ce52758",
  "sha256:cc4deedcc7fc2cb371b2d7d503d035e29c6f245fc55ad8a5b8e447dfd31ecf96",
  "sha256:1b189221d2c7a05add88e41c5f0f341418ce52bd36e5d7448ff65537a1ad2ae5",
  "sha256:1860b2e75050707b46e3690c50ed14ef68db9198d868fef54953bdb00f4993ed",
  "sha256:796124e31c26845635aabd96f06310f630b8c8b278ed1fb673580dab4bf01364",
  "sha256:26294eb554eb8dea1cd6e6ce6df7ed65b5c7ef0a92887448c762989333746b7e",
  "sha256:03577037a6091bb04b21b00e8f84a0c52ba5a94315eb848bc94877f18e75180d",
  "sha256:d7a1f12e59523f8570128ccc0035cbe34f44ef995d38e51716d508d9ea47580e",
  "sha256:fe82526e364eabba791dc0c604cd05db7fb5be7da78010c1c02f2645678c1f15",
];

const USF_SNAPSHOT_GATES = USF_AC_SPECS.map(
  ([ac_id, criterion, expected_evidence, test_symbol], index) => ({
    ac_id,
    criterion,
    expected_evidence,
    test_symbol,
    verdict: "PASS" as const,
    evidence_digest: USF_GATE_EVIDENCE_DIGESTS[index],
    summary_pt_br: `Critério ${ac_id} verificado em conformidade com ${expected_evidence}.`,
  }),
);

const USF_SNAPSHOT_LABS = USF_LAB_SPECS.map(([lab_id, domain], index) => ({
  lab_id,
  domain,
  implemented: true,
  epistemic_claim: "IMPLEMENTED" as const,
  verdict: "PASS" as const,
  probe_digest: USF_LAB_PROBE_DIGESTS[index],
  summary_pt_br: `Laboratório ${lab_id} (${domain}) em fallback local fail-closed até sincronização com GET /api/usf.`,
}));

export const USF_P7_SNAPSHOT: ArkheUsfResponse = {
  schema: "arkhe.usf.v1",
  contractVersion: "usf-p7-contract/v1",
  specId: "USF-P7-UNIFIED-STUDIO",
  phases: "F0-F12",
  checkedAt: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
  epistemicTauLabelPtBr: "HIPÓTESE",
  canonicalTauPtBr: "HIPÓTESE",
  authorityBanner: {
    security_authority_label: "Sem autoridade de segurança",
    policy_authority_id: "USF-FND-003",
    freeze_gate_status: "NOT_AUTHORIZED",
    freeze_gate_label: "FREEZE_GATE: NOT_AUTHORIZED",
    read_only_portal: true,
  },
  failClosedPolicy: {
    ui_has_security_authority: false,
    allow_freeze_gate_override: false,
    require_independent_c5_verifier: true,
    epistemic_tau_when_not_authorized: "HOLD",
  },
  agiChecklist: {
    passed: CHAIN_SPEC.agiChecklist.passed,
    total: CHAIN_SPEC.agiChecklist.total,
    percentage: CHAIN_SPEC.agiChecklist.percentage,
    o06Status: CHAIN_SPEC.agiChecklist.o06Status,
    portalFreezeGate: "FREEZE_GATE: NOT_AUTHORIZED",
  },
  filters: {
    gate: null,
    status: null,
    lab: null,
  },
  summary: {
    total_ac_gates: USF_SNAPSHOT_GATES.length,
    passed_ac_gates: USF_SNAPSHOT_GATES.length,
    total_labs: USF_SNAPSHOT_LABS.length,
    implemented_labs: USF_SNAPSHOT_LABS.length,
    verified_labs: 0,
    declared_or_not_run_labs: 0,
  },
  telemetry: {
    schema_version: "usf.telemetry.ac-matrix.v1",
    measured_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    max_age_seconds: 900,
    status: "FAIL_CLOSED_EXPIRED",
    normative_gates: {
      freeze_gate: "FREEZE_GATE: NOT_AUTHORIZED",
      authority_notice:
        "Sem autoridade de segurança · Decisões atribuídas exclusivamente a USF-FND-003",
      policy_authority_ref: "USF-FND-003",
      original_rc4_source_127ed848: "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
    },
    ac_gates: USF_SNAPSHOT_GATES,
    labs: USF_SNAPSHOT_LABS,
    jcs_sha256: "sha256:4c4902224a0949ec6e15a3916a5ca624b2793b44ec8ee553d78cfc4e8398a021",
  },
  filteredGates: USF_SNAPSHOT_GATES,
  filteredLabs: USF_SNAPSHOT_LABS,
};

const VALID_USF_GATE_IDS = new Set<string>(USF_SNAPSHOT_GATES.map((gate) => gate.ac_id));
const VALID_USF_VERDICTS = new Set<string>([
  "PASS",
  "FAIL",
  "INCONCLUSIVE",
  "NOT_RUN",
  "BLOCKED",
  "INVALID",
]);

export interface UsfUrlFilters {
  gate: "ALL" | UsfAcGateId;
  status: "ALL" | UsfEvidenceVerdict;
}

/**
 * Pure fail-closed degradation contract: offline or failed GET /api/usf
 * responses must never remain VERIFIED and must degrade telemetry.status to HOLD.
 */
export function degradeUsfSnapshotToHold(snapshot: ArkheUsfResponse): ArkheUsfResponse {
  return {
    ...snapshot,
    epistemicTauLabelPtBr: "HIPÓTESE",
    canonicalTauPtBr: "HIPÓTESE",
    summary: {
      ...snapshot.summary,
      passed_ac_gates: 0,
      verified_labs: 0,
    },
    telemetry: {
      ...snapshot.telemetry,
      status: "HOLD",
    },
  };
}

/**
 * Parses ?gate= and ?status= query params from window.location.search.
 * Unknown or invalid values fail closed to "ALL".
 */
export function parseUsfUrlFilters(search: string): UsfUrlFilters {
  const params = new URLSearchParams(search || "");
  const rawGate = params.get("gate")?.trim().toUpperCase() ?? "";
  const rawStatus = params.get("status")?.trim().toUpperCase() ?? "";

  return {
    gate: VALID_USF_GATE_IDS.has(rawGate) ? (rawGate as UsfAcGateId) : "ALL",
    status: VALID_USF_VERDICTS.has(rawStatus) ? (rawStatus as UsfEvidenceVerdict) : "ALL",
  };
}

/**
 * Synchronizes ?gate= and ?status= into a URL search string without clobbering
 * unrelated query parameters.
 */
export function buildUsfUrlSearch(currentSearch: string, filters: UsfUrlFilters): string {
  const params = new URLSearchParams(currentSearch || "");
  if (filters.gate !== "ALL") {
    params.set("gate", filters.gate);
  } else {
    params.delete("gate");
  }
  if (filters.status !== "ALL") {
    params.set("status", filters.status);
  } else {
    params.delete("status");
  }
  const serialized = params.toString();
  return serialized ? `?${serialized}` : "";
}
