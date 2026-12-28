export type ArkheGateStatus =
  | "logged"
  | "pending"
  | "partial"
  | "open"
  | "scaffold";

export type ArkheChainInspectKind =
  | "genesis"
  | "anchor"
  | "bundle"
  | "status"
  | "packet"
  | "lease";

export type ArkheArchitectureView = "summary" | "full";

export interface ArkheRepository {
  id: string;
  slug: string;
  branch: string;
  commit: string;
  latestPr: number;
  role: string;
  layer: string;
  highlights: string[];
  url: string;
}

export interface ArkheArchitectureLayer {
  id: string;
  name: string;
  description: string;
  repositories: string[];
  verificationStatus: string;
}

export interface ArkheMilestone {
  id: string;
  date: string;
  repo: string;
  ref: string;
  title: string;
  status: "verified" | "active" | "open_gate";
}

export interface ArkheTrustBoundary {
  id: string;
  scope: string;
  guarantee: string;
  failClosedBehavior: string;
}

export interface ArkheChainGate {
  id: string;
  name: string;
  status: ArkheGateStatus;
  summary: string;
  evidenceRef: string;
}

export interface ArkheGateSummary {
  total: number;
  byStatus: Record<ArkheGateStatus, number>;
}

export interface ArkheChainSpec {
  repository: string;
  branch: string;
  commit: string;
  latestPr: number;
  agiChecklist: {
    passed: number;
    total: number;
    percentage: string;
    o06Status: "VERIFIED";
    freezeGate: "AUTHORIZED";
  };
  rattleM1A: {
    status: "NOT_FROZEN";
    execution: "NOT_RUN";
  };
  agievm: {
    status: string;
    pqcRouter: string;
    pqcAdapter: string;
  };
  sandboxGates: string[];
  gates: ArkheChainGate[];
}

export interface ArkheEndpointSpec {
  path: string;
  method: "GET" | "POST";
  description: string;
  queryParams?: string[];
  maxBytes?: number;
  failClosed: boolean;
}

export interface ArkheApiSpec {
  schema: "arkhe.spec.v2";
  service: "arkhe.computer";
  updatedAt: string;
  endpoints: ArkheEndpointSpec[];
  trustBoundaries: ArkheTrustBoundary[];
}

export interface ArkheOverviewResponse {
  schema: "arkhe.overview.v2";
  checkedAt: string;
  trustBoundaries: ArkheTrustBoundary[];
  ecosystem: {
    connectedRepositoriesCount: number;
    repositories: ArkheRepository[];
  };
  arkheChain: {
    repository: string;
    commit: string;
    latestPr: number;
    agiChecklist: ArkheChainSpec["agiChecklist"];
    rattleM1A: ArkheChainSpec["rattleM1A"];
    gateSummary: ArkheGateSummary;
  };
  architecture: {
    layers: ArkheArchitectureLayer[];
    repositories: ArkheRepository[];
    recentMilestones: ArkheMilestone[];
  };
  endpoints: ArkheEndpointSpec[];
}

export interface ArkheArchitectureResponse {
  schema: "arkhe.architecture.v2";
  view: ArkheArchitectureView;
  filters: {
    layer: string | null;
    repo: string | null;
  };
  layersCount: number;
  repositoriesCount: number;
  layers: ArkheArchitectureLayer[];
  repositories: ArkheRepository[];
  recentMilestones: ArkheMilestone[];
}

export interface ArkheChainResponse {
  schema: "arkhe.chain.v2";
  spec: ArkheChainSpec;
  gateFilter: ArkheGateStatus | null;
  filteredGates: ArkheChainGate[];
  gateSummary: ArkheGateSummary;
  liveRepository: {
    mode: "live" | "fallback";
    repo: string;
    branch: string;
    commit: string;
    latestPr: number;
    checkedAt: string;
    note?: string;
  };
}

export interface ArkheStatusResponse {
  schema: "arkhe.status.v2";
  status: "ok" | "degraded";
  checkedAt: string;
  platform: {
    service: string;
    version: string;
    capabilities: string[];
  };
  architecture: {
    layersCount: number;
    repositoriesCount: number;
  };
  arkheChain: {
    agiChecklist: ArkheChainSpec["agiChecklist"];
    rattleM1A: ArkheChainSpec["rattleM1A"];
    devnetRpc: {
      network: "devnet";
      reachable: boolean;
      mode: "live" | "offline_fallback";
    };
  };
}

export interface ArkheChainInspectRequest {
  kind: ArkheChainInspectKind;
  payload: Record<string, unknown>;
}

export interface ArkheChainInspectResponse {
  schema: "arkhe.chain-inspect.v2";
  valid: boolean;
  kind: ArkheChainInspectKind;
  checkedAt: string;
  summary: {
    fieldCount: number;
    digestSha256: string;
    requiredKeysPresent: string[];
  };
}

export interface ArkheVerifyResponse {
  schema: "arkhe.verify.v2";
  network: "devnet";
  signature: string;
  verified: boolean;
  mode: "live" | "offline_fallback";
  checkedAt: string;
  reason?: string;
}

export interface ArkheRpcRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: string;
  params?: unknown[];
  network?: "devnet";
}
