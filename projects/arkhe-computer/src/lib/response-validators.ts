import type {
  ArkheChainInspectKind,
  ArkheVerifyResponse,
} from "../../lib/contracts";

export type ExplorableApiPath =
  | "/api/overview"
  | "/api/architecture"
  | "/api/chain"
  | "/api/usf"
  | "/api/spec"
  | "/api/status"
  | "/api/chain-inspect"
  | "/api/verify"
  | "/api/rpc";

export type SchemaValidationResult<T = Record<string, unknown>> =
  | { ok: true; data: T }
  | {
      ok: false;
      code: "INVALID_RESPONSE_SCHEMA";
      message: string;
      issues: string[];
    };

export type SafeJsonParseResult =
  | { ok: true; data: unknown }
  | {
      ok: false;
      code: "MALFORMED_JSON";
      message: string;
    };

export interface ArkheRpcJsonResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const VALID_INSPECT_KINDS: ReadonlySet<ArkheChainInspectKind> = new Set([
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function failSchema(endpoint: string, issues: string[]): SchemaValidationResult<never> {
  return {
    ok: false,
    code: "INVALID_RESPONSE_SCHEMA",
    message: `Resposta de ${endpoint} violou o contrato de schema em runtime (fail-closed): ${issues[0] ?? "estrutura inválida"}.`,
    issues,
  };
}

export async function parseJsonResponseSafely(
  response: Pick<Response, "json">,
  endpoint: string,
): Promise<SafeJsonParseResult> {
  try {
    const data: unknown = await response.json();
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      code: "MALFORMED_JSON",
      message: `Resposta de ${endpoint} contém JSON malformado (fail-closed).`,
    };
  }
}

export function validateVerifyResponse(
  raw: unknown,
): SchemaValidationResult<ArkheVerifyResponse> {
  if (!isPlainObject(raw)) {
    return failSchema("/api/verify", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }

  const issues: string[] = [];
  if (raw.schema !== "arkhe.verify.v2") {
    issues.push("Campo 'schema' deve ser exatamente 'arkhe.verify.v2'.");
  }
  if (raw.network !== "devnet") {
    issues.push("Campo 'network' deve ser exatamente 'devnet'.");
  }
  if (!isNonEmptyString(raw.signature)) {
    issues.push("Campo 'signature' deve ser string não vazia.");
  }
  if (typeof raw.verified !== "boolean") {
    issues.push("Campo 'verified' deve ser booleano.");
  }
  if (raw.mode !== "live" && raw.mode !== "offline_fallback") {
    issues.push("Campo 'mode' deve ser 'live' ou 'offline_fallback'.");
  }
  if (!isNonEmptyString(raw.checkedAt)) {
    issues.push("Campo 'checkedAt' deve ser string ISO-8601 não vazia.");
  }
  if (
    raw.epistemicStatus !== undefined &&
    raw.epistemicStatus !== "VERIFIED" &&
    raw.epistemicStatus !== "HOLD"
  ) {
    issues.push("Campo opcional 'epistemicStatus' deve ser 'VERIFIED' ou 'HOLD'.");
  }
  if (raw.reason !== undefined && typeof raw.reason !== "string") {
    issues.push("Campo opcional 'reason' deve ser string.");
  }
  if (raw.mode === "offline_fallback" && raw.verified === true) {
    issues.push(
      "Violação fail-closed: 'verified' não pode ser true quando 'mode' é 'offline_fallback'.",
    );
  }

  if (issues.length > 0) {
    return failSchema("/api/verify", issues);
  }

  return { ok: true, data: raw as unknown as ArkheVerifyResponse };
}

export function validateRpcResponse(
  raw: unknown,
): SchemaValidationResult<ArkheRpcJsonResponse> {
  if (!isPlainObject(raw)) {
    return failSchema("/api/rpc", ["Payload raiz JSON-RPC deve ser um objeto JSON não nulo."]);
  }

  const issues: string[] = [];
  if (raw.jsonrpc !== "2.0") {
    issues.push("Campo 'jsonrpc' deve ser exatamente '2.0'.");
  }
  const hasValidId =
    raw.id === null || typeof raw.id === "string" || typeof raw.id === "number";
  if (!hasValidId) {
    issues.push("Campo 'id' deve ser string, número ou null.");
  }

  const hasResult = Object.prototype.hasOwnProperty.call(raw, "result");
  const hasError = Object.prototype.hasOwnProperty.call(raw, "error");
  if (!hasResult && !hasError) {
    issues.push("Resposta JSON-RPC 2.0 deve conter 'result' ou 'error'.");
  }
  if (hasResult && hasError) {
    issues.push("Resposta JSON-RPC 2.0 não pode conter 'result' e 'error' simultaneamente.");
  }

  if (hasError) {
    if (!isPlainObject(raw.error)) {
      issues.push("Campo 'error' deve ser um objeto JSON com 'code' e 'message'.");
    } else {
      if (typeof raw.error.code !== "number" || !Number.isFinite(raw.error.code)) {
        issues.push("Campo 'error.code' deve ser um número finito.");
      }
      if (typeof raw.error.message !== "string") {
        issues.push("Campo 'error.message' deve ser string.");
      }
    }
  }

  if (issues.length > 0) {
    return failSchema("/api/rpc", issues);
  }

  return { ok: true, data: raw as unknown as ArkheRpcJsonResponse };
}

function validateOverviewResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/overview", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.overview.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.overview.v2'.");
  }
  if (!isNonEmptyString(raw.checkedAt)) {
    issues.push("Campo 'checkedAt' deve ser string não vazia.");
  }
  if (!isPlainObject(raw.ecosystem) || !Array.isArray(raw.ecosystem.repositories)) {
    issues.push("Campo 'ecosystem.repositories' deve ser um array.");
  }
  if (!isPlainObject(raw.arkheChain)) {
    issues.push("Campo 'arkheChain' deve ser um objeto.");
  }
  if (!Array.isArray(raw.endpoints)) {
    issues.push("Campo 'endpoints' deve ser um array.");
  }
  if (!Array.isArray(raw.trustBoundaries)) {
    issues.push("Campo 'trustBoundaries' deve ser um array.");
  }
  return issues.length > 0 ? failSchema("/api/overview", issues) : { ok: true, data: raw };
}

function validateArchitectureResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/architecture", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.architecture.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.architecture.v2'.");
  }
  if (raw.view !== "summary" && raw.view !== "full") {
    issues.push("Campo 'view' deve ser 'summary' ou 'full'.");
  }
  if (typeof raw.layersCount !== "number" || !Array.isArray(raw.layers)) {
    issues.push("Campos 'layersCount' (number) e 'layers' (array) são obrigatórios.");
  }
  if (typeof raw.repositoriesCount !== "number" || !Array.isArray(raw.repositories)) {
    issues.push("Campos 'repositoriesCount' (number) e 'repositories' (array) são obrigatórios.");
  }
  return issues.length > 0 ? failSchema("/api/architecture", issues) : { ok: true, data: raw };
}

function validateChainResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/chain", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.chain.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.chain.v2'.");
  }
  if (!isPlainObject(raw.spec)) {
    issues.push("Campo 'spec' deve ser um objeto.");
  }
  if (!Array.isArray(raw.filteredGates)) {
    issues.push("Campo 'filteredGates' deve ser um array.");
  }
  return issues.length > 0 ? failSchema("/api/chain", issues) : { ok: true, data: raw };
}

function validateUsfResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/usf", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.usf.v1") {
    issues.push("Campo 'schema' deve ser 'arkhe.usf.v1'.");
  }
  if (raw.contractVersion !== "usf-p7-contract/v1") {
    issues.push("Campo 'contractVersion' deve ser 'usf-p7-contract/v1'.");
  }
  if (!isPlainObject(raw.authorityBanner)) {
    issues.push("Campo 'authorityBanner' deve ser um objeto.");
  }
  if (!isPlainObject(raw.telemetry)) {
    issues.push("Campo 'telemetry' deve ser um objeto.");
  }
  if (!Array.isArray(raw.filteredGates) || !Array.isArray(raw.filteredLabs)) {
    issues.push("Campos 'filteredGates' e 'filteredLabs' devem ser arrays.");
  }
  return issues.length > 0 ? failSchema("/api/usf", issues) : { ok: true, data: raw };
}

function validateSpecResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/spec", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.spec.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.spec.v2'.");
  }
  if (raw.service !== "arkhe.computer") {
    issues.push("Campo 'service' deve ser 'arkhe.computer'.");
  }
  if (!Array.isArray(raw.endpoints)) {
    issues.push("Campo 'endpoints' deve ser um array.");
  }
  if (!Array.isArray(raw.trustBoundaries)) {
    issues.push("Campo 'trustBoundaries' deve ser um array.");
  }
  return issues.length > 0 ? failSchema("/api/spec", issues) : { ok: true, data: raw };
}

function validateStatusResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/status", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.status.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.status.v2'.");
  }
  if (raw.status !== "ok" && raw.status !== "degraded") {
    issues.push("Campo 'status' deve ser 'ok' ou 'degraded'.");
  }
  if (!isNonEmptyString(raw.checkedAt)) {
    issues.push("Campo 'checkedAt' deve ser string não vazia.");
  }
  if (!isPlainObject(raw.architecture) || !isPlainObject(raw.arkheChain)) {
    issues.push("Campos 'architecture' e 'arkheChain' devem ser objetos.");
  }
  return issues.length > 0 ? failSchema("/api/status", issues) : { ok: true, data: raw };
}

function validateChainInspectResponse(raw: unknown): SchemaValidationResult {
  if (!isPlainObject(raw)) {
    return failSchema("/api/chain-inspect", ["Payload raiz deve ser um objeto JSON não nulo."]);
  }
  const issues: string[] = [];
  if (raw.schema !== "arkhe.chain-inspect.v2") {
    issues.push("Campo 'schema' deve ser 'arkhe.chain-inspect.v2'.");
  }
  if (typeof raw.valid !== "boolean") {
    issues.push("Campo 'valid' deve ser booleano.");
  }
  if (
    typeof raw.kind !== "string" ||
    !VALID_INSPECT_KINDS.has(raw.kind as ArkheChainInspectKind)
  ) {
    issues.push("Campo 'kind' deve ser um tipo de artefato suportado.");
  }
  if (!isNonEmptyString(raw.checkedAt)) {
    issues.push("Campo 'checkedAt' deve ser string não vazia.");
  }
  if (raw.valid === true) {
    if (
      !isPlainObject(raw.summary) ||
      typeof raw.summary.fieldCount !== "number" ||
      !isNonEmptyString(raw.summary.digestSha256)
    ) {
      issues.push(
        "Quando 'valid' é true, 'summary.fieldCount' e 'summary.digestSha256' são obrigatórios.",
      );
    }
  }
  return issues.length > 0 ? failSchema("/api/chain-inspect", issues) : { ok: true, data: raw };
}

export function validateApiExplorerResponse(
  path: ExplorableApiPath,
  raw: unknown,
): SchemaValidationResult {
  switch (path) {
    case "/api/overview":
      return validateOverviewResponse(raw);
    case "/api/architecture":
      return validateArchitectureResponse(raw);
    case "/api/chain":
      return validateChainResponse(raw);
    case "/api/usf":
      return validateUsfResponse(raw);
    case "/api/spec":
      return validateSpecResponse(raw);
    case "/api/status":
      return validateStatusResponse(raw);
    case "/api/chain-inspect":
      return validateChainInspectResponse(raw);
    case "/api/verify": {
      const res = validateVerifyResponse(raw);
      return res.ok ? { ok: true, data: res.data as unknown as Record<string, unknown> } : res;
    }
    case "/api/rpc": {
      const res = validateRpcResponse(raw);
      return res.ok ? { ok: true, data: res.data as unknown as Record<string, unknown> } : res;
    }
  }
}
