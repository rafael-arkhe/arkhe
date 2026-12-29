import type {
  ArkheApiErrorPayload,
  ArkheVerifyResponse,
} from "../../lib/contracts";

export type RuntimeSchemaFailureCode =
  | "MALFORMED_JSON_RESPONSE"
  | "SCHEMA_MISMATCH";

export interface RuntimeSchemaFailure {
  readonly ok: false;
  readonly status: "DEGRADED";
  readonly code: RuntimeSchemaFailureCode;
  readonly message: string;
  readonly violations: readonly string[];
}

export interface RuntimeSchemaSuccess<T> {
  readonly ok: true;
  readonly data: T;
}

export type RuntimeSchemaResult<T> =
  | RuntimeSchemaSuccess<T>
  | RuntimeSchemaFailure;

export interface ArkheRpcEnvelopeResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

export type ValidatedEndpointPath =
  | "/api/overview"
  | "/api/architecture"
  | "/api/chain"
  | "/api/usf"
  | "/api/governance"
  | "/api/lab"
  | "/api/spec"
  | "/api/status"
  | "/api/chain-inspect"
  | "/api/verify"
  | "/api/rpc";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function makeSchemaFailure(
  endpoint: string,
  violations: string[],
): RuntimeSchemaFailure {
  return {
    ok: false,
    status: "DEGRADED",
    code: "SCHEMA_MISMATCH",
    message: `Resposta de ${endpoint} violou o contrato de schema em runtime (fail-closed DEGRADED): ${violations.join("; ")}.`,
    violations,
  };
}

export async function safeParseJsonResponse(
  res: Pick<Response, "text">,
  endpoint: string,
): Promise<RuntimeSchemaResult<unknown>> {
  let rawText: string;
  try {
    rawText = await res.text();
  } catch {
    return {
      ok: false,
      status: "DEGRADED",
      code: "MALFORMED_JSON_RESPONSE",
      message: `Falha ao ler o corpo da resposta de ${endpoint} (fail-closed DEGRADED).`,
      violations: ["Falha de leitura do corpo HTTP"],
    };
  }

  try {
    const parsed: unknown = JSON.parse(rawText);
    return { ok: true, data: parsed };
  } catch {
    return {
      ok: false,
      status: "DEGRADED",
      code: "MALFORMED_JSON_RESPONSE",
      message: `JSON malformado retornado por ${endpoint}; resposta rejeitada em modo fail-closed (DEGRADED).`,
      violations: ["Corpo HTTP não é JSON válido"],
    };
  }
}

export function validateVerifyApiResponse(
  raw: unknown,
): RuntimeSchemaResult<ArkheVerifyResponse> {
  if (!isPlainObject(raw)) {
    return makeSchemaFailure("/api/verify", ["payload raiz deve ser um objeto JSON"]);
  }

  const violations: string[] = [];
  if (raw.schema !== "arkhe.verify.v2") {
    violations.push('campo "schema" deve ser "arkhe.verify.v2"');
  }
  if (raw.network !== "devnet") {
    violations.push('campo "network" deve ser "devnet"');
  }
  if (!isNonEmptyString(raw.signature)) {
    violations.push('campo "signature" deve ser string não vazia');
  }
  if (typeof raw.verified !== "boolean") {
    violations.push('campo "verified" deve ser boolean');
  }
  if (raw.mode !== "live" && raw.mode !== "offline_fallback") {
    violations.push('campo "mode" deve ser "live" ou "offline_fallback"');
  }
  if (!isNonEmptyString(raw.checkedAt)) {
    violations.push('campo "checkedAt" deve ser string ISO não vazia');
  }
  if (raw.reason !== undefined && typeof raw.reason !== "string") {
    violations.push('campo opcional "reason" deve ser string');
  }
  if (
    raw.epistemicStatus !== undefined &&
    raw.epistemicStatus !== "VERIFIED" &&
    raw.epistemicStatus !== "HOLD"
  ) {
    violations.push('campo opcional "epistemicStatus" deve ser "VERIFIED" ou "HOLD"');
  }
  if (raw.mode === "offline_fallback" && raw.verified === true) {
    violations.push(
      'violação fail-closed: "verified" não pode ser true quando "mode" é "offline_fallback"',
    );
  }

  if (violations.length > 0) {
    return makeSchemaFailure("/api/verify", violations);
  }

  return {
    ok: true,
    data: {
      schema: "arkhe.verify.v2",
      network: "devnet",
      signature: raw.signature as string,
      verified: raw.verified as boolean,
      mode: raw.mode as "live" | "offline_fallback",
      checkedAt: raw.checkedAt as string,
      ...(typeof raw.reason === "string" ? { reason: raw.reason } : {}),
      ...(raw.epistemicStatus === "VERIFIED" || raw.epistemicStatus === "HOLD"
        ? { epistemicStatus: raw.epistemicStatus }
        : {}),
    },
  };
}

export function validateRpcApiResponse(
  raw: unknown,
): RuntimeSchemaResult<ArkheRpcEnvelopeResponse> {
  if (!isPlainObject(raw)) {
    return makeSchemaFailure("/api/rpc", ["payload raiz deve ser um objeto JSON-RPC 2.0"]);
  }

  const violations: string[] = [];
  if (raw.jsonrpc !== "2.0") {
    violations.push('campo "jsonrpc" deve ser "2.0"');
  }
  const validId =
    typeof raw.id === "string" || typeof raw.id === "number" || raw.id === null;
  if (!validId) {
    violations.push('campo "id" deve ser string, number ou null');
  }
  const hasResult = Object.prototype.hasOwnProperty.call(raw, "result");
  const hasError = Object.prototype.hasOwnProperty.call(raw, "error");
  if (!hasResult && !hasError) {
    violations.push('resposta JSON-RPC deve conter "result" ou "error"');
  }
  if (hasResult && hasError) {
    violations.push('resposta JSON-RPC não pode conter "result" e "error" simultaneamente');
  }
  if (hasError) {
    if (!isPlainObject(raw.error)) {
      violations.push('campo "error" deve ser um objeto JSON-RPC');
    } else {
      if (typeof raw.error.code !== "number" || !Number.isFinite(raw.error.code)) {
        violations.push('campo "error.code" deve ser number finito');
      }
      if (typeof raw.error.message !== "string") {
        violations.push('campo "error.message" deve ser string');
      }
    }
  }

  if (violations.length > 0) {
    return makeSchemaFailure("/api/rpc", violations);
  }

  return {
    ok: true,
    data: raw as unknown as ArkheRpcEnvelopeResponse,
  };
}

export function validateApiErrorResponse(
  raw: unknown,
  endpoint: string,
): RuntimeSchemaResult<ArkheApiErrorPayload> {
  if (!isPlainObject(raw)) {
    return makeSchemaFailure(endpoint, ["corpo de erro HTTP deve ser um objeto JSON"]);
  }
  const violations: string[] = [];
  if (!isPlainObject(raw.error)) {
    violations.push('campo "error" ausente ou inválido na resposta de erro HTTP');
  } else {
    if (!isNonEmptyString(raw.error.code)) {
      violations.push('campo "error.code" deve ser string não vazia');
    }
    if (!isNonEmptyString(raw.error.message)) {
      violations.push('campo "error.message" deve ser string não vazia');
    }
  }

  if (violations.length > 0) {
    return makeSchemaFailure(endpoint, violations);
  }

  return {
    ok: true,
    data: raw as unknown as ArkheApiErrorPayload,
  };
}

export function validateEndpointResponse(
  path: ValidatedEndpointPath,
  raw: unknown,
): RuntimeSchemaResult<Record<string, unknown>> {
  if (path === "/api/verify") {
    const result = validateVerifyApiResponse(raw);
    if (!result.ok) return result;
    return { ok: true, data: result.data as unknown as Record<string, unknown> };
  }

  if (path === "/api/rpc") {
    const result = validateRpcApiResponse(raw);
    if (!result.ok) return result;
    return { ok: true, data: result.data as unknown as Record<string, unknown> };
  }

  if (!isPlainObject(raw)) {
    return makeSchemaFailure(path, ["payload raiz deve ser um objeto JSON"]);
  }

  const violations: string[] = [];
  switch (path) {
    case "/api/overview":
      if (raw.schema !== "arkhe.overview.v2") {
        violations.push('campo "schema" deve ser "arkhe.overview.v2"');
      }
      if (!isNonEmptyString(raw.checkedAt)) {
        violations.push('campo "checkedAt" deve ser string não vazia');
      }
      if (!isPlainObject(raw.ecosystem)) {
        violations.push('campo "ecosystem" deve ser objeto');
      }
      break;
    case "/api/architecture":
      if (raw.schema !== "arkhe.architecture.v2") {
        violations.push('campo "schema" deve ser "arkhe.architecture.v2"');
      }
      if (!Array.isArray(raw.layers)) {
        violations.push('campo "layers" deve ser array');
      }
      if (!Array.isArray(raw.repositories)) {
        violations.push('campo "repositories" deve ser array');
      }
      break;
    case "/api/chain":
      if (raw.schema !== "arkhe.chain.v2") {
        violations.push('campo "schema" deve ser "arkhe.chain.v2"');
      }
      if (!isPlainObject(raw.spec)) {
        violations.push('campo "spec" deve ser objeto');
      }
      if (!Array.isArray(raw.filteredGates)) {
        violations.push('campo "filteredGates" deve ser array');
      }
      break;
    case "/api/usf":
      if (raw.schema !== "arkhe.usf.v1") {
        violations.push('campo "schema" deve ser "arkhe.usf.v1"');
      }
      if (!isPlainObject(raw.telemetry)) {
        violations.push('campo "telemetry" deve ser objeto');
      }
      if (!isPlainObject(raw.summary)) {
        violations.push('campo "summary" deve ser objeto');
      }
      break;
    case "/api/governance":
      if (
        raw.schema !== "arkhe.governance-catalog.v1" &&
        raw.schema !== "arkhe.governance-inspect.v1"
      ) {
        violations.push(
          'campo "schema" deve ser "arkhe.governance-catalog.v1" ou "arkhe.governance-inspect.v1"',
        );
      }
      if (!isNonEmptyString(raw.checkedAt)) {
        violations.push('campo "checkedAt" deve ser string não vazia');
      }
      break;
    case "/api/lab":
      if (raw.schema !== "arkhe.lab.catalog.v1" && raw.schema !== "arkhe.lab.audit.v1") {
        violations.push('campo "schema" deve ser "arkhe.lab.catalog.v1" ou "arkhe.lab.audit.v1"');
      }
      if (!isNonEmptyString(raw.checkedAt)) {
        violations.push('campo "checkedAt" deve ser string não vazia');
      }
      break;
    case "/api/spec":
      if (raw.schema !== "arkhe.spec.v2") {
        violations.push('campo "schema" deve ser "arkhe.spec.v2"');
      }
      if (!Array.isArray(raw.endpoints)) {
        violations.push('campo "endpoints" deve ser array');
      }
      break;
    case "/api/status":
      if (raw.schema !== "arkhe.status.v2") {
        violations.push('campo "schema" deve ser "arkhe.status.v2"');
      }
      if (raw.status !== "ok" && raw.status !== "degraded") {
        violations.push('campo "status" deve ser "ok" ou "degraded"');
      }
      if (!isNonEmptyString(raw.checkedAt)) {
        violations.push('campo "checkedAt" deve ser string não vazia');
      }
      break;
    case "/api/chain-inspect":
      if (raw.schema !== "arkhe.chain-inspect.v2") {
        violations.push('campo "schema" deve ser "arkhe.chain-inspect.v2"');
      }
      if (typeof raw.valid !== "boolean") {
        violations.push('campo "valid" deve ser boolean');
      }
      if (!isNonEmptyString(raw.kind)) {
        violations.push('campo "kind" deve ser string não vazia');
      }
      if (!isNonEmptyString(raw.checkedAt)) {
        violations.push('campo "checkedAt" deve ser string não vazia');
      }
      if (raw.valid === true) {
        if (
          !isPlainObject(raw.summary) ||
          typeof raw.summary.fieldCount !== "number" ||
          !isNonEmptyString(raw.summary.digestSha256)
        ) {
          violations.push(
            'quando "valid" é true, "summary.fieldCount" e "summary.digestSha256" são obrigatórios',
          );
        }
      }
      break;
  }

  if (violations.length > 0) {
    return makeSchemaFailure(path, violations);
  }
  return { ok: true, data: raw };
}
