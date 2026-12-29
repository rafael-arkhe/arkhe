#!/usr/bin/env node
/**
 * Smoke HTTP pós-deploy fail-closed para arkhe-computer (Vercel --prebuilt).
 *
 * Valida contra a URL publicada:
 *   - GET /api/usf        (schema arkhe.usf.v1; falha fechado se passed_ac_gates > 0 sob FAIL_CLOSED_EXPIRED/INVALID)
 *   - GET /api/governance (schema arkhe.governance-catalog.v1; domains[] não vazio; structuralValidation AVAILABLE)
 *   - GET /api/lab        (schema arkhe.lab.catalog.v1; artifactKinds[] não vazio; statelessDeployment === true)
 *   - GET /api/status     (schema arkhe.status.v2; status em {"ok", "degraded"}; service === "arkhe.computer")
 */

import { pathToFileURL } from "node:url";

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_DELAY_MS = 1_500;

const FAIL_CLOSED_USF_STATUSES = new Set(["FAIL_CLOSED_EXPIRED", "FAIL_CLOSED_INVALID"]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonNegativeInteger(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

export function normalizeBaseUrl(rawUrl, { allowLocalHttp = false } = {}) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    return { ok: false, error: "FAIL_CLOSED: URL de deploy ausente ou vazia." };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: `FAIL_CLOSED: URL de deploy inválida: "${rawUrl}".` };
  }

  if (parsed.protocol === "https:") {
    return { ok: true, url: parsed.origin };
  }

  const isLocalHost = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (allowLocalHttp && parsed.protocol === "http:" && isLocalHost) {
    return { ok: true, url: parsed.origin };
  }

  return {
    ok: false,
    error: `FAIL_CLOSED: URL de deploy deve usar HTTPS (recebido "${parsed.protocol}//${parsed.host}").`,
  };
}

export function validateUsfPayload(payload) {
  if (!isPlainObject(payload)) {
    return { ok: false, error: "FAIL_CLOSED: /api/usf não retornou objeto JSON." };
  }
  if (payload.schema !== "arkhe.usf.v1") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/usf retornou schema inesperado (${String(payload.schema)}).`,
    };
  }
  const telemetryStatus = payload.telemetry?.status;
  if (typeof telemetryStatus !== "string" || telemetryStatus.trim().length === 0) {
    return { ok: false, error: "FAIL_CLOSED: /api/usf sem telemetry.status válido." };
  }

  const summaryPassed = payload.summary?.passed_ac_gates;
  if (!isNonNegativeInteger(summaryPassed)) {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/usf sem summary.passed_ac_gates inteiro não negativo (recebido ${String(summaryPassed)}).`,
    };
  }

  const livePassed = payload.live_verification?.passed_ac_gates;
  if (!isNonNegativeInteger(livePassed)) {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/usf sem live_verification.passed_ac_gates inteiro não negativo (recebido ${String(livePassed)}).`,
    };
  }

  const liveFreshness = payload.live_verification?.freshness_status;
  const activeFailClosedStatus = FAIL_CLOSED_USF_STATUSES.has(telemetryStatus)
    ? telemetryStatus
    : FAIL_CLOSED_USF_STATUSES.has(liveFreshness)
      ? liveFreshness
      : null;

  if (activeFailClosedStatus && (summaryPassed > 0 || livePassed > 0)) {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/usf violou disciplina epistêmica: retornou passed_ac_gates > 0 (summary=${summaryPassed}, live_verification=${livePassed}) sob ${activeFailClosedStatus}.`,
    };
  }

  return {
    ok: true,
    details: {
      schema: payload.schema,
      telemetryStatus,
      summaryPassedAcGates: summaryPassed,
      livePassedAcGates: livePassed,
    },
  };
}

export function validateGovernancePayload(payload) {
  if (!isPlainObject(payload)) {
    return { ok: false, error: "FAIL_CLOSED: /api/governance não retornou objeto JSON." };
  }
  if (payload.schema !== "arkhe.governance-catalog.v1") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/governance retornou schema inesperado (${String(payload.schema)}).`,
    };
  }
  if (!Array.isArray(payload.domains) || payload.domains.length === 0) {
    return { ok: false, error: "FAIL_CLOSED: /api/governance retornou domains[] vazio ou ausente." };
  }
  if (payload.capabilities?.structuralValidation?.state !== "AVAILABLE") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/governance com structuralValidation.state != AVAILABLE (${String(payload.capabilities?.structuralValidation?.state)}).`,
    };
  }
  return {
    ok: true,
    details: {
      schema: payload.schema,
      domainsCount: payload.domains.length,
    },
  };
}

export function validateLabPayload(payload) {
  if (!isPlainObject(payload)) {
    return { ok: false, error: "FAIL_CLOSED: /api/lab não retornou objeto JSON." };
  }
  if (payload.schema !== "arkhe.lab.catalog.v1") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/lab retornou schema inesperado (${String(payload.schema)}).`,
    };
  }
  if (!Array.isArray(payload.artifactKinds) || payload.artifactKinds.length === 0) {
    return { ok: false, error: "FAIL_CLOSED: /api/lab retornou artifactKinds[] vazio ou ausente." };
  }
  if (payload.statelessDeployment !== true) {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/lab deve declarar statelessDeployment === true (recebido ${String(payload.statelessDeployment)}).`,
    };
  }
  return {
    ok: true,
    details: {
      schema: payload.schema,
      artifactKindsCount: payload.artifactKinds.length,
    },
  };
}

export function validateStatusPayload(payload) {
  if (!isPlainObject(payload)) {
    return { ok: false, error: "FAIL_CLOSED: /api/status não retornou objeto JSON." };
  }
  if (payload.schema !== "arkhe.status.v2") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/status retornou schema inesperado (${String(payload.schema)}).`,
    };
  }
  if (payload.status !== "ok" && payload.status !== "degraded") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/status retornou status inválido (${String(payload.status)}).`,
    };
  }
  if (payload.platform?.service !== "arkhe.computer") {
    return {
      ok: false,
      error: `FAIL_CLOSED: /api/status retornou platform.service inesperado (${String(payload.platform?.service)}).`,
    };
  }
  return {
    ok: true,
    details: {
      schema: payload.schema,
      status: payload.status,
      service: payload.platform.service,
    },
  };
}

const SMOKE_ENDPOINTS = Object.freeze([
  Object.freeze({ path: "/api/usf", validate: validateUsfPayload }),
  Object.freeze({ path: "/api/governance", validate: validateGovernancePayload }),
  Object.freeze({ path: "/api/lab", validate: validateLabPayload }),
  Object.freeze({ path: "/api/status", validate: validateStatusPayload }),
]);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchJsonEndpoint(url, { timeoutMs, maxRetries, retryDelayMs, headers }) {
  let lastError = null;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, {
        method: "GET",
        headers,
        redirect: "error",
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (response.status >= 500 && attempt < maxRetries) {
        lastError = `HTTP ${response.status} em ${url}`;
        await sleep(retryDelayMs);
        continue;
      }

      if (response.status !== 200) {
        return {
          ok: false,
          statusCode: response.status,
          error: `FAIL_CLOSED: ${url} retornou HTTP ${response.status} (esperado 200).`,
        };
      }

      const contentType = response.headers.get("content-type") || "";
      if (!contentType.toLowerCase().includes("application/json")) {
        return {
          ok: false,
          statusCode: response.status,
          error: `FAIL_CLOSED: ${url} retornou Content-Type não-JSON ("${contentType}").`,
        };
      }

      let payload;
      try {
        payload = await response.json();
      } catch {
        return {
          ok: false,
          statusCode: response.status,
          error: `FAIL_CLOSED: ${url} retornou corpo JSON malformado.`,
        };
      }

      return { ok: true, statusCode: response.status, payload };
    } catch (err) {
      clearTimeout(timer);
      lastError = err instanceof Error ? err.message : String(err);
      if (attempt < maxRetries) {
        await sleep(retryDelayMs);
        continue;
      }
    }
  }
  return {
    ok: false,
    statusCode: null,
    error: `FAIL_CLOSED: falha de transporte ao consultar ${url}: ${lastError}`,
  };
}

export async function runPostDeploySmoke({
  baseUrl,
  allowLocalHttp = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  bypassSecret = process.env.VERCEL_AUTOMATION_BYPASS_SECRET || "",
} = {}) {
  const normalized = normalizeBaseUrl(baseUrl, { allowLocalHttp });
  if (!normalized.ok) {
    return {
      ok: false,
      baseUrl: baseUrl || null,
      error: normalized.error,
      checks: [],
    };
  }

  const headers = {
    Accept: "application/json",
    "User-Agent": "arkhe-computer-post-deploy-smoke/1.0",
  };
  if (typeof bypassSecret === "string" && bypassSecret.trim().length > 0) {
    headers["x-vercel-protection-bypass"] = bypassSecret.trim();
  }

  const checks = [];
  for (const endpoint of SMOKE_ENDPOINTS) {
    const targetUrl = `${normalized.url}${endpoint.path}`;
    const fetched = await fetchJsonEndpoint(targetUrl, {
      timeoutMs,
      maxRetries,
      retryDelayMs,
      headers,
    });
    if (!fetched.ok) {
      checks.push({
        path: endpoint.path,
        ok: false,
        statusCode: fetched.statusCode,
        error: fetched.error,
      });
      continue;
    }

    const validation = endpoint.validate(fetched.payload);
    if (!validation.ok) {
      checks.push({
        path: endpoint.path,
        ok: false,
        statusCode: fetched.statusCode,
        error: validation.error,
      });
      continue;
    }

    checks.push({
      path: endpoint.path,
      ok: true,
      statusCode: fetched.statusCode,
      details: validation.details,
    });
  }

  const failedChecks = checks.filter((entry) => !entry.ok);
  return {
    ok: failedChecks.length === 0,
    baseUrl: normalized.url,
    checkedAt: new Date().toISOString(),
    checks,
    error: failedChecks.length > 0 ? failedChecks.map((entry) => entry.error).join(" | ") : null,
  };
}

function parseCliArgs(argv) {
  const options = {
    baseUrl: process.env.DEPLOY_URL || "",
    allowLocalHttp: false,
    maxRetries: DEFAULT_MAX_RETRIES,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--url" && i + 1 < argv.length) {
      options.baseUrl = argv[++i];
    } else if (arg === "--allow-local-http") {
      options.allowLocalHttp = true;
    } else if (arg === "--max-retries" && i + 1 < argv.length) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 10) {
        options.maxRetries = parsed;
      }
    } else if (arg === "--timeout-ms" && i + 1 < argv.length) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isInteger(parsed) && parsed >= 500 && parsed <= 60_000) {
        options.timeoutMs = parsed;
      }
    }
  }
  return options;
}

const isMainModule =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainModule) {
  const options = parseCliArgs(process.argv.slice(2));
  const report = await runPostDeploySmoke(options);
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  if (!report.ok) {
    process.stderr.write(`${report.error || "FAIL_CLOSED: smoke pós-deploy falhou."}\n`);
    process.exit(1);
  }
}
