import crypto from "node:crypto";

export const SECURITY_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
});

const ALLOWED_LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const ALLOWED_CANONICAL_HOSTS = new Set(["arkhe.computer", "www.arkhe.computer"]);
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function normalizeHost(rawHost) {
  if (!rawHost || typeof rawHost !== "string") return "";
  return rawHost.trim().toLowerCase().replace(/:\d+$/, "");
}

function findStrictJsonKeyViolation(rawJson) {
  const stack = [];
  const len = rawJson.length;
  let i = 0;

  while (i < len) {
    const ch = rawJson[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i++;
      continue;
    }
    if (ch === "{") {
      stack.push({ type: "object", keys: new Set(), expectKey: true });
      i++;
      continue;
    }
    if (ch === "}") {
      stack.pop();
      i++;
      continue;
    }
    if (ch === "[") {
      stack.push({ type: "array" });
      i++;
      continue;
    }
    if (ch === "]") {
      stack.pop();
      i++;
      continue;
    }
    if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top?.type === "object") {
        top.expectKey = true;
      }
      i++;
      continue;
    }
    if (ch === ":") {
      const top = stack[stack.length - 1];
      if (top?.type === "object") {
        top.expectKey = false;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i++;
      while (i < len) {
        if (rawJson[i] === "\\") {
          i += 2;
          continue;
        }
        if (rawJson[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      const top = stack[stack.length - 1];
      if (top?.type === "object" && top.expectKey) {
        const key = JSON.parse(rawJson.slice(start, i));
        if (FORBIDDEN_JSON_KEYS.has(key)) {
          return {
            code: "FORBIDDEN_JSON_KEY",
            message: `Chave JSON proibida detectada: '${key}'.`,
          };
        }
        if (top.keys.has(key)) {
          return {
            code: "DUPLICATE_JSON_KEY",
            message: `Chave JSON duplicada detectada: '${key}'.`,
          };
        }
        top.keys.add(key);
        top.expectKey = false;
      }
      continue;
    }
    i++;
  }

  return null;
}

export function isSameOriginAllowed(req) {
  const headers = req?.headers || {};
  const origin = headers.origin || headers.Origin;
  if (!origin) return true;

  let parsed;
  try {
    parsed = new URL(String(origin));
  } catch {
    return false;
  }

  const protocol = parsed.protocol.toLowerCase();
  const originHost = parsed.hostname.toLowerCase();
  const requestHost = normalizeHost(headers.host || headers.Host || "");

  if (ALLOWED_LOCAL_HOSTS.has(originHost)) {
    if (protocol !== "http:" && protocol !== "https:") {
      return false;
    }
    return !requestHost || ALLOWED_LOCAL_HOSTS.has(requestHost);
  }

  if (protocol !== "https:") {
    return false;
  }

  if (requestHost && originHost === requestHost) {
    return true;
  }
  if (ALLOWED_CANONICAL_HOSTS.has(originHost)) {
    return true;
  }
  return false;
}

export function applySecurityHeaders(res, extraHeaders = {}) {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(key, value);
  }
  for (const [key, value] of Object.entries(extraHeaders)) {
    res.setHeader(key, value);
  }
}

export function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res, {
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.status(statusCode).json(payload);
}

export function sendError(res, statusCode, code, message, extraHeaders = {}) {
  sendJson(
    res,
    statusCode,
    {
      error: {
        code,
        message,
      },
    },
    extraHeaders,
  );
}

/**
 * Prepares and validates an incoming serverless request/response pair.
 * Enforces security headers, HTTP method allowlist, and same-origin policy (fail-closed).
 */
export function prepareResponse(
  req,
  res,
  { allowedMethods = ["GET"], cacheControl = "no-store", allowCrossOrigin = false } = {},
) {
  applySecurityHeaders(res, { "Cache-Control": cacheControl });

  const method = String(req?.method || "GET").toUpperCase();
  if (!allowedMethods.includes(method)) {
    res.setHeader("Allow", allowedMethods.join(", "));
    sendError(res, 405, "METHOD_NOT_ALLOWED", `Método ${method} não permitido.`);
    return { ok: false, method };
  }

  if (!allowCrossOrigin && !isSameOriginAllowed(req)) {
    sendError(
      res,
      403,
      "CROSS_ORIGIN_FORBIDDEN",
      "Origem cruzada bloqueada pela política fail-closed de arkhe.computer.",
    );
    return { ok: false, method };
  }

  return { ok: true, method };
}

export function getQueryParams(req) {
  const merged = {};
  if (req?.url) {
    try {
      const parsed = new URL(req.url, "https://arkhe.computer");
      for (const [k, v] of parsed.searchParams.entries()) {
        merged[k] = v;
      }
    } catch {
      // Ignore malformed URL fallback
    }
  }
  if (req?.query && typeof req.query === "object") {
    for (const [k, v] of Object.entries(req.query)) {
      if (v !== undefined) {
        merged[k] = Array.isArray(v) ? v[0] : v;
      }
    }
  }
  return merged;
}

export async function readJsonBody(req, { maxBytes = 65536, allowArray = false } = {}) {
  let rawText = "";

  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") {
      rawText = req.body;
    } else if (Buffer.isBuffer(req.body)) {
      rawText = req.body.toString("utf8");
    } else if (typeof req.body === "object") {
      rawText = JSON.stringify(req.body);
    } else {
      return { ok: false, status: 400, code: "INVALID_BODY", message: "Corpo JSON inválido." };
    }
  } else if (req && typeof req[Symbol.asyncIterator] === "function") {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      total += buf.byteLength;
      if (total > maxBytes) {
        return {
          ok: false,
          status: 413,
          code: "PAYLOAD_TOO_LARGE",
          message: `Payload excede o limite de ${maxBytes} bytes.`,
        };
      }
      chunks.push(buf);
    }
    rawText = Buffer.concat(chunks).toString("utf8");
  }

  const byteLength = Buffer.byteLength(rawText, "utf8");
  if (byteLength === 0) {
    return { ok: false, status: 400, code: "EMPTY_BODY", message: "Corpo JSON obrigatório." };
  }
  if (byteLength > maxBytes) {
    return {
      ok: false,
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
      message: `Payload excede o limite de ${maxBytes} bytes.`,
    };
  }

  try {
    const data = JSON.parse(rawText);
    const isValidContainer =
      data !== null && typeof data === "object" && (allowArray || !Array.isArray(data));
    if (!isValidContainer) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_JSON_OBJECT",
        message: allowArray
          ? "O payload deve ser um objeto ou array JSON."
          : "O payload deve ser um objeto JSON.",
      };
    }
    const keyViolation = findStrictJsonKeyViolation(rawText);
    if (keyViolation) {
      return {
        ok: false,
        status: 400,
        code: keyViolation.code,
        message: keyViolation.message,
      };
    }
    return { ok: true, data, rawText, byteLength };
  } catch {
    return {
      ok: false,
      status: 400,
      code: "MALFORMED_JSON",
      message: "JSON malformado na requisição.",
    };
  }
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

const EXTENSION_SCHEMES = [
  "chrome-extension:",
  "moz-extension:",
  "safari-extension:",
  "safari-web-extension:",
];

const OPAQUE_REDACT_SCHEMES = ["data:", "blob:", "javascript:", "filesystem:"];
const MAX_CSP_URI_LENGTH = 256;
const MAX_CSP_SAMPLE_LENGTH = 40;
const MAX_CSP_REPORTS_PER_BATCH = 50;

function redactInlineTokens(text) {
  return text
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[redacted-token]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi, "Bearer [redacted]")
    .replace(
      /\b(token|access_token|id_token|refresh_token|api_key|apikey|secret|auth|session|jwt)=([^/;&\s#]+)/gi,
      "$1=[redacted]",
    );
}

export function redactCspUri(rawUri) {
  if (typeof rawUri !== "string") return "";
  const trimmed = rawUri.trim();
  if (!trimmed) return "";

  const lower = trimmed.toLowerCase();
  for (const scheme of OPAQUE_REDACT_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return `${scheme}[redacted]`;
    }
  }

  // Remove querystrings e fragmentos antes de qualquer parsing (redação LGPD fail-closed)
  const stripped = trimmed.split(/[?#]/, 1)[0];

  let sanitized = stripped;
  if (/^[a-z][a-z0-9+.-]*:/i.test(stripped)) {
    try {
      const parsed = new URL(stripped);
      const protocol = parsed.protocol.toLowerCase();
      if (protocol === "http:" || protocol === "https:") {
        sanitized = `${parsed.origin}${parsed.pathname}`;
      } else if (EXTENSION_SCHEMES.includes(protocol)) {
        sanitized = `${protocol}//${parsed.host}${parsed.pathname}`;
      } else {
        sanitized = `${protocol}${parsed.pathname || ""}`;
      }
    } catch {
      sanitized = stripped;
    }
  }

  sanitized = redactInlineTokens(sanitized).replace(/[\r\n\t]+/g, " ").trim();
  return sanitized.slice(0, MAX_CSP_URI_LENGTH);
}

export function redactCspScriptSample(rawSample, maxLength = MAX_CSP_SAMPLE_LENGTH) {
  if (typeof rawSample !== "string") return "";
  const limit = Number.isInteger(maxLength) && maxLength > 0 ? maxLength : MAX_CSP_SAMPLE_LENGTH;
  const cleaned = redactInlineTokens(rawSample)
    .replace(/[\r\n\t]+/g, " ")
    .trim();
  return cleaned.slice(0, limit);
}

function isExtensionUri(uri) {
  if (typeof uri !== "string" || !uri) return false;
  const lower = uri.trim().toLowerCase();
  return EXTENSION_SCHEMES.some((scheme) => lower.startsWith(scheme));
}

function isFirstPartyHttpUri(uri) {
  if (typeof uri !== "string" || !uri) return false;
  try {
    const parsed = new URL(uri);
    const protocol = parsed.protocol.toLowerCase();
    if (protocol !== "http:" && protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return ALLOWED_CANONICAL_HOSTS.has(host) || ALLOWED_LOCAL_HOSTS.has(host);
  } catch {
    return false;
  }
}

function isHttpUri(uri) {
  if (typeof uri !== "string" || !uri) return false;
  const lower = uri.trim().toLowerCase();
  return lower.startsWith("http://") || lower.startsWith("https://");
}

export function classifyCspViolation({ documentUri = "", blockedUri = "", sourceFile = "" } = {}) {
  if (isExtensionUri(sourceFile) || isExtensionUri(blockedUri) || isExtensionUri(documentUri)) {
    return "extension_noise";
  }

  if (sourceFile && isHttpUri(sourceFile)) {
    return isFirstPartyHttpUri(sourceFile) ? "first_party_legitimate" : "third_party_noise";
  }

  if (documentUri && isFirstPartyHttpUri(documentUri)) {
    return "first_party_legitimate";
  }

  return "third_party_noise";
}

function toOptionalInteger(value) {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    return value;
  }
  return null;
}

function buildCspReportRecord(fields, format, receivedAt) {
  const documentUri = redactCspUri(fields.documentUri);
  const blockedUri = redactCspUri(fields.blockedUri);
  const sourceFile = redactCspUri(fields.sourceFile);
  const effectiveDirective =
    typeof fields.effectiveDirective === "string"
      ? fields.effectiveDirective.trim().slice(0, 128)
      : "";
  const violatedDirective =
    typeof fields.violatedDirective === "string"
      ? fields.violatedDirective.trim().slice(0, 128)
      : effectiveDirective;
  const disposition =
    typeof fields.disposition === "string" && fields.disposition.trim()
      ? fields.disposition.trim().slice(0, 32)
      : "report";
  const scriptSample = redactCspScriptSample(fields.scriptSample, MAX_CSP_SAMPLE_LENGTH);

  if (!documentUri && !effectiveDirective && !violatedDirective) {
    return null;
  }

  const classification = classifyCspViolation({ documentUri, blockedUri, sourceFile });

  return {
    schema: "arkhe.csp-report.v1",
    receivedAt,
    format,
    classification,
    isNoise: classification !== "first_party_legitimate",
    disposition,
    effectiveDirective: effectiveDirective || violatedDirective,
    violatedDirective: violatedDirective || effectiveDirective,
    documentUri,
    blockedUri,
    sourceFile,
    scriptSample,
    lineNumber: toOptionalInteger(fields.lineNumber),
    columnNumber: toOptionalInteger(fields.columnNumber),
  };
}

export function normalizeCspReportPayload(payload, { receivedAt = new Date().toISOString() } = {}) {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CSP_REPORT",
        message: "Lote Reporting API vazio.",
      };
    }
    if (payload.length > MAX_CSP_REPORTS_PER_BATCH) {
      return {
        ok: false,
        status: 400,
        code: "TOO_MANY_REPORTS",
        message: `Lote excede o máximo de ${MAX_CSP_REPORTS_PER_BATCH} relatórios por requisição.`,
      };
    }

    const records = [];
    for (const item of payload) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_CSP_REPORT",
          message: "Item inválido no lote Reporting API.",
        };
      }
      if (item.type !== "csp-violation") {
        continue;
      }
      const body = item.body;
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_CSP_REPORT",
          message: "Corpo de violação CSP ausente no lote Reporting API.",
        };
      }
      const record = buildCspReportRecord(
        {
          documentUri: body.documentURL || body["document-uri"] || item.url || "",
          blockedUri: body.blockedURL || body["blocked-uri"] || "",
          sourceFile: body.sourceFile || body["source-file"] || "",
          effectiveDirective: body.effectiveDirective || body["effective-directive"] || "",
          violatedDirective: body.violatedDirective || body["violated-directive"] || "",
          disposition: body.disposition || "report",
          scriptSample: body.sample || body["script-sample"] || "",
          lineNumber: body.lineNumber ?? body["line-number"],
          columnNumber: body.columnNumber ?? body["column-number"],
        },
        "reporting-api-v1",
        receivedAt,
      );
      if (record) {
        records.push(record);
      }
    }

    if (records.length === 0) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CSP_REPORT",
        message: "Nenhuma violação CSP válida encontrada no lote Reporting API.",
      };
    }

    return { ok: true, records };
  }

  if (!payload || typeof payload !== "object") {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CSP_REPORT",
      message: "Relatório CSP inválido.",
    };
  }

  const report = payload["csp-report"];
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CSP_REPORT",
      message: "Campo 'csp-report' obrigatório para relatório legado.",
    };
  }

  const record = buildCspReportRecord(
    {
      documentUri: report["document-uri"] || "",
      blockedUri: report["blocked-uri"] || "",
      sourceFile: report["source-file"] || "",
      effectiveDirective: report["effective-directive"] || "",
      violatedDirective: report["violated-directive"] || "",
      disposition: report.disposition || "report",
      scriptSample: report["script-sample"] || "",
      lineNumber: report["line-number"],
      columnNumber: report["column-number"],
    },
    "csp-report-legacy",
    receivedAt,
  );

  if (!record) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CSP_REPORT",
      message: "Relatório CSP legado sem campos mínimos obrigatórios.",
    };
  }

  return { ok: true, records: [record] };
}
