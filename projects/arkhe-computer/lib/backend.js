import crypto from "node:crypto";

export const SECURITY_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
});

const ALLOWED_LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const ALLOWED_CANONICAL_HOSTS = new Set(["arkhe.computer", "www.arkhe.computer"]);

function normalizeHost(rawHost) {
  if (!rawHost || typeof rawHost !== "string") return "";
  return rawHost.trim().toLowerCase().replace(/:\d+$/, "");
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

  const originHost = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol;
  const requestHost = normalizeHost(headers.host || headers.Host || "");

  if (ALLOWED_CANONICAL_HOSTS.has(originHost)) {
    return protocol === "https:" && (!requestHost || ALLOWED_CANONICAL_HOSTS.has(requestHost));
  }
  if (ALLOWED_LOCAL_HOSTS.has(originHost)) {
    return (
      (protocol === "http:" || protocol === "https:") &&
      (!requestHost || ALLOWED_LOCAL_HOSTS.has(requestHost))
    );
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

function hasDuplicateJsonKey(rawText) {
  const len = rawText.length;
  let i = 0;

  function skipWs() {
    while (i < len) {
      const ch = rawText[i];
      if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
        i += 1;
      } else {
        break;
      }
    }
  }

  function readString() {
    const start = i;
    i += 1; // opening quote
    while (i < len) {
      const ch = rawText[i];
      if (ch === "\\") {
        i += 2;
      } else if (ch === '"') {
        i += 1;
        return JSON.parse(rawText.slice(start, i));
      } else {
        i += 1;
      }
    }
    return "";
  }

  function scanObject() {
    i += 1; // '{'
    skipWs();
    if (i < len && rawText[i] === "}") {
      i += 1;
      return false;
    }
    const seen = new Set();
    while (i < len) {
      skipWs();
      const key = readString();
      if (seen.has(key)) {
        return true;
      }
      seen.add(key);
      skipWs();
      if (i < len && rawText[i] === ":") {
        i += 1;
      }
      if (scanValue()) {
        return true;
      }
      skipWs();
      if (i < len && rawText[i] === ",") {
        i += 1;
        continue;
      }
      if (i < len && rawText[i] === "}") {
        i += 1;
      }
      return false;
    }
    return false;
  }

  function scanArray() {
    i += 1; // '['
    skipWs();
    if (i < len && rawText[i] === "]") {
      i += 1;
      return false;
    }
    while (i < len) {
      if (scanValue()) {
        return true;
      }
      skipWs();
      if (i < len && rawText[i] === ",") {
        i += 1;
        continue;
      }
      if (i < len && rawText[i] === "]") {
        i += 1;
      }
      return false;
    }
    return false;
  }

  function scanValue() {
    skipWs();
    if (i >= len) return false;
    const ch = rawText[i];
    if (ch === "{") return scanObject();
    if (ch === "[") return scanArray();
    if (ch === '"') {
      readString();
      return false;
    }
    while (i < len) {
      const c = rawText[i];
      if (
        c === " " ||
        c === "\t" ||
        c === "\r" ||
        c === "\n" ||
        c === "," ||
        c === "]" ||
        c === "}" ||
        c === ":"
      ) {
        break;
      }
      i += 1;
    }
    return false;
  }

  return scanValue();
}

export async function readJsonBody(req, { maxBytes = 65536 } = {}) {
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
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_JSON_OBJECT",
        message: "O payload deve ser um objeto JSON.",
      };
    }
    if (hasDuplicateJsonKey(rawText)) {
      return {
        ok: false,
        status: 400,
        code: "DUPLICATE_JSON_KEY",
        message: "Chave JSON duplicada não é permitida (F0.1).",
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
