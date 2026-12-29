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
