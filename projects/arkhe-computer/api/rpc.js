import { getQueryParams, prepareResponse, readJsonBody, sendError, sendJson } from "../lib/backend.js";

const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com";
const MAX_RPC_BYTES = 12288;

const ALLOWED_RPC_METHODS = new Set([
  "getHealth",
  "getVersion",
  "getSlot",
  "getBlockHeight",
  "getEpochInfo",
  "getLatestBlockhash",
  "getTransaction",
  "getSignatureStatuses",
  "getAccountInfo",
]);

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["POST"] });
  if (!prep.ok) return;

  const query = getQueryParams(req);
  const parsed = await readJsonBody(req, { maxBytes: MAX_RPC_BYTES });
  if (!parsed.ok) {
    sendError(res, parsed.status, parsed.code, parsed.message);
    return;
  }

  const body = parsed.data;
  const network = String(body.network || query.network || "devnet").trim().toLowerCase();
  if (network !== "devnet") {
    sendError(
      res,
      400,
      "UNSUPPORTED_NETWORK",
      "Proxy JSON-RPC restrito exclusivamente à Solana Devnet.",
    );
    return;
  }

  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    sendError(
      res,
      400,
      "INVALID_JSON_RPC",
      "Requisição JSON-RPC 2.0 inválida (campos 'jsonrpc: \"2.0\"' e 'method' obrigatórios).",
    );
    return;
  }

  if (!ALLOWED_RPC_METHODS.has(body.method)) {
    sendError(
      res,
      403,
      "RPC_METHOD_FORBIDDEN",
      `Método RPC '${body.method}' não permitido pela lista somente leitura.`,
    );
    return;
  }

  const skipLive =
    String(query.skipLive || "").toLowerCase() === "true" ||
    process.env.ARKHE_SKIP_LIVE === "1";

  if (skipLive) {
    sendJson(res, 200, {
      jsonrpc: "2.0",
      id: body.id ?? 1,
      result: {
        mode: "offline_fallback",
        network: "devnet",
        method: body.method,
      },
    });
    return;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const upstream = await fetch(SOLANA_DEVNET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: body.id ?? 1,
        method: body.method,
        params: Array.isArray(body.params) ? body.params : [],
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!upstream.ok) {
      sendError(res, 502, "UPSTREAM_RPC_ERROR", `Solana Devnet respondeu HTTP ${upstream.status}.`);
      return;
    }

    const json = await upstream.json();
    sendJson(res, 200, json);
  } catch {
    sendError(
      res,
      503,
      "UPSTREAM_RPC_UNAVAILABLE",
      "Solana Devnet RPC indisponível no momento.",
    );
  }
}
