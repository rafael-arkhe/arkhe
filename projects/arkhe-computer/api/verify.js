import {
  getQueryParams,
  prepareResponse,
  readJsonBody,
  sendError,
  sendJson,
} from "../lib/backend.js";

const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com";
const BASE58_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;
const MAX_VERIFY_BODY_BYTES = 4096;

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET", "POST"] });
  if (!prep.ok) return;

  const query = getQueryParams(req);
  let body = {};

  if (prep.method === "POST") {
    const parsed = await readJsonBody(req, { maxBytes: MAX_VERIFY_BODY_BYTES });
    if (!parsed.ok) {
      sendError(res, parsed.status, parsed.code, parsed.message);
      return;
    }
    body = parsed.data;
  }

  const network = String(body.network ?? query.network ?? "devnet").trim().toLowerCase();
  if (network !== "devnet") {
    sendError(
      res,
      400,
      "UNSUPPORTED_NETWORK",
      "Apenas a rede Solana 'devnet' é permitida no endpoint /api/verify.",
    );
    return;
  }

  const signature = String(body.signature ?? body.tx ?? query.signature ?? query.tx ?? "").trim();
  if (!signature || !BASE58_SIG_RE.test(signature)) {
    sendError(
      res,
      400,
      "INVALID_SIGNATURE",
      "Informe uma assinatura base58 válida no parâmetro 'signature'.",
    );
    return;
  }

  const skipLiveRaw = body.skipLive ?? query.skipLive ?? "";
  const skipLive =
    skipLiveRaw === true ||
    String(skipLiveRaw).toLowerCase() === "true" ||
    process.env.ARKHE_SKIP_LIVE === "1";

  if (skipLive) {
    sendJson(res, 200, {
      schema: "arkhe.verify.v2",
      network: "devnet",
      signature,
      verified: false,
      mode: "offline_fallback",
      checkedAt: new Date().toISOString(),
      reason: "Verificação remota desabilitada (skipLive=true); fail-closed como não verificado.",
    });
    return;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const response = await fetch(SOLANA_DEVNET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getSignatureStatuses",
        params: [[signature], { searchTransactionHistory: true }],
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const rpcData = await response.json();
    const statusEntry = rpcData?.result?.value?.[0] || null;
    const verified = Boolean(
      statusEntry &&
        statusEntry.err === null &&
        (statusEntry.confirmationStatus === "confirmed" ||
          statusEntry.confirmationStatus === "finalized"),
    );

    sendJson(res, 200, {
      schema: "arkhe.verify.v2",
      network: "devnet",
      signature,
      verified,
      mode: "live",
      checkedAt: new Date().toISOString(),
      reason: verified
        ? `Recibo confirmado (${statusEntry.confirmationStatus}) na Solana Devnet.`
        : "Assinatura não confirmada ou não encontrada na Solana Devnet.",
    });
  } catch {
    sendJson(res, 200, {
      schema: "arkhe.verify.v2",
      network: "devnet",
      signature,
      verified: false,
      mode: "offline_fallback",
      checkedAt: new Date().toISOString(),
      reason: "RPC Solana Devnet indisponível no momento; fail-closed como não verificado.",
    });
  }
}
