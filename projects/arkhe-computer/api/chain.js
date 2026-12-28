import { getQueryParams, prepareResponse, sendError, sendJson } from "../lib/backend.js";
import { buildChainView } from "../lib/ecosystem.js";

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET"] });
  if (!prep.ok) return;

  const query = getQueryParams(req);
  const skipLive =
    String(query.skipLive || "").toLowerCase() === "true" ||
    process.env.ARKHE_SKIP_LIVE === "1";

  const result = await buildChainView({
    gate: query.gate || null,
    skipLive,
  });

  if (!result.ok) {
    sendError(res, result.status, result.code, result.message);
    return;
  }

  sendJson(res, 200, result.data);
}
