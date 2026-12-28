import { getQueryParams, prepareResponse, sendError, sendJson } from "../lib/backend.js";
import { buildUsfView } from "../lib/ecosystem.js";

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET"] });
  if (!prep.ok) return;

  const query = getQueryParams(req);
  const result = buildUsfView({
    gate: query.gate || null,
    status: query.status || null,
    lab: query.lab || null,
  });

  if (!result.ok) {
    sendError(res, result.status, result.code, result.message);
    return;
  }

  sendJson(res, 200, result.data);
}
