import { prepareResponse, sendJson } from "../lib/backend.js";
import { buildOverview } from "../lib/ecosystem.js";

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET"] });
  if (!prep.ok) return;

  sendJson(res, 200, buildOverview());
}
