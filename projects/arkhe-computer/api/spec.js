import { prepareResponse, sendJson } from "../lib/backend.js";
import { ARKHE_API_SPEC } from "../lib/ecosystem.js";

const SPEC_CACHE_CONTROL = "public, max-age=300, s-maxage=3600";

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, {
    allowedMethods: ["GET"],
    cacheControl: SPEC_CACHE_CONTROL,
  });
  if (!prep.ok) return;

  sendJson(res, 200, ARKHE_API_SPEC, {
    "Cache-Control": SPEC_CACHE_CONTROL,
  });
}
