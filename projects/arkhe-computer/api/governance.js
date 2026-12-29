import { prepareResponse, readJsonBody, sendError, sendJson } from "../lib/backend.js";
import { buildGovernanceCatalog, inspectGovernanceArtifact } from "../lib/ecosystem.js";

const MAX_GOVERNANCE_BYTES = 65536;

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET", "POST"] });
  if (!prep.ok) return;

  if (prep.method === "GET") {
    sendJson(res, 200, buildGovernanceCatalog());
    return;
  }

  const parsed = await readJsonBody(req, { maxBytes: MAX_GOVERNANCE_BYTES });
  if (!parsed.ok) {
    sendError(res, parsed.status, parsed.code, parsed.message);
    return;
  }

  const result = inspectGovernanceArtifact(parsed.data);
  if (!result.ok) {
    sendError(res, result.status, result.code, result.message);
    return;
  }

  sendJson(res, 200, result.data);
}
