import { prepareResponse, readJsonBody, sendError, sendJson } from "../lib/backend.js";
import { auditLabArtifact, buildLabCatalog, LAB_MAX_BYTES } from "../lib/ecosystem.js";

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET", "POST"] });
  if (!prep.ok) return;

  if (prep.method === "GET") {
    sendJson(res, 200, buildLabCatalog());
    return;
  }

  const parsed = await readJsonBody(req, { maxBytes: LAB_MAX_BYTES });
  if (!parsed.ok) {
    sendError(res, parsed.status, parsed.code, parsed.message);
    return;
  }

  const result = auditLabArtifact(parsed.data);
  if (!result.ok) {
    sendError(res, result.status, result.code, result.message);
    return;
  }

  sendJson(res, 200, result.data);
}
