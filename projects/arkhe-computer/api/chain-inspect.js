import { prepareResponse, readJsonBody, sendError, sendJson } from "../lib/backend.js";
import { inspectChainArtifact } from "../lib/ecosystem.js";

const MAX_INSPECT_BYTES = 65536;

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["POST"] });
  if (!prep.ok) return;

  const parsed = await readJsonBody(req, { maxBytes: MAX_INSPECT_BYTES });
  if (!parsed.ok) {
    sendError(res, parsed.status, parsed.code, parsed.message);
    return;
  }

  const result = inspectChainArtifact(parsed.data);
  if (!result.ok) {
    sendError(res, result.status, result.code, result.message);
    return;
  }

  sendJson(res, result.status ?? (result.data.valid ? 200 : 422), result.data);
}
