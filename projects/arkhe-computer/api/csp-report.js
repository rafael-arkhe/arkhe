import {
  normalizeCspReportPayload,
  prepareResponse,
  readJsonBody,
  sendError,
} from "../lib/backend.js";

const MAX_CSP_REPORT_BYTES = 16384;

const ALLOWED_CSP_CONTENT_TYPES = new Set([
  "application/csp-report",
  "application/reports+json",
  "application/json",
]);

function extractMediaType(req) {
  const raw = req?.headers?.["content-type"] ?? req?.headers?.["Content-Type"] ?? "";
  if (typeof raw !== "string") return "";
  return raw.split(";", 1)[0].trim().toLowerCase();
}

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, {
    allowedMethods: ["POST"],
    cacheControl: "no-store",
  });
  if (!prep.ok) return;

  const mediaType = extractMediaType(req);
  if (!ALLOWED_CSP_CONTENT_TYPES.has(mediaType)) {
    sendError(
      res,
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Content-Type deve ser application/csp-report, application/reports+json ou application/json.",
    );
    return;
  }

  const parsed = await readJsonBody(req, {
    maxBytes: MAX_CSP_REPORT_BYTES,
    allowArray: true,
  });
  if (!parsed.ok) {
    sendError(res, parsed.status, parsed.code, parsed.message);
    return;
  }

  const normalized = normalizeCspReportPayload(parsed.data);
  if (!normalized.ok) {
    sendError(res, normalized.status, normalized.code, normalized.message);
    return;
  }

  for (const record of normalized.records) {
    console.info(JSON.stringify(record));
  }

  res.status(204).end();
}
