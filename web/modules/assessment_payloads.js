import {
  applyAssessmentCatalog,
  extractMethodFromRawRequest,
  parseCustomHeadersInput,
  parseQueueDelayMs,
  sanitizeNonSecretUrl,
} from "./assessment_helpers.js";
import {
  authorizedPostJson,
  buildApiHeaders,
  buildAuthorizedHeaders,
  getAuthToken,
  requestJsonWithSessionError,
} from "./transport.js";

const ANSI_ESCAPE_RE =
  /[\u001b\u009b][[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><~]/g;

function stripAnsiEscapes(text) {
  return String(text || "").replace(ANSI_ESCAPE_RE, "");
}

/**
 * Build an active-assessment request payload from form fields.
 * @param {object} opts
 * @returns {object}
 */
export function buildActivePayload({
  url,
  methodValue = "GET:query",
  parameter = "",
  body = "",
  rawRequest = "",
  scenarios = [],
  authorization = "",
  cookie = "",
  delayMs = 0,
}) {
  const [request_method = "GET", parameter_location = "query"] = String(
    methodValue || "GET:query"
  ).split(":");
  const effectiveBody = request_method === "GET" && !rawRequest ? "" : String(body ?? "");
  return {
    url: String(url || ""),
    request_method,
    parameter_location,
    parameter: String(parameter || "").trim(),
    body: effectiveBody,
    raw_request: String(rawRequest ?? ""),
    scenarios: Array.isArray(scenarios) ? [...scenarios] : [],
    authorization: String(authorization ?? ""),
    cookie: String(cookie ?? ""),
    delay_ms: parseQueueDelayMs(delayMs),
  };
}

/**
 * Build an access-comparison request payload (BOLA/BFLA) from form fields.
 * @param {object} opts
 * @returns {object}
 */
export function buildAccessPayload({
  accessKind = "object",
  requestMethod = "GET",
  url = "",
  otherUrl = "",
  body = "",
  rawRequest = "",
  includeUnauth = false,
  owner = {},
  other = {},
  delayMs = 0,
}) {
  const method = String(requestMethod || "GET").trim().toUpperCase();
  const bodyStr = String(body ?? "");
  const rawStr = String(rawRequest ?? "");
  const trimmedBody = bodyStr.trim();
  const inferredLocation =
    method === "GET" || method === "DELETE"
      ? "query"
      : trimmedBody.startsWith("{") || !trimmedBody
        ? "json"
        : "form";
  const payload = {
    mode: "access",
    access_kind: accessKind || "object",
    request_method: method,
    url: String(url || "").trim(),
    delay_ms: parseQueueDelayMs(delayMs),
    owner: {
      authorization: String(owner?.authorization ?? ""),
      cookie: String(owner?.cookie ?? ""),
    },
    other: {
      authorization: String(other?.authorization ?? ""),
      cookie: String(other?.cookie ?? ""),
    },
  };
  if (bodyStr && !rawStr) {
    payload.body = bodyStr;
    payload.parameter_location = inferredLocation;
    payload.content_type =
      inferredLocation === "json" ? "application/json" : "application/x-www-form-urlencoded";
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    payload.parameter_location = inferredLocation;
  }
  if (rawStr) payload.raw_request = rawStr;
  const trimmedOtherUrl = String(otherUrl || "").trim();
  if (trimmedOtherUrl) payload.other_url = trimmedOtherUrl;
  if (includeUnauth) payload.include_unauth = true;
  return payload;
}

/**
 * Build an API-assessment request payload from form fields.
 * @param {object} opts
 * @returns {object}
 */
export function buildApiPayload({
  url = "",
  requestMethod = "GET",
  checks = [],
  authorization = "",
  cookie = "",
  customHeaders = "",
  rawRequest = "",
  jsonBody = "",
  field = "",
  readbackUrl = "",
  openapiSpec = "",
  delayMs = 0,
}) {
  const rawStr = String(rawRequest ?? "");
  const parsedHeaders = parseCustomHeadersInput(customHeaders);
  const methodFromRaw = rawStr ? extractMethodFromRawRequest(rawStr) : "";
  const method = methodFromRaw || String(requestMethod || "GET").trim().toUpperCase();
  const payload = {
    mode: "api",
    url: String(url || "").trim(),
    request_method: method,
    checks: Array.isArray(checks) ? [...checks] : [],
    authorization: String(authorization ?? ""),
    cookie: String(cookie ?? ""),
    json_body: String(jsonBody ?? ""),
    field: String(field || "").trim(),
    readback_url: String(readbackUrl || "").trim(),
    delay_ms: parseQueueDelayMs(delayMs),
  };
  if (Object.keys(parsedHeaders).length > 0) {
    payload.custom_headers = parsedHeaders;
  }
  if (rawStr) {
    payload.raw_request = rawStr;
  }
  if (String(openapiSpec ?? "").trim() && payload.checks.includes("openapi_inventory")) {
    payload.openapi_spec = String(openapiSpec);
  }
  return payload;
}

/**
 * Build a bounded HTTP Repeater payload for POST /api/assessment/replay.
 * @param {object} opts
 * @returns {object}
 */
export function buildReplayPayload({
  method = "GET",
  url = "",
  rawRequest = "",
  customHeaders = "",
  body = "",
  authorization = "",
  cookie = "",
  inspectRedirects = false,
  baseline = null,
}) {
  const rawStr = String(rawRequest ?? "");
  const cleanUrl = String(url || "").trim();
  if (!cleanUrl && !rawStr.trim()) {
    throw new Error("Укажите URL или вставьте Raw HTTP-запрос.");
  }
  const parsedHeaders = parseCustomHeadersInput(customHeaders);
  const methodFromRaw = rawStr ? extractMethodFromRawRequest(rawStr) : "";
  const resolvedMethod = (methodFromRaw || String(method || "GET").trim().toUpperCase()) || "GET";
  const bodyStr = String(body ?? "");
  const trimmedBody = bodyStr.trim();
  let parsedJsonBody = undefined;
  if (trimmedBody && (trimmedBody.startsWith("{") || trimmedBody.startsWith("["))) {
    try {
      parsedJsonBody = JSON.parse(trimmedBody);
    } catch {
      parsedJsonBody = undefined;
    }
  }
  return {
    method: resolvedMethod,
    url: cleanUrl,
    raw_request: rawStr,
    custom_headers: Object.keys(parsedHeaders).length > 0 ? parsedHeaders : {},
    body: parsedJsonBody === undefined ? bodyStr : "",
    ...(parsedJsonBody !== undefined ? { json_body: parsedJsonBody } : { json_body: null }),
    authorization: String(authorization ?? ""),
    cookie: String(cookie ?? ""),
    inspect_redirects: Boolean(inspectRedirects),
    baseline:
      baseline && typeof baseline === "object"
        ? {
            status: Number(baseline.status) || 0,
            headers: baseline.headers || {},
            body_preview: String(baseline.body_preview || ""),
          }
        : null,
  };
}

function inspectScannerJsonObject(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  if ((obj["template-id"] || obj.templateID) && (obj["matched-at"] || obj.host || obj.url)) {
    return "nuclei";
  }
  if (Array.isArray(obj.results) && (obj.commandline !== undefined || obj.config !== undefined)) {
    return "ffuf";
  }
  if (
    typeof obj.url === "string" &&
    (obj.status_code !== undefined ||
      obj["status-code"] !== undefined ||
      Array.isArray(obj.tech) ||
      obj.webserver !== undefined ||
      obj.title !== undefined)
  ) {
    return "httpx";
  }
  return null;
}

/**
 * Detect structured nuclei / ffuf / httpx JSON or JSONL output from a shell tool card.
 * @param {string} toolName
 * @param {string} outputText
 * @returns {{tool: "nuclei"|"ffuf"|"httpx", count: number}|null}
 */
export function detectScannerToolOutput(toolName, outputText) {
  const name = String(toolName || "");
  if (name !== "bash" && !name.startsWith("shell_")) return null;
  const raw = stripAnsiEscapes(outputText).trim();
  if (!raw || !raw.includes("{")) return null;

  if (raw.startsWith("{") || raw.startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const hit = inspectScannerJsonObject(item);
          if (hit) return { tool: hit, count: parsed.length };
        }
      } else {
        const hit = inspectScannerJsonObject(parsed);
        if (hit) {
          return {
            tool: hit,
            count: hit === "ffuf" ? parsed.results.length : 1,
          };
        }
      }
    } catch {
      /* fall through to JSONL line scan */
    }
  }

  let detectedTool = "";
  let lineMatches = 0;
  for (const line of raw.split(/\r?\n/).slice(0, 60)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) continue;
    try {
      const obj = JSON.parse(trimmed);
      const hit = inspectScannerJsonObject(obj);
      if (hit) {
        if (!detectedTool) detectedTool = hit;
        if (hit === detectedTool) lineMatches += 1;
      }
    } catch {
      /* ignore non-JSON line */
    }
  }
  return detectedTool && lineMatches > 0 ? { tool: detectedTool, count: lineMatches } : null;
}

/**
 * Scrub credentials, tokens, and secret query parameters from CLI scanner output before cross-tab handoff.
 * @param {string} rawText
 * @returns {string}
 */
export function redactScannerContentForHandoff(rawText) {
  return stripAnsiEscapes(rawText)
    .replace(/(https?:\/\/[^\s"'<>\\]+)/gi, (match) => sanitizeNonSecretUrl(match) || "[REDACTED_URL]")
    .replace(
      /\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\b(\s*[:=]\s*["']?)([^\r\n"']+)/gi,
      "$1$2[REDACTED]"
    )
    .replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]");
}

export async function sendAssessment(payload, opts = {}) {
  return authorizedPostJson("/api/assessment/run", payload, { ...opts, refreshState: true });
}

/**
 * Send a bounded HTTP Repeater request to POST /api/assessment/replay.
 * @param {object} payload
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function sendAssessmentReplay(payload, opts = {}) {
  return authorizedPostJson("/api/assessment/replay", payload, { ...opts, refreshState: true });
}

/**
 * Send raw CLI scanner output (nuclei/ffuf/httpx) to POST /api/assessment/ingest-scan.
 * @param {{tool?: string, content: string, assetId?: string}} args
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function sendScanIngest({ tool = "auto", content = "", assetId = "" }, opts = {}) {
  return authorizedPostJson(
    "/api/assessment/ingest-scan",
    { tool, content, asset_id: assetId },
    { ...opts, refreshState: true }
  );
}

/**
 * Request host-side cancellation of the active assessment run so _assessment_lock releases immediately.
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function cancelAssessment(opts = {}) {
  return authorizedPostJson("/api/assessment/cancel", {}, { ...opts, refreshState: false });
}

/**
 * Fetch canonical assessment catalog from GET /api/assessment/catalog.
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function fetchAssessmentCatalog({
  fetchImpl = fetch,
  getToken = getAuthToken,
  headersBuilder = buildApiHeaders,
} = {}) {
  const headers = buildAuthorizedHeaders({}, { includeCsrf: false, getToken, headersBuilder });
  const data = await requestJsonWithSessionError(
    "/api/assessment/catalog",
    { method: "GET", credentials: "same-origin", headers },
    { fetchImpl }
  );
  return applyAssessmentCatalog(data) || data;
}

/**
 * Fetch current SCOPE.md content from GET /api/scope.
 * @param {object} [opts]
 * @returns {Promise<{content: string, dirty_since_session?: boolean}>}
 */
export async function fetchScopeDocument({
  fetchImpl = fetch,
  getToken = getAuthToken,
  headersBuilder = buildApiHeaders,
} = {}) {
  const headers = buildAuthorizedHeaders({}, { includeCsrf: false, getToken, headersBuilder });
  return requestJsonWithSessionError(
    "/api/scope",
    { method: "GET", credentials: "same-origin", headers },
    { fetchImpl }
  );
}

/**
 * Submit an OpenAPI/Swagger spec (or scoped spec URL) to POST /api/assessment/openapi-parse.
 * @param {object} payload
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function parseOpenApiSpecRequest(payload, opts = {}) {
  return authorizedPostJson("/api/assessment/openapi-parse", payload, { ...opts, refreshState: false });
}
