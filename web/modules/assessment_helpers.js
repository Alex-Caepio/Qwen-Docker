export {
  buildAccessPayload,
  buildActivePayload,
  buildApiPayload,
  buildReplayPayload,
  cancelAssessment,
  detectScannerToolOutput,
  fetchAssessmentCatalog,
  fetchScopeDocument,
  parseOpenApiSpecRequest,
  redactScannerContentForHandoff,
  sendAssessment,
  sendAssessmentReplay,
  sendScanIngest,
} from "./assessment_payloads.js";

export const STORAGE_KEY = "qwen-ui-assessment-v1";
export const MAX_REPORT_BYTES = 4 * 1024 * 1024;
export const MAX_ASSETS = 40;
export const MAX_FINDINGS = 400;
export const MAX_CHECKS = 300;
export const MAX_OUTCOMES = 32;
export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];
export const MUTATING_HTTP_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
export const API_CHECKS = [
  "json_exposure",
  "graphql_schema",
  "jwt_none",
  "nosql_operator",
  "mass_assignment",
  "rate_limit",
  "ssrf_probe",
  "openapi_inventory",
];

export const SEVERITIES = {
  critical: "Критический",
  high: "Высокий",
  medium: "Средний",
  low: "Низкий",
  info: "Информация",
};
export const SEVERITY_BADGES = {
  critical: "badge badge-red",
  high: "badge badge-red",
  medium: "badge badge-amber",
  low: "badge badge-cyan",
  info: "badge badge-neutral",
};
export const STATUSES = {
  open: "Открыта",
  fixed: "Исправлена, ждёт проверки",
  verified: "Исправление подтверждено",
  reopened: "Открыта повторно",
};
export const ASSESSMENT_RESULT_STATUSES = {
  finding: { label: "находка", badgeCls: "badge-amber" },
  clear: { label: "без срабатываний", badgeCls: "badge-ok" },
  inconclusive: { label: "неопределённо", badgeCls: "badge-neutral" },
  error: { label: "ошибка", badgeCls: "badge-red" },
};
export const CHECKS = {
  http: ["Сохранённый HTTP-ответ", "Вставьте ответ, начиная со строки HTTP со статусом. Проверка читает блок заголовков."],
  docker: ["Конфигурация контейнера", "Вставьте JSON с информацией о контейнере из docker inspect."],
  dependencies: ["Зависимости Node.js", "Вставьте package.json. Проверка оценивает настройки зависимостей без сверки с базой CVE."],
  source: ["Исходный код Python", "Вставьте содержимое .py. Совпадения по шаблонам требуют ручной проверки."],
  active: ["Целевая HTTP-проверка", ""],
  scan: ["Вывод сканера (nuclei/ffuf/httpx)", ""],
};
export const SOURCES = {
  ...Object.fromEntries(Object.entries(CHECKS).map(([kind, [label]]) => [kind, label])),
  sarif: "SARIF",
  manual: "Ручная проверка",
};
export const ACTIVE_SCENARIOS = {
  headers: "Заголовки защиты",
  cors: "CORS",
  reflection: "Отражение HTML",
  redirect: "Открытый редирект",
  sql_error: "Ошибка SQL",
  header_injection: "Инъекция заголовка",
  template: "Шаблонное выражение",
  trace: "TRACE",
  access: "Сравнение доступа",
  json_exposure: "Чувствительные поля JSON и ошибки",
  graphql_schema: "GraphQL schema, suggestions и batching",
  jwt_none: "JWT alg=none",
  nosql_operator: "NoSQL-оператор",
  mass_assignment: "Массовое назначение (BOPLA)",
  rate_limit: "Ограничение частоты (Rate Limit)",
  ssrf_probe: "Безопасная проверка SSRF-параметра",
  openapi_inventory: "OpenAPI инвентарь и схема",
};
export const RETEST_SCENARIOS = {
  "active.csp": "headers",
  "active.frame": "headers",
  "active.nosniff": "headers",
  "active.hsts": "headers",
  "active.cookie-flags": "headers",
  "active.referrer-policy": "headers",
  "active.cors": "cors",
  "active.reflection": "reflection",
  "active.redirect": "redirect",
  "active.sql-error": "sql_error",
  "active.header-injection": "header_injection",
  "active.template": "template",
  "active.trace": "trace",
  "active.access-comparison": "access",
  "active.function-access": "access",
  "api.sensitive-fields": "json_exposure",
  "api.debug-error": "json_exposure",
  "api.graphql-introspection": "graphql_schema",
  "api.graphql-suggestions": "graphql_schema",
  "api.graphql-batching": "graphql_schema",
  "api.jwt-none": "jwt_none",
  "api.nosql-operator": "nosql_operator",
  "api.mass-assignment": "mass_assignment",
  "api.rate-limit-missing": "rate_limit",
  "api.ssrf-surface": "ssrf_probe",
  "api.openapi-exposed": "openapi_inventory",
  "api.openapi-drift": "openapi_inventory",
  "api.undocumented-fields": "openapi_inventory",
};
export const GET_ONLY_SCENARIOS = new Set(["headers", "cors", "trace"]);

const SECRET_QUERY_KEY_RE =
  /^(?:.*[_-])?(?:token|secret|key|apikey|api[-_]?key|api[-_]?secret|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|csrf[-_]?token|xsrf[-_]?token|client[-_]?secret|auth|authorization|password|passwd|pwd|sig|signature|session(?:[-_]?id)?|cookie|jwt|bearer|sid|jsessionid|phpsessid)$/i;
export const DISALLOWED_CUSTOM_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "content-type",
  "authorization",
  "cookie",
  "set-cookie",
  "expect",
  "max-forwards",
  "range",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "forwarded",
  "via",
  "x-http-method-override",
  "x-method-override",
  "x-original-url",
  "x-rewrite-url",
  "x-qwen-token",
  "x-qwen-csrf",
  "x-qwen-assessment-token",
]);
const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const has = (map, key) => typeof key === "string" && Object.hasOwn(map, key);
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const CTRL_CHAR_RE = /[\x00-\x1f\x7f]/;
const validText = (value, limit, required = false) =>
  typeof value === "string" && value.length <= limit && (!required || Boolean(value.trim()));
const validDate = (value) =>
  typeof value === "string" &&
  value.length === 24 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value));

function cleanSingleLineText(value, limit) {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x1f\x7f]/g, "").trim();
  return cleaned.slice(0, limit);
}

/**
 * Sanitize a finding classification tag (e.g. OWASP API category or CWE ID).
 * @param {unknown} value
 * @param {number} [limit]
 * @returns {string}
 */
export function sanitizeFindingTag(value, limit = 48) {
  return cleanSingleLineText(value, limit);
}

/**
 * Strip userinfo/fragments and mask sensitive query values in a URL path or HTTP(S) URL.
 * @param {unknown} rawPath
 * @param {number} [limit]
 * @returns {string}
 */
export function sanitizeNonSecretPath(rawPath, limit = 256) {
  if (typeof rawPath !== "string" || !rawPath.trim()) return "";
  const trimmed = rawPath.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    const safe = sanitizeNonSecretUrl(trimmed);
    if (!safe) return "";
    try {
      const u = new URL(safe);
      return `${u.pathname}${u.search}`.slice(0, limit);
    } catch {
      return "";
    }
  }
  const normalized = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  try {
    const parsed = new URL(normalized, "https://placeholder.invalid");
    if (parsed.search) {
      let hasSecret = false;
      const nextParams = new URLSearchParams();
      for (const [key, val] of parsed.searchParams.entries()) {
        if (SECRET_QUERY_KEY_RE.test(key)) {
          hasSecret = true;
          nextParams.append(key, "[REDACTED]");
        } else {
          nextParams.append(key, val);
        }
      }
      if (hasSecret) {
        const serialized = nextParams.toString();
        return `${parsed.pathname}${serialized ? `?${serialized}` : ""}`.slice(0, limit);
      }
    }
    return `${parsed.pathname}${parsed.search}`.slice(0, limit);
  } catch {
    return cleanSingleLineText(trimmed.split("#", 1)[0], limit);
  }
}

function sanitizeKeyList(rawList, maxItems = 32, maxLen = 64) {
  if (!Array.isArray(rawList)) return undefined;
  const out = [];
  for (const entry of rawList.slice(0, maxItems)) {
    const clean = cleanSingleLineText(entry, maxLen);
    if (clean) out.push(clean);
  }
  return out;
}

/**
 * Allowlist and sanitize non-secret per-check diagnostics (including baseline_vs_probe).
 * @param {unknown} raw
 * @returns {object|undefined}
 */
export function sanitizeDiagnostics(raw) {
  if (!object(raw)) return undefined;
  const out = {};

  const method = cleanSingleLineText(raw.method, 32);
  if (method) out.method = method;

  const path = sanitizeNonSecretPath(raw.path, 256);
  if (path) out.path = path;

  if (raw.status === null) {
    out.status = null;
  } else if (Number.isInteger(raw.status) && raw.status >= 0 && raw.status <= 599) {
    out.status = raw.status;
  }

  const contentType = cleanSingleLineText(raw.content_type, 128);
  if (contentType) out.content_type = contentType;

  if (Number.isInteger(raw.bytes) && raw.bytes >= 0) {
    out.bytes = raw.bytes;
  }

  if (typeof raw.duration_ms === "number" && Number.isFinite(raw.duration_ms) && raw.duration_ms >= 0) {
    out.duration_ms = Math.round(raw.duration_ms * 100) / 100;
  }

  const owaspApi = sanitizeFindingTag(raw.owasp_api, 48);
  if (owaspApi) out.owasp_api = owaspApi;

  const cwe = sanitizeFindingTag(raw.cwe, 48);
  if (cwe) out.cwe = cwe;

  if (object(raw.baseline_vs_probe)) {
    const bvp = {};
    const rawBvp = raw.baseline_vs_probe;
    for (const intKey of ["baseline_status", "probe_status"]) {
      if (Number.isInteger(rawBvp[intKey]) && rawBvp[intKey] >= 0 && rawBvp[intKey] <= 599) {
        bvp[intKey] = rawBvp[intKey];
      }
    }
    for (const bytesKey of ["baseline_bytes", "probe_bytes", "added_count", "removed_count", "changed_count"]) {
      if (Number.isInteger(rawBvp[bytesKey]) && rawBvp[bytesKey] >= 0) {
        bvp[bytesKey] = rawBvp[bytesKey];
      }
    }
    for (const listKey of ["added_keys", "removed_keys", "changed_keys"]) {
      const cleanedList = sanitizeKeyList(rawBvp[listKey]);
      if (cleanedList !== undefined) bvp[listKey] = cleanedList;
    }
    if (Object.keys(bvp).length > 0) {
      out.baseline_vs_probe = bvp;
    }
  }

  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Allowlist and sanitize access-comparison response rows (no secrets/bodies).
 * @param {unknown} raw
 * @returns {Array|undefined}
 */
export function sanitizeComparison(raw) {
  if (!Array.isArray(raw)) return undefined;
  const out = [];
  for (const item of raw.slice(0, 16)) {
    if (!object(item)) continue;
    const entry = {};
    const role = cleanSingleLineText(item.role, 32);
    if (role) entry.role = role;
    const method = cleanSingleLineText(item.method, 64);
    if (method) entry.method = method;
    const url = sanitizeNonSecretUrl(item.url);
    if (url) entry.url = url.slice(0, 512);
    if (Number.isInteger(item.status) && item.status >= 0 && item.status <= 599) {
      entry.status = item.status;
    }
    if (Number.isInteger(item.bytes) && item.bytes >= 0) {
      entry.bytes = item.bytes;
    }
    const sha256 = cleanSingleLineText(item.sha256, 128);
    if (sha256) entry.sha256 = sha256;
    if (Object.keys(entry).length > 0) out.push(entry);
  }
  return out.length > 0 ? out : undefined;
}

/**
 * Allowlist and sanitize OpenAPI spec summary metadata.
 * @param {unknown} raw
 * @returns {object|undefined}
 */
export function sanitizeSpecSummary(raw) {
  if (!object(raw)) return undefined;
  const out = {};
  for (const key of ["format", "spec_version", "title", "api_version"]) {
    if (typeof raw[key] === "string") {
      const trimmed = raw[key].trim();
      const cleaned = trimmed.includes("://") ? sanitizeNonSecretUrl(trimmed) || cleanSingleLineText(trimmed, 160) : cleanSingleLineText(trimmed, 160);
      if (cleaned) out[key] = cleaned.slice(0, 160);
    }
  }
  for (const intKey of ["path_count", "endpoint_count"]) {
    if (Number.isInteger(raw[intKey]) && raw[intKey] >= 0) {
      out[intKey] = raw[intKey];
    }
  }
  if (Array.isArray(raw.server_urls)) {
    const servers = raw.server_urls
      .slice(0, 16)
      .map((s) => {
        if (typeof s !== "string" || !s.trim()) return "";
        const trimmed = s.trim();
        if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
          return sanitizeNonSecretPath(trimmed, 256);
        }
        return sanitizeNonSecretUrl(trimmed).slice(0, 256);
      })
      .filter(Boolean);
    if (servers.length > 0) out.server_urls = servers;
  }
  if (Array.isArray(raw.version_prefixes)) {
    const prefixes = raw.version_prefixes
      .slice(0, 16)
      .map((p) => cleanSingleLineText(p, 64))
      .filter(Boolean);
    if (prefixes.length > 0) out.version_prefixes = prefixes;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Sanitize top-level HTTP method label for a check entry (e.g. "GET", "PUT", "GET/POST").
 * @param {unknown} raw
 * @returns {string}
 */
export function sanitizeCheckMethod(raw) {
  if (typeof raw !== "string") return "";
  return cleanSingleLineText(raw, 64).toUpperCase();
}

/**
 * Sanitize an array of check scenario outcomes, preserving detail and diagnostics.
 * @param {unknown} rawOutcomes
 * @returns {Array}
 */
export function sanitizeCheckOutcomes(rawOutcomes) {
  if (!Array.isArray(rawOutcomes)) return [];
  const outcomeLimit = Math.max(MAX_OUTCOMES, Object.keys(ACTIVE_SCENARIOS).length);
  const outcomes = [];
  for (const item of rawOutcomes) {
    if (!object(item)) continue;
    const scenario = typeof item.scenario === "string" && has(ACTIVE_SCENARIOS, item.scenario)
      ? item.scenario
      : "";
    if (!scenario) continue;
    const status = ["finding", "clear", "inconclusive", "error"].includes(item.status)
      ? item.status
      : "error";
    const detail = String(item.detail || "").slice(0, 240);
    const diag = sanitizeDiagnostics(item.diagnostics);
    outcomes.push({
      scenario,
      status,
      detail,
      ...(diag ? { diagnostics: diag } : {}),
    });
    if (outcomes.length >= outcomeLimit) break;
  }
  return outcomes;
}

/**
 * Format a compact single-line summary for a check outcome's diagnostics object.
 * @param {unknown} diag
 * @returns {string}
 */
export function formatDiagnosticsSummary(diag) {
  if (!object(diag)) return "";
  const parts = [];
  const reqTarget = [diag.method, diag.path].filter(Boolean).join(" ");
  if (reqTarget) parts.push(reqTarget);
  if (Number.isInteger(diag.status)) parts.push(`HTTP ${diag.status}`);
  if (diag.content_type) parts.push(diag.content_type);
  if (Number.isInteger(diag.bytes)) parts.push(`${diag.bytes} Б`);
  if (typeof diag.duration_ms === "number") parts.push(`${diag.duration_ms} мс`);
  const bvp = object(diag.baseline_vs_probe) ? diag.baseline_vs_probe : null;
  if (bvp) {
    const hasBase = Number.isInteger(bvp.baseline_status) || Number.isInteger(bvp.baseline_bytes);
    const hasProbe = Number.isInteger(bvp.probe_status) || Number.isInteger(bvp.probe_bytes);
    if (hasBase && hasProbe) {
      parts.push(`база ${bvp.baseline_status ?? "—"}→проба ${bvp.probe_status ?? "—"}`);
    }
    for (const [prefix, listKey, countKey] of [
      ["+keys", "added_keys", "added_count"],
      ["-keys", "removed_keys", "removed_count"],
      ["~keys", "changed_keys", "changed_count"],
    ]) {
      const list = Array.isArray(bvp[listKey]) ? bvp[listKey] : [];
      const total = Number.isInteger(bvp[countKey]) ? bvp[countKey] : list.length;
      if (list.length > 0) {
        parts.push(`${prefix}(${total}): ${list.slice(0, 5).join(", ")}`);
      } else if (total > 0) {
        parts.push(`${prefix}: ${total}`);
      }
    }
  }
  return parts.join(" · ");
}

/**
 * Build structured label/value rows for expandable diagnostics details UI and HTML exports.
 * @param {unknown} diag
 * @returns {Array<{label: string, value: string, mono?: boolean}>}
 */
export function buildDiagnosticsDetailItems(diag) {
  if (!object(diag)) return [];
  const rows = [];
  const reqTarget = [diag.method, diag.path].filter(Boolean).join(" ");
  if (reqTarget) rows.push({ label: "Запрос", value: reqTarget, mono: true });
  if (Number.isInteger(diag.status)) rows.push({ label: "HTTP-статус", value: String(diag.status), mono: true });
  else if (diag.status === null) rows.push({ label: "HTTP-статус", value: "нет ответа", mono: true });
  if (diag.content_type) rows.push({ label: "Content-Type", value: diag.content_type, mono: true });
  if (Number.isInteger(diag.bytes)) rows.push({ label: "Размер", value: `${diag.bytes} Б`, mono: true });
  if (typeof diag.duration_ms === "number") rows.push({ label: "Время", value: `${diag.duration_ms} мс`, mono: true });
  if (diag.owasp_api) rows.push({ label: "OWASP API", value: diag.owasp_api, mono: true });
  if (diag.cwe) rows.push({ label: "CWE", value: diag.cwe, mono: true });

  const bvp = object(diag.baseline_vs_probe) ? diag.baseline_vs_probe : null;
  if (bvp) {
    if (Number.isInteger(bvp.baseline_status) || Number.isInteger(bvp.baseline_bytes)) {
      rows.push({
        label: "Базовый ответ",
        value: `HTTP ${bvp.baseline_status ?? "—"} (${Number.isInteger(bvp.baseline_bytes) ? `${bvp.baseline_bytes} Б` : "—"})`,
        mono: true,
      });
    }
    if (Number.isInteger(bvp.probe_status) || Number.isInteger(bvp.probe_bytes)) {
      rows.push({
        label: "Пробный ответ",
        value: `HTTP ${bvp.probe_status ?? "—"} (${Number.isInteger(bvp.probe_bytes) ? `${bvp.probe_bytes} Б` : "—"})`,
        mono: true,
      });
    }
    for (const [label, listKey, countKey] of [
      ["Добавленные ключи", "added_keys", "added_count"],
      ["Удалённые ключи", "removed_keys", "removed_count"],
      ["Изменённые ключи", "changed_keys", "changed_count"],
    ]) {
      const list = Array.isArray(bvp[listKey]) ? bvp[listKey] : [];
      const total = Number.isInteger(bvp[countKey]) ? bvp[countKey] : list.length;
      if (list.length > 0) {
        const suffix = total > list.length ? ` (всего ${total})` : "";
        rows.push({ label, value: `${list.join(", ")}${suffix}`, mono: true });
      } else if (total > 0) {
        rows.push({ label, value: `${total} (сокращено)`, mono: true });
      }
    }
  }
  return rows;
}

/**
 * Format comparison observation summary string.
 * @param {unknown} comparison
 * @returns {string}
 */
function formatComparisonSummary(
  comparison,
  { includeMethod = true, roleFallbackPrefix = "", roleSeparator = ": " } = {}
) {
  if (!Array.isArray(comparison) || comparison.length === 0) return "";
  return comparison
    .map((item, idx) => {
      if (!object(item)) return "";
      const fallbackRole = roleFallbackPrefix
        ? `${roleFallbackPrefix} ${idx + 1}`
        : idx === 0
          ? "Владелец"
          : idx === 1
            ? "Вторая запись"
            : "Без авторизации";
      const role = item.role || fallbackRole;
      const method = includeMethod && item.method ? `${item.method} ` : "";
      const statusText = item.status ?? "—";
      const bytesText = Number.isInteger(item.bytes) ? ` (${item.bytes} Б)` : "";
      return `${role}${roleSeparator}${method}HTTP ${statusText}${bytesText}`;
    })
    .filter(Boolean)
    .join(" · ");
}

/**
 * Format OpenAPI spec summary string.
 * @param {unknown} specSummary
 * @returns {string}
 */
export function formatSpecSummaryText(specSummary) {
  if (!object(specSummary)) return "";
  const title = specSummary.title ? String(specSummary.title) : "OpenAPI";
  const ver = specSummary.api_version ? ` v${specSummary.api_version}` : "";
  const count = Number.isInteger(specSummary.endpoint_count) ? specSummary.endpoint_count : "—";
  return `OpenAPI: ${title}${ver} · endpoints: ${count}`;
}

/**
 * Normalize one comparison table entry into uniform display cells.
 * @param {object} entry
 * @param {number} [idx]
 * @returns {{role: string, method: string, url: string, statusText: string, bytesText: string, shaShort: string, shaFull: string}}
 */
function formatComparisonRowCells(entry, idx = 0) {
  const rec = object(entry) ? entry : {};
  const shaFull = typeof rec.sha256 === "string" ? rec.sha256 : "";
  return {
    role: rec.role || `Запись ${idx + 1}`,
    method: rec.method || "—",
    url: rec.url || "—",
    statusText: Number.isInteger(rec.status) ? String(rec.status) : "—",
    bytesText: Number.isInteger(rec.bytes) ? String(rec.bytes) : "—",
    shaShort: shaFull ? shaFull.slice(0, 12) : "—",
    shaFull,
  };
}

/**
 * Convert a sanitized OpenAPI spec_summary object into display label/value detail rows.
 * @param {unknown} specSummary
 * @returns {Array<{label: string, value: string, mono: boolean}>}
 */
function formatSpecSummaryDetailItems(specSummary) {
  if (!object(specSummary)) return [];
  const rows = [];
  if (specSummary.format) rows.push({ label: "Формат", value: String(specSummary.format), mono: true });
  if (specSummary.spec_version) {
    rows.push({ label: "Версия схемы", value: String(specSummary.spec_version), mono: true });
  }
  if (Number.isInteger(specSummary.path_count)) {
    rows.push({ label: "Путей", value: String(specSummary.path_count), mono: true });
  }
  if (Array.isArray(specSummary.version_prefixes) && specSummary.version_prefixes.length) {
    rows.push({
      label: "Префиксы версий",
      value: specSummary.version_prefixes.join(", "),
      mono: true,
    });
  }
  if (Array.isArray(specSummary.server_urls) && specSummary.server_urls.length) {
    rows.push({
      label: "Серверы",
      value: specSummary.server_urls.join(", "),
      mono: true,
    });
  }
  return rows;
}

export const COMPARISON_TABLE_HEADERS = ["Роль", "Метод", "URL", "HTTP", "Байт", "SHA-256"];

/**
 * Normalize one check outcome entry into uniform label, badge, tag, and diagnostics descriptors.
 * @param {unknown} rawOutcome
 * @returns {{scenario: string, scenarioLabel: string, status: unknown, statusMeta: {label: string, badgeCls: string}, detail: string, diagnostics: object|null, owaspApi: string, cwe: string}}
 */
export function formatOutcomeSummaryEntry(rawOutcome) {
  const item = object(rawOutcome) ? rawOutcome : {};
  const scenario = typeof item.scenario === "string" ? item.scenario : String(item.scenario || "");
  const diagnostics = sanitizeDiagnostics(item.diagnostics);
  return {
    scenario,
    scenarioLabel: ACTIVE_SCENARIOS[scenario] || scenario || "—",
    status: item.status,
    statusMeta: getAssessmentResultStatusMeta(item.status),
    detail: String(item.detail || ""),
    diagnostics,
    owaspApi: sanitizeFindingTag(diagnostics?.owasp_api || item.owasp_api || "", 48),
    cwe: sanitizeFindingTag(diagnostics?.cwe || item.cwe || "", 48),
  };
}

/**
 * Build uniform label and detail items for diagnostics disclosure rendering.
 * @param {unknown} diag
 * @returns {{summaryText: string, summarySuffix: string, items: Array<{label: string, value: string, mono: boolean}>}|null}
 */
export function formatDiagnosticsDetailsSpec(diag) {
  const items = buildDiagnosticsDetailItems(diag);
  if (!items.length) return null;
  const summarySuffix = formatDiagnosticsSummary(diag);
  return {
    summaryText: summarySuffix ? `Диагностика: ${summarySuffix}` : "Диагностика",
    summarySuffix,
    items,
  };
}

/**
 * Build uniform comparison summary headline and normalized table rows for DOM and HTML renderers.
 * @param {unknown} comparison
 * @param {object} [opts]
 * @returns {{summaryHeadline: string, tableTitle: string, headers: string[], rows: Array<object>}|null}
 */
export function formatComparisonDetailsSpec(comparison, opts = {}) {
  if (!Array.isArray(comparison) || comparison.length === 0) return null;
  return {
    summaryHeadline: formatComparisonSummary(comparison, opts),
    tableTitle: `Таблица сравнения ответов (${comparison.length})`,
    headers: COMPARISON_TABLE_HEADERS,
    rows: comparison.map((entry, idx) => formatComparisonRowCells(entry, idx)),
  };
}

/**
 * Build uniform OpenAPI spec_summary headline and metadata detail rows.
 * @param {unknown} specSummary
 * @returns {{headline: string, detailsTitle: string, items: Array<{label: string, value: string, mono: boolean}>}|null}
 */
export function formatSpecDetailsSpec(specSummary) {
  if (!object(specSummary)) return null;
  return {
    headline: formatSpecSummaryText(specSummary),
    detailsTitle: "Детали OpenAPI",
    items: formatSpecSummaryDetailItems(specSummary),
  };
}

/**
 * Format an `assessment_progress` payload into concise Russian progress status text.
 * @param {unknown} payload
 * @param {{includeMode?: boolean}} [opts]
 * @returns {string}
 */
export function formatAssessmentProgressText(payload, { includeMode = true } = {}) {
  if (!object(payload)) return "";
  const completed = Math.max(0, Number(payload.completed) || 0);
  const total = Math.max(0, Number(payload.total) || 0);
  const check = typeof payload.check === "string" ? payload.check.trim() : "";
  const checkLabel = check ? ACTIVE_SCENARIOS[check] || check : "";
  const findings = Math.max(0, Number(payload.findings_count) || 0);
  const requests = Math.max(0, Number(payload.requests) || 0);
  const mode = typeof payload.mode === "string" ? payload.mode.trim() : "";
  const counterText = total > 0 ? `${completed}/${total}` : `${completed}`;
  const prefix = includeMode && mode ? `(${mode}) ` : "";
  return `${prefix}${counterText}${checkLabel ? ` · ${checkLabel}` : ""} · запросов ${requests}, находок ${findings}`;
}

/**
 * Build a secret-redacted `/assessment` navigation URL preserving optional target URL, method, and mode.
 * @param {{url?: unknown, method?: unknown, mode?: unknown}} [opts]
 * @returns {string}
 */
export function buildAssessmentHandoffUrl({ url = "", method = "", mode = "", scanImport = "" } = {}) {
  const params = new URLSearchParams();
  const safeUrl = typeof url === "string" && url.trim() ? sanitizeNonSecretUrl(url.trim()) : "";
  if (safeUrl) params.set("url", safeUrl);
  const cleanMethod = String(method || "").trim().toUpperCase();
  if (HTTP_METHODS.includes(cleanMethod)) params.set("method", cleanMethod);
  const cleanMode = String(mode || "").trim().toLowerCase();
  if (["http", "active", "access", "api", "replay", "scan"].includes(cleanMode)) {
    params.set("mode", cleanMode);
  }
  const cleanScanImport = String(scanImport || "").trim();
  if (cleanScanImport) {
    params.set("scan_import", cleanScanImport);
  }
  const qs = params.toString();
  return qs ? `/assessment?${qs}` : "/assessment";
}

/**
 * Test whether a finding matches a free-text substring or `/regex/flags` filter safely.
 * @param {object} finding
 * @param {unknown} rawQuery
 * @returns {boolean}
 */
export function matchesFindingTextQuery(finding, rawQuery) {
  const q = String(rawQuery ?? "").trim();
  if (!q) return true;
  if (!object(finding)) return false;
  const fields = [
    finding.title,
    finding.rule,
    finding.evidence,
    finding.recommendation,
    finding.target_url,
    finding.method,
    finding.field,
    finding.cwe,
    finding.owasp_api,
  ]
    .filter((v) => typeof v === "string" && v)
    .join("\n");
  const regexMatch = q.match(/^\/(.{1,120})\/([ims]{0,3})$/);
  if (regexMatch) {
    try {
      const rx = new RegExp(regexMatch[1], regexMatch[2] || "i");
      return rx.test(fields);
    } catch {
      /* invalid user regex falls back cleanly to substring match */
    }
  }
  return fields.toLowerCase().includes(q.toLowerCase());
}

/**
 * Filter an asset's findings by severity, OWASP API tag, source, triage status, and text/regex query.
 * @param {Array<object>} findings
 * @param {string} assetId
 * @param {{severity?: string, owasp?: string, source?: string, status?: string, query?: string}} [filters]
 * @returns {Array<object>}
 */
export function filterAssessmentFindings(findings, assetId, filters = {}) {
  if (!Array.isArray(findings) || !assetId) return [];
  const sev = filters.severity || "all";
  const owasp = filters.owasp || "all";
  const source = filters.source || "all";
  const status = filters.status || "all";
  const query = filters.query || "";
  return findings.filter((item) => {
    if (!item || item.assetId !== assetId) return false;
    if (sev !== "all" && item.severity !== sev) return false;
    if (owasp !== "all" && item.owasp_api !== owasp) return false;
    if (source !== "all" && item.source !== source) return false;
    if (status !== "all" && item.status !== status) return false;
    if (query && !matchesFindingTextQuery(item, query)) return false;
    return true;
  });
}

/**
 * Strip credentials/fragments and mask sensitive query values from an HTTP(S) URL.
 * @param {string} rawUrl
 * @returns {string}
 */
export function sanitizeNonSecretUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return "";
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    parsed.username = "";
    parsed.password = "";
    parsed.hash = "";
    if (parsed.search) {
      const nextParams = new URLSearchParams();
      for (const [key, val] of parsed.searchParams.entries()) {
        nextParams.append(key, SECRET_QUERY_KEY_RE.test(key) ? "[REDACTED]" : val);
      }
      const serialized = nextParams.toString();
      parsed.search = serialized ? `?${serialized}` : "";
    }
    return parsed.href.slice(0, 2048);
  } catch {
    return "";
  }
}

/**
 * Normalize a target HTTP(S) URL for endpoint-aware finding deduplication.
 * @param {string} rawUrl
 * @returns {string}
 */
export function normalizeTargetUrlForDedup(rawUrl) {
  const safe = sanitizeNonSecretUrl(rawUrl);
  if (!safe) return "";
  try {
    const parsed = new URL(safe);
    return `${parsed.origin.toLowerCase()}${parsed.pathname}${parsed.search}`;
  } catch {
    return "";
  }
}

const EXPLICIT_SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-api-token",
  "x-access-token",
  "x-secret-key",
  "x-csrf-token",
  "x-xsrf-token",
  "private-token",
  "x-gitlab-token",
  "x-github-token",
  "api-secret",
]);

const SENSITIVE_HEADER_MARKER_RE =
  /api[-_]?key|apikey|auth|token|secret|cookie|session|passwd|password|passphrase|csrf|xsrf|credential|jwt|bearer|(?:^|[-_])pwd(?:$|[-_])/i;

function isSensitiveHeaderName(name) {
  const lower = String(name || "").trim().toLowerCase();
  if (!lower) return false;
  if (EXPLICIT_SENSITIVE_HEADER_NAMES.has(lower)) return true;
  return SENSITIVE_HEADER_MARKER_RE.test(lower);
}

/**
 * Strip sensitive Authorization/Cookie/API-key headers and query tokens from an HTTP/1.x raw request.
 * @param {string} raw
 * @returns {string}
 */
export function stripSecretsFromRawRequest(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  const sepMatch = raw.match(/\r?\n\r?\n/);
  const sepIdx = sepMatch ? sepMatch.index : -1;
  const head = sepIdx === -1 ? raw : raw.slice(0, sepIdx);
  const tail = sepIdx === -1 ? "" : raw.slice(sepIdx);
  const lines = head.split(/\r?\n/);
  const reqLine = lines[0] || "";
  const reqParts = reqLine.match(/^([A-Za-z]+)(\s+)(\S+)(\s+HTTP\/1\.[01])$/i);
  const safeReqLine = reqParts
    ? `${reqParts[1]}${reqParts[2]}${sanitizeNonSecretPath(reqParts[3], 2048) || reqParts[3]}${reqParts[4]}`
    : reqLine;
  const keptHeaders = [];
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon > 0) {
      const hdrName = line.slice(0, colon).trim();
      if (isSensitiveHeaderName(hdrName)) continue;
    }
    keptHeaders.push(line);
  }
  return [safeReqLine, ...keptHeaders].join("\n") + tail;
}

/**
 * Strip sensitive Authorization/Cookie/API-key entries from custom headers text (JSON or lines).
 * @param {string} raw
 * @returns {string}
 */
export function stripSecretsFromCustomHeaders(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  const trimmed = raw.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (object(parsed)) {
        const kept = {};
        for (const [k, v] of Object.entries(parsed)) {
          if (!isSensitiveHeaderName(k)) kept[k] = v;
        }
        return Object.keys(kept).length ? JSON.stringify(kept, null, 2) : "";
      }
    } catch {
      return "";
    }
  }
  const keptLines = [];
  for (const line of raw.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean) continue;
    const colon = clean.indexOf(":");
    if (colon > 0 && isSensitiveHeaderName(clean.slice(0, colon))) {
      continue;
    }
    keptLines.push(line);
  }
  return keptLines.join("\n");
}

/**
 * Extract the HTTP method from an HTTP/1.x raw request line, or empty string if unrecognized.
 * @param {string} raw
 * @returns {string}
 */
export function extractMethodFromRawRequest(raw) {
  const firstLine = String(raw || "").split(/\r?\n/, 1)[0].trim();
  const match = firstLine.match(/^(GET|POST|PUT|PATCH|DELETE)\s+\S+\s+HTTP\/1\.[01]$/i);
  return match ? match[1].toUpperCase() : "";
}

/**
 * Extract an HTTP(S) target URL from an HTTP/1.x raw request line and Host header when available.
 * @param {string} raw
 * @param {{defaultScheme?: string}} [opts]
 * @returns {string}
 */
export function extractUrlFromRawRequest(raw, { defaultScheme = "https" } = {}) {
  const text = String(raw || "");
  const firstLine = text.split(/\r?\n/, 1)[0].trim();
  const reqMatch = firstLine.match(/^(?:GET|POST|PUT|PATCH|DELETE)\s+(\S+)\s+HTTP\/1\.[01]$/i);
  if (!reqMatch) return "";
  const target = reqMatch[1];
  if (/^https?:\/\//i.test(target)) {
    try {
      const parsedAbs = new URL(target);
      if (parsedAbs.protocol === "http:" || parsedAbs.protocol === "https:") {
        return parsedAbs.href.slice(0, 2048);
      }
    } catch {
      return "";
    }
  }
  const hostMatch = text.match(/^host:\s*([^\r\n]+)/im);
  if (!hostMatch) return "";
  const hostVal = hostMatch[1].trim();
  if (!hostVal || /\s/.test(hostVal)) return "";
  const scheme = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::|$)/i.test(hostVal)
    ? "http"
    : defaultScheme === "http"
      ? "http"
      : "https";
  const pathPart = target.startsWith("/") ? target : `/${target}`;
  try {
    const parsed = new URL(`${scheme}://${hostVal}${pathPart}`);
    return parsed.href.slice(0, 2048);
  } catch {
    return "";
  }
}

function assignValidatedCustomHeader(out, rawName, rawVal) {
  const name = String(rawName ?? "").trim();
  const val = String(rawVal ?? "").trim();
  if (!/^[A-Za-z0-9-]+$/.test(name)) {
    throw new Error(`Некорректное имя заголовка: ${name || "(пустой)"}.`);
  }
  const lowerName = name.toLowerCase();
  if (FORBIDDEN_OBJECT_KEYS.has(lowerName)) {
    throw new Error(`Недопустимое имя заголовка: ${name}.`);
  }
  if (
    DISALLOWED_CUSTOM_HEADERS.has(lowerName) ||
    lowerName.startsWith("x-qwen-") ||
    lowerName.startsWith("proxy-")
  ) {
    throw new Error(`Заголовок ${name} запрещён для ручной подстановки.`);
  }
  if ([...val].some((ch) => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) > 126)) {
    throw new Error(`Некорректные символы в значении заголовка ${name}.`);
  }
  out[name] = val;
}

/**
 * Parse custom headers from either JSON object text or "Header-Name: Value" lines.
 * Rejects control characters, prototype keys, and hop-by-hop/smuggling/secret headers.
 * @param {string|Record<string, string>} raw
 * @returns {Record<string, string>}
 */
export function parseCustomHeadersInput(raw) {
  if (raw === null || raw === undefined) return {};
  if (object(raw)) {
    const out = {};
    for (const [k, v] of Object.entries(raw)) {
      assignValidatedCustomHeader(out, k, v);
    }
    return out;
  }
  if (typeof raw !== "string") {
    throw new Error("Дополнительные заголовки должны быть строкой.");
  }
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Дополнительные заголовки в формате JSON должны быть корректным объектом.");
    }
    if (!object(parsed)) {
      throw new Error("JSON дополнительных заголовков должен быть объектом.");
    }
    return parseCustomHeadersInput(parsed);
  }
  const out = {};
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) {
      throw new Error("Укажите каждый заголовок в формате «Name: Value».");
    }
    assignValidatedCustomHeader(out, line.slice(0, colon), line.slice(colon + 1));
  }
  return out;
}

/**
 * Extract target, mutation, and private-IP bullet entries from SCOPE.md text.
 * @param {string} scopeText
 * @returns {{targets: string[], mutations: string[], privateIps: string[]}}
 */
export function parseScopeSections(scopeText) {
  const sections = { targets: [], mutations: [], privateIps: [] };
  if (typeof scopeText !== "string" || !scopeText) return sections;
  let current = "";
  for (const rawLine of scopeText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("## ")) {
      const heading = line.toLowerCase().replace(/\s+/g, " ");
      if (heading === "## разрешённые цели" || heading === "## allowed targets") {
        current = "targets";
      } else if (heading === "## разрешённые изменения" || heading === "## allowed mutations") {
        current = "mutations";
      } else if (heading === "## разрешённые локальные адреса" || heading === "## allow private ips") {
        current = "privateIps";
      } else {
        current = "";
      }
      continue;
    }
    if (current && line.startsWith("- ")) {
      const entry = line.slice(2).trim();
      if (entry) sections[current].push(entry);
    }
  }
  return sections;
}

/**
 * Extract and validate strictly non-secret retest metadata for a finding record.
 * @param {object} item
 * @param {object|null} [payload]
 * @returns {object}
 */
export function buildFindingRetestMeta(item, payload = null) {
  const meta = {};
  const rawTarget = item?.target_url || payload?.url || "";
  const safeTarget = sanitizeNonSecretUrl(rawTarget);
  if (safeTarget) meta.target_url = safeTarget;

  const rawMethod =
    item?.method ||
    (payload?.raw_request ? extractMethodFromRawRequest(payload.raw_request) : "") ||
    payload?.request_method ||
    (payload?.mode === "api" && Array.isArray(payload?.checks)
      ? payload.checks.some((c) => c === "nosql_operator" || c === "mass_assignment")
        ? "POST"
        : "GET"
      : "");
  const method = String(rawMethod || "").trim().toUpperCase();
  if (method && HTTP_METHODS.includes(method)) {
    meta.method = method;
  }

  const rawField = item?.field ?? payload?.field ?? "";
  if (typeof rawField === "string" && rawField.trim() && rawField.trim().length <= 64) {
    meta.field = rawField.trim();
  }

  const rawParam = item?.parameter ?? payload?.parameter ?? "";
  if (typeof rawParam === "string" && rawParam.trim() && rawParam.trim().length <= 64) {
    meta.parameter = rawParam.trim();
  }

  const rawLoc = item?.parameter_location ?? payload?.parameter_location ?? "";
  if (rawLoc === "query" || rawLoc === "form" || rawLoc === "json") {
    meta.parameter_location = rawLoc;
  }

  const rawAccessKind = item?.access_kind ?? payload?.access_kind ?? "";
  if (rawAccessKind === "object" || rawAccessKind === "function") {
    meta.access_kind = rawAccessKind;
  }

  const safeOtherUrl = sanitizeNonSecretUrl(item?.other_url || payload?.other_url || "");
  if (safeOtherUrl) meta.other_url = safeOtherUrl;

  if (typeof item?.include_unauth === "boolean") {
    if (item.include_unauth) meta.include_unauth = true;
  } else if (payload?.include_unauth === true) {
    meta.include_unauth = true;
  }

  const rawChecks = Array.isArray(item?.checks)
    ? item.checks
    : Array.isArray(payload?.checks)
      ? payload.checks
      : [];
  const cleanChecks = rawChecks
    .filter((c) => typeof c === "string" && c.trim() && c.trim().length <= 64)
    .map((c) => c.trim())
    .slice(0, MAX_OUTCOMES);
  if (cleanChecks.length > 0) meta.checks = cleanChecks;

  const owaspApi = sanitizeFindingTag(item?.owasp_api, 48);
  if (owaspApi) meta.owasp_api = owaspApi;

  const cwe = sanitizeFindingTag(item?.cwe, 48);
  if (cwe) meta.cwe = cwe;

  return meta;
}

/**
 * Build a deduplication key for findings that distinguishes endpoints and HTTP methods.
 * @param {object} item
 * @returns {string}
 */
export function buildFindingDedupKey(item) {
  return JSON.stringify([
    String(item?.source || ""),
    String(item?.rule || ""),
    String(item?.title || ""),
    String(item?.evidence || ""),
    String(item?.method || "").trim().toUpperCase(),
    normalizeTargetUrlForDedup(item?.target_url || ""),
  ]);
}

/**
 * Merge server-provided assessment catalog labels and rules into frontend maps.
 * @param {unknown} catalog
 * @returns {object|null}
 */
export function applyAssessmentCatalog(catalog) {
  if (!object(catalog)) return null;
  const isSafeKey = (key) =>
    typeof key === "string" &&
    Boolean(key.trim()) &&
    !FORBIDDEN_OBJECT_KEYS.has(key.trim().toLowerCase());
  const registerItems = (items, { isApi = false } = {}) => {
    if (!Array.isArray(items)) return;
    for (const entry of items) {
      let id = "";
      let label = "";
      if (typeof entry === "string" && /^[a-z0-9_]{1,64}$/.test(entry)) {
        id = entry;
      } else if (object(entry) && typeof entry.id === "string" && /^[a-z0-9_]{1,64}$/.test(entry.id)) {
        id = entry.id;
        if (typeof entry.label === "string" && entry.label.trim()) {
          label = entry.label.trim().slice(0, 120);
        }
      }
      if (!isSafeKey(id)) continue;
      if (label) ACTIVE_SCENARIOS[id] = label;
      else if (!has(ACTIVE_SCENARIOS, id)) ACTIVE_SCENARIOS[id] = id;
      if (isApi && !API_CHECKS.includes(id)) API_CHECKS.push(id);
    }
  };
  registerItems(catalog.http?.scenarios);
  registerItems(catalog.api?.checks, { isApi: true });

  const labelSources = [
    catalog.labels,
    catalog.scenario_labels,
    catalog.check_labels,
    catalog.http?.labels,
    catalog.api?.labels,
  ];
  for (const map of labelSources) {
    if (!object(map)) continue;
    for (const [id, label] of Object.entries(map)) {
      if (
        isSafeKey(id) &&
        /^[a-z0-9_]{1,64}$/.test(id) &&
        typeof label === "string" &&
        label.trim()
      ) {
        ACTIVE_SCENARIOS[id] = label.trim().slice(0, 120);
      }
    }
  }

  if (object(catalog.retest_rules)) {
    for (const [rule, scenario] of Object.entries(catalog.retest_rules)) {
      if (
        isSafeKey(rule) &&
        typeof scenario === "string" &&
        isSafeKey(scenario) &&
        has(ACTIVE_SCENARIOS, scenario)
      ) {
        RETEST_SCENARIOS[rule.trim()] = scenario;
      }
    }
  }
  if (object(catalog.api?.rules)) {
    for (const [checkName, ruleIds] of Object.entries(catalog.api.rules)) {
      if (!isSafeKey(checkName) || !has(ACTIVE_SCENARIOS, checkName) || !Array.isArray(ruleIds)) continue;
      for (const rule of ruleIds) {
        if (isSafeKey(rule)) {
          RETEST_SCENARIOS[rule.trim()] = checkName;
        }
      }
    }
  }
  return catalog;
}

/**
 * Map a recorded active finding rule ID to its re-test scenario name.
 * @param {string} rule
 * @returns {string}
 */
export function getRetestScenario(rule) {
  return has(RETEST_SCENARIOS, rule) ? RETEST_SCENARIOS[rule] : "";
}

/**
 * Return localized label and badge CSS class for a check outcome status.
 * @param {string} status
 * @returns {{label: string, badgeCls: string}}
 */
export function getAssessmentResultStatusMeta(status) {
  return has(ASSESSMENT_RESULT_STATUSES, status)
    ? ASSESSMENT_RESULT_STATUSES[status]
    : { label: String(status || "—"), badgeCls: "badge-neutral" };
}

/**
 * Validate and normalize an exported/persisted v1 assessment report object.
 * @param {unknown} data
 * @returns {{version: number, assets: Array, findings: Array, checks: Array}}
 */
export function checkedReport(data) {
  const invalid = () => {
    throw new Error("Повреждённый или неподдерживаемый отчёт аудита версии 1.");
  };
  if (
    !object(data) ||
    data.version !== 1 ||
    !Array.isArray(data.assets) ||
    !Array.isArray(data.findings) ||
    !Array.isArray(data.checks) ||
    data.assets.length > MAX_ASSETS ||
    data.findings.length > MAX_FINDINGS ||
    data.checks.length > MAX_CHECKS
  ) {
    invalid();
  }

  const assetIds = new Set();
  const assets = data.assets.map((item) => {
    if (!object(item)) invalid();
    const { id, name, scope } = item;
    if (!validText(id, 64, true) || assetIds.has(id) || !validText(name, 160, true) || !validText(scope, 600)) {
      invalid();
    }
    assetIds.add(id);
    return { id, name, scope };
  });
  const findingIds = new Set();
  const findings = data.findings.map((item) => {
    if (!object(item)) invalid();
    const { id, assetId, source, rule, severity, title, evidence, recommendation, status, updatedAt } = item;
    if (
      !validText(id, 64, true) ||
      findingIds.has(id) ||
      !assetIds.has(assetId) ||
      !has(SOURCES, source) ||
      !validText(rule, 160, true) ||
      !has(SEVERITIES, severity) ||
      !validText(title, 180, true) ||
      !validText(evidence, 1400, true) ||
      !validText(recommendation, 800) ||
      !has(STATUSES, status) ||
      !validDate(updatedAt)
    ) {
      invalid();
    }
    if (item.target_url !== undefined && !validText(item.target_url, 2048)) invalid();
    if (item.other_url !== undefined && !validText(item.other_url, 2048)) invalid();
    if (item.method !== undefined && !validText(item.method, 16)) invalid();
    if (item.field !== undefined && !validText(item.field, 64)) invalid();
    if (item.parameter !== undefined && !validText(item.parameter, 64)) invalid();
    if (item.parameter_location !== undefined && !validText(item.parameter_location, 16)) invalid();
    if (item.access_kind !== undefined && !validText(item.access_kind, 16)) invalid();
    if (item.include_unauth !== undefined && typeof item.include_unauth !== "boolean") invalid();
    if (item.owasp_api !== undefined && item.owasp_api !== null && !validText(item.owasp_api, 48)) invalid();
    if (item.cwe !== undefined && item.cwe !== null && !validText(item.cwe, 48)) invalid();
    if (
      item.checks !== undefined &&
      (!Array.isArray(item.checks) ||
        item.checks.length > MAX_OUTCOMES ||
        item.checks.some((c) => !validText(c, 64, true)))
    ) {
      invalid();
    }
    findingIds.add(id);
    const meta = buildFindingRetestMeta(item);
    return {
      id,
      assetId,
      source,
      rule,
      severity,
      title,
      evidence,
      recommendation,
      status,
      updatedAt,
      ...meta,
    };
  });
  const outcomeLimit = Math.max(MAX_OUTCOMES, Object.keys(ACTIVE_SCENARIOS).length);
  const checks = data.checks.map((item) => {
    if (!object(item)) invalid();
    const { assetId, kind, at, count, summary = "", outcomes = [] } = item;
    if (
      !assetIds.has(assetId) ||
      !has(CHECKS, kind) ||
      !validDate(at) ||
      !Number.isInteger(count) ||
      count < 0 ||
      count > MAX_FINDINGS ||
      !validText(summary, 300) ||
      !Array.isArray(outcomes) ||
      outcomes.length > outcomeLimit ||
      (kind !== "active" && outcomes.length > 0)
    ) {
      invalid();
    }
    if (item.method !== undefined && item.method !== null && !validText(item.method, 64)) invalid();
    if (
      item.comparison !== undefined &&
      item.comparison !== null &&
      (!Array.isArray(item.comparison) ||
        item.comparison.length > 16 ||
        item.comparison.some((entry) => !object(entry)))
    ) {
      invalid();
    }
    if (item.spec_summary !== undefined && item.spec_summary !== null && !object(item.spec_summary)) {
      invalid();
    }
    const safeOutcomes = outcomes.map((result) => {
      if (
        !object(result) ||
        !has(ACTIVE_SCENARIOS, result.scenario) ||
        !["finding", "clear", "inconclusive", "error"].includes(result.status) ||
        !validText(result.detail, 240)
      ) {
        invalid();
      }
      if (result.diagnostics !== undefined && result.diagnostics !== null) {
        if (!object(result.diagnostics)) invalid();
        if (
          result.diagnostics.baseline_vs_probe !== undefined &&
          result.diagnostics.baseline_vs_probe !== null &&
          !object(result.diagnostics.baseline_vs_probe)
        ) {
          invalid();
        }
      }
      const diag = sanitizeDiagnostics(result.diagnostics);
      return {
        scenario: result.scenario,
        status: result.status,
        detail: result.detail,
        ...(diag ? { diagnostics: diag } : {}),
      };
    });
    const method = sanitizeCheckMethod(item.method);
    const comparison = sanitizeComparison(item.comparison);
    const specSummary = sanitizeSpecSummary(item.spec_summary);
    return {
      assetId,
      kind,
      at,
      count,
      summary,
      outcomes: safeOutcomes,
      ...(method ? { method } : {}),
      ...(comparison ? { comparison } : {}),
      ...(specSummary ? { spec_summary: specSummary } : {}),
    };
  });
  return { version: 1, assets, findings, checks };
}

/**
 * Parse SARIF 2.1.0 JSON into normalized assessment finding entries.
 * @param {unknown} data
 * @returns {Array}
 */
export function sarifFindings(data) {
  if (!object(data) || data.version !== "2.1.0" || !Array.isArray(data.runs)) {
    throw new Error("Ожидается отчёт SARIF версии 2.1.0.");
  }
  const levels = { error: "high", warning: "medium", note: "low", none: "info" };
  const findings = [];
  for (const run of data.runs) {
    if (!object(run) || (run.results !== undefined && !Array.isArray(run.results))) {
      throw new Error("Некорректный список результатов SARIF.");
    }
    const ruleTags = new Map();
    if (Array.isArray(run.tool?.driver?.rules)) {
      for (const descriptor of run.tool.driver.rules) {
        if (object(descriptor) && typeof descriptor.id === "string" && Array.isArray(descriptor.properties?.tags)) {
          ruleTags.set(descriptor.id, descriptor.properties.tags);
        }
      }
    }
    for (const result of run.results || []) {
      if (["pass", "notApplicable"].includes(result?.kind)) continue;
      const description = result?.message?.text || result?.message?.markdown;
      if (typeof description !== "string" || !description.trim()) {
        throw new Error("В результате SARIF отсутствует текст находки.");
      }
      const rule = typeof result.ruleId === "string" ? result.ruleId.trim().slice(0, 160) || "SARIF" : "SARIF";
      const region = result.locations?.[0]?.physicalLocation?.region;
      const line = Number.isSafeInteger(region?.startLine) && region.startLine > 0 ? `Строка ${region.startLine}. ` : "";
      const props = object(result.properties) ? result.properties : {};
      const tags = [
        ...(Array.isArray(props.tags) ? props.tags : []),
        ...(ruleTags.get(rule) || []),
      ].filter((t) => typeof t === "string");
      const owaspApi =
        sanitizeFindingTag(props.owasp_api, 48) ||
        sanitizeFindingTag(tags.find((t) => /^API\d+:\d{4}$/i.test(t.trim())), 48);
      const cwe =
        sanitizeFindingTag(props.cwe, 48) ||
        sanitizeFindingTag(tags.find((t) => /^CWE-\d+$/i.test(t.trim())), 48);
      const recommendation =
        typeof props.recommendation === "string" ? props.recommendation.trim().slice(0, 800) : "";
      const rawUri =
        typeof props.target_url === "string" && props.target_url.trim()
          ? props.target_url
          : result.locations?.[0]?.physicalLocation?.artifactLocation?.uri || "";
      const targetUrl = sanitizeNonSecretUrl(rawUri);
      const rawMethod = sanitizeCheckMethod(props.method || "");
      const method = rawMethod && HTTP_METHODS.includes(rawMethod) ? rawMethod : "";
      const propSeverity =
        typeof props.severity === "string" && has(SEVERITIES, props.severity.trim().toLowerCase())
          ? props.severity.trim().toLowerCase()
          : "";
      findings.push({
        rule,
        title: description.trim().split(/\r?\n/, 1)[0].slice(0, 180),
        severity: propSeverity || (has(levels, result.level) ? levels[result.level] : "medium"),
        evidence: (line + description.trim()).slice(0, 1400),
        recommendation,
        ...(targetUrl ? { target_url: targetUrl } : {}),
        ...(method ? { method } : {}),
        ...(owaspApi ? { owasp_api: owaspApi } : {}),
        ...(cwe ? { cwe } : {}),
      });
      if (findings.length > MAX_FINDINGS) {
        throw new Error(`Импорт ограничен ${MAX_FINDINGS} находками.`);
      }
    }
  }
  return findings;
}

/**
 * Validate and normalize request delay (0..2000 ms integer) for active/access checks.
 * @param {string|number} raw
 * @returns {number}
 */
export function parseQueueDelayMs(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return 0;
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < 0 || num > 2000) {
    throw new Error("Пауза между запросами должна быть от 0 до 2000 мс.");
  }
  return num;
}

/**
 * Prepare the active, access, or API check form to re-test an existing finding without leaking state on errors.
 * @param {object} opts
 * @returns {{ok: boolean, reason?: string, error?: string, scenario?: string, formName?: string}}
 */
export function prepareRetestForm({
  finding,
  urlEl,
  methodEl = null,
  parameterEl = null,
  fieldEl = null,
  accessKindEl = null,
  otherUrlEl = null,
  includeUnauthEl = null,
  rawEl = null,
  bodyEl = null,
  jsonBodyEl = null,
  customHeadersEl = null,
  readbackUrlEl = null,
  formEl,
  busy = false,
}) {
  if (busy) return { ok: false, reason: "busy" };
  const scenario = finding?.source === "active" ? getRetestScenario(finding.rule) : "";
  if (!scenario) return { ok: false, reason: "unsupported" };
  const isApi = String(finding.rule || "").startsWith("api.");
  const isAccess = !isApi && scenario === "access";
  const formName = isApi ? "api" : isAccess ? "access" : "active";

  const currentUrl = String(urlEl?.value || "").trim();
  if (currentUrl && typeof urlEl?.checkValidity === "function" && !urlEl.checkValidity()) {
    return {
      ok: false,
      reason: "invalid-url",
      formName,
      error: "Укажите корректный HTTP(S) URL для повторной проверки.",
    };
  }
  const targetUrl = sanitizeNonSecretUrl(finding?.target_url || "");
  if (!currentUrl && !targetUrl) {
    return {
      ok: false,
      reason: "missing-url",
      formName,
      error: "Укажите URL для повторной проверки.",
    };
  }
  if (targetUrl && urlEl) {
    urlEl.value = targetUrl;
  }
  if (typeof urlEl?.checkValidity === "function" && !urlEl.checkValidity()) {
    return {
      ok: false,
      reason: "invalid-url",
      formName,
      error: "Укажите корректный HTTP(S) URL для повторной проверки.",
    };
  }

  if (rawEl) rawEl.value = "";
  if (bodyEl) bodyEl.value = "";
  if (jsonBodyEl) jsonBodyEl.value = "";
  if (customHeadersEl) customHeadersEl.value = "";
  if (readbackUrlEl) readbackUrlEl.value = "";

  const findingMethod = String(finding?.method || "").trim().toUpperCase();
  if (!isApi && !isAccess) {
    if (methodEl) {
      if (GET_ONLY_SCENARIOS.has(scenario) && !String(methodEl.value || "").startsWith("GET:")) {
        methodEl.value = "GET:query";
        if (typeof methodEl.dispatchEvent === "function" && typeof Event === "function") {
          methodEl.dispatchEvent(new Event("change"));
        }
      } else if (findingMethod && !GET_ONLY_SCENARIOS.has(scenario)) {
        const loc = finding?.parameter_location || (findingMethod === "GET" ? "query" : "json");
        const candidate = `${findingMethod}:${loc}`;
        const rawOptions = methodEl.options || methodEl.children;
        const options = rawOptions ? Array.from(rawOptions) : [];
        const matched =
          options.find((opt) => opt.value === candidate)?.value ||
          options.find((opt) => String(opt.value || "").startsWith(`${findingMethod}:`))?.value ||
          "";
        if (matched && methodEl.value !== matched) {
          methodEl.value = matched;
          if (typeof methodEl.dispatchEvent === "function" && typeof Event === "function") {
            methodEl.dispatchEvent(new Event("change"));
          }
        }
      }
    }
    if (parameterEl) {
      parameterEl.value = finding?.parameter ? String(finding.parameter) : "";
    }
  } else if (isApi) {
    if (methodEl && findingMethod && HTTP_METHODS.includes(findingMethod)) {
      methodEl.value = findingMethod;
      if (typeof methodEl.dispatchEvent === "function" && typeof Event === "function") {
        methodEl.dispatchEvent(new Event("change"));
      }
    }
    if (fieldEl) {
      fieldEl.value = finding?.field ? String(finding.field) : "";
    }
  } else if (isAccess) {
    const desiredKind =
      finding?.access_kind ||
      (finding.rule === "active.function-access" ? "function" : "object");
    if (accessKindEl && (desiredKind === "object" || desiredKind === "function")) {
      accessKindEl.value = desiredKind;
    }
    if (methodEl && findingMethod && HTTP_METHODS.includes(findingMethod)) {
      methodEl.value = findingMethod;
      if (typeof methodEl.dispatchEvent === "function" && typeof Event === "function") {
        methodEl.dispatchEvent(new Event("change"));
      }
    }
    if (otherUrlEl) {
      otherUrlEl.value = finding?.other_url ? sanitizeNonSecretUrl(finding.other_url) : "";
    }
    if (includeUnauthEl) {
      includeUnauthEl.checked = typeof finding?.include_unauth === "boolean" ? finding.include_unauth : false;
    }
  }

  if (!isAccess) {
    const selector = isApi ? 'input[name="api-check"]' : 'input[name="scenario"]';
    for (const input of formEl?.querySelectorAll(selector) || []) {
      input.checked = !input.disabled && input.value === scenario;
    }
  }
  return { ok: true, scenario, formName };
}

/**
 * Read a bounded text File object.
 * @param {File} file
 * @param {number} limit
 * @returns {Promise<string>}
 */
export async function readFileText(file, limit) {
  if (file.size > limit) throw new Error(`Выберите файл размером до ${limit / 1024} КиБ.`);
  return file.text();
}

/**
 * Read and JSON-parse a bounded File object (stripping optional UTF-8 BOM).
 * @param {File} file
 * @param {number} limit
 * @returns {Promise<unknown>}
 */
export async function readJsonFile(file, limit = MAX_REPORT_BYTES) {
  const content = await readFileText(file, limit);
  try {
    return JSON.parse(content.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error("Файл должен содержать корректный JSON.");
  }
}

/**
 * Locate an existing assessment asset matching a target HTTP(S) URL origin or host.
 * @param {Array<{id: string, name: string}>} assets
 * @param {string} rawUrl
 * @param {string} [preferredAssetId]
 * @returns {{id: string, name: string}|null}
 */
export function findMatchingAsset(assets, rawUrl, preferredAssetId = "") {
  if (!Array.isArray(assets) || typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;

  const targetOrigin = parsed.origin.toLowerCase();
  const targetHost = parsed.host.toLowerCase();
  const targetHostname = parsed.hostname.toLowerCase();

  const matchesOrigin = (asset) => {
    const name = String(asset?.name || "").trim();
    if (!/^https?:\/\//i.test(name)) return false;
    try {
      return new URL(name).origin.toLowerCase() === targetOrigin;
    } catch {
      return false;
    }
  };
  const matchesHost = (asset) => {
    const cleaned = String(asset?.name || "").trim().toLowerCase().replace(/\/+$/, "");
    if (!cleaned) return false;
    if (cleaned === targetHost) return true;
    return !parsed.port && cleaned === targetHostname;
  };

  if (preferredAssetId) {
    const preferred = assets.find((a) => a && a.id === preferredAssetId);
    if (preferred && (matchesOrigin(preferred) || matchesHost(preferred))) {
      return preferred;
    }
  }
  return assets.find(matchesOrigin) || assets.find(matchesHost) || null;
}

/**
 * Normalize a sanitized `assessment_finished` SSE payload into report findings & check entry data.
 * @param {object} payload
 * @returns {object|null}
 */
export function normalizeChatAssessmentEvent(payload) {
  if (!object(payload)) return null;
  let parsedUrl = null;
  if (typeof payload.url === "string" && payload.url.trim()) {
    try {
      const candidate = new URL(payload.url.trim());
      if (candidate.protocol === "http:" || candidate.protocol === "https:") {
        parsedUrl = candidate;
      }
    } catch {
      parsedUrl = null;
    }
  }

  const outcomes = sanitizeCheckOutcomes(payload.results);

  const rawFindings = Array.isArray(payload.findings) ? payload.findings : [];
  const method = sanitizeCheckMethod(payload.method || payload.request_method);
  const mode = typeof payload.mode === "string" ? payload.mode : "http";
  const basePayloadMeta = {
    url: parsedUrl ? parsedUrl.href : "",
    mode,
    request_method: method,
    parameter: payload.parameter,
    parameter_location: payload.parameter_location,
    field: payload.field,
    access_kind: payload.access_kind,
    other_url: payload.other_url,
    include_unauth: payload.include_unauth,
    checks: payload.checks,
  };
  const findings = [];
  for (const item of rawFindings) {
    if (!object(item)) continue;
    const rule = String(item.rule || "active.chat").trim().slice(0, 160) || "active.chat";
    const severity = has(SEVERITIES, item.severity) ? item.severity : "info";
    const title = String(item.title || rule).trim().slice(0, 180) || rule;
    const evidence = String(item.evidence || title).trim().slice(0, 1400) || title;
    const recommendation = String(item.recommendation || "").trim().slice(0, 800);
    const meta = buildFindingRetestMeta(item, basePayloadMeta);
    findings.push({ rule, severity, title, evidence, recommendation, ...meta });
  }

  const requests = Number.isInteger(payload.requests) && payload.requests >= 0 ? payload.requests : 0;
  const selectedNames =
    mode === "access"
      ? [payload.access_kind === "function" ? "Сравнение функции (BFLA)" : "Сравнение объекта (BOLA)"]
      : (mode === "api" ? payload.checks : payload.scenarios);
  const labelNames = Array.isArray(selectedNames) && selectedNames.length
    ? selectedNames.map((item) => (has(ACTIVE_SCENARIOS, item) ? ACTIVE_SCENARIOS[item] : String(item)))
    : outcomes.map((item) => ACTIVE_SCENARIOS[item.scenario] || item.scenario);
  const targetLabel = parsedUrl ? `${parsedUrl.origin}${parsedUrl.pathname}` : "chat";
  const summary = `${`Чат · ${targetLabel}`.slice(0, 170)}; ${labelNames.join(", ").slice(0, 100)}; запросов: ${requests}`.slice(0, 300);
  const at = validDate(payload.timestamp) ? payload.timestamp : new Date().toISOString();
  const comparison = sanitizeComparison(payload.comparison);
  const specSummary = sanitizeSpecSummary(payload.spec_summary);

  return {
    origin: parsedUrl ? parsedUrl.origin : "",
    url: parsedUrl ? parsedUrl.href : "",
    at,
    summary,
    outcomes,
    findings,
    requests,
    ...(method ? { method } : {}),
    ...(comparison ? { comparison } : {}),
    ...(specSummary ? { spec_summary: specSummary } : {}),
  };
}
