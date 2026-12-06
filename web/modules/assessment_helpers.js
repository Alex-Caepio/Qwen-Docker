import {
  buildApiError,
  buildApiHeaders,
  captureCsrfToken,
  getAuthToken,
  getCsrfToken,
  readJsonResponse,
} from "./transport.js";

export const STORAGE_KEY = "qwen-ui-assessment-v1";
export const MAX_REPORT_BYTES = 4 * 1024 * 1024;
export const MAX_ASSETS = 40;
export const MAX_FINDINGS = 400;
export const MAX_CHECKS = 300;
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
  json_exposure: "Чувствительные поля JSON",
  graphql_schema: "GraphQL introspection",
  jwt_none: "JWT alg=none",
  nosql_operator: "NoSQL-оператор",
  mass_assignment: "Массовое назначение",
};
export const RETEST_SCENARIOS = {
  "active.csp": "headers",
  "active.frame": "headers",
  "active.nosniff": "headers",
  "active.cors": "cors",
  "active.reflection": "reflection",
  "active.redirect": "redirect",
  "active.sql-error": "sql_error",
  "active.header-injection": "header_injection",
  "active.template": "template",
  "active.trace": "trace",
  "api.sensitive-fields": "json_exposure",
  "api.graphql-introspection": "graphql_schema",
  "api.jwt-none": "jwt_none",
  "api.nosql-operator": "nosql_operator",
  "api.mass-assignment": "mass_assignment",
};
export const GET_ONLY_SCENARIOS = new Set(["headers", "cors", "trace"]);

const has = (map, key) => typeof key === "string" && Object.hasOwn(map, key);
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const validText = (value, limit, required = false) =>
  typeof value === "string" && value.length <= limit && (!required || Boolean(value.trim()));
const validDate = (value) =>
  typeof value === "string" &&
  value.length === 24 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value));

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
    findingIds.add(id);
    return { id, assetId, source, rule, severity, title, evidence, recommendation, status, updatedAt };
  });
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
      outcomes.length > 8 ||
      (kind !== "active" && outcomes.length > 0)
    ) {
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
      return { scenario: result.scenario, status: result.status, detail: result.detail };
    });
    return { assetId, kind, at, count, summary, outcomes: safeOutcomes };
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
    for (const result of run.results || []) {
      if (["pass", "notApplicable"].includes(result?.kind)) continue;
      const description = result?.message?.text || result?.message?.markdown;
      if (typeof description !== "string" || !description.trim()) {
        throw new Error("В результате SARIF отсутствует текст находки.");
      }
      const rule = typeof result.ruleId === "string" ? result.ruleId.trim().slice(0, 160) || "SARIF" : "SARIF";
      const region = result.locations?.[0]?.physicalLocation?.region;
      const line = Number.isSafeInteger(region?.startLine) && region.startLine > 0 ? `Строка ${region.startLine}. ` : "";
      findings.push({
        rule,
        title: description.trim().split(/\r?\n/, 1)[0].slice(0, 180),
        severity: has(levels, result.level) ? levels[result.level] : "medium",
        evidence: (line + description.trim()).slice(0, 1400),
        recommendation: "",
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
  const [request_method = "GET", parameter_location = "query"] = String(methodValue || "GET:query").split(":");
  return {
    url: String(url || ""),
    request_method,
    parameter_location,
    parameter: String(parameter || "").trim(),
    body: String(body ?? ""),
    raw_request: String(rawRequest ?? ""),
    scenarios: Array.isArray(scenarios) ? [...scenarios] : [],
    authorization: String(authorization ?? ""),
    cookie: String(cookie ?? ""),
    delay_ms: parseQueueDelayMs(delayMs),
  };
}

/**
 * Prepare the active or API check form to re-test an existing finding without leaking state on errors.
 * @param {object} opts
 * @returns {{ok: boolean, reason?: string, error?: string, scenario?: string, formName?: string}}
 */
export function prepareRetestForm({ finding, urlEl, methodEl = null, formEl, busy = false }) {
  if (busy) return { ok: false, reason: "busy" };
  const scenario = finding?.source === "active" ? getRetestScenario(finding.rule) : "";
  if (!scenario) return { ok: false, reason: "unsupported" };
  const isApi = String(finding.rule || "").startsWith("api.");
  const formName = isApi ? "api" : "active";

  const urlValue = String(urlEl?.value || "").trim();
  if (!urlValue) {
    return {
      ok: false,
      reason: "missing-url",
      formName,
      error: "Укажите URL для повторной проверки.",
    };
  }
  if (typeof urlEl?.checkValidity === "function" && !urlEl.checkValidity()) {
    return {
      ok: false,
      reason: "invalid-url",
      formName,
      error: "Укажите корректный HTTP(S) URL для повторной проверки.",
    };
  }

  if (!isApi && GET_ONLY_SCENARIOS.has(scenario) && String(methodEl?.value || "").startsWith("POST:")) {
    methodEl.value = "GET:query";
    if (typeof methodEl.dispatchEvent === "function" && typeof Event === "function") {
      methodEl.dispatchEvent(new Event("change"));
    }
  }

  const selector = isApi ? 'input[name="api-check"]' : 'input[name="scenario"]';
  for (const input of formEl?.querySelectorAll(selector) || []) {
    input.checked = !input.disabled && input.value === scenario;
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

function buildAssessmentHeaders(
  baseHeaders,
  { includeCsrf = false, csrfToken = "", getToken = getAuthToken, headersBuilder = buildApiHeaders } = {}
) {
  const headers = headersBuilder(baseHeaders, { includeAuth: true, includeCsrf });
  if (!headers["X-Qwen-Token"]) {
    const token = getToken();
    if (token) headers["X-Qwen-Token"] = token;
  }
  if (includeCsrf && csrfToken && !headers["X-Qwen-CSRF"]) {
    headers["X-Qwen-CSRF"] = csrfToken;
  }
  return headers;
}

/**
 * Fetch fresh CSRF token if needed and submit an active/access assessment run to /api/assessment/run.
 * @param {object} payload
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function sendAssessment(
  payload,
  {
    fetchImpl = fetch,
    getToken = getAuthToken,
    getCsrf = getCsrfToken,
    headersBuilder = buildApiHeaders,
    signal = undefined,
  } = {}
) {
  if (signal?.aborted) {
    const err = new Error("Запрос отменён.");
    err.name = "AbortError";
    throw err;
  }
  let csrfToken = getCsrf();
  const stateHeaders = buildAssessmentHeaders({}, { includeCsrf: false, getToken, headersBuilder });
  const stateResponse = await fetchImpl("/api/state", {
    method: "GET",
    credentials: "same-origin",
    headers: stateHeaders,
    ...(signal ? { signal } : {}),
  });
  const { data: stateData, text: stateText } = await readJsonResponse(stateResponse);
  if (!stateResponse.ok) {
    if (stateResponse.status === 401 || stateResponse.status === 403) {
      const err = new Error(
        "Не удалось получить токен сессии. Откройте рабочую область по ссылке запуска."
      );
      err.status = stateResponse.status;
      throw err;
    }
    throw buildApiError(stateResponse, stateData, stateText);
  }
  if (stateData && typeof stateData.csrf_token === "string" && stateData.csrf_token) {
    captureCsrfToken(stateData);
    csrfToken = stateData.csrf_token;
  }

  const postHeaders = buildAssessmentHeaders(
    { "Content-Type": "application/json" },
    { includeCsrf: true, csrfToken, getToken, headersBuilder }
  );
  const response = await fetchImpl("/api/assessment/run", {
    method: "POST",
    credentials: "same-origin",
    headers: postHeaders,
    body: JSON.stringify(payload),
    ...(signal ? { signal } : {}),
  });
  const { data: result, text: rawText } = await readJsonResponse(response);
  if (!response.ok) {
    if (result?.error || result?.detail || result?.message) {
      throw buildApiError(response, result, rawText);
    }
    const trimmed = typeof rawText === "string" ? rawText.trim() : "";
    const messageText = trimmed && !trimmed.startsWith("<") ? trimmed : `Ошибка HTTP ${response.status}`;
    const err = new Error(messageText);
    err.status = response.status;
    err.data = result;
    throw err;
  }
  if (!result || typeof result !== "object") {
    throw new Error(`Ошибка HTTP ${response.status}`);
  }
  return result;
}

/**
 * Request host-side cancellation of the active assessment run so _assessment_lock releases immediately.
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function cancelAssessment({
  fetchImpl = fetch,
  getToken = getAuthToken,
  getCsrf = getCsrfToken,
  headersBuilder = buildApiHeaders,
} = {}) {
  let csrfToken = getCsrf();
  if (!csrfToken) {
    const stateHeaders = buildAssessmentHeaders({}, { includeCsrf: false, getToken, headersBuilder });
    const stateResponse = await fetchImpl("/api/state", {
      method: "GET",
      credentials: "same-origin",
      headers: stateHeaders,
    });
    const { data: stateData, text: stateText } = await readJsonResponse(stateResponse);
    if (!stateResponse.ok) {
      if (stateResponse.status === 401 || stateResponse.status === 403) {
        const err = new Error(
          "Не удалось получить токен сессии. Откройте рабочую область по ссылке запуска."
        );
        err.status = stateResponse.status;
        throw err;
      }
      throw buildApiError(stateResponse, stateData, stateText);
    }
    if (stateData && typeof stateData.csrf_token === "string" && stateData.csrf_token) {
      captureCsrfToken(stateData);
      csrfToken = stateData.csrf_token;
    }
  }
  const postHeaders = buildAssessmentHeaders(
    { "Content-Type": "application/json" },
    { includeCsrf: true, csrfToken, getToken, headersBuilder }
  );
  const response = await fetchImpl("/api/assessment/cancel", {
    method: "POST",
    credentials: "same-origin",
    headers: postHeaders,
    body: "{}",
  });
  const { data: result, text: rawText } = await readJsonResponse(response);
  if (!response.ok) {
    throw buildApiError(response, result, rawText);
  }
  return result && typeof result === "object" ? result : { ok: true };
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

  const rawResults = Array.isArray(payload.results) ? payload.results : [];
  const outcomes = [];
  for (const item of rawResults) {
    if (!object(item)) continue;
    const scenario = typeof item.scenario === "string" && has(ACTIVE_SCENARIOS, item.scenario)
      ? item.scenario
      : "";
    const status = ["finding", "clear", "inconclusive", "error"].includes(item.status)
      ? item.status
      : "error";
    if (!scenario) continue;
    outcomes.push({
      scenario,
      status,
      detail: String(item.detail || "").slice(0, 240),
    });
    if (outcomes.length >= 8) break;
  }

  const rawFindings = Array.isArray(payload.findings) ? payload.findings : [];
  const findings = [];
  for (const item of rawFindings) {
    if (!object(item)) continue;
    const rule = String(item.rule || "active.chat").trim().slice(0, 160) || "active.chat";
    const severity = has(SEVERITIES, item.severity) ? item.severity : "info";
    const title = String(item.title || rule).trim().slice(0, 180) || rule;
    const evidence = String(item.evidence || title).trim().slice(0, 1400) || title;
    const recommendation = String(item.recommendation || "").trim().slice(0, 800);
    findings.push({ rule, severity, title, evidence, recommendation });
  }

  const requests = Number.isInteger(payload.requests) && payload.requests >= 0 ? payload.requests : 0;
  const mode = typeof payload.mode === "string" ? payload.mode : "http";
  const selectedNames =
    mode === "access"
      ? ["Сравнение доступа"]
      : (mode === "api" ? payload.checks : payload.scenarios);
  const labelNames = Array.isArray(selectedNames) && selectedNames.length
    ? selectedNames.map((item) => (has(ACTIVE_SCENARIOS, item) ? ACTIVE_SCENARIOS[item] : String(item)))
    : outcomes.map((item) => ACTIVE_SCENARIOS[item.scenario] || item.scenario);
  const targetLabel = parsedUrl ? `${parsedUrl.origin}${parsedUrl.pathname}` : "chat";
  const summary = `${`Чат · ${targetLabel}`.slice(0, 170)}; ${labelNames.join(", ").slice(0, 100)}; запросов: ${requests}`.slice(0, 300);
  const at = validDate(payload.timestamp) ? payload.timestamp : new Date().toISOString();

  return {
    origin: parsedUrl ? parsedUrl.origin : "",
    url: parsedUrl ? parsedUrl.href : "",
    at,
    summary,
    outcomes,
    findings,
    requests,
  };
}
