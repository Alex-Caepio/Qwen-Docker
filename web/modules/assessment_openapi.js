import {
  HTTP_METHODS,
  parseOpenApiSpecRequest,
  readFileText,
} from "./assessment_helpers.js";

/**
 * Join a base HTTP(S) URL (preserving its non-root base path) with a relative endpoint path.
 * @param {string} baseUrl
 * @param {string} relPath
 * @returns {string}
 */
export function joinBaseAndPath(baseUrl, relPath) {
  const parsed = new URL(baseUrl);
  const basePath = parsed.pathname.replace(/\/+$/, "");
  const rawRel = String(relPath || "/").trim() || "/";
  const qIdx = rawRel.indexOf("?");
  const pathPart = qIdx === -1 ? rawRel : rawRel.slice(0, qIdx);
  const queryPart = qIdx === -1 ? "" : rawRel.slice(qIdx);
  const cleanRel = pathPart.startsWith("/") ? pathPart : `/${pathPart}`;
  let joinedPath;
  if (!basePath || basePath === "/") {
    joinedPath = cleanRel;
  } else if (cleanRel === basePath || cleanRel.startsWith(`${basePath}/`)) {
    joinedPath = cleanRel;
  } else {
    joinedPath = `${basePath}${cleanRel}`;
  }
  return `${parsed.origin}${joinedPath}${queryPart}`;
}

/**
 * Resolve a concrete HTTP(S) target URL for an OpenAPI endpoint entry using available base candidates.
 * @param {object} ep
 * @param {{baseUrl?: string, servers?: string[], assetName?: string, apiUrl?: string, activeUrl?: string, openapiUrl?: string}} [ctx]
 * @returns {string}
 */
export function resolveEndpointUrl(ep, ctx = {}) {
  if (!ep) return "";
  if (typeof ep.url === "string" && /^https?:\/\//i.test(ep.url.trim())) {
    return ep.url.trim();
  }
  const relPath =
    typeof ep.url === "string" && ep.url.trim().startsWith("/") ? ep.url.trim() : ep.path || "/";
  const servers = Array.isArray(ctx.servers) ? ctx.servers : [];
  const baseCandidates = [
    ctx.baseUrl,
    ...servers.filter((s) => typeof s === "string" && /^https?:\/\//i.test(s.trim())),
    ctx.assetName,
    ctx.apiUrl,
    ctx.activeUrl,
    ctx.openapiUrl,
  ];
  for (const candidate of baseCandidates) {
    const trimmed = typeof candidate === "string" ? candidate.trim() : "";
    if (!trimmed || !/^https?:\/\//i.test(trimmed)) continue;
    try {
      return joinBaseAndPath(trimmed, relPath);
    } catch {
      /* try next candidate */
    }
  }
  return "";
}

/**
 * Format an OpenAPI sample_body value for form inputs.
 * @param {unknown} sampleBody
 * @returns {string}
 */
export function formatOpenApiSampleBody(sampleBody) {
  if (typeof sampleBody === "string") return sampleBody;
  if (sampleBody && typeof sampleBody === "object") {
    return JSON.stringify(sampleBody, null, 2);
  }
  return "";
}

/**
 * Serialize either a raw query string or key-value map from OpenAPI sample_query.
 * @param {unknown} sampleQuery
 * @returns {string}
 */
export function formatOpenApiSampleQuery(sampleQuery) {
  if (typeof sampleQuery === "string") {
    return sampleQuery.trim().replace(/^\?/, "");
  }
  if (sampleQuery && typeof sampleQuery === "object" && !Array.isArray(sampleQuery)) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(sampleQuery)) {
      if (typeof k === "string" && k && v !== undefined && v !== null) {
        params.append(k, String(v));
      }
    }
    return params.toString();
  }
  return "";
}

/**
 * Bind OpenAPI file/URL parsing and endpoint autofill controls onto the assessment page.
 * @param {object} ctx
 * @returns {{resolveUrl: (ep: object) => string}}
 */
export function bindOpenApiPanel({
  el,
  openapiFile,
  maxSpecBytes,
  getReport,
  getAssetId,
  isUnloading,
  message,
  handleAuthError,
  updateActiveMethodState,
  updateApiHints,
}) {
  let openapiEndpoints = [];
  let openapiServers = [];
  let openapiParseInFlight = false;

  const getSelectedEndpoint = () => {
    const idx = Number(el("openapi-endpoint")?.value);
    if (!Number.isInteger(idx) || idx < 0 || idx >= openapiEndpoints.length) return null;
    return openapiEndpoints[idx];
  };

  const resolveUrl = (ep) => {
    const assetName = getReport().assets.find((a) => a.id === getAssetId())?.name || "";
    return resolveEndpointUrl(ep, {
      baseUrl: el("openapi-base-url")?.value || "",
      servers: openapiServers,
      assetName,
      apiUrl: el("api-url")?.value || "",
      activeUrl: el("active-url")?.value || "",
      openapiUrl: el("openapi-url")?.value || "",
    });
  };

  const updateEndpointInfo = () => {
    const infoEl = el("openapi-endpoint-info");
    if (!infoEl) return;
    const ep = getSelectedEndpoint();
    if (!ep) {
      infoEl.textContent = "";
      return;
    }
    const parts = [];
    if (ep.summary) parts.push(ep.summary);
    if (ep.requires_auth) parts.push("требует авторизацию");
    if (ep.deprecated) parts.push("deprecated");
    if (Array.isArray(ep.query_params) && ep.query_params.length) {
      parts.push(`query: ${ep.query_params.join(", ")}`);
    }
    if (Array.isArray(ep.request_fields) && ep.request_fields.length) {
      parts.push(`поля тела: ${ep.request_fields.slice(0, 6).join(", ")}`);
    }
    infoEl.textContent = parts.join(" · ");
  };

  const autofill = (targetForm) => {
    const ep = getSelectedEndpoint();
    if (!ep) {
      return message("openapi", "Сначала разберите спецификацию и выберите endpoint.", true);
    }
    const fullUrl = resolveUrl(ep);
    if (!fullUrl) {
      return message("openapi", "Укажите базовый URL (https://...) или выберите актив с URL.", true);
    }
    const method = String(ep.method || "GET").toUpperCase();
    const sampleBody = formatOpenApiSampleBody(ep.sample_body);
    const sampleQueryStr = formatOpenApiSampleQuery(ep.sample_query);
    const firstField = Array.isArray(ep.request_fields) && ep.request_fields[0] ? String(ep.request_fields[0]) : "";
    const firstQueryParam = Array.isArray(ep.query_params) && ep.query_params[0] ? String(ep.query_params[0]) : "";
    const isJson = !ep.request_content_type || String(ep.request_content_type).toLowerCase().includes("json");

    if (targetForm === "api") {
      const apiUrl =
        (method === "GET" || !sampleBody) && sampleQueryStr && !fullUrl.includes("?")
          ? `${fullUrl}?${sampleQueryStr}`
          : fullUrl;
      if (el("api-url")) el("api-url").value = apiUrl;
      if (el("api-method") && HTTP_METHODS.includes(method)) el("api-method").value = method;
      let firstFormKey = "";
      if (sampleBody) {
        const looksJson = isJson || typeof ep.sample_body === "object" || sampleBody.trim().startsWith("{");
        if (looksJson) {
          if (el("api-json-body")) el("api-json-body").value = sampleBody;
        } else {
          if (el("api-json-body")) el("api-json-body").value = "";
          try {
            const parsedUrl = new URL(apiUrl);
            const ctype = String(ep.request_content_type || "application/x-www-form-urlencoded");
            if (el("api-raw")) {
              el("api-raw").value = [
                `${method} ${parsedUrl.pathname}${parsedUrl.search} HTTP/1.1`,
                `Host: ${parsedUrl.host}`,
                `Content-Type: ${ctype}`,
                "",
                sampleBody,
              ].join("\n");
            }
          } catch {
            /* ignore raw assembly failure */
          }
          const formParams = new URLSearchParams(sampleBody);
          firstFormKey = formParams.keys().next().value || "";
        }
      }
      if (el("api-field") && (firstField || firstFormKey || firstQueryParam) && !el("api-field").value.trim()) {
        el("api-field").value = firstField || firstFormKey || firstQueryParam;
      }
      updateApiHints();
    } else if (targetForm === "active") {
      const activeUrl =
        sampleQueryStr && !fullUrl.includes("?") ? `${fullUrl}?${sampleQueryStr}` : fullUrl;
      if (el("active-url")) el("active-url").value = activeUrl;
      const activeMethodVal =
        method === "GET"
          ? "GET:query"
          : method === "DELETE"
            ? isJson && sampleBody
              ? "DELETE:json"
              : "DELETE:query"
            : `${HTTP_METHODS.includes(method) ? method : "POST"}:${isJson ? "json" : "form"}`;
      if (el("active-method")) {
        el("active-method").value = activeMethodVal;
        updateActiveMethodState();
      }
      if (el("active-body") && sampleBody) el("active-body").value = sampleBody;
      if (el("active-parameter") && (firstQueryParam || firstField)) {
        el("active-parameter").value =
          method === "GET" ? firstQueryParam || firstField : firstField || firstQueryParam;
      }
    } else if (targetForm === "access") {
      const accessUrl =
        method === "GET" && sampleQueryStr && !fullUrl.includes("?")
          ? `${fullUrl}?${sampleQueryStr}`
          : fullUrl;
      if (el("access-url")) el("access-url").value = accessUrl;
      if (el("access-method") && HTTP_METHODS.includes(method)) el("access-method").value = method;
      if (el("access-body") && sampleBody) el("access-body").value = sampleBody;
    }

    const templateHint = /\{[^}]+\}/.test(fullUrl)
      ? " Замените параметры пути в фигурных скобках ({id}) реальным значением."
      : "";
    const assetNote = getAssetId() ? "" : " Добавьте или выберите актив для запуска.";
    message("openapi", `Endpoint ${method} ${ep.path || fullUrl} подставлен.${templateHint}${assetNote}`);
  };

  openapiFile?.addEventListener("change", async () => {
    if (isUnloading()) return;
    const file = openapiFile.files[0];
    openapiFile.value = "";
    if (!file) return;
    try {
      const content = await readFileText(file, maxSpecBytes);
      if (isUnloading()) return;
      if (el("openapi-spec")) el("openapi-spec").value = content;
      if (el("openapi-url")) el("openapi-url").value = "";
      message("openapi", "Файл спецификации загружен. Нажмите «Разобрать OpenAPI».");
    } catch (error) {
      if (!isUnloading()) message("openapi", error.message, true);
    }
  });

  el("openapi-parse")?.addEventListener("click", async () => {
    if (isUnloading() || openapiParseInFlight) return;
    const specText = el("openapi-spec")?.value || "";
    const specUrl = el("openapi-url")?.value.trim() || "";
    const baseUrl = el("openapi-base-url")?.value.trim() || "";
    if (!specText.trim() && !specUrl) {
      return message(
        "openapi",
        "Вставьте OpenAPI/Swagger спецификацию, загрузите файл или укажите URL спецификации.",
        true
      );
    }
    if (specText.trim() && specUrl) {
      return message(
        "openapi",
        "Укажите либо текст спецификации, либо URL спецификации (не оба поля сразу).",
        true
      );
    }
    const parseBtn = el("openapi-parse");
    openapiParseInFlight = true;
    if (parseBtn) parseBtn.disabled = true;
    message("openapi", "Разбор OpenAPI-спецификации…");
    try {
      const reqPayload = specText.trim()
        ? { spec_text: specText, base_url: baseUrl }
        : { spec_url: specUrl, base_url: baseUrl };
      const res = await parseOpenApiSpecRequest(reqPayload);
      if (isUnloading()) return;
      openapiEndpoints = Array.isArray(res.endpoints) ? res.endpoints : [];
      openapiServers = Array.isArray(res.servers)
        ? res.servers
        : Array.isArray(res.spec_summary?.server_urls)
          ? res.spec_summary.server_urls
          : [];
      const selectEl = el("openapi-endpoint");
      if (selectEl) {
        selectEl.replaceChildren(
          ...openapiEndpoints.map((ep, idx) =>
            new Option(
              `${String(ep.method || "GET").toUpperCase()} ${ep.path || "/"}${ep.summary ? ` — ${ep.summary}` : ""}`,
              String(idx)
            )
          )
        );
        selectEl.value = openapiEndpoints.length ? "0" : "";
      }
      if (el("openapi-results")) el("openapi-results").hidden = openapiEndpoints.length === 0;
      updateEndpointInfo();
      const warnings =
        Array.isArray(res.warnings) && res.warnings.length
          ? ` Предупреждения: ${res.warnings.slice(0, 2).join("; ")}`
          : "";
      message("openapi", `Найдено endpoints: ${openapiEndpoints.length}.${warnings}`);
    } catch (error) {
      message("openapi", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    } finally {
      openapiParseInFlight = false;
      if (parseBtn) parseBtn.disabled = false;
    }
  });

  el("openapi-endpoint")?.addEventListener("change", updateEndpointInfo);
  el("openapi-fill-api")?.addEventListener("click", () => autofill("api"));
  el("openapi-fill-active")?.addEventListener("click", () => autofill("active"));
  el("openapi-fill-access")?.addEventListener("click", () => autofill("access"));

  return { resolveUrl };
}
