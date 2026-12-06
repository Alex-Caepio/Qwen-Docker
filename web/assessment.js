import { THEME_STORAGE_KEY } from "./modules/constants.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "./assessment_checks.js";
import { toHtml, toSarif } from "./assessment_exports.js";

function initAssessmentPage() {
  const STORAGE_KEY = "qwen-ui-assessment-v1";
  const MAX_REPORT_BYTES = 4 * 1024 * 1024;
  const MAX_ASSETS = 40;
  const MAX_FINDINGS = 400;
  const MAX_CHECKS = 300;
  const SEVERITIES = {
    critical: "Критический",
    high: "Высокий",
    medium: "Средний",
    low: "Низкий",
    info: "Информация",
  };
  const SEVERITY_BADGES = {
    critical: "badge badge-red",
    high: "badge badge-red",
    medium: "badge badge-amber",
    low: "badge badge-cyan",
    info: "badge badge-neutral",
  };
  const STATUSES = {
    open: "Открыта",
    fixed: "Исправлена, ждёт проверки",
    verified: "Исправление подтверждено",
    reopened: "Открыта повторно",
  };
  const CHECKS = {
    http: ["Сохранённый HTTP-ответ", "Вставьте ответ, начиная со строки HTTP со статусом. Проверка читает блок заголовков."],
    docker: ["Конфигурация контейнера", "Вставьте JSON с информацией о контейнере из docker inspect."],
    dependencies: ["Зависимости Node.js", "Вставьте package.json. Проверка оценивает настройки зависимостей без сверки с базой CVE."],
    source: ["Исходный код Python", "Вставьте содержимое .py. Совпадения по шаблонам требуют ручной проверки."],
    active: ["Целевая HTTP-проверка", ""],
  };
  const SOURCES = { ...Object.fromEntries(Object.entries(CHECKS).map(([kind, [label]]) => [kind, label])),
    sarif: "SARIF", manual: "Ручная проверка" };
  const ACTIVE_SCENARIOS = {
    headers: "Заголовки защиты", cors: "CORS", reflection: "Отражение HTML",
    redirect: "Открытый редирект", sql_error: "Ошибка SQL",
    header_injection: "Инъекция заголовка", template: "Шаблонное выражение", trace: "TRACE",
    access: "Сравнение доступа",
    json_exposure: "Чувствительные поля JSON", graphql_schema: "GraphQL introspection", jwt_none: "JWT alg=none",
    nosql_operator: "NoSQL-оператор", mass_assignment: "Массовое назначение",
  };
  const dateFormat = new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" });

  const el = (name) => document.getElementById(`assessment-${name}`);
  const assetSelect = el("asset");
  const kindSelect = el("kind");
  const artifact = el("artifact");
  const reportFile = el("report-file");
  const sarifFile = el("sarif-file");
  const artifactFile = el("artifact-file");
  const severityFilterEl = el("severity-filter");
  let report = { version: 1, assets: [], findings: [], checks: [] };
  let assetId = "";
  let severityFilter = "all";
  let artifactRevision = 0;
  let reportRevision = 0;
  let hasUnexportedChanges = false;
  let activeQueue = null;
  let assessmentBusy = false;
  let retestFindingId = "";

  const has = (map, key) => typeof key === "string" && Object.hasOwn(map, key);
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const validText = (value, limit, required = false) =>
    typeof value === "string" && value.length <= limit && (!required || Boolean(value.trim()));
  const validDate = (value) => typeof value === "string" && value.length === 24 &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) && Number.isFinite(Date.parse(value));

  function hasReportData() {
    return report.assets.length > 0 || report.findings.length > 0 || report.checks.length > 0;
  }

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = normalized;
    const toggleBtn = el("theme-toggle");
    if (toggleBtn) {
      const nextLabel = normalized === "dark" ? "Включить светлую тему" : "Включить тёмную тему";
      toggleBtn.setAttribute("aria-label", nextLabel);
      toggleBtn.title = nextLabel;
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // The audit still works when browser storage is disabled.
    }
  }

  function message(target, text = "", error = false) {
    const node = el(`${target}-message`);
    if (!node) return;
    node.textContent = text;
    node.dataset.error = String(error);
    node.setAttribute("role", error ? "alert" : "status");
  }

  function checkedReport(data) {
    const invalid = () => { throw new Error("Повреждённый или неподдерживаемый отчёт аудита версии 1."); };
    if (!object(data) || data.version !== 1 || !Array.isArray(data.assets) ||
      !Array.isArray(data.findings) || !Array.isArray(data.checks) ||
      data.assets.length > MAX_ASSETS || data.findings.length > MAX_FINDINGS || data.checks.length > MAX_CHECKS) invalid();

    const assetIds = new Set();
    const assets = data.assets.map((item) => {
      if (!object(item)) invalid();
      const { id, name, scope } = item;
      if (!validText(id, 64, true) || assetIds.has(id) || !validText(name, 160, true) || !validText(scope, 600)) invalid();
      assetIds.add(id);
      return { id, name, scope };
    });
    const findingIds = new Set();
    const findings = data.findings.map((item) => {
      if (!object(item)) invalid();
      const { id, assetId, source, rule, severity, title, evidence, recommendation, status, updatedAt } = item;
      if (!validText(id, 64, true) || findingIds.has(id) || !assetIds.has(assetId) ||
        !has(SOURCES, source) || !validText(rule, 160, true) || !has(SEVERITIES, severity) ||
        !validText(title, 180, true) || !validText(evidence, 1400, true) ||
        !validText(recommendation, 800) || !has(STATUSES, status) || !validDate(updatedAt)) invalid();
      findingIds.add(id);
      return { id, assetId, source, rule, severity, title, evidence, recommendation, status, updatedAt };
    });
    const checks = data.checks.map((item) => {
      if (!object(item)) invalid();
      const { assetId, kind, at, count, summary = "", outcomes = [] } = item;
      if (!assetIds.has(assetId) || !has(CHECKS, kind) || !validDate(at) ||
        !Number.isInteger(count) || count < 0 || count > MAX_FINDINGS ||
        !validText(summary, 300) || !Array.isArray(outcomes) || outcomes.length > 8 ||
        (kind !== "active" && outcomes.length > 0)) invalid();
      const safeOutcomes = outcomes.map((result) => {
        if (!object(result) || !has(ACTIVE_SCENARIOS, result.scenario) ||
          !["finding", "clear", "error"].includes(result.status) || !validText(result.detail, 240)) invalid();
        return { scenario: result.scenario, status: result.status, detail: result.detail };
      });
      return { assetId, kind, at, count, summary, outcomes: safeOutcomes };
    });
    return { version: 1, assets, findings, checks };
  }

  function save({ markUnexported = true } = {}) {
    reportRevision += 1;
    hasUnexportedChanges = markUnexported && hasReportData();
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ report, assetId }));
    } catch {
      message("report", "Не удалось сохранить черновик в браузере. Скачайте отчёт перед уходом со страницы.", true);
      return false;
    }
    return true;
  }

  function selectAsset(next) {
    assetId = next;
    severityFilter = "all";
    if (severityFilterEl) severityFilterEl.value = "all";
    artifactRevision += 1;
    artifact.value = "";
    artifactFile.value = "";
    const selected = report.assets.find(({ id }) => id === next);
    el("active-url").value = /^https?:\/\//i.test(selected?.name || "") ? selected.name : "";
    el("active-parameter").value = "";
    el("active-authorization").value = "";
    el("active-cookie").value = "";
    el("active-raw").value = "";
    el("active-body").value = "";
    el("access-url").value = el("active-url").value;
    el("api-url").value = el("active-url").value;
    el("api-json-body").value = "";
    el("api-field").value = "";
    el("api-readback-url").value = "";
    el("api-authorization").value = "";
    el("api-cookie").value = "";
    for (const name of ["owner-auth", "owner-cookie", "other-auth", "other-cookie"]) el(`access-${name}`).value = "";
    el("finding-form").reset();
    el("manual").open = false;
    el("active-results").replaceChildren();
    el("access-results").replaceChildren();
    el("api-results").replaceChildren();
    for (const target of ["check", "manual", "import", "active", "access", "api"]) message(target);
  }

  function render() {
    const asset = report.assets.find((item) => item.id === assetId);
    assetSelect.replaceChildren(...report.assets.map(({ name, id }) => new Option(name, id)));
    if (!asset) assetSelect.append(new Option("Нет активов", ""));
    assetSelect.value = assetId;
    assetSelect.disabled = !asset;
    el("rename-asset").disabled = !asset;
    el("delete-asset").disabled = !asset;
    el("scope-note").hidden = !asset?.scope;
    el("scope-note").textContent = asset?.scope || "";
    el("check-fields").disabled = !asset;
    el("active-fields").disabled = !asset;
    el("access-fields").disabled = !asset;
    el("api-fields").disabled = !asset;
    el("manual").hidden = !asset;
    el("import").disabled = !asset;
    el("export").disabled = !hasReportData();
    el("export-sarif").disabled = !hasReportData();
    el("export-html").disabled = !hasReportData();
    el("reset-draft").disabled = !hasReportData();
    el("format").textContent = CHECKS[kindSelect.value][1];

    const allFindings = report.findings.filter((item) => item.assetId === assetId);
    const severityOrder = Object.keys(SEVERITIES);
    allFindings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

    const counts = Object.fromEntries(severityOrder.map((sev) => [sev, 0]));
    for (const item of allFindings) {
      if (Object.hasOwn(counts, item.severity)) counts[item.severity] += 1;
    }
    const summaryBadges = severityOrder
      .filter((sev) => counts[sev] > 0)
      .map((sev) => {
        const badge = document.createElement("span");
        badge.className = SEVERITY_BADGES[sev];
        badge.textContent = `${SEVERITIES[sev]}: ${counts[sev]}`;
        return badge;
      });
    el("severity-summary").replaceChildren(...summaryBadges);
    el("severity-bar").hidden = allFindings.length === 0;
    if (severityFilterEl) severityFilterEl.value = severityFilter;

    const visibleFindings =
      severityFilter === "all"
        ? allFindings
        : allFindings.filter((item) => item.severity === severityFilter);

    el("findings").replaceChildren(...visibleFindings.map(findingRow));
    el("findings-empty").hidden = visibleFindings.length > 0;
    el("findings-empty").textContent = !asset
      ? "Сначала добавьте актив."
      : allFindings.length === 0
        ? "Находок пока нет."
        : "По выбранному уровню критичности находок нет.";

    const checks = report.checks.filter((item) => item.assetId === assetId).reverse();
    el("history").replaceChildren(...checks.map(({ kind, count, at, summary, outcomes = [] }) => {
      const row = document.createElement("li");
      row.textContent = `${dateFormat.format(new Date(at))} · ${CHECKS[kind][0]} · Срабатываний: ${count}${summary ? ` · ${summary}` : ""}`;
      if (outcomes.length) {
        const details = document.createElement("ul");
        for (const result of outcomes) {
          const item = document.createElement("li");
          const status = { finding: "находка", clear: "без срабатываний", error: "ошибка" }[result.status];
          item.textContent = `${ACTIVE_SCENARIOS[result.scenario]}: ${status}${result.status === "error" ? ` · ${result.detail}` : ""}`;
          details.append(item);
        }
        row.append(details);
      }
      return row;
    }));
    el("history-empty").hidden = checks.length > 0;
  }

  function findingRow(finding) {
    const row = document.createElement("li");
    const title = document.createElement("h3");
    title.textContent = finding.title;
    const metadata = document.createElement("p");
    metadata.textContent = `${SEVERITIES[finding.severity]} · ${SOURCES[finding.source]} · ${finding.rule}`;
    const evidence = document.createElement("p");
    evidence.className = "assessment-finding-evidence";
    evidence.textContent = finding.evidence;
    const recommendation = document.createElement("p");
    recommendation.textContent = finding.recommendation;
    recommendation.hidden = !finding.recommendation;

    const controls = document.createElement("div");
    controls.className = "assessment-actions assessment-finding-controls";

    const label = document.createElement("label");
    label.className = "assessment-actions assessment-finding-status";
    label.textContent = "Повторная проверка";
    const status = document.createElement("select");
    status.className = "select-input";
    status.setAttribute("aria-label", `Повторная проверка: ${finding.title}`);
    status.append(...Object.entries(STATUSES).map(([value, name]) => new Option(name, value)));
    status.value = finding.status;
    status.addEventListener("change", () => {
      finding.status = status.value;
      finding.updatedAt = new Date().toISOString();
      save();
    });
    label.append(status);

    const deleteBtn = document.createElement("button");
    deleteBtn.type = "button";
    deleteBtn.className = "btn btn-danger-outline btn-xs";
    deleteBtn.textContent = "Удалить";
    deleteBtn.setAttribute("aria-label", `Удалить находку: ${finding.title}`);
    deleteBtn.addEventListener("click", () => {
      if (
        typeof window.confirm === "function" &&
        !window.confirm(`Удалить находку «${finding.title}»?`)
      ) {
        return;
      }
      report.findings = report.findings.filter((item) => item.id !== finding.id);
      save();
      render();
    });

    if (finding.source === "active" && finding.rule !== "active.access-comparison") {
      const scenario = {
        "active.csp": "headers", "active.frame": "headers", "active.nosniff": "headers",
        "active.cors": "cors", "active.reflection": "reflection", "active.redirect": "redirect",
        "active.sql-error": "sql_error", "active.header-injection": "header_injection",
        "active.template": "template", "active.trace": "trace",
        "api.sensitive-fields": "json_exposure", "api.graphql-introspection": "graphql_schema",
        "api.jwt-none": "jwt_none",
        "api.nosql-operator": "nosql_operator", "api.mass-assignment": "mass_assignment",
      }[finding.rule];
      if (scenario) {
        const api = finding.rule.startsWith("api.");
        const formName = api ? "api" : "active";
        const retest = document.createElement("button");
        retest.type = "button";
        retest.className = "btn btn-secondary btn-xs";
        retest.textContent = "Повторить на текущем URL";
        retest.addEventListener("click", () => {
          if (!el(`${formName}-url`).value) return message(formName, "Укажите URL для повторной проверки.", true);
          const selector = api ? 'input[name="api-check"]' : 'input[name="scenario"]';
          for (const input of el(`${formName}-form`).querySelectorAll(selector)) input.checked = input.value === scenario;
          retestFindingId = finding.id;
          el(`${formName}-form`).requestSubmit();
        });
        controls.append(retest);
      }
    }
    controls.append(label, deleteBtn);
    row.append(title, metadata, evidence, recommendation, controls);
    return row;
  }

  function addFindings(items, targetAssetId, source) {
    const identity = ({ source, rule, title, evidence }) => JSON.stringify([source, rule, title, evidence]);
    const known = new Set(report.findings.filter((item) => item.assetId === targetAssetId).map(identity));
    const additions = [];
    for (const item of items) {
      const record = { ...item, assetId: targetAssetId, source };
      const key = identity(record);
      if (known.has(key)) continue;
      known.add(key);
      additions.push({ ...record, id: crypto.randomUUID(), status: "open", updatedAt: new Date().toISOString() });
    }
    if (report.findings.length + additions.length > MAX_FINDINGS) {
      throw new Error(`Отчёт вмещает до ${MAX_FINDINGS} находок.`);
    }
    report.findings.push(...additions);
    return additions.length;
  }

  function sarifFindings(data) {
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
        if (findings.length > MAX_FINDINGS) throw new Error(`Импорт ограничен ${MAX_FINDINGS} находками.`);
      }
    }
    return findings;
  }

  async function readFile(file, limit) {
    if (file.size > limit) throw new Error(`Выберите файл размером до ${limit / 1024} КиБ.`);
    return file.text();
  }

  async function readJSON(file) {
    const content = await readFile(file, MAX_REPORT_BYTES);
    try {
      return JSON.parse(content.replace(/^\uFEFF/, ""));
    } catch {
      throw new Error("Файл должен содержать корректный JSON.");
    }
  }

  let initialTheme = "dark";
  try {
    initialTheme = localStorage.getItem(THEME_STORAGE_KEY) === "light" ? "light" : "dark";
  } catch {
    // The audit still works when browser storage is disabled.
  }
  applyTheme(initialTheme);

  el("theme-toggle")?.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applyTheme(next);
  });
  window.addEventListener("storage", (event) => {
    if (event.key === THEME_STORAGE_KEY && (event.newValue === "light" || event.newValue === "dark")) {
      applyTheme(event.newValue);
    }
  });
  window.addEventListener("beforeunload", (event) => {
    if (!hasUnexportedChanges) return;
    event.preventDefault();
    event.returnValue = "";
  });

  try {
    const saved = JSON.parse(sessionStorage.getItem(STORAGE_KEY));
    if (saved) {
      report = checkedReport(saved.report);
      assetId = report.assets.find(({ id }) => id === saved.assetId)?.id || report.assets[0]?.id || "";
      hasUnexportedChanges = hasReportData();
    }
  } catch {
    message("report", "Не удалось открыть сохранённый черновик. Можно открыть ранее скачанный отчёт.", true);
  }
  selectAsset(assetId);
  render();

  el("asset-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const name = el("asset-name").value.trim();
    const scope = el("asset-scope").value.trim();
    if (!name) return message("scope", "Укажите название актива.", true);
    if (report.assets.some((asset) => asset.name === name)) return message("scope", "Актив с таким названием уже есть.", true);
    if (report.assets.length >= MAX_ASSETS) return message("scope", `Отчёт вмещает до ${MAX_ASSETS} активов.`, true);
    const id = crypto.randomUUID();
    report.assets.push({ id, name, scope });
    selectAsset(id);
    event.currentTarget.reset();
    message("scope", "Актив добавлен и выбран.");
    save();
    render();
  });

  assetSelect.addEventListener("change", () => {
    selectAsset(assetSelect.value);
    message("scope");
    save({ markUnexported: hasUnexportedChanges });
    render();
  });

  el("rename-asset").addEventListener("click", () => {
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset || typeof window.prompt !== "function") return;
    const raw = window.prompt("Новое название или адрес актива:", asset.name);
    if (raw === null) return;
    const nextName = raw.trim();
    if (!nextName) return message("scope", "Укажите название актива.", true);
    if (nextName.length > 160) return message("scope", "Название актива не должно превышать 160 символов.", true);
    if (report.assets.some((item) => item.id !== asset.id && item.name === nextName)) {
      return message("scope", "Актив с таким названием уже есть.", true);
    }
    const prevName = asset.name;
    asset.name = nextName;
    if (!el("active-url").value || el("active-url").value === prevName) {
      el("active-url").value = /^https?:\/\//i.test(nextName) ? nextName : "";
    }
    message("scope", "Название актива обновлено.");
    save();
    render();
  });

  el("delete-asset").addEventListener("click", () => {
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset) return;
    if (
      typeof window.confirm === "function" &&
      !window.confirm(`Удалить актив «${asset.name}» и все его находки и историю?`)
    ) {
      return;
    }
    report.assets = report.assets.filter((item) => item.id !== asset.id);
    report.findings = report.findings.filter((item) => item.assetId !== asset.id);
    report.checks = report.checks.filter((item) => item.assetId !== asset.id);
    selectAsset(report.assets[0]?.id || "");
    message("scope", "Актив удалён.");
    save();
    render();
  });

  severityFilterEl?.addEventListener("change", () => {
    severityFilter = severityFilterEl.value || "all";
    render();
  });
  el("active-url").addEventListener("change", () => {
    el("active-authorization").value = "";
    el("active-cookie").value = "";
  });
  el("active-method").addEventListener("change", () => {
    const post = el("active-method").value.startsWith("POST:");
    if (!post) el("active-body").value = "";
    for (const input of el("active-form").querySelectorAll('input[name="scenario"]')) {
      input.disabled = post && ["headers", "cors", "trace"].includes(input.value);
      if (input.disabled) input.checked = false;
    }
  });
  el("active-raw").addEventListener("change", () => {
    const raw = el("active-raw").value;
    if (!raw) return;
    const method = /^POST /i.test(raw) ? "POST" : /^GET /i.test(raw) ? "GET" : "";
    if (!method) return;
    el("active-method").value = method === "GET" ? "GET:query" :
      /^content-type:\s*application\/json\b/im.test(raw) ? "POST:json" : "POST:form";
    el("active-method").dispatchEvent(new Event("change"));
  });
  async function sendAssessment(payload) {
    const stateResponse = await fetch("/api/state", { credentials: "same-origin" });
    if (!stateResponse.ok) throw new Error("Не удалось получить токен сессии. Откройте рабочую область по ссылке запуска.");
    const state = await stateResponse.json();
    const response = await fetch("/api/assessment/run", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Qwen-CSRF": state.csrf_token },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Ошибка HTTP ${response.status}`);
    return result;
  }

  function recordActive(payload, result, targetAssetId, targetReport, retestId = "") {
    if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) return;
    const added = addFindings(result.findings, targetAssetId, "active");
    const target = new URL(payload.url);
    const names = payload.mode === "access" ? ["Сравнение доступа"] :
      (payload.mode === "api" ? payload.checks : payload.scenarios).map((item) => ACTIVE_SCENARIOS[item]);
    const summary = `${target.origin}${target.pathname}`.slice(0, 170) +
      `; ${names.join(", ").slice(0, 100)}; запросов: ${result.requests}`;
    report.checks.push({
      assetId: targetAssetId, kind: "active", at: new Date().toISOString(),
      count: result.findings.length, summary, outcomes: result.results,
    });
    if (retestId) {
      const finding = report.findings.find((item) => item.id === retestId && item.assetId === targetAssetId);
      if (finding && result.results.every((item) => item.status !== "error")) {
        finding.status = result.findings.some((item) => item.rule === finding.rule) ? "reopened" : "verified";
        finding.updatedAt = new Date().toISOString();
      }
    }
    if (targetAssetId === assetId) {
      const target = payload.mode === "access" ? "access" : payload.mode === "api" ? "api" : "active";
      const output = el(`${target}-results`);
      output.replaceChildren(...result.results.map(({ scenario, status, detail }) => {
        const row = document.createElement("li");
        const statusText = { finding: "находка", clear: "без срабатываний", error: "ошибка" }[status] || status;
        row.textContent = `${ACTIVE_SCENARIOS[scenario]}: ${statusText}. ${detail}`;
        return row;
      }));
      message(target,
        `Запросов: ${result.requests}. Срабатываний: ${result.findings.length}. Новых находок: ${added}.`);
    }
    save();
    render();
  }

  function activePayload(url) {
    const [request_method, parameter_location] = el("active-method").value.split(":");
    return {
      url, request_method, parameter_location, parameter: el("active-parameter").value.trim(),
      body: el("active-body").value, raw_request: el("active-raw").value,
      scenarios: [...el("active-form").querySelectorAll('input[name="scenario"]:checked')].map((node) => node.value),
      authorization: el("active-authorization").value, cookie: el("active-cookie").value,
      delay_ms: Number(el("active-delay").value),
    };
  }

  function clearActiveSecrets() {
    el("active-authorization").value = "";
    el("active-cookie").value = "";
    el("active-raw").value = "";
    el("active-body").value = "";
  }

  el("active-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!assetId || assessmentBusy) return;
    const targetAssetId = assetId;
    const targetReport = report;
    const payload = activePayload(el("active-url").value.trim());
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!payload.scenarios.length) return message("active", "Выберите хотя бы один сценарий.", true);
    if (report.checks.length >= MAX_CHECKS) return message("active", `Отчёт вмещает до ${MAX_CHECKS} проверок.`, true);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    assessmentBusy = true;
    button.disabled = true;
    message("active", "Проверка выполняется…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport, retestId);
    } catch (error) {
      if (targetReport === report) message("active", error.message, true);
    } finally {
      clearActiveSecrets();
      assessmentBusy = false;
      button.disabled = false;
    }
  });

  el("active-start-queue").addEventListener("click", async () => {
    if (!assetId || assessmentBusy) return;
    const urls = el("active-queue").value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!urls.length || urls.length > 10 || new Set(urls).size !== urls.length) return message("active", "Укажите от 1 до 10 разных URL.", true);
    if (el("active-raw").value) return message("active", "Скопированный запрос запускается отдельно для одного URL.", true);
    if (report.checks.length + urls.length > MAX_CHECKS) return message("active", "Не хватит места в истории проверок.", true);
    const payloads = urls.map(activePayload);
    if (payloads.some((payload) => !payload.scenarios.length)) return message("active", "Выберите сценарии.", true);
    const targetAssetId = assetId;
    const targetReport = report;
    activeQueue = { paused: false };
    assessmentBusy = true;
    const queue = activeQueue;
    el("active-start-queue").disabled = true;
    el("active-pause-queue").disabled = false;
    let completed = 0;
    try {
      for (const payload of payloads) {
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        while (queue.paused) await new Promise((resolve) => setTimeout(resolve, 100));
        if (completed) await new Promise((resolve) => setTimeout(resolve, payload.delay_ms));
        while (queue.paused) await new Promise((resolve) => setTimeout(resolve, 100));
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        message("active", `Серия: ${completed + 1} из ${payloads.length}…`);
        const result = await sendAssessment(payload);
        recordActive(payload, result, targetAssetId, targetReport);
        completed += 1;
      }
      message("active", `Серия завершена: ${completed} из ${payloads.length}.`);
    } catch (error) {
      message("active", `Серия остановлена после ${completed} проверок: ${error.message}`, true);
    } finally {
      activeQueue = null;
      assessmentBusy = false;
      clearActiveSecrets();
      el("active-start-queue").disabled = false;
      el("active-pause-queue").disabled = true;
      el("active-resume-queue").disabled = true;
    }
  });
  el("active-pause-queue").addEventListener("click", () => {
    if (!activeQueue) return;
    activeQueue.paused = true;
    el("active-pause-queue").disabled = true;
    el("active-resume-queue").disabled = false;
    message("active", "Серия будет остановлена перед следующим URL.");
  });
  el("active-resume-queue").addEventListener("click", () => {
    if (!activeQueue) return;
    activeQueue.paused = false;
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
  });

  el("access-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!assetId || assessmentBusy || report.checks.length >= MAX_CHECKS) return;
    const targetAssetId = assetId;
    const targetReport = report;
    const payload = {
      mode: "access", access_kind: el("access-kind").value,
      url: el("access-url").value.trim(), delay_ms: Number(el("active-delay").value),
      owner: { authorization: el("access-owner-auth").value, cookie: el("access-owner-cookie").value },
      other: { authorization: el("access-other-auth").value, cookie: el("access-other-cookie").value },
    };
    const button = event.currentTarget.querySelector('button[type="submit"]');
    assessmentBusy = true;
    button.disabled = true;
    message("access", "Сравнение выполняется…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport);
    } catch (error) {
      if (targetReport === report) message("access", error.message, true);
    } finally {
      for (const name of ["owner-auth", "owner-cookie", "other-auth", "other-cookie"]) el(`access-${name}`).value = "";
      assessmentBusy = false;
      button.disabled = false;
    }
  });
  el("api-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!assetId || assessmentBusy || report.checks.length >= MAX_CHECKS) return;
    const targetAssetId = assetId;
    const targetReport = report;
    const payload = {
      mode: "api", url: el("api-url").value.trim(),
      checks: [...el("api-form").querySelectorAll('input[name="api-check"]:checked')].map((node) => node.value),
      authorization: el("api-authorization").value, cookie: el("api-cookie").value,
      json_body: el("api-json-body").value, field: el("api-field").value.trim(),
      readback_url: el("api-readback-url").value.trim(),
      delay_ms: Number(el("active-delay").value),
    };
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!payload.checks.length) return message("api", "Выберите хотя бы один API-сценарий.", true);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    assessmentBusy = true;
    button.disabled = true;
    message("api", "API-проверки выполняются…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport, retestId);
    } catch (error) {
      if (targetReport === report) message("api", error.message, true);
    } finally {
      el("api-authorization").value = "";
      el("api-cookie").value = "";
      el("api-json-body").value = "";
      assessmentBusy = false;
      button.disabled = false;
    }
  });
  kindSelect.addEventListener("change", () => {
    artifactRevision += 1;
    artifactFile.value = "";
    message("check");
    render();
  });
  artifact.addEventListener("input", () => { artifactRevision += 1; });

  artifactFile.addEventListener("change", async () => {
    const file = artifactFile.files[0];
    artifactFile.value = "";
    if (!file) return;
    const revision = ++artifactRevision;
    try {
      const content = await readFile(file, MAX_ARTIFACT_BYTES);
      if (revision !== artifactRevision) return;
      artifact.value = content;
      message("check", "Файл загружен. Нажмите «Проверить».");
    } catch (error) {
      if (revision === artifactRevision) message("check", error.message, true);
    }
  });

  el("check-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!assetId) return;
    const kind = kindSelect.value;
    try {
      if (utf8ByteLength(artifact.value) > MAX_ARTIFACT_BYTES) {
        throw new Error("Максимальный размер материала — 512 КиБ.");
      }
      if (report.checks.length >= MAX_CHECKS) throw new Error(`Отчёт вмещает до ${MAX_CHECKS} проверок.`);
      const items = runAssessmentChecks(kind, artifact.value);
      if (items.length > MAX_FINDINGS) throw new Error(`Одна проверка может добавить до ${MAX_FINDINGS} находок.`);
      const added = addFindings(items, assetId, kind);
      report.checks.push({ assetId, kind, at: new Date().toISOString(), count: items.length });
      message("check", `Срабатываний: ${items.length}. Новых находок: ${added}.`);
      save();
      render();
    } catch (error) {
      message("check", error.message, true);
    }
  });

  el("finding-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!assetId) return;
    const title = el("finding-title").value.trim();
    const evidence = el("finding-evidence").value.trim();
    if (!title || !evidence) return message("manual", "Укажите название и доказательство.", true);
    try {
      const added = addFindings([{
        rule: "MANUAL", title, evidence, severity: el("finding-severity").value,
        recommendation: el("finding-recommendation").value.trim(),
      }], assetId, "manual");
      if (added) event.currentTarget.reset();
      message("manual", added ? "Находка сохранена." : "Такая находка уже есть.");
      save();
      render();
    } catch (error) {
      message("manual", error.message, true);
    }
  });

  el("import").addEventListener("click", () => sarifFile.click());
  sarifFile.addEventListener("change", async () => {
    const file = sarifFile.files[0];
    sarifFile.value = "";
    if (!file || !assetId) return;
    const targetAssetId = assetId;
    const targetReport = report;
    try {
      const data = await readJSON(file);
      if (targetReport !== report) return;
      const findings = sarifFindings(data);
      const added = addFindings(findings, targetAssetId, "sarif");
      const name = report.assets.find(({ id }) => id === targetAssetId).name;
      message("import", `${name} · Импортировано находок: ${added}.`);
      save();
      render();
    } catch (error) {
      if (targetReport === report) message("import", error.message, true);
    }
  });

  el("open-report").addEventListener("click", () => reportFile.click());
  reportFile.addEventListener("change", async () => {
    const file = reportFile.files[0];
    reportFile.value = "";
    if (!file) return;
    const revision = reportRevision;
    try {
      const imported = checkedReport(await readJSON(file));
      if (revision !== reportRevision) throw new Error("Черновик изменился во время загрузки. Откройте файл ещё раз.");
      if (report.assets.length && !window.confirm("Заменить текущий черновик? Чтобы сохранить его, сначала скачайте отчёт.")) return;
      report = imported;
      selectAsset(report.assets[0]?.id || "");
      message("scope");
      if (save({ markUnexported: false })) message("report", "Отчёт открыт.");
      render();
    } catch (error) {
      message("report", error.message, true);
    }
  });

  function download(content, mime, extension) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `qwen-assessment-${new Date().toISOString().slice(0, 10)}.${extension}`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  el("export").addEventListener("click", () => {
    download(JSON.stringify(report, null, 2), "application/json", "json");
    hasUnexportedChanges = false;
  });
  el("export-sarif").addEventListener("click", () => download(JSON.stringify(toSarif(report), null, 2), "application/sarif+json", "sarif"));
  el("export-html").addEventListener("click", () => download(toHtml(report), "text/html", "html"));

  el("reset-draft").addEventListener("click", () => {
    if (!hasReportData()) return;
    if (
      typeof window.confirm === "function" &&
      !window.confirm("Сбросить весь черновик аудита (активы, находки и историю проверок)?")
    ) {
      return;
    }
    report = { version: 1, assets: [], findings: [], checks: [] };
    selectAsset("");
    hasUnexportedChanges = false;
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
    message("scope");
    message("report", "Черновик сброшен.");
    render();
  });
}

if (typeof document !== "undefined") {
  initAssessmentPage();
}
