import {
  ACTIVE_SCENARIOS,
  ASSESSMENT_RESULT_STATUSES,
  CHECKS,
  GET_ONLY_SCENARIOS,
  MAX_ASSETS,
  MAX_CHECKS,
  MAX_FINDINGS,
  MAX_REPORT_BYTES,
  RETEST_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  SOURCES,
  STATUSES,
  STORAGE_KEY,
  buildActivePayload,
  cancelAssessment,
  checkedReport,
  findMatchingAsset,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  normalizeChatAssessmentEvent,
  parseQueueDelayMs,
  prepareRetestForm,
  readFileText,
  readJsonFile,
  sarifFindings,
  sendAssessment,
} from "./modules/assessment_helpers.js";
import {
  buildApiHeaders,
  captureCsrfToken,
  clearAuthTokens,
  getAuthToken,
  initAuthToken,
  isCookielessMode,
  openFetchSseConnection,
  readJsonResponse,
  requestAuthTokenFromTabs,
  setMemoryAuthToken,
  subscribeTabAssessmentEvents,
  verifyCookieRejection,
} from "./modules/transport.js";
import { initTheme, toggleTheme } from "./modules/utils.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "./assessment_checks.js";
import { toHtml, toSarif } from "./assessment_exports.js";

export {
  ACTIVE_SCENARIOS,
  ASSESSMENT_RESULT_STATUSES,
  CHECKS,
  GET_ONLY_SCENARIOS,
  MAX_ASSETS,
  MAX_CHECKS,
  MAX_FINDINGS,
  MAX_REPORT_BYTES,
  RETEST_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  SOURCES,
  STATUSES,
  STORAGE_KEY,
  buildActivePayload,
  cancelAssessment,
  checkedReport,
  findMatchingAsset,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  normalizeChatAssessmentEvent,
  parseQueueDelayMs,
  prepareRetestForm,
  sarifFindings,
  sendAssessment,
};

let activeAssessmentTeardown = null;

export function teardownAssessmentPageForTest() {
  if (typeof activeAssessmentTeardown === "function") {
    activeAssessmentTeardown();
    activeAssessmentTeardown = null;
  }
}

export function initAssessmentPage({ initAuth = true, enableLiveSync = initAuth } = {}) {
  teardownAssessmentPageForTest();
  if (initAuth) {
    initAuthToken();
  }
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

  function hasReportData() {
    return report.assets.length > 0 || report.findings.length > 0 || report.checks.length > 0;
  }

  function setBusyState(busy, submitButton = null) {
    assessmentBusy = Boolean(busy);
    if (submitButton) submitButton.disabled = assessmentBusy;
    for (const formName of ["active-form", "access-form", "api-form"]) {
      const btn = el(formName)?.querySelector('button[type="submit"]');
      if (btn) btn.disabled = assessmentBusy;
    }
    const startQueueBtn = el("active-start-queue");
    if (startQueueBtn) startQueueBtn.disabled = assessmentBusy;
    const findingsList = el("findings");
    if (findingsList) {
      for (const btn of findingsList.querySelectorAll(".assessment-retest-btn")) {
        btn.disabled = assessmentBusy;
      }
    }
  }

  function message(target, text = "", error = false) {
    const node = el(`${target}-message`);
    if (!node) return;
    node.textContent = text;
    node.dataset.error = String(error);
    node.setAttribute("role", error ? "alert" : "status");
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
    el("active-method").value = "GET:query";
    el("active-method").dispatchEvent(new Event("change"));
    el("access-url").value = el("active-url").value;
    if (el("api-url")) el("api-url").value = el("active-url").value;
    if (el("api-json-body")) el("api-json-body").value = "";
    if (el("api-field")) el("api-field").value = "";
    if (el("api-readback-url")) el("api-readback-url").value = "";
    if (el("api-authorization")) el("api-authorization").value = "";
    if (el("api-cookie")) el("api-cookie").value = "";
    for (const name of ["owner-auth", "owner-cookie", "other-auth", "other-cookie"]) el(`access-${name}`).value = "";
    el("finding-form").reset();
    el("manual").open = false;
    el("active-results").replaceChildren();
    el("access-results").replaceChildren();
    el("api-results")?.replaceChildren();
    for (const target of ["check", "manual", "import", "active", "access", "api", "sync"]) message(target);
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
    if (el("api-fields")) el("api-fields").disabled = !asset;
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
          const status = getAssessmentResultStatusMeta(result.status).label;
          const showDetail = result.detail && (result.status === "error" || result.status === "inconclusive");
          item.textContent = `${ACTIVE_SCENARIOS[result.scenario] || result.scenario}: ${status}${showDetail ? ` · ${result.detail}` : ""}`;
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

    if (finding.source === "active" && getRetestScenario(finding.rule)) {
      const isApi = finding.rule.startsWith("api.");
      const formName = isApi ? "api" : "active";
      const retest = document.createElement("button");
      retest.type = "button";
      retest.className = "btn btn-secondary btn-xs assessment-retest-btn";
      retest.textContent = "Повторить на текущем URL";
      retest.disabled = assessmentBusy;
      retest.addEventListener("click", () => {
        const formEl = el(`${formName}-form`);
        const urlEl = el(`${formName}-url`);
        const prep = prepareRetestForm({
          finding,
          urlEl,
          methodEl: isApi ? null : el("active-method"),
          formEl,
          busy: assessmentBusy,
        });
        if (!prep.ok) {
          if (prep.error) message(formName, prep.error, true);
          if (prep.reason === "invalid-url" && typeof urlEl?.reportValidity === "function") {
            urlEl.reportValidity();
          }
          urlEl?.focus?.();
          return;
        }
        if (typeof formEl.checkValidity === "function" && !formEl.checkValidity()) {
          formEl.reportValidity?.();
          return;
        }
        retestFindingId = finding.id;
        try {
          if (typeof formEl.requestSubmit === "function") {
            formEl.requestSubmit();
          } else if (typeof formEl.dispatchEvent === "function" && typeof Event === "function") {
            formEl.dispatchEvent(new Event("submit", { cancelable: true }));
          }
        } finally {
          retestFindingId = "";
        }
      });
      controls.append(retest);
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

  const themeToggleBtn = el("theme-toggle");
  initTheme({ toggleBtn: themeToggleBtn });
  themeToggleBtn?.addEventListener("click", () => {
    toggleTheme({ toggleBtn: themeToggleBtn });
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
  el("active-method").addEventListener("change", () => {
    const post = el("active-method").value.startsWith("POST:");
    if (!post) el("active-body").value = "";
    for (const input of el("active-form").querySelectorAll('input[name="scenario"]')) {
      input.disabled = post && ["headers", "cors", "trace"].includes(input.value);
      if (input.disabled) input.checked = false;
    }
  });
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
  el("active-raw").addEventListener("change", () => {
    const raw = el("active-raw").value;
    if (!raw) return;
    const method = /^POST /i.test(raw) ? "POST" : /^GET /i.test(raw) ? "GET" : "";
    if (!method) return;
    el("active-method").value = method === "GET" ? "GET:query" :
      /^content-type:\s*application\/json\b/im.test(raw) ? "POST:json" : "POST:form";
    el("active-method").dispatchEvent(new Event("change"));
  });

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
      if (finding) {
        if (result.findings.some((item) => item.rule === finding.rule)) {
          finding.status = "reopened";
          finding.updatedAt = new Date().toISOString();
        } else if (result.results.every((item) => item.status !== "error" && item.status !== "inconclusive")) {
          finding.status = "verified";
          finding.updatedAt = new Date().toISOString();
        }
      }
    }
    if (targetAssetId === assetId) {
      const target = payload.mode === "access" ? "access" : payload.mode === "api" ? "api" : "active";
      const output = el(`${target}-results`);
      output.replaceChildren(...result.results.map(({ scenario, status, detail }) => {
        const row = document.createElement("li");
        const statusText = getAssessmentResultStatusMeta(status).label;
        row.textContent = `${ACTIVE_SCENARIOS[scenario] || scenario}: ${statusText}. ${detail}`;
        return row;
      }));
      message(target,
        `Запросов: ${result.requests}. Срабатываний: ${result.findings.length}. Новых находок: ${added}.`);
    }
    save();
    render();
  }

  function activePayload(url) {
    return buildActivePayload({
      url,
      methodValue: el("active-method").value,
      parameter: el("active-parameter").value,
      body: el("active-body").value,
      rawRequest: el("active-raw").value,
      scenarios: [...el("active-form").querySelectorAll('input[name="scenario"]:checked')].map((node) => node.value),
      authorization: el("active-authorization").value,
      cookie: el("active-cookie").value,
      delayMs: el("active-delay").value,
    });
  }

  function clearActiveSecrets() {
    el("active-authorization").value = "";
    el("active-cookie").value = "";
    el("active-raw").value = "";
    el("active-body").value = "";
  }

  el("active-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    const targetAssetId = assetId;
    const targetReport = report;
    let payload;
    try {
      payload = activePayload(el("active-url").value.trim());
    } catch (error) {
      return message("active", error.message, true);
    }
    if (!payload.scenarios.length) return message("active", "Выберите хотя бы один сценарий.", true);
    if (report.checks.length >= MAX_CHECKS) return message("active", `Отчёт вмещает до ${MAX_CHECKS} проверок.`, true);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    setBusyState(true, button);
    message("active", "Проверка выполняется…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport, retestId);
    } catch (error) {
      if (targetReport === report) message("active", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    } finally {
      clearActiveSecrets();
      setBusyState(false, button);
    }
  });

  function createAbortError(messageText = "Серия отменена пользователем.") {
    const err = new Error(messageText);
    err.name = "AbortError";
    return err;
  }

  function waitQueueStep(ms, queue) {
    if (queue.cancelled || queue.controller.signal.aborted) {
      return Promise.reject(createAbortError());
    }
    if (!ms || ms <= 0) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const signal = queue.controller.signal;
      const onAbort = () => {
        clearTimeout(timerId);
        reject(createAbortError());
      };
      const timerId = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async function waitWhilePausedOrDelay(delayMs, queue) {
    const waitPaused = async () => {
      while (queue.paused) {
        if (queue.cancelled || queue.controller.signal.aborted) {
          throw createAbortError();
        }
        await new Promise((resolve, reject) => {
          const signal = queue.controller.signal;
          const cleanup = () => {
            clearTimeout(timerId);
            signal.removeEventListener("abort", onAbort);
            queue.resumeWaiter = null;
          };
          const onAbort = () => {
            cleanup();
            reject(createAbortError());
          };
          const timerId = setTimeout(() => {
            cleanup();
            resolve();
          }, 50);
          queue.resumeWaiter = () => {
            cleanup();
            resolve();
          };
          signal.addEventListener("abort", onAbort, { once: true });
        });
      }
    };

    await waitPaused();
    if (delayMs > 0) {
      await waitQueueStep(delayMs, queue);
      await waitPaused();
    }
  }

  el("active-start-queue").addEventListener("click", async () => {
    if (!assetId || assessmentBusy) return;
    const urls = el("active-queue").value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!urls.length || urls.length > 10 || new Set(urls).size !== urls.length) {
      return message("active", "Укажите от 1 до 10 разных URL.", true);
    }
    if (el("active-raw").value) {
      return message("active", "Скопированный запрос запускается отдельно для одного URL.", true);
    }
    if (report.checks.length + urls.length > MAX_CHECKS) {
      return message("active", "Не хватит места в истории проверок.", true);
    }
    let payloads;
    try {
      payloads = urls.map(activePayload);
    } catch (error) {
      return message("active", error.message, true);
    }
    if (payloads.some((payload) => !payload.scenarios.length)) {
      return message("active", "Выберите сценарии.", true);
    }
    const targetAssetId = assetId;
    const targetReport = report;
    const queue = {
      paused: false,
      cancelled: false,
      controller: new AbortController(),
      resumeWaiter: null,
    };
    activeQueue = queue;
    setBusyState(true, el("active-start-queue"));
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
    if (el("active-cancel-queue")) el("active-cancel-queue").disabled = false;
    let completed = 0;
    try {
      for (const payload of payloads) {
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        await waitWhilePausedOrDelay(completed > 0 ? payload.delay_ms : 0, queue);
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        message("active", `Серия: ${completed + 1} из ${payloads.length}…`);
        const result = await sendAssessment(payload, { signal: queue.controller.signal });
        if (queue.cancelled) throw createAbortError();
        recordActive(payload, result, targetAssetId, targetReport);
        completed += 1;
      }
      message("active", `Серия завершена: ${completed} из ${payloads.length}.`);
    } catch (error) {
      if (queue.cancelled || error?.name === "AbortError") {
        message("active", `Серия отменена после ${completed} проверок.`, false);
      } else {
        message("active", `Серия остановлена после ${completed} проверок: ${error.message}`, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
    } finally {
      activeQueue = null;
      clearActiveSecrets();
      setBusyState(false, el("active-start-queue"));
      el("active-pause-queue").disabled = true;
      el("active-resume-queue").disabled = true;
      if (el("active-cancel-queue")) el("active-cancel-queue").disabled = true;
    }
  });
  el("active-pause-queue").addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    activeQueue.paused = true;
    el("active-pause-queue").disabled = true;
    el("active-resume-queue").disabled = false;
    message("active", "Серия на паузе перед следующим URL.");
  });
  el("active-resume-queue").addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    activeQueue.paused = false;
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
    activeQueue.resumeWaiter?.();
  });
  el("active-cancel-queue")?.addEventListener("click", () => {
    if (!activeQueue) return;
    activeQueue.cancelled = true;
    activeQueue.paused = false;
    activeQueue.resumeWaiter = null;
    activeQueue.controller.abort();
    void cancelAssessment().catch((err) => {
      if (err?.status === 401 || err?.status === 403) handleAuthError(err.message);
    });
    el("active-pause-queue").disabled = true;
    el("active-resume-queue").disabled = true;
    el("active-cancel-queue").disabled = true;
    message("active", "Остановка серии…");
  });

  el("access-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!assetId || assessmentBusy || report.checks.length >= MAX_CHECKS) return;
    let delayMs;
    try {
      delayMs = parseQueueDelayMs(el("active-delay").value);
    } catch (error) {
      return message("access", error.message, true);
    }
    const targetAssetId = assetId;
    const targetReport = report;
    const payload = {
      mode: "access",
      access_kind: el("access-kind").value,
      url: el("access-url").value.trim(),
      delay_ms: delayMs,
      owner: { authorization: el("access-owner-auth").value, cookie: el("access-owner-cookie").value },
      other: { authorization: el("access-other-auth").value, cookie: el("access-other-cookie").value },
    };
    const button = event.currentTarget.querySelector('button[type="submit"]');
    setBusyState(true, button);
    message("access", "Сравнение выполняется…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport);
    } catch (error) {
      if (targetReport === report) message("access", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    } finally {
      for (const name of ["owner-auth", "owner-cookie", "other-auth", "other-cookie"]) el(`access-${name}`).value = "";
      setBusyState(false, button);
    }
  });
  el("api-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy || report.checks.length >= MAX_CHECKS) return;
    let delayMs;
    try {
      delayMs = parseQueueDelayMs(el("active-delay").value);
    } catch (error) {
      return message("api", error.message, true);
    }
    const targetAssetId = assetId;
    const targetReport = report;
    const payload = {
      mode: "api",
      url: el("api-url").value.trim(),
      checks: [...el("api-form").querySelectorAll('input[name="api-check"]:checked')].map((node) => node.value),
      authorization: el("api-authorization").value,
      cookie: el("api-cookie").value,
      json_body: el("api-json-body").value,
      field: el("api-field").value.trim(),
      readback_url: el("api-readback-url").value.trim(),
      delay_ms: delayMs,
    };
    if (!payload.checks.length) return message("api", "Выберите хотя бы один API-сценарий.", true);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    setBusyState(true, button);
    message("api", "API-проверки выполняются…");
    try {
      const result = await sendAssessment(payload);
      recordActive(payload, result, targetAssetId, targetReport, retestId);
    } catch (error) {
      if (targetReport === report) message("api", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    } finally {
      el("api-authorization").value = "";
      el("api-cookie").value = "";
      el("api-json-body").value = "";
      setBusyState(false, button);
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
      const content = await readFileText(file, MAX_ARTIFACT_BYTES);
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
      const data = await readJsonFile(file);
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
      const imported = checkedReport(await readJsonFile(file));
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

  const seenChatRunIds = new Set();
  let sseHandle = null;
  let sseRetryTimer = null;
  let sseUnloading = false;
  let attemptedTabRecovery = false;
  let unsubscribeTabSync = null;

  function showAuthBanner(detail = "") {
    const banner = el("auth-banner");
    if (banner) banner.hidden = false;
    const detailEl = el("auth-detail");
    if (detailEl && detail) detailEl.textContent = detail;
  }

  function hideAuthBanner() {
    const banner = el("auth-banner");
    if (banner) banner.hidden = true;
  }

  function closeAssessmentSse() {
    if (sseRetryTimer !== null) {
      clearTimeout(sseRetryTimer);
      sseRetryTimer = null;
    }
    if (sseHandle) {
      try {
        sseHandle.close();
      } catch (_) {
        /* ignore */
      }
      sseHandle = null;
    }
  }

  function handleAuthError(detail = "") {
    clearAuthTokens();
    closeAssessmentSse();
    showAuthBanner(
      detail ||
        "Сессионный токен недействителен или cookie заблокированы. Откройте ссылку из терминала или введите токен:"
    );
  }

  async function tryRecoverTabToken() {
    if (attemptedTabRecovery) return "";
    attemptedTabRecovery = true;
    const tok = await requestAuthTokenFromTabs({ timeoutMs: 200 });
    if (tok) {
      setMemoryAuthToken(tok, { persist: false });
      return tok;
    }
    return "";
  }

  function recordChatAssessment(payload) {
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    if (runId && seenChatRunIds.has(runId)) return;
    if (runId) {
      if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
      seenChatRunIds.add(runId);
    }
    const normalized = normalizeChatAssessmentEvent(payload);
    if (!normalized) return;

    if (normalized.outcomes.length === 0 && normalized.findings.length === 0) {
      const errNote = payload.error ? `: ${payload.error}` : "";
      message(
        "sync",
        `Проверка из чата завершена (${payload.status || "error"})${errNote}.`,
        payload.status === "error"
      );
      return;
    }

    let targetAsset = normalized.url
      ? findMatchingAsset(report.assets, normalized.url, assetId)
      : report.assets.find((item) => item.id === assetId) || null;
    let createdAsset = false;
    if (!targetAsset) {
      if (report.assets.length >= MAX_ASSETS) {
        message("sync", `Результаты чата не записаны: достигнут лимит активов (${MAX_ASSETS}).`, true);
        return;
      }
      targetAsset = {
        id: crypto.randomUUID(),
        name: (normalized.origin || "chat-target").slice(0, 160),
        scope: "Добавлен автоматически из чата",
      };
      report.assets.push(targetAsset);
      createdAsset = true;
    }

    let added = 0;
    try {
      added = addFindings(normalized.findings, targetAsset.id, "active");
    } catch (error) {
      message("sync", error.message, true);
      return;
    }

    if (report.checks.length >= MAX_CHECKS) {
      message("sync", `История проверок заполнена (${MAX_CHECKS}).`, true);
      save();
      render();
      return;
    }

    report.checks.push({
      assetId: targetAsset.id,
      kind: "active",
      at: normalized.at,
      count: normalized.findings.length,
      summary: normalized.summary,
      outcomes: normalized.outcomes,
    });
    if (!assetId || (createdAsset && !report.assets.some((item) => item.id === assetId))) {
      selectAsset(targetAsset.id);
    }
    save();
    render();
    message(
      "sync",
      `Синхронизация из чата (${targetAsset.name}): запросов ${normalized.requests}, срабатываний ${normalized.findings.length}, новых находок ${added}.`
    );
  }

  function handleSyncEvent(eventName, payload) {
    if (!payload || typeof payload !== "object" || payload.source !== "chat") return;
    if (eventName === "assessment_started") {
      const modeLabel = payload.mode ? ` (${payload.mode})` : "";
      const urlLabel = payload.url ? `: ${payload.url}` : "";
      message("sync", `Чат запустил проверку${modeLabel}${urlLabel}…`);
      return;
    }
    if (eventName === "assessment_finished") {
      recordChatAssessment(payload);
    }
  }

  function scheduleSseReconnect({ forceHeaderAuth = false } = {}) {
    if (sseUnloading || sseRetryTimer !== null) return;
    sseRetryTimer = setTimeout(() => {
      sseRetryTimer = null;
      if (!sseUnloading) connectAssessmentSse({ forceHeaderAuth });
    }, 4000);
  }

  function connectAssessmentSse({ forceHeaderAuth = false } = {}) {
    if (sseUnloading) return;
    closeAssessmentSse();
    const token = getAuthToken();
    const useFetchStream = Boolean(token && (forceHeaderAuth || isCookielessMode()));

    if (useFetchStream) {
      const abortCtrl = new AbortController();
      const handle = {
        close() {
          abortCtrl.abort();
        },
      };
      sseHandle = handle;
      openFetchSseConnection({
        path: "/api/events",
        signal: abortCtrl.signal,
        shouldContinue: () => sseHandle === handle && !sseUnloading && !abortCtrl.signal.aborted,
        onOpen: () => {
          if (sseHandle === handle) hideAuthBanner();
        },
        onEvent: (eventName, rawData) => {
          if (sseHandle !== handle) return;
          if (eventName === "snapshot" || eventName === "state") {
            try {
              captureCsrfToken(JSON.parse(rawData));
            } catch (_) {
              /* ignore */
            }
            return;
          }
          if (eventName === "assessment_started" || eventName === "assessment_finished") {
            try {
              handleSyncEvent(eventName, JSON.parse(rawData));
            } catch (_) {
              /* ignore */
            }
          }
        },
        onUnauthorized: async () => {
          if (sseHandle !== handle || sseUnloading) return;
          const recovered = await tryRecoverTabToken();
          if (sseHandle !== handle || sseUnloading) return;
          if (recovered) {
            connectAssessmentSse({ forceHeaderAuth: true });
          } else {
            handleAuthError();
          }
        },
        onFallback: () => {
          if (sseHandle === handle) scheduleSseReconnect({ forceHeaderAuth: true });
        },
        onDisconnect: () => {
          if (sseHandle === handle) scheduleSseReconnect({ forceHeaderAuth: true });
        },
      });
      return;
    }

    if (typeof EventSource !== "function") return;
    const source = new EventSource("/api/events");
    const handle = {
      close() {
        source.onerror = null;
        source.close();
      },
    };
    sseHandle = handle;
    source.addEventListener("open", () => {
      if (sseHandle === handle) hideAuthBanner();
    });
    source.addEventListener("snapshot", (ev) => {
      if (sseHandle !== handle) return;
      try {
        captureCsrfToken(JSON.parse(ev.data));
      } catch (_) {
        /* ignore */
      }
    });
    for (const evName of ["assessment_started", "assessment_finished"]) {
      source.addEventListener(evName, (ev) => {
        if (sseHandle !== handle) return;
        try {
          handleSyncEvent(evName, JSON.parse(ev.data));
        } catch (_) {
          /* ignore */
        }
      });
    }
    source.onerror = async () => {
      if (sseHandle !== handle || sseUnloading) return;
      closeAssessmentSse();
      const check = await verifyCookieRejection();
      if (sseUnloading) return;
      if (check.rejected) {
        const recovered = getAuthToken() || (await tryRecoverTabToken());
        if (sseUnloading) return;
        if (recovered) {
          setMemoryAuthToken(recovered, { persist: false });
          connectAssessmentSse({ forceHeaderAuth: true });
        } else {
          handleAuthError();
        }
        return;
      }
      scheduleSseReconnect({ forceHeaderAuth: false });
    };
  }

  el("reauth-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = el("reauth-token-input");
    const raw = String(input?.value || "").trim();
    if (!raw) {
      showAuthBanner("Введите токен авторизации из терминала.");
      input?.focus?.();
      return;
    }
    const submitBtn = el("reauth-submit");
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await fetch("/api/state", {
        method: "GET",
        credentials: "same-origin",
        headers: buildApiHeaders({ "X-Qwen-Token": raw }, { includeAuth: false, includeCsrf: false }),
      });
      const { data } = await readJsonResponse(res);
      if (!res.ok) {
        if (res.status === 401 || res.status === 403) {
          handleAuthError("Неверный токен авторизации (403). Проверьте токен из терминала.");
          return;
        }
        showAuthBanner(`Ошибка проверки токена: HTTP ${res.status}`);
        return;
      }
      setMemoryAuthToken(raw, { persist: isCookielessMode() });
      captureCsrfToken(data);
      if (input) input.value = "";
      attemptedTabRecovery = false;
      hideAuthBanner();
      connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
    } catch (err) {
      showAuthBanner(`Не удалось связаться с сервером: ${err.message}`);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  const cleanup = () => {
    sseUnloading = true;
    closeAssessmentSse();
    if (typeof unsubscribeTabSync === "function") {
      unsubscribeTabSync();
      unsubscribeTabSync = null;
    }
  };
  activeAssessmentTeardown = cleanup;
  window.addEventListener("pagehide", cleanup);

  let syncReady = Promise.resolve();
  if (enableLiveSync) {
    unsubscribeTabSync = subscribeTabAssessmentEvents(handleSyncEvent);
    syncReady = (async () => {
      if (sseUnloading) return;
      if (isCookielessMode() && !getAuthToken()) {
        const tok = await tryRecoverTabToken();
        if (sseUnloading) return;
        if (!tok) {
          showAuthBanner(
            "Сессионный токен не найден в текущей вкладке. Введите токен из терминала или откройте рабочую область по ссылке запуска:"
          );
          return;
        }
      }
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
    })();
  }

  return { teardown: cleanup, syncReady };
}

if (typeof document !== "undefined") {
  initAssessmentPage();
}
