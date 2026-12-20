import {
  ACTIVE_SCENARIOS,
  MAX_CHECKS,
  MAX_FINDINGS,
  SEVERITIES,
  STORAGE_KEY,
  buildFindingDedupKey,
  buildFindingRetestMeta,
  checkedReport,
  readJsonFile,
  sanitizeCheckMethod,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeFindingTag,
  sanitizeSpecSummary,
  sarifFindings,
} from "./assessment_helpers.js";
import { toHtml, toSarif } from "../assessment_exports.js";
import { openConfirmDialog } from "./utils.js";

/**
 * Determine whether a report contains any assets, findings, or checks.
 * @param {object} report
 * @returns {boolean}
 */
export function hasReportData(report) {
  return (
    Boolean(report) &&
    ((Array.isArray(report.assets) && report.assets.length > 0) ||
      (Array.isArray(report.findings) && report.findings.length > 0) ||
      (Array.isArray(report.checks) && report.checks.length > 0))
  );
}

/**
 * Load and validate any saved draft from sessionStorage on page startup.
 * Keeps valid v1 drafts as `pendingSavedDraft` if dynamic catalog hydration is needed.
 * @param {{enableLiveSync?: boolean}} [opts]
 * @returns {{report: object, assetId: string, hasUnexportedChanges: boolean, pendingSavedDraft: object|null, loadError: boolean}}
 */
export function loadSavedDraft({ enableLiveSync = false } = {}) {
  const emptyReport = { version: 1, assets: [], findings: [], checks: [] };
  try {
    const rawSaved = sessionStorage.getItem(STORAGE_KEY);
    const saved = rawSaved ? JSON.parse(rawSaved) : null;
    if (!saved) {
      return {
        report: emptyReport,
        assetId: "",
        hasUnexportedChanges: false,
        pendingSavedDraft: null,
        loadError: false,
      };
    }
    try {
      const report = checkedReport(saved.report);
      const assetId =
        report.assets.find(({ id }) => id === saved.assetId)?.id || report.assets[0]?.id || "";
      return {
        report,
        assetId,
        hasUnexportedChanges: hasReportData(report),
        pendingSavedDraft: null,
        loadError: false,
      };
    } catch {
      return {
        report: emptyReport,
        assetId: "",
        hasUnexportedChanges: false,
        pendingSavedDraft: enableLiveSync && saved?.report?.version === 1 ? saved : null,
        loadError: true,
      };
    }
  } catch {
    return {
      report: emptyReport,
      assetId: "",
      hasUnexportedChanges: false,
      pendingSavedDraft: null,
      loadError: true,
    };
  }
}

/**
 * Persist current report and selected asset ID into sessionStorage.
 * @param {object} report
 * @param {string} assetId
 * @returns {boolean}
 */
export function persistDraftToSession(report, assetId) {
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ report, assetId }));
    return true;
  } catch {
    return false;
  }
}

/**
 * Re-hydrate a deferred draft once dynamic backend catalog rules are loaded.
 * @param {object} pendingSavedDraft
 * @returns {{report: object, assetId: string}|null}
 */
export function hydrateDeferredDraft(pendingSavedDraft) {
  if (!pendingSavedDraft) return null;
  try {
    const report = checkedReport(pendingSavedDraft.report);
    const assetId =
      report.assets.find(({ id }) => id === pendingSavedDraft.assetId)?.id ||
      report.assets[0]?.id ||
      "";
    return { report, assetId };
  } catch {
    return null;
  }
}

/**
 * Sanitize, deduplicate, and append findings for an asset into `report.findings`.
 * @param {object} report
 * @param {Array} items
 * @param {string} targetAssetId
 * @param {string} source
 * @param {object|null} [payload]
 * @returns {number}
 */
export function addFindingsToReport(report, items, targetAssetId, source, payload = null) {
  if (!Array.isArray(items) || items.length === 0) return 0;
  const known = new Set(
    report.findings.filter((item) => item.assetId === targetAssetId).map(buildFindingDedupKey)
  );
  const additions = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const rule =
      String(item.rule || (source === "active" ? "active.chat" : "MANUAL")).trim().slice(0, 160) ||
      "UNKNOWN";
    const severity = Object.hasOwn(SEVERITIES, item.severity) ? item.severity : "info";
    const title = String(item.title || rule).trim().slice(0, 180) || rule;
    const evidence = String(item.evidence || title).trim().slice(0, 1400) || title;
    const recommendation =
      typeof item.recommendation === "string" ? item.recommendation.trim().slice(0, 800) : "";
    const meta =
      source === "active"
        ? buildFindingRetestMeta(item, payload)
        : buildFindingRetestMeta(item, null);
    const owaspApi = sanitizeFindingTag(item?.owasp_api, 48);
    const cwe = sanitizeFindingTag(item?.cwe, 48);
    const record = {
      rule,
      severity,
      title,
      evidence,
      recommendation,
      ...meta,
      ...(owaspApi ? { owasp_api: owaspApi } : {}),
      ...(cwe ? { cwe } : {}),
      assetId: targetAssetId,
      source,
    };
    const key = buildFindingDedupKey(record);
    if (known.has(key)) continue;
    known.add(key);
    additions.push({
      ...record,
      id: crypto.randomUUID(),
      status: "open",
      updatedAt: new Date().toISOString(),
    });
  }
  if (report.findings.length + additions.length > MAX_FINDINGS) {
    throw new Error(`Отчёт вмещает до ${MAX_FINDINGS} находок.`);
  }
  report.findings.push(...additions);
  return additions.length;
}

/**
 * Record an active/access/API check result onto a report, update retest statuses safely,
 * and return sanitized rendering metadata.
 * @param {object} report
 * @param {{payload: object, result: object, targetAssetId: string, retestId?: string}} args
 * @returns {{added: number, reqCount: number, findingsCount: number, outcomes: Array, comparison: Array|undefined, specSummary: object|undefined, checksFull: boolean}}
 */
export function recordActiveCheckResult(
  report,
  { payload, result, targetAssetId, retestId = "" }
) {
  const findingsList = Array.isArray(result?.findings) ? result.findings : [];
  const reqCount = Number.isInteger(result?.requests) ? result.requests : 0;
  const added = addFindingsToReport(report, findingsList, targetAssetId, "active", payload);

  let targetLabel = String(payload?.url || "").trim() || "target";
  try {
    const target = new URL(payload.url);
    targetLabel = `${target.origin}${target.pathname}`;
  } catch {
    /* keep raw fallback */
  }
  const names =
    payload.mode === "access"
      ? [payload.access_kind === "function" ? "Сравнение функции (BFLA)" : "Сравнение объекта (BOLA)"]
      : (payload.mode === "api" ? payload.checks : payload.scenarios).map(
          (item) => ACTIVE_SCENARIOS[item] || item
        );
  const summary = `${targetLabel.slice(0, 170)}; ${names.join(", ").slice(0, 100)}; запросов: ${reqCount}`.slice(
    0,
    300
  );
  const outcomes = sanitizeCheckOutcomes(result?.results);
  const method = sanitizeCheckMethod(result?.method || payload.request_method);
  const comparison = sanitizeComparison(result?.comparison);
  const specSummary = sanitizeSpecSummary(result?.spec_summary);

  let checksFull = false;
  if (report.checks.length < MAX_CHECKS) {
    report.checks.push({
      assetId: targetAssetId,
      kind: "active",
      at: new Date().toISOString(),
      count: Math.min(findingsList.length, MAX_FINDINGS),
      summary,
      outcomes,
      ...(method ? { method } : {}),
      ...(comparison ? { comparison } : {}),
      ...(specSummary ? { spec_summary: specSummary } : {}),
    });
  } else {
    checksFull = true;
  }

  if (retestId) {
    const finding = report.findings.find(
      (item) => item.id === retestId && item.assetId === targetAssetId
    );
    if (finding) {
      if (findingsList.some((item) => item?.rule === finding.rule)) {
        finding.status = "reopened";
        finding.updatedAt = new Date().toISOString();
      } else if (
        outcomes.length > 0 &&
        outcomes.every((item) => item.status !== "error" && item.status !== "inconclusive")
      ) {
        finding.status = "verified";
        finding.updatedAt = new Date().toISOString();
      }
    }
  }

  return {
    added,
    reqCount,
    findingsCount: findingsList.length,
    outcomes,
    comparison,
    specSummary,
    checksFull,
  };
}

/**
 * Trigger browser file download for serialized JSON, SARIF, or HTML report output.
 * @param {string} content
 * @param {string} mime
 * @param {string} extension
 */
function downloadAssessmentFile(content, mime, extension) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `qwen-assessment-${new Date().toISOString().slice(0, 10)}.${extension}`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Bind import/export/open-report/reset draft controls to the report state store.
 * @param {object} ctx
 */
export function bindReportDraftActions({
  el,
  reportFile,
  sarifFile,
  getReport,
  setReport,
  getAssetId,
  getReportRevision,
  hasUnexported,
  clearUnexported,
  selectAsset,
  save,
  render,
  message,
  clearAllSecrets,
  isBusy = () => false,
}) {
  el("import")?.addEventListener("click", () => {
    if (!isBusy()) sarifFile?.click();
  });
  sarifFile?.addEventListener("change", async () => {
    const file = sarifFile.files[0];
    sarifFile.value = "";
    const targetAssetId = getAssetId();
    if (!file || !targetAssetId || isBusy()) return;
    const targetReport = getReport();
    try {
      const data = await readJsonFile(file);
      if (targetReport !== getReport()) return;
      if (isBusy()) return message("import", "Дождитесь завершения операции и повторите импорт.", true);
      const targetAsset = getReport().assets.find(({ id }) => id === targetAssetId);
      if (!targetAsset) {
        message("import", "Выбранный актив был удалён во время импорта.", true);
        return;
      }
      const findings = sarifFindings(data);
      const added = addFindingsToReport(getReport(), findings, targetAssetId, "sarif");
      message("import", `${targetAsset.name} · Импортировано находок: ${added}.`);
      save();
      render();
    } catch (error) {
      if (targetReport === getReport()) message("import", error.message, true);
    }
  });

  el("open-report")?.addEventListener("click", () => {
    if (isBusy()) return;
    reportFile?.click();
  });
  reportFile?.addEventListener("change", async () => {
    const file = reportFile.files[0];
    reportFile.value = "";
    if (!file || isBusy()) return;
    const revision = getReportRevision();
    try {
      const imported = checkedReport(await readJsonFile(file));
      if (isBusy() || revision !== getReportRevision()) {
        throw new Error("Черновик изменился во время загрузки. Откройте файл ещё раз.");
      }
      const currentReport = getReport();
      if (currentReport.assets.length) {
        const replaceOk = await openConfirmDialog({
          title: "Заменить текущий черновик?",
          message: "Заменить текущий черновик? Чтобы сохранить его, сначала скачайте отчёт.",
          confirmLabel: "Заменить",
          danger: true,
        });
        if (!replaceOk) return;
      }
      if (isBusy() || revision !== getReportRevision()) {
        throw new Error("Черновик изменился. Откройте файл ещё раз.");
      }
      setReport(imported);
      selectAsset(imported.assets[0]?.id || "");
      message("scope");
      if (save({ markUnexported: false })) message("report", "Отчёт открыт.");
      render();
    } catch (error) {
      message("report", error.message, true);
    }
  });

  el("export")?.addEventListener("click", () => {
    downloadAssessmentFile(JSON.stringify(getReport(), null, 2), "application/json", "json");
    clearUnexported();
  });
  el("export-sarif")?.addEventListener("click", () =>
    downloadAssessmentFile(JSON.stringify(toSarif(getReport()), null, 2), "application/sarif+json", "sarif")
  );
  el("export-html")?.addEventListener("click", () =>
    downloadAssessmentFile(toHtml(getReport()), "text/html", "html")
  );

  el("reset-draft")?.addEventListener("click", async () => {
    if (isBusy() || !hasReportData(getReport())) return;
    const resetOk = await openConfirmDialog({
      title: "Сбросить черновик аудита?",
      message: "Сбросить весь черновик аудита (активы, находки и историю проверок)?",
      confirmLabel: "Сбросить",
      danger: true,
    });
    if (!resetOk || isBusy()) return;
    setReport({ version: 1, assets: [], findings: [], checks: [] });
    selectAsset("");
    clearAllSecrets({ clearProfiles: true });
    clearUnexported();
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
    message("scope");
    message("report", "Черновик сброшен.");
    render();
  });

  return { hasUnexported };
}
