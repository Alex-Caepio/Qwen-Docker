import {
  SEVERITIES,
  SEVERITY_BADGES,
  buildAssessmentHandoffUrl,
  sanitizeCheckOutcomes,
  sanitizeNonSecretUrl,
} from "./assessment_helpers.js";
import {
  detectScannerToolOutput,
  redactScannerContentForHandoff,
} from "./assessment_payloads.js";
import {
  appendClassificationTags,
  appendComparisonSummaryBlock,
  appendSpecSummaryBlock,
  createAssessmentOutcomesTableElement,
} from "./assessment_renderers.js";
import { store } from "./state.js";
import { persistScanHandoffSession, publishScanHandoff } from "./transport.js";
import {
  copyText,
  formatDateTime,
  formatMessageTimestamp,
  formatRuPlural,
  getDayKey,
  getToolCategory,
  parseArguments,
} from "./utils.js";

/**
 * Render assistant tool-call summary pills inside a message card.
 * @param {HTMLElement} toolCallsContainer
 * @param {Array} toolCalls
 */
export function renderAssistantToolCalls(toolCallsContainer, toolCalls) {
  if (!Array.isArray(toolCalls) || toolCalls.length === 0) {
    toolCallsContainer.replaceChildren();
    toolCallsContainer.hidden = true;
    return;
  }

  const pills = [];
  for (const tc of toolCalls) {
    const fn = tc?.function || tc;
    const callName = fn?.name || "tool";
    const pill = document.createElement("span");
    pill.className = "msg-tool-call-pill mono";
    pill.textContent = `Вызов инструмента: ${callName}`;
    pills.push(pill);
  }
  toolCallsContainer.hidden = false;
  toolCallsContainer.replaceChildren(...pills);
}

/**
 * Parse JSON payload emitted by assessment_run tool calls.
 * @param {string} toolName
 * @param {string} outputText
 * @returns {object|null}
 */
export function parseAssessmentToolPayload(toolName, outputText) {
  if (toolName !== "assessment_run") return null;
  const trimmed = String(outputText || "").trim();
  if (!trimmed.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    if (!Array.isArray(parsed.results) && typeof parsed.error !== "string") return null;
    return parsed;
  } catch (_) {
    return null;
  }
}

/**
 * Render structured assessment_run findings, comparison table, spec summary, and raw JSON toggle.
 */
export function renderAssessmentToolBody(wrap, data, argsObj, rawBar, rawPre) {
  const results = sanitizeCheckOutcomes(data.results);
  const findings = Array.isArray(data.findings) ? data.findings : [];
  const reqCount = Number.isFinite(Number(data.requests)) ? Number(data.requests) : 0;

  if (data.error) {
    const errBox = document.createElement("div");
    errBox.className = "inline-alert inline-alert-red";
    errBox.textContent = String(data.error);
    wrap.appendChild(errBox);
  }

  if (results.length > 0 || findings.length > 0 || !data.error) {
    const summaryStrip = document.createElement("div");
    summaryStrip.className = "health-pills";
    const addPill = (text, cls = "badge-neutral") => {
      const span = document.createElement("span");
      span.className = `badge ${cls}`;
      span.textContent = text;
      summaryStrip.appendChild(span);
    };
    addPill(`Режим: ${data?.mode || argsObj?.mode || "http"}`);
    const effMethod = data?.method || argsObj?.request_method;
    if (effMethod) {
      addPill(`Метод: ${String(effMethod).toUpperCase()}`);
    }
    addPill(`Запросов: ${reqCount}`);
    addPill(`Проверок: ${results.length}`);
    addPill(`Находок: ${findings.length}`, findings.length > 0 ? "badge-amber" : "badge-ok");
    if (argsObj?.other_url) {
      const safeOtherUrl = sanitizeNonSecretUrl(String(argsObj.other_url));
      if (safeOtherUrl) {
        addPill(`Другой URL: ${safeOtherUrl}`);
      }
    }
    if (argsObj?.include_unauth === true) {
      addPill("Без авторизации: да");
    }
    wrap.appendChild(summaryStrip);
  }

  appendComparisonSummaryBlock(wrap, data.comparison, {
    summaryTag: "p",
    summaryClass: "muted-empty",
    summaryPrefix: "Сравнение ответов — ",
    summaryOpts: { includeMethod: false },
    detailsClass: "approval-json-details",
    wrapClass: "md-table-wrap",
    tableClass: "",
  });

  appendSpecSummaryBlock(wrap, data.spec_summary, {
    summaryTag: "p",
    summaryClass: "muted-empty",
    prefix: "Спецификация: ",
    hideUnknownCount: true,
    detailsClass: "approval-json-details",
  });

  const outcomesTable = createAssessmentOutcomesTableElement(results, {
    detailsClass: "approval-json-details",
    wrapClass: "md-table-wrap",
  });
  if (outcomesTable) {
    wrap.appendChild(outcomesTable);
  }

  const findingsWrap = document.createElement("div");
  findingsWrap.className = "md-body";
  if (findings.length > 0) {
    const heading = document.createElement("h4");
    heading.textContent = `Находки (${findings.length})`;
    const list = document.createElement("ul");
    for (const f of findings) {
      if (!f || typeof f !== "object") continue;
      const li = document.createElement("li");
      const sev = String(f.severity || "info");
      const sevBadge = document.createElement("span");
      sevBadge.className = Object.hasOwn(SEVERITY_BADGES, sev)
        ? SEVERITY_BADGES[sev]
        : "badge badge-neutral";
      sevBadge.textContent = Object.hasOwn(SEVERITIES, sev) ? SEVERITIES[sev] : sev;
      li.appendChild(sevBadge);
      appendClassificationTags(li, { owaspApi: f.owasp_api, cwe: f.cwe });

      const title = document.createElement("strong");
      title.textContent = ` ${f.title || f.rule || "Находка"}`;
      li.appendChild(title);

      if (f.rule) {
        const ruleCode = document.createElement("code");
        ruleCode.textContent = String(f.rule);
        li.append(" ", ruleCode);
      }
      if (f.evidence) {
        const ev = document.createElement("p");
        ev.textContent = String(f.evidence);
        li.appendChild(ev);
      }
      if (f.recommendation) {
        const rec = document.createElement("p");
        rec.textContent = `Рекомендация: ${f.recommendation}`;
        li.appendChild(rec);
      }
      list.appendChild(li);
    }
    findingsWrap.append(heading, list);
  } else if (!data.error) {
    const emptyNote = document.createElement("p");
    emptyNote.className = "muted-empty";
    emptyNote.textContent = "Находок не обнаружено.";
    findingsWrap.appendChild(emptyNote);
  }
  wrap.appendChild(findingsWrap);

  const rawDetails = document.createElement("details");
  rawDetails.className = "approval-json-details";
  const rawSummary = document.createElement("summary");
  rawSummary.textContent = "Исходный JSON ответа";
  rawDetails.append(rawSummary, rawBar, rawPre);

  const actionsRow = document.createElement("div");
  actionsRow.className = "tool-output-bar";
  const openAuditLink = document.createElement("a");
  openAuditLink.className = "btn btn-secondary btn-xs";
  openAuditLink.href = buildAssessmentHandoffUrl({
    url: argsObj?.url || data?.url,
    method: data?.method || argsObj?.request_method || argsObj?.method,
    mode: data?.mode || argsObj?.mode,
  });
  openAuditLink.target = "_blank";
  openAuditLink.rel = "noopener noreferrer";
  openAuditLink.textContent = "Открыть в консоли аудита ↗";
  actionsRow.appendChild(openAuditLink);

  wrap.append(actionsRow, rawDetails);
}

/**
 * Build a complete tool-result row (card, approval/scanner/assessment badges, arguments, output, handoff links).
 * @param {object} msg
 * @param {HTMLElement} row
 * @returns {{node: HTMLElement}}
 */
export function createToolMessageEntry(msg, row) {
  const card = document.createElement("article");
  card.className = "tool-card";
  const toolName = msg.name || "tool";
  const cat = getToolCategory(toolName);
  const argsObj = parseArguments(msg.arguments);
  const outputText = String(msg.content ?? "");
  const assessmentData = parseAssessmentToolPayload(toolName, outputText);

  const head = document.createElement("div");
  head.className = "tool-card-head";

  const titleGroup = document.createElement("div");
  titleGroup.className = "tool-card-title";

  const catBadge = document.createElement("span");
  catBadge.className = `cat-badge ${cat.cls}`;
  catBadge.textContent = cat.label;

  const nameEl = document.createElement("code");
  nameEl.className = "tool-name mono";
  nameEl.textContent = toolName;

  const safePreviewUrl =
    toolName === "assessment_run" && argsObj.url
      ? sanitizeNonSecretUrl(String(argsObj.url)) || "[REDACTED_URL]"
      : argsObj.url;
  const previewText =
    argsObj.command ||
    (toolName === "assessment_run" && argsObj.request_method && safePreviewUrl
      ? `${argsObj.request_method} ${safePreviewUrl}`
      : safePreviewUrl) ||
    (Object.keys(argsObj).length ? JSON.stringify(argsObj) : "");
  titleGroup.append(catBadge, nameEl);
  if (previewText) {
    const prev = document.createElement("span");
    prev.className = "tool-arg-preview mono";
    prev.textContent = String(previewText);
    prev.title = String(previewText);
    titleGroup.appendChild(prev);
  }

  const rightGroup = document.createElement("div");
  rightGroup.className = "tool-card-right";

  const exitMatch = toolName === "bash" ? outputText.match(/^exit=(-?\d+)/m) : null;
  if (exitMatch) {
    const exitCode = Number(exitMatch[1]);
    const exitBadge = document.createElement("span");
    exitBadge.className = `badge ${exitCode === 0 ? "badge-ok" : "badge-amber"} mono`;
    exitBadge.textContent = `exit=${exitCode}`;
    rightGroup.appendChild(exitBadge);
  }
  if (assessmentData) {
    if (assessmentData.error) {
      const errBadge = document.createElement("span");
      errBadge.className = "badge badge-red";
      errBadge.textContent = "Ошибка";
      rightGroup.appendChild(errBadge);
    } else {
      const findingsLen = Array.isArray(assessmentData.findings) ? assessmentData.findings.length : 0;
      const reqLen = Number.isFinite(Number(assessmentData.requests))
        ? Number(assessmentData.requests)
        : 0;
      const findingsBadge = document.createElement("span");
      findingsBadge.className = `badge ${findingsLen > 0 ? "badge-amber" : "badge-ok"}`;
      findingsBadge.textContent = `Находок: ${findingsLen}`;
      const reqBadge = document.createElement("span");
      reqBadge.className = "badge badge-neutral";
      reqBadge.textContent = `Запросов: ${reqLen}`;
      rightGroup.append(findingsBadge, reqBadge);
    }
  }

  const approvalBadge = document.createElement("span");
  if (msg.approved === false) {
    approvalBadge.className = "badge badge-red";
    approvalBadge.textContent = "Отклонено";
  } else if (msg.auto_approved === true) {
    approvalBadge.className = "badge badge-amber badge-bypass";
    approvalBadge.textContent = "Авто (Bypass)";
  } else {
    approvalBadge.className = "badge badge-ok";
    approvalBadge.textContent = "Разрешено";
  }
  rightGroup.appendChild(approvalBadge);

  if (msg.ts) {
    const tsEl = document.createElement("span");
    tsEl.className = "msg-meta mono";
    tsEl.textContent = formatMessageTimestamp(msg.ts);
    if (getDayKey(msg.ts)) tsEl.title = formatDateTime(msg.ts);
    rightGroup.appendChild(tsEl);
  }

  head.append(titleGroup, rightGroup);
  card.appendChild(head);

  const details = document.createElement("details");
  details.className = "tool-details";
  const lineCount = outputText ? outputText.split("\n").length : 0;
  const defaultOpen =
    Boolean(assessmentData) ||
    msg.approved === false ||
    (lineCount <= 6 && outputText.length <= 360);
  if (!store.toolOpenState.has(msg.id)) {
    store.toolOpenState.set(msg.id, defaultOpen);
  }
  details.open = Boolean(store.toolOpenState.get(msg.id));
  details.addEventListener("toggle", () => {
    if (msg.id) store.toolOpenState.set(msg.id, details.open);
  });

  const summary = document.createElement("summary");
  if (assessmentData) {
    if (assessmentData.error && !Array.isArray(assessmentData.results)) {
      summary.textContent = `Ошибка проверки: ${assessmentData.error}`;
    } else {
      const resCount = Array.isArray(assessmentData.results) ? assessmentData.results.length : 0;
      const fCount = Array.isArray(assessmentData.findings) ? assessmentData.findings.length : 0;
      const reqs = Number.isFinite(Number(assessmentData.requests))
        ? Number(assessmentData.requests)
        : 0;
      summary.textContent = `Сводка проверки: запросов ${reqs}, проверок ${resCount}, находок ${fCount}`;
    }
  } else {
    summary.textContent = `Результат выполнения (${lineCount} ${formatRuPlural(lineCount, "строка", "строки", "строк")}, ${outputText.length} симв.)`;
  }
  details.appendChild(summary);

  const wrap = document.createElement("div");
  wrap.className = "tool-output-wrap";

  if (msg.arguments && Object.keys(argsObj).length > 0) {
    let displayArgs = argsObj;
    if (toolName.startsWith("assessment_")) {
      displayArgs = { ...argsObj };
      for (const urlKey of [
        "url",
        "other_url",
        "readback_url",
        "spec_url",
        "openapi_spec_url",
        "openapi_url",
        "base_url",
      ]) {
        if (typeof displayArgs[urlKey] === "string" && displayArgs[urlKey]) {
          displayArgs[urlKey] = sanitizeNonSecretUrl(displayArgs[urlKey]) || "[REDACTED_URL]";
        }
      }
    }
    const argsJsonText = JSON.stringify(displayArgs, null, 2);
    const argsBar = document.createElement("div");
    argsBar.className = "tool-output-bar tool-args-bar";
    const argsLbl = document.createElement("span");
    argsLbl.textContent = "Параметры вызова";
    const copyArgsBtn = document.createElement("button");
    copyArgsBtn.type = "button";
    copyArgsBtn.className = "btn btn-ghost btn-xs";
    copyArgsBtn.textContent = "Копировать параметры";
    copyArgsBtn.addEventListener("click", () => copyText(argsJsonText, copyArgsBtn));
    argsBar.append(argsLbl, copyArgsBtn);

    const argsPre = document.createElement("pre");
    argsPre.className = "tool-args-block mono";
    argsPre.tabIndex = 0;
    argsPre.setAttribute("tabindex", "0");
    argsPre.textContent = argsJsonText;
    wrap.append(argsBar, argsPre);
  }

  const bar = document.createElement("div");
  bar.className = "tool-output-bar";
  const lbl = document.createElement("span");
  lbl.textContent = "Вывод инструмента";
  const barActions = document.createElement("span");
  barActions.className = "tool-output-actions";
  const rawToolUrl = typeof argsObj?.url === "string" ? argsObj.url.trim() : "";
  const safeToolUrl = !assessmentData && rawToolUrl ? sanitizeNonSecretUrl(rawToolUrl) : "";
  if (safeToolUrl && /^https?:\/\//i.test(safeToolUrl)) {
    const handoffLink = document.createElement("a");
    handoffLink.className = "btn btn-ghost btn-xs";
    handoffLink.href = buildAssessmentHandoffUrl({
      url: safeToolUrl,
      method: argsObj?.method || argsObj?.request_method || "",
    });
    handoffLink.target = "_blank";
    handoffLink.rel = "noopener noreferrer";
    handoffLink.textContent = "В /assessment ↗";
    handoffLink.title = "Открыть URL в консоли аудита";
    barActions.appendChild(handoffLink);
  }
  const scannerHit = !assessmentData ? detectScannerToolOutput(toolName, outputText) : null;
  if (scannerHit) {
    const scrubbedContent = redactScannerContentForHandoff(outputText);
    const handoffId = publishScanHandoff({
      tool: scannerHit.tool,
      content: scrubbedContent,
      url: safeToolUrl || "",
      persistSession: false,
    });
    if (handoffId) {
      const ingestLink = document.createElement("a");
      ingestLink.className = "btn btn-secondary btn-xs";
      ingestLink.href = buildAssessmentHandoffUrl({
        url: safeToolUrl || "",
        mode: "scan",
        scanImport: handoffId,
      });
      ingestLink.target = "_blank";
      ingestLink.rel = "noopener noreferrer";
      ingestLink.textContent = "Импортировать в /assessment ↗";
      ingestLink.title = `Импортировать вывод ${scannerHit.tool} (${scannerHit.count}) в консоль аудита`;
      ingestLink.addEventListener("click", () => persistScanHandoffSession(handoffId));
      barActions.appendChild(ingestLink);
    }
  }
  const copyOutBtn = document.createElement("button");
  copyOutBtn.type = "button";
  copyOutBtn.className = "btn btn-ghost btn-xs";
  copyOutBtn.textContent = "Копировать вывод";
  copyOutBtn.addEventListener("click", () => copyText(outputText, copyOutBtn));
  barActions.appendChild(copyOutBtn);
  bar.append(lbl, barActions);

  const outPre = document.createElement("pre");
  outPre.className = "tool-output-pre mono";
  outPre.tabIndex = 0;
  outPre.setAttribute("tabindex", "0");
  outPre.textContent = outputText || "(пустой вывод)";

  if (assessmentData) {
    renderAssessmentToolBody(wrap, assessmentData, argsObj, bar, outPre);
  } else {
    wrap.append(bar, outPre);
  }
  details.appendChild(wrap);
  card.appendChild(details);
  row.appendChild(card);
  return { node: row };
}
