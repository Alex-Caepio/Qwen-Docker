import { els } from "./dom.js";
import {
  ACTIVE_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  buildDiagnosticsDetailItems,
  formatDiagnosticsSummary,
  getAssessmentResultStatusMeta,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeDiagnostics,
  sanitizeFindingTag,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
} from "./assessment_helpers.js";
import {
  cancelFrame,
  copyText,
  formatTimestamp,
  getToolCategory,
  parseArguments,
  scheduleFrame,
} from "./utils.js";
import {
  renderInlineMarkdown,
  renderMarkdown,
  renderMarkdownBlock,
  splitMarkdownBlocks,
} from "./markdown.js";
import { store } from "./state.js";
import { hasActiveLlmApiKey } from "./flags.js";

const messageCallbacks = {
  onPhaseChange: () => {},
};

export function registerMessageCallbacks(nextCallbacks) {
  Object.assign(messageCallbacks, nextCallbacks);
}

export function isScrolledNearBottom(el) {
  if (!el) return true;
  return el.scrollHeight - el.scrollTop - el.clientHeight < 90;
}

export function scrollChatToBottom() {
  if (!els.chatScroll) return;
  els.chatScroll.scrollTop = els.chatScroll.scrollHeight;
  updateJumpToBottomVisibility();
}

export function updateJumpToBottomVisibility() {
  if (!els.jumpToBottomBtn || !els.chatScroll) return;
  const hasMessages = store.state.messages.length > 0;
  const nearBottom = isScrolledNearBottom(els.chatScroll);
  const canScroll = els.chatScroll.scrollHeight - els.chatScroll.clientHeight > 120;
  els.jumpToBottomBtn.hidden = !(hasMessages && canScroll && !nearBottom);
}

const HAS_PLAIN_TEXT_SPECIAL_RE = /[\\`*_\[\]~<>]/;

function hashTextSampled(text) {
  const s = String(text ?? "");
  const len = s.length;
  let h = 2166136261 >>> 0;
  if (len <= 4096) {
    for (let i = 0; i < len; i += 1) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return `${len}:${h.toString(36)}`;
  }
  for (let i = 0; i < 1024; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  const midEnd = len - 1024;
  const step = Math.max(1, Math.floor((midEnd - 1024) / 1024));
  for (let i = 1024; i < midEnd; i += step) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  for (let i = midEnd; i < len; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return `${len}:${h.toString(36)}`;
}

function fastValueKey(val, depth = 0) {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return `s(${hashTextSampled(val)})`;
  if (typeof val !== "object") return String(val);
  if (depth >= 4) return "obj";
  if (Array.isArray(val)) {
    const len = val.length;
    if (len > 32) {
      return `a(${len}:${fastValueKey(val[0], depth + 1)},${fastValueKey(val[len - 1], depth + 1)})`;
    }
    return `[${val.map((item) => fastValueKey(item, depth + 1)).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${k}:${fastValueKey(val[k], depth + 1)}`).join(",")}}`;
}

function buildMessageFingerprint(msg) {
  return [
    msg.id ?? "",
    msg.role ?? "",
    hashTextSampled(msg.content),
    msg.name || "",
    msg.approved === undefined ? "" : String(msg.approved),
    msg.auto_approved ? "1" : "0",
    msg.ts || "",
    msg.streaming ? "1" : "0",
    msg.finish_reason || "",
    fastValueKey(msg.usage),
    fastValueKey(msg.arguments),
    fastValueKey(msg.tool_calls),
  ].join("\u0000");
}

export function cancelScheduledStreamingFlush() {
  if (store.streamRafId !== null) {
    cancelFrame(store.streamRafId);
    store.streamRafId = null;
  }
  store.pendingStreamMessageIds.clear();
  store.pendingStreamForceScroll = false;
}

function createStreamingBadge() {
  const badge = document.createElement("span");
  badge.className = "streaming-badge";

  const dot = document.createElement("span");
  dot.className = "streaming-dot";
  dot.setAttribute("aria-hidden", "true");

  const label = document.createElement("span");
  label.textContent = "Печатает...";

  badge.append(dot, label);
  return badge;
}

function createStreamingCaret() {
  const caret = document.createElement("span");
  caret.className = "streaming-caret";
  caret.setAttribute("aria-hidden", "true");
  return caret;
}

function detachCaret(caretEl) {
  if (caretEl && caretEl.parentNode) {
    caretEl.remove();
  }
}

function appendStreamingCaret(mdRoot, caret) {
  const last = mdRoot.lastElementChild;
  if (!last) {
    const p = document.createElement("p");
    p.className = "streaming-empty-line";
    p.appendChild(caret);
    mdRoot.appendChild(p);
    return;
  }

  const tag = last.tagName;
  if (tag === "P" || /^H[1-6]$/.test(tag)) {
    last.appendChild(caret);
    return;
  }
  if ((tag === "UL" || tag === "OL" || tag === "BLOCKQUOTE") && last.lastElementChild) {
    last.lastElementChild.appendChild(caret);
    return;
  }
  if (last.classList && last.classList.contains("md-code-block")) {
    const preCode = last.querySelector("pre > code");
    if (preCode) {
      preCode.appendChild(caret);
      return;
    }
  }
  mdRoot.appendChild(caret);
}

function tryPatchTrailingBlockInPlace(prevEntry, nextBlock, mdRoot) {
  if (!prevEntry || !nextBlock || !prevEntry.el || prevEntry.el.parentNode !== mdRoot) {
    return false;
  }
  if (
    prevEntry.type === "code" &&
    nextBlock.type === "code" &&
    (prevEntry.lang || "") === (nextBlock.lang || "")
  ) {
    const codeEl = prevEntry.el.querySelector("pre > code");
    if (!codeEl) return false;
    const prevCode = prevEntry.codeText || "";
    const nextCode = nextBlock.codeText || "";
    if (nextCode.startsWith(prevCode)) {
      const delta = nextCode.slice(prevCode.length);
      if (delta) {
        const last = codeEl.lastChild;
        if (last && last.nodeType === 3) {
          last.nodeValue += delta;
        } else {
          codeEl.appendChild(document.createTextNode(delta));
        }
      }
    } else {
      codeEl.textContent = nextCode;
    }
    prevEntry.raw = nextBlock.raw;
    prevEntry.codeText = nextCode;
    return true;
  }

  if (
    prevEntry.type === "paragraph" &&
    nextBlock.type === "paragraph" &&
    prevEntry.el.tagName === "P"
  ) {
    const prevLines = prevEntry.pLines || [];
    const nextLines = nextBlock.pLines || [];
    if (prevLines.length === 0 || nextLines.length < prevLines.length) {
      return false;
    }
    for (let i = 0; i < prevLines.length - 1; i += 1) {
      if (prevLines[i] !== nextLines[i]) {
        return false;
      }
    }

    const lastIdx = prevLines.length - 1;
    const prevLast = prevLines[lastIdx];
    const nextLast = nextLines[lastIdx];

    if (nextLines.length === prevLines.length) {
      if (
        nextLast.startsWith(prevLast) &&
        !HAS_PLAIN_TEXT_SPECIAL_RE.test(prevLast) &&
        !HAS_PLAIN_TEXT_SPECIAL_RE.test(nextLast.slice(prevLast.length))
      ) {
        const tail = nextLast.slice(prevLast.length);
        if (tail) {
          const lastNode = prevEntry.el.lastChild;
          if (lastNode && lastNode.nodeType === 3) {
            lastNode.nodeValue += tail;
          } else {
            prevEntry.el.appendChild(document.createTextNode(tail));
          }
        }
      } else {
        prevEntry.el.replaceChildren();
        nextLines.forEach((pl, i) => {
          if (i > 0) prevEntry.el.appendChild(document.createElement("br"));
          renderInlineMarkdown(pl, prevEntry.el);
        });
      }
      prevEntry.raw = nextBlock.raw;
      prevEntry.pLines = nextLines;
      return true;
    }

    if (nextLast === prevLast) {
      for (let i = prevLines.length; i < nextLines.length; i += 1) {
        prevEntry.el.appendChild(document.createElement("br"));
        renderInlineMarkdown(nextLines[i], prevEntry.el);
      }
      prevEntry.raw = nextBlock.raw;
      prevEntry.pLines = nextLines;
      return true;
    }
  }

  return false;
}

/**
 * Incrementally update an assistant message's Markdown body during streaming,
 * preserving earlier completed top-level blocks and patching open trailing
 * code/paragraph blocks in-place to preserve scroll and text selection.
 */
function renderAssistantBodyIncremental(entry, content, isStreaming) {
  const bodyContainer = entry.bodyContainer;
  const text = String(content ?? "");
  const hasText = Boolean(text.trim());

  if (!hasText && !isStreaming) {
    detachCaret(entry.caretEl);
    entry.mdRoot = null;
    entry.mdBlocks = [];
    entry.lastRenderedText = "";
    entry.lastRenderedStreaming = false;
    bodyContainer.replaceChildren();
    bodyContainer.hidden = true;
    return;
  }

  if (
    entry.mdRoot &&
    entry.mdRoot.parentNode === bodyContainer &&
    entry.lastRenderedText === text &&
    entry.lastRenderedStreaming === isStreaming
  ) {
    return;
  }

  bodyContainer.hidden = false;

  if (!entry.mdRoot || entry.mdRoot.parentNode !== bodyContainer) {
    const mdRoot = document.createElement("div");
    mdRoot.className = "md-body";
    entry.mdRoot = mdRoot;
    entry.mdBlocks = [];
    bodyContainer.replaceChildren(mdRoot);
  }

  if (!entry.caretEl) {
    entry.caretEl = createStreamingCaret();
  }
  detachCaret(entry.caretEl);

  if (!hasText) {
    entry.mdBlocks = [];
    entry.mdRoot.replaceChildren();
    entry.lastRenderedText = text;
    entry.lastRenderedStreaming = isStreaming;
    if (isStreaming) {
      appendStreamingCaret(entry.mdRoot, entry.caretEl);
    }
    return;
  }

  // Remove temporary empty-line placeholder if text appeared
  const emptyPlaceholder = entry.mdRoot.querySelector(":scope > p.streaming-empty-line");
  if (emptyPlaceholder) emptyPlaceholder.remove();

  const nextBlocks = splitMarkdownBlocks(text);
  const prevBlocks = entry.mdBlocks;

  // Keep prefix blocks whose raw markdown is identical and which were not the live trailing block
  // (or also keep the final block if neither frame is streaming)
  let keepCount = 0;
  const maxPrefix = Math.min(prevBlocks.length, nextBlocks.length);
  while (keepCount < maxPrefix) {
    const isPrevTail = keepCount === prevBlocks.length - 1;
    const isNextTail = keepCount === nextBlocks.length - 1;
    if (prevBlocks[keepCount].raw !== nextBlocks[keepCount].raw) {
      break;
    }
    if (isPrevTail && (isStreaming || !isNextTail)) {
      break;
    }
    keepCount += 1;
  }

  if (
    keepCount < prevBlocks.length &&
    keepCount < nextBlocks.length &&
    tryPatchTrailingBlockInPlace(prevBlocks[keepCount], nextBlocks[keepCount], entry.mdRoot)
  ) {
    keepCount += 1;
  }

  // Remove stale trailing DOM nodes from keepCount onward
  while (entry.mdBlocks.length > keepCount) {
    const removed = entry.mdBlocks.pop();
    if (removed?.el && removed.el.parentNode === entry.mdRoot) {
      removed.el.remove();
    }
  }

  for (let idx = keepCount; idx < nextBlocks.length; idx += 1) {
    const block = nextBlocks[idx];
    const el = renderMarkdownBlock(block);
    if (el) {
      entry.mdRoot.appendChild(el);
      entry.mdBlocks.push({
        raw: block.raw,
        type: block.type,
        lang: block.lang || "",
        codeText: block.codeText || "",
        pLines: block.pLines || null,
        el,
      });
    }
  }

  entry.lastRenderedText = text;
  entry.lastRenderedStreaming = isStreaming;

  if (isStreaming) {
    appendStreamingCaret(entry.mdRoot, entry.caretEl);
  }
}

function renderAssistantToolCalls(toolCallsContainer, toolCalls) {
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

function parseAssessmentToolPayload(toolName, outputText) {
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

function renderAssessmentToolBody(wrap, data, argsObj, rawBar, rawPre) {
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

  const safeComparison = sanitizeComparison(data.comparison);
  if (safeComparison && safeComparison.length > 0) {
    const cmpLine = document.createElement("p");
    cmpLine.className = "muted-empty";
    const parts = safeComparison.map((item, idx) => {
      const role = item.role || (idx === 0 ? "Владелец" : idx === 1 ? "Вторая запись" : "Без авторизации");
      const statusText = item.status ?? "—";
      const bytesText = Number.isFinite(Number(item.bytes)) ? `${Number(item.bytes)} Б` : "";
      return `${role}: HTTP ${statusText}${bytesText ? ` (${bytesText})` : ""}`;
    }).filter(Boolean);
    if (parts.length > 0) {
      cmpLine.textContent = `Сравнение ответов — ${parts.join(" · ")}`;
      wrap.appendChild(cmpLine);
    }

    const cmpDetails = document.createElement("details");
    cmpDetails.className = "approval-json-details";
    const cmpSummary = document.createElement("summary");
    cmpSummary.textContent = `Таблица сравнения ответов (${safeComparison.length})`;
    const cmpWrap = document.createElement("div");
    cmpWrap.className = "md-table-wrap";
    const cmpTable = document.createElement("table");
    const cmpHead = document.createElement("thead");
    const cmpHeadTr = document.createElement("tr");
    for (const label of ["Роль", "Метод", "URL", "HTTP", "Байт", "SHA-256"]) {
      const th = document.createElement("th");
      th.textContent = label;
      cmpHeadTr.appendChild(th);
    }
    cmpHead.appendChild(cmpHeadTr);
    const cmpBody = document.createElement("tbody");
    safeComparison.forEach((entry, idx) => {
      const tr = document.createElement("tr");
      const roleTd = document.createElement("td");
      roleTd.textContent = entry.role || `Запись ${idx + 1}`;
      const methodTd = document.createElement("td");
      methodTd.className = "mono";
      methodTd.textContent = entry.method || "—";
      const urlTd = document.createElement("td");
      urlTd.className = "mono";
      urlTd.textContent = entry.url || "—";
      const stTd = document.createElement("td");
      stTd.className = "mono";
      stTd.textContent = Number.isInteger(entry.status) ? String(entry.status) : "—";
      const bytesTd = document.createElement("td");
      bytesTd.className = "mono";
      bytesTd.textContent = Number.isInteger(entry.bytes) ? String(entry.bytes) : "—";
      const shaTd = document.createElement("td");
      shaTd.className = "mono";
      if (entry.sha256) {
        shaTd.textContent = entry.sha256.slice(0, 12);
        shaTd.title = entry.sha256;
      } else {
        shaTd.textContent = "—";
      }
      tr.append(roleTd, methodTd, urlTd, stTd, bytesTd, shaTd);
      cmpBody.appendChild(tr);
    });
    cmpTable.append(cmpHead, cmpBody);
    cmpWrap.appendChild(cmpTable);
    cmpDetails.append(cmpSummary, cmpWrap);
    wrap.appendChild(cmpDetails);
  }

  const safeSpec = sanitizeSpecSummary(data.spec_summary);
  if (safeSpec) {
    const specLine = document.createElement("p");
    specLine.className = "muted-empty";
    const title = safeSpec.title ? String(safeSpec.title) : "OpenAPI";
    const ver = safeSpec.api_version ? ` v${safeSpec.api_version}` : "";
    const count = Number.isFinite(Number(safeSpec.endpoint_count)) ? Number(safeSpec.endpoint_count) : null;
    specLine.textContent = `Спецификация: ${title}${ver}${count !== null ? ` · endpoints: ${count}` : ""}`;
    wrap.appendChild(specLine);
  }

  if (results.length > 0) {
    const tableWrap = document.createElement("div");
    tableWrap.className = "md-table-wrap";
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const label of ["Проверка", "Статус", "Детали"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    const tbody = document.createElement("tbody");
    for (const item of results) {
      if (!item || typeof item !== "object") continue;
      const diag = sanitizeDiagnostics(item.diagnostics);
      const tr = document.createElement("tr");
      const nameTd = document.createElement("td");
      nameTd.textContent = ACTIVE_SCENARIOS[item.scenario] || String(item.scenario || "—");

      const statusTd = document.createElement("td");
      const statusMeta = getAssessmentResultStatusMeta(item.status);
      const badge = document.createElement("span");
      badge.className = `badge ${statusMeta.badgeCls}`;
      badge.textContent = statusMeta.label;
      statusTd.appendChild(badge);
      if (diag?.owasp_api) {
        const owaspBadge = document.createElement("span");
        owaspBadge.className = "badge badge-cyan mono";
        owaspBadge.textContent = diag.owasp_api;
        statusTd.append(" ", owaspBadge);
      }
      if (diag?.cwe) {
        const cweBadge = document.createElement("span");
        cweBadge.className = "badge badge-neutral mono";
        cweBadge.textContent = diag.cwe;
        statusTd.append(" ", cweBadge);
      }

      const detailTd = document.createElement("td");
      const detailSpan = document.createElement("span");
      detailSpan.textContent = String(item.detail || "");
      detailTd.appendChild(detailSpan);

      const diagItems = buildDiagnosticsDetailItems(diag);
      if (diagItems.length > 0) {
        const diagDetails = document.createElement("details");
        diagDetails.className = "approval-json-details";
        const diagSummary = document.createElement("summary");
        const summaryText = formatDiagnosticsSummary(diag);
        diagSummary.textContent = summaryText ? `Диагностика: ${summaryText}` : "Диагностика";
        const diagList = document.createElement("ul");
        for (const entry of diagItems) {
          const li = document.createElement("li");
          const lbl = document.createElement("strong");
          lbl.textContent = `${entry.label}: `;
          const val = document.createElement(entry.mono ? "code" : "span");
          val.textContent = entry.value;
          li.append(lbl, val);
          diagList.appendChild(li);
        }
        diagDetails.append(diagSummary, diagList);
        detailTd.appendChild(diagDetails);
      }

      tr.append(nameTd, statusTd, detailTd);
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    tableWrap.appendChild(table);
    wrap.appendChild(tableWrap);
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
      sevBadge.className = Object.hasOwn(SEVERITY_BADGES, sev) ? SEVERITY_BADGES[sev] : "badge badge-neutral";
      sevBadge.textContent = Object.hasOwn(SEVERITIES, sev) ? SEVERITIES[sev] : sev;
      li.appendChild(sevBadge);

      const owaspTag = sanitizeFindingTag(f.owasp_api, 48);
      if (owaspTag) {
        const owaspBadge = document.createElement("span");
        owaspBadge.className = "badge badge-cyan mono";
        owaspBadge.textContent = owaspTag;
        li.append(" ", owaspBadge);
      }
      const cweTag = sanitizeFindingTag(f.cwe, 48);
      if (cweTag) {
        const cweBadge = document.createElement("span");
        cweBadge.className = "badge badge-neutral mono";
        cweBadge.textContent = cweTag;
        li.append(" ", cweBadge);
      }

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
  wrap.appendChild(rawDetails);
}

function updateAssistantCardNode(entry, msg, { bodyOnly = false } = {}) {
  const isStreaming = Boolean(msg.streaming);
  entry.card.classList.toggle("is-streaming", isStreaming);

  if (isStreaming) {
    if (!entry.streamingBadge) {
      entry.streamingBadge = createStreamingBadge();
    }
    if (entry.streamingBadge.parentNode !== entry.headLeft) {
      entry.headLeft.appendChild(entry.streamingBadge);
    }
  } else if (entry.streamingBadge && entry.streamingBadge.parentNode) {
    entry.streamingBadge.remove();
  }

  if (!bodyOnly) {
    const metaParts = [];
    const tsText = formatTimestamp(msg.ts);
    if (tsText) metaParts.push(tsText);
    if (!isStreaming && msg.usage && typeof msg.usage === "object") {
      const total = Number(msg.usage.total_tokens);
      const comp = Number(msg.usage.completion_tokens);
      if (Number.isFinite(total) && total > 0) {
        metaParts.push(`${total} tok`);
      } else if (Number.isFinite(comp) && comp > 0) {
        metaParts.push(`${comp} tok`);
      }
    }
    if (!isStreaming && msg.finish_reason && msg.finish_reason !== "stop") {
      metaParts.push(String(msg.finish_reason));
    }
    entry.meta.textContent = metaParts.join(" • ");
    renderAssistantToolCalls(entry.toolCallsContainer, msg.tool_calls);
  }
  renderAssistantBodyIncremental(entry, msg.content, isStreaming);
}

export function createMessageEntry(msg) {
  const role = msg.role || "assistant";
  const row = document.createElement("div");
  row.className = `msg-row msg-${role}`;
  row.dataset.msgId = msg.id || "";

  if (role === "user") {
    const bubble = document.createElement("div");
    bubble.className = "msg-bubble-user";
    const textDiv = document.createElement("div");
    textDiv.className = "msg-user-text";
    textDiv.textContent = msg.content || "";
    bubble.appendChild(textDiv);

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = `Вы • ${formatTimestamp(msg.ts)}`;
    row.append(bubble, meta);
    return { node: row };
  }

  if (role === "error") {
    const card = document.createElement("article");
    card.className = "error-card";
    const head = document.createElement("div");
    head.className = "error-card-head";
    const title = document.createElement("span");
    title.textContent = "Ошибка выполнения";
    const ts = document.createElement("span");
    ts.className = "mono";
    ts.textContent = formatTimestamp(msg.ts);
    head.append(title, ts);

    const body = document.createElement("pre");
    body.className = "error-card-body mono";
    body.textContent = msg.content || "Неизвестная ошибка";
    card.append(head, body);
    row.appendChild(card);
    return { node: row };
  }

  if (role === "tool") {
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
        ? sanitizeNonSecretUrl(String(argsObj.url)) || String(argsObj.url)
        : argsObj.url;
    const previewText =
      argsObj.command ||
      (toolName === "assessment_run" && argsObj.request_method && safePreviewUrl
        ? `${argsObj.request_method} ${safePreviewUrl}`
        : safePreviewUrl) ||
      argsObj.httpql ||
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
      tsEl.textContent = formatTimestamp(msg.ts);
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
      summary.textContent = `Результат выполнения (${lineCount} строк, ${outputText.length} симв.)`;
    }
    details.appendChild(summary);

    const wrap = document.createElement("div");
    wrap.className = "tool-output-wrap";

    if (msg.arguments && Object.keys(argsObj).length > 0) {
      let displayArgs = argsObj;
      if (toolName.startsWith("assessment_")) {
        displayArgs = { ...argsObj };
        for (const urlKey of ["url", "other_url", "readback_url", "spec_url", "openapi_spec_url", "openapi_url", "base_url"]) {
          if (typeof displayArgs[urlKey] === "string" && displayArgs[urlKey]) {
            displayArgs[urlKey] = sanitizeNonSecretUrl(displayArgs[urlKey]) || displayArgs[urlKey];
          }
        }
      }
      const argsPre = document.createElement("pre");
      argsPre.className = "tool-args-block mono";
      argsPre.textContent = JSON.stringify(displayArgs, null, 2);
      wrap.appendChild(argsPre);
    }

    const bar = document.createElement("div");
    bar.className = "tool-output-bar";
    const lbl = document.createElement("span");
    lbl.textContent = "Вывод инструмента";
    const copyOutBtn = document.createElement("button");
    copyOutBtn.type = "button";
    copyOutBtn.className = "btn btn-ghost btn-xs";
    copyOutBtn.textContent = "Копировать вывод";
    copyOutBtn.addEventListener("click", () => copyText(outputText, copyOutBtn));
    bar.append(lbl, copyOutBtn);

    const outPre = document.createElement("pre");
    outPre.className = "tool-output-pre mono";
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

  // Assistant message
  const card = document.createElement("article");
  card.className = "msg-card";

  const head = document.createElement("div");
  head.className = "msg-card-head";

  const headLeft = document.createElement("div");
  headLeft.className = "msg-card-head-left";

  const roleTag = document.createElement("span");
  roleTag.className = "msg-role-tag";
  roleTag.textContent = "Qwen";
  headLeft.appendChild(roleTag);

  const meta = document.createElement("span");
  meta.className = "msg-meta mono";

  head.append(headLeft, meta);

  const bodyContainer = document.createElement("div");
  bodyContainer.className = "msg-card-body";

  const toolCallsContainer = document.createElement("div");
  toolCallsContainer.className = "msg-tool-calls";

  card.append(head, bodyContainer, toolCallsContainer);
  row.appendChild(card);

  const entry = {
    node: row,
    card,
    headLeft,
    meta,
    bodyContainer,
    toolCallsContainer,
    streamingBadge: null,
    mdRoot: null,
    mdBlocks: [],
    caretEl: null,
  };
  updateAssistantCardNode(entry, msg);
  return entry;
}

export function scheduleStreamingFlush() {
  if (store.streamRafId !== null) return;
  store.streamRafId = scheduleFrame(() => {
    store.streamRafId = null;
    flushStreamingUpdates();
  });
}

export function flushStreamingUpdates() {
  if (store.pendingStreamMessageIds.size === 0) return;
  const ids = Array.from(store.pendingStreamMessageIds);
  store.pendingStreamMessageIds.clear();
  const forceScroll = store.pendingStreamForceScroll;
  store.pendingStreamForceScroll = false;

  const wasNearBottom = forceScroll || isScrolledNearBottom(els.chatScroll);
  let didUpdate = false;

  if (store.state.messages.length > 0 && els.emptyState && !els.emptyState.hidden) {
    els.emptyState.hidden = true;
    els.messagesList.hidden = false;
  }

  for (const id of ids) {
    const idx = store.state.messages.findIndex((m) => m && String(m.id ?? "") === id);
    if (idx === -1) continue;
    const msg = store.state.messages[idx];
    if (!msg || (msg.role && msg.role !== "assistant")) continue;

    const normalizedMsg = { ...msg, id };
    const fp = buildMessageFingerprint(normalizedMsg);
    const existing = store.renderedMessageCache.get(id);

    if (!existing || !existing.node.isConnected || !existing.card || !existing.bodyContainer) {
      const entry = createMessageEntry(normalizedMsg);
      if (existing && existing.node.isConnected) {
        existing.node.replaceWith(entry.node);
      } else {
        const anchor = els.messagesList.children[idx] || null;
        els.messagesList.insertBefore(entry.node, anchor);
      }
      store.renderedMessageCache.set(id, { fp, msgRef: msg, ...entry });
      didUpdate = true;
    } else if (existing.fp !== fp) {
      updateAssistantCardNode(existing, normalizedMsg, { bodyOnly: true });
      existing.fp = fp;
      existing.msgRef = msg;
      didUpdate = true;
    }
  }

  if (didUpdate && wasNearBottom) {
    scrollChatToBottom();
  } else {
    updateJumpToBottomVisibility();
  }
}

export function handleAssistantDelta(payload) {
  if (!payload || typeof payload !== "object") return;

  const rawSeq = Number(payload.state_seq);
  const hasSeq = Number.isFinite(rawSeq) && rawSeq > 0;
  const knownSeq = Math.max(store.lastStateSeq || 0, store.lastDeltaSeq || 0);
  if (hasSeq) {
    if (knownSeq > 0 && rawSeq <= knownSeq) {
      return;
    }
    store.lastDeltaSeq = rawSeq;
  }

  const rawId = payload.id === undefined || payload.id === null ? "" : String(payload.id).trim();

  let msg = null;
  let msgId = rawId;
  if (rawId) {
    msg = store.state.messages.find((m) => m && String(m.id ?? "") === rawId);
  } else {
    for (let i = store.state.messages.length - 1; i >= 0; i -= 1) {
      const candidate = store.state.messages[i];
      if (candidate && candidate.role === "assistant" && candidate.streaming) {
        msg = candidate;
        msgId = String(candidate.id || "__stream_active__");
        break;
      }
    }
    if (!msgId) msgId = "__stream_active__";
  }

  const delta = payload.delta === undefined || payload.delta === null ? "" : String(payload.delta);
  if (!msg) {
    msg = {
      id: msgId,
      role: "assistant",
      content: "",
      tool_calls: [],
      streaming: true,
      ts: new Date().toISOString(),
    };
    store.state.messages.push(msg);
  }

  msg.role = msg.role || "assistant";
  msg.content = `${msg.content || ""}${delta}`;
  msg.streaming = true;

  const prevPhase = store.state.session.phase;
  store.state.session.phase = "streaming";
  if (els.messagesList) {
    els.messagesList.setAttribute("aria-busy", "true");
  }
  if (prevPhase !== "streaming") {
    messageCallbacks.onPhaseChange();
  }

  if (els.emptyState && !els.emptyState.hidden) {
    els.emptyState.hidden = true;
    els.messagesList.hidden = false;
    store.pendingStreamForceScroll = true;
  }

  store.pendingStreamMessageIds.add(msgId);
  scheduleStreamingFlush();
}

export function renderMessages() {
  const msgs = store.state.messages;
  const hasMessages = msgs.length > 0;

  if (els.messagesList) {
    els.messagesList.setAttribute(
      "aria-busy",
      store.state.session.phase === "streaming" ? "true" : "false"
    );
  }

  if (els.emptyState) els.emptyState.hidden = hasMessages;
  if (els.messagesList) els.messagesList.hidden = !hasMessages;

  if (!hasMessages) {
    const st = store.state.session.status;
    const imgMissing = !store.state.health.docker.image_exists;
    if (els.emptyStartBtn) {
      els.emptyStartBtn.hidden = st === "running";
      els.emptyStartBtn.disabled = st === "starting" || store.inFlight.start;
      const span = els.emptyStartBtn.querySelector("span");
      if (span) span.textContent = st === "starting" ? "Запуск сессии..." : "Запустить сессию";
    }
    if (els.emptyBuildBtn) {
      els.emptyBuildBtn.hidden = !imgMissing;
      els.emptyBuildBtn.disabled = Boolean(store.state.health.docker.building || store.inFlight.build);
    }
    if (els.emptyScopeBtn) {
      els.emptyScopeBtn.disabled = !store.initialStateLoaded;
    }
    if (els.emptyPrompts) els.emptyPrompts.hidden = st !== "running";
    if (els.emptyStatusHint) {
      const imageLabel = String(store.state.health.docker?.image || "").trim();
      const imageSuffix = imageLabel ? ` ${imageLabel}` : "";
      const hasApiKey = hasActiveLlmApiKey();
      els.emptyStatusHint.textContent =
        st === "running"
          ? hasApiKey
            ? "Сессия активна. Выберите готовый сценарий или введите запрос ниже."
            : "Сессия активна, но не задан API-ключ. Введите API-ключ в панели LLM слева перед отправкой запроса."
          : st === "starting"
            ? "Идёт запуск Docker-контейнеров и инициализация MCP-серверов..."
            : imgMissing
              ? `Docker-образ${imageSuffix} ещё не собран. Соберите образ и запустите сессию.`
              : hasApiKey
                ? "Сессия остановлена. Проверьте параметры слева и запустите контейнерную среду."
                : "Сессия остановлена. Укажите API-ключ провайдера слева, проверьте параметры и запустите контейнерную среду.";
    }

    if (els.messagesList && (els.messagesList.childElementCount > 0 || store.renderedMessageCache.size > 0)) {
      els.messagesList.replaceChildren();
      store.renderedMessageCache.clear();
    }
    store.toolOpenState.clear();
    updateJumpToBottomVisibility();
    return;
  }

  const wasNearBottom = isScrolledNearBottom(els.chatScroll);
  const seenIds = new Set();
  let changedOrAdded = false;

  // Remove deleted entries first so positional insertion aligns cleanly by index
  const activeIds = new Set(
    msgs.map((msg, index) => (msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${index}`))
  );
  for (const [id, entry] of store.renderedMessageCache.entries()) {
    if (!activeIds.has(id)) {
      if (entry.node.isConnected) entry.node.remove();
      store.renderedMessageCache.delete(id);
    }
  }

  msgs.forEach((msg, index) => {
    const id = msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${index}`;
    seenIds.add(id);

    const existing = store.renderedMessageCache.get(id);
    let entryNode = existing?.node;

    if (existing && existing.msgRef === msg && existing.node.isConnected) {
      // Exact object reference unchanged — skip JSON.stringify completely!
    } else {
      const fp = buildMessageFingerprint({ ...msg, id });
      if (!existing || existing.fp !== fp || !existing.node.isConnected) {
        if (
          existing &&
          existing.node.isConnected &&
          existing.card &&
          existing.bodyContainer &&
          (msg.role || "assistant") === "assistant"
        ) {
          updateAssistantCardNode(existing, { ...msg, id });
          existing.fp = fp;
          existing.msgRef = msg;
          entryNode = existing.node;
        } else {
          const entry = createMessageEntry({ ...msg, id });
          const cached = { fp, msgRef: msg, ...entry };
          if (existing && existing.node.isConnected) {
            existing.node.replaceWith(entry.node);
          } else {
            const anchor = els.messagesList.children[index] || null;
            els.messagesList.insertBefore(entry.node, anchor);
          }
          store.renderedMessageCache.set(id, cached);
          entryNode = entry.node;
        }
        changedOrAdded = true;
      } else {
        existing.msgRef = msg;
      }
    }

    // Reconcile DOM order by index
    if (entryNode && els.messagesList.children[index] !== entryNode) {
      const anchor = els.messagesList.children[index] || null;
      els.messagesList.insertBefore(entryNode, anchor);
    }
  });

  for (const [id, entry] of store.renderedMessageCache.entries()) {
    if (!seenIds.has(id)) {
      if (entry.node.isConnected) entry.node.remove();
      store.renderedMessageCache.delete(id);
    }
  }

  while (els.messagesList && els.messagesList.children.length > msgs.length) {
    els.messagesList.lastElementChild?.remove();
  }

  if (changedOrAdded && wasNearBottom) {
    scrollChatToBottom();
  } else {
    updateJumpToBottomVisibility();
  }
}

export { renderMarkdown };
