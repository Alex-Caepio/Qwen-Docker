import { els } from "./dom.js";
import { fileSize } from "./attachments.js";
import {
  ACTIVE_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  formatComparisonSummary,
  getAssessmentResultStatusMeta,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeDiagnostics,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
} from "./assessment_helpers.js";
import {
  appendClassificationTags,
  createComparisonDetailsElement,
  createDiagnosticsDetailsElement,
  createSpecDetailsElement,
} from "./assessment_renderers.js";
import {
  cancelFrame,
  copyText,
  formatDateTime,
  formatDayDividerLabel,
  formatMessageTimestamp,
  formatRuPlural,
  getDayKey,
  getToolCategory,
  parseArguments,
  scheduleFrame,
} from "./utils.js";
import {
  extractThinkBlocks,
  renderInlineMarkdown,
  renderMarkdown,
  renderMarkdownBlock,
  splitMarkdownBlocks,
} from "./markdown.js";
import { LLM_PROVIDER_META, normalizeProvider } from "./constants.js";
import { applyReasoningDelta, store } from "./state.js";
import { getLlmKeyMeta, hasActiveLlmApiKey } from "./flags.js";

const messageCallbacks = {
  onPhaseChange: () => {},
  onContinueTurn: () => {},
  onRetryPrompt: () => {},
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
  let h1 = 2166136261 >>> 0;
  let h2 = 33554467 >>> 0;
  for (let i = 0; i < len; i += 1) {
    const code = s.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 16777619) >>> 0;
    h2 ^= code + (i & 0xff);
    h2 = Math.imul(h2, 16777619) >>> 0;
  }
  return `${len}:${h1.toString(36)}:${h2.toString(36)}`;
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

function buildMessageFingerprint(msg, { isLastAssistant = false, retryPrompt = "" } = {}) {
  return [
    msg.id ?? "",
    msg.role ?? "",
    hashTextSampled(msg.content),
    hashTextSampled(msg.reasoning),
    msg.name || "",
    msg.approved === undefined ? "" : String(msg.approved),
    msg.auto_approved ? "1" : "0",
    msg.ts || "",
    msg.streaming ? "1" : "0",
    msg.interrupted ? "1" : "0",
    msg.step_limit ? "1" : "0",
    msg.truncated ? "1" : "0",
    msg.incomplete_stream ? "1" : "0",
    isLastAssistant && store.state.session.step_limit_reached ? "1" : "0",
    retryPrompt ? hashTextSampled(retryPrompt) : "",
    msg.finish_reason || "",
    msg.attachment_turn ? "1" : "0",
    fastValueKey(msg.attachments),
    fastValueKey(msg.usage),
    fastValueKey(msg.arguments),
    fastValueKey(msg.tool_calls),
  ].join("\u0000");
}

function canTriggerMessagePromptAction() {
  return (
    store.state.session.status === "running" &&
    !store.state.session.attachment_busy &&
    store.state.session.phase === "idle" &&
    !store.state.pending_approval &&
    !store.inFlight.prompt
  );
}

function findUserPromptForError(msgIndex = -1) {
  const msgs = store.state.messages;
  const start = msgIndex >= 0 ? Math.min(msgIndex - 1, msgs.length - 1) : msgs.length - 1;
  for (let i = start; i >= 0; i -= 1) {
    const candidate = msgs[i];
    if (candidate?.attachment_turn) return "";
    if (candidate && candidate.role === "user" && String(candidate.content || "").trim()) {
      return String(candidate.content);
    }
  }
  return "";
}

function findLastAssistantIndex(msgs) {
  for (let i = msgs.length - 1; i >= 0; i -= 1) {
    if (msgs[i] && (msgs[i].role || "assistant") === "assistant") {
      return i;
    }
  }
  return -1;
}

export function cancelScheduledStreamingFlush() {
  if (store.streamRafId !== null) {
    cancelFrame(store.streamRafId);
    store.streamRafId = null;
  }
  store.pendingStreamMessageIds.clear();
  store.pendingStreamForceScroll = false;
}

function createStreamingBadge(labelText = "Печатает...") {
  const badge = document.createElement("span");
  badge.className = "streaming-badge";

  const dot = document.createElement("span");
  dot.className = "streaming-dot";
  dot.setAttribute("aria-hidden", "true");

  const label = document.createElement("span");
  label.className = "streaming-badge-label";
  label.textContent = labelText;

  badge.append(dot, label);
  return badge;
}

function createInterruptedBadge() {
  const badge = document.createElement("span");
  badge.className = "badge badge-amber msg-interrupted-badge";
  badge.textContent = "Прервано (частичный ответ)";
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
    const headline = formatComparisonSummary(safeComparison, { includeMethod: false });
    if (headline) {
      const cmpLine = document.createElement("p");
      cmpLine.className = "muted-empty";
      cmpLine.textContent = `Сравнение ответов — ${headline}`;
      wrap.appendChild(cmpLine);
    }
    const cmpDetails = createComparisonDetailsElement(safeComparison, {
      detailsClass: "approval-json-details",
      wrapClass: "md-table-wrap",
      tableClass: "",
    });
    if (cmpDetails) wrap.appendChild(cmpDetails);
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
    const specDetails = createSpecDetailsElement(safeSpec, { detailsClass: "approval-json-details" });
    if (specDetails) wrap.appendChild(specDetails);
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
      appendClassificationTags(statusTd, { owaspApi: diag?.owasp_api, cwe: diag?.cwe });

      const detailTd = document.createElement("td");
      const detailSpan = document.createElement("span");
      detailSpan.textContent = String(item.detail || "");
      detailTd.appendChild(detailSpan);

      const diagDetails = createDiagnosticsDetailsElement(diag, {
        detailsClass: "approval-json-details",
      });
      if (diagDetails) detailTd.appendChild(diagDetails);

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
  wrap.appendChild(rawDetails);
}

function ensureThinkingBlockElements(entry) {
  if (entry.thinkingDetails) return;
  const details = document.createElement("details");
  details.className = "thinking-block";
  details.hidden = true;

  const summary = document.createElement("summary");
  summary.className = "thinking-summary";

  const left = document.createElement("span");
  left.className = "thinking-summary-left";
  const dot = document.createElement("span");
  dot.className = "thinking-dot";
  dot.setAttribute("aria-hidden", "true");
  const label = document.createElement("span");
  label.className = "thinking-label";
  label.textContent = "Размышления модели";
  left.append(dot, label);

  const meta = document.createElement("span");
  meta.className = "thinking-meta mono";
  summary.append(left, meta);

  const pre = document.createElement("pre");
  pre.className = "thinking-body";

  details.append(summary, pre);
  details.addEventListener("toggle", () => {
    if (
      entry.programmaticThinkingOpen !== null &&
      details.open === entry.programmaticThinkingOpen
    ) {
      entry.programmaticThinkingOpen = null;
      return;
    }
    entry.programmaticThinkingOpen = null;
    if (entry.msgId) {
      store.thinkingOpenState.set(entry.msgId, Boolean(details.open));
    }
  });

  entry.thinkingDetails = details;
  entry.thinkingLabel = label;
  entry.thinkingMeta = meta;
  entry.thinkingPre = pre;
  entry.programmaticThinkingOpen = null;
  entry.lastThinkingText = "";
  entry.card.insertBefore(details, entry.bodyContainer);
}

function renderAssistantThinkingBlock(entry, msg, isStreaming, extracted) {
  const serverReasoning = typeof msg.reasoning === "string" ? msg.reasoning : "";
  let combinedReasoning = serverReasoning;
  if (extracted.reasoning) {
    if (!combinedReasoning) {
      combinedReasoning = extracted.reasoning;
    } else if (combinedReasoning.trim() !== extracted.reasoning.trim()) {
      combinedReasoning = `${combinedReasoning}\n\n${extracted.reasoning}`;
    }
  }

  const hasVisibleOutput =
    Boolean(extracted.content.trim()) ||
    (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0);
  const isLiveThinking = Boolean(
    isStreaming && (extracted.isThinkingOpen || (!hasVisibleOutput && Boolean(combinedReasoning)))
  );

  if (!combinedReasoning && !extracted.isThinkingOpen) {
    if (entry.thinkingDetails) {
      entry.thinkingDetails.hidden = true;
    }
    return { combinedReasoning: "", isLiveThinking: false };
  }

  ensureThinkingBlockElements(entry);
  const details = entry.thinkingDetails;
  details.hidden = false;
  details.classList.toggle("is-live", isLiveThinking);
  entry.thinkingLabel.textContent = isLiveThinking
    ? "Размышления модели (думает...)"
    : "Размышления модели";
  entry.thinkingMeta.textContent = combinedReasoning
    ? `${combinedReasoning.length} симв.`
    : "…";

  if (entry.lastThinkingText !== combinedReasoning) {
    entry.thinkingPre.textContent = combinedReasoning;
    entry.lastThinkingText = combinedReasoning;
  }

  const msgKey = entry.msgId || (msg.id != null && msg.id !== "" ? String(msg.id) : "");
  const targetOpen =
    msgKey && store.thinkingOpenState.has(msgKey)
      ? Boolean(store.thinkingOpenState.get(msgKey))
      : isLiveThinking;
  if (details.open !== targetOpen) {
    entry.programmaticThinkingOpen = targetOpen;
    details.open = targetOpen;
  }

  return { combinedReasoning, isLiveThinking };
}

function renderAssistantActions(entry, msg, isStreaming, isLastAssistant) {
  if (!entry.actionsContainer) return;
  const isTruncated =
    Boolean(msg.truncated) ||
    msg.finish_reason === "length" ||
    msg.finish_reason === "max_tokens";
  const isStepLimit =
    Boolean(msg.step_limit) ||
    (isLastAssistant && Boolean(store.state.session.step_limit_reached));
  const showContinue = !msg.attachment_turn && !isStreaming && (isTruncated || isStepLimit);

  if (!showContinue) {
    entry.actionsContainer.hidden = true;
    entry.actionsContainer.replaceChildren();
    entry.continueBtn = null;
    entry.lastActionKey = "";
    return;
  }

  const actionKey = `${isStepLimit ? "1" : "0"}:${isTruncated ? "1" : "0"}`;
  const canTrigger = canTriggerMessagePromptAction();
  if (entry.lastActionKey === actionKey && entry.continueBtn) {
    entry.actionsContainer.hidden = false;
    entry.continueBtn.disabled = !canTrigger;
    return;
  }

  entry.lastActionKey = actionKey;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-secondary btn-xs msg-continue-btn";
  btn.textContent = "Продолжить";
  btn.disabled = !canTrigger;
  btn.addEventListener("click", () => {
    messageCallbacks.onContinueTurn();
  });

  const note = document.createElement("span");
  note.className = "msg-action-note";
  note.textContent = isStepLimit
    ? "Достигнут лимит шагов"
    : "Ответ обрезан по лимиту токенов";

  entry.continueBtn = btn;
  entry.actionsContainer.hidden = false;
  entry.actionsContainer.replaceChildren(btn, note);
}

function updateAssistantCardNode(
  entry,
  msg,
  { bodyOnly = false, isLastAssistant = false } = {}
) {
  const isStreaming = Boolean(msg.streaming);
  const isInterrupted = Boolean(msg.interrupted);
  if (msg.id != null && msg.id !== "") {
    entry.msgId = String(msg.id);
  }
  entry.wasLastAssistant = Boolean(isLastAssistant);
  entry.card.classList.toggle("is-streaming", isStreaming);
  entry.card.classList.toggle("is-interrupted", isInterrupted);

  const extracted = extractThinkBlocks(msg.content);
  const { combinedReasoning, isLiveThinking } = renderAssistantThinkingBlock(
    entry,
    msg,
    isStreaming,
    extracted
  );

  if (isStreaming) {
    const badgeLabelText =
      isLiveThinking && !extracted.content.trim() ? "Размышляет..." : "Печатает...";
    if (!entry.streamingBadge) {
      entry.streamingBadge = createStreamingBadge(badgeLabelText);
    } else {
      const lbl = entry.streamingBadge.querySelector(".streaming-badge-label");
      if (lbl) lbl.textContent = badgeLabelText;
    }
    if (entry.streamingBadge.parentNode !== entry.headLeft) {
      entry.headLeft.appendChild(entry.streamingBadge);
    }
  } else if (entry.streamingBadge && entry.streamingBadge.parentNode) {
    entry.streamingBadge.remove();
  }

  if (isInterrupted) {
    if (!entry.interruptedBadge) {
      entry.interruptedBadge = createInterruptedBadge();
    }
    if (entry.interruptedBadge.parentNode !== entry.headLeft) {
      entry.headLeft.appendChild(entry.interruptedBadge);
    }
  } else if (entry.interruptedBadge && entry.interruptedBadge.parentNode) {
    entry.interruptedBadge.remove();
  }

  if (!bodyOnly) {
    const metaParts = [];
    const tsText = formatMessageTimestamp(msg.ts);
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
    } else if (!isStreaming && msg.truncated) {
      metaParts.push("сокращено");
    }
    entry.meta.textContent = metaParts.join(" • ");
    if (msg.ts && getDayKey(msg.ts)) entry.meta.title = formatDateTime(msg.ts);
    renderAssistantToolCalls(entry.toolCallsContainer, msg.tool_calls);
  }

  const copySource = extracted.content.trim() || combinedReasoning.trim();
  entry.copyTextSource = copySource;
  if (entry.copyBtn) {
    entry.copyBtn.hidden = isStreaming || !copySource;
  }

  if (
    !isStreaming &&
    isInterrupted &&
    !extracted.content.trim() &&
    !combinedReasoning.trim() &&
    !(Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0)
  ) {
    detachCaret(entry.caretEl);
    entry.mdRoot = null;
    entry.mdBlocks = [];
    entry.lastRenderedText = "";
    entry.lastRenderedStreaming = false;
    const note = document.createElement("p");
    note.className = "muted-empty";
    note.textContent = "Частичный ответ был прерван до поступления текста.";
    entry.bodyContainer.hidden = false;
    entry.bodyContainer.replaceChildren(note);
  } else if (isLiveThinking && !extracted.content.trim()) {
    renderAssistantBodyIncremental(entry, "", false);
  } else {
    renderAssistantBodyIncremental(entry, extracted.content, isStreaming);
  }

  renderAssistantActions(entry, msg, isStreaming, isLastAssistant);
}

export function createMessageEntry(msg, { msgIndex = -1, isLastAssistant = false } = {}) {
  const role = msg.role || "assistant";
  const row = document.createElement("div");
  row.className = `msg-row msg-${role}`;
  row.dataset.msgId = msg.id || "";

  if (role === "user") {
    const bubble = document.createElement("div");
    bubble.className = "msg-bubble-user";
    if (Array.isArray(msg.attachments)) {
      for (const file of msg.attachments) {
        if (!file?.name) continue;
        const label = document.createElement("div");
        label.className = "msg-attachment";
        label.textContent = `${file.name} · ${fileSize(file.size)}`;
        bubble.append(label);
      }
    }
    const textDiv = document.createElement("div");
    textDiv.className = "msg-user-text";
    textDiv.textContent = msg.content || "";
    bubble.appendChild(textDiv);

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = `Вы • ${formatMessageTimestamp(msg.ts)}`;
    if (msg.ts && getDayKey(msg.ts)) meta.title = formatDateTime(msg.ts);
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
    ts.textContent = formatMessageTimestamp(msg.ts);
    if (msg.ts && getDayKey(msg.ts)) ts.title = formatDateTime(msg.ts);
    head.append(title, ts);

    const body = document.createElement("pre");
    body.className = "error-card-body mono";
    body.textContent = msg.content || "Неизвестная ошибка";

    const actions = document.createElement("div");
    actions.className = "error-card-actions";
    const retryPrompt = findUserPromptForError(msgIndex);
    let retryBtn = null;
    if (retryPrompt) {
      retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.className = "btn btn-secondary btn-xs msg-retry-btn";
      retryBtn.textContent = "Повторить";
      retryBtn.disabled = !canTriggerMessagePromptAction();
      actions.appendChild(retryBtn);
    } else {
      actions.hidden = true;
    }

    card.append(head, body, actions);
    row.appendChild(card);
    const entry = {
      node: row,
      retryBtn,
      errorActionsEl: actions,
      retryPrompt,
    };
    if (retryBtn) {
      retryBtn.addEventListener("click", () => {
        if (entry.retryPrompt) {
          messageCallbacks.onRetryPrompt(entry.retryPrompt);
        }
      });
    }
    return entry;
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
  roleTag.textContent = msg.attachment_turn ? "Qwen · Вложения" : "Qwen";
  headLeft.appendChild(roleTag);

  const headRight = document.createElement("div");
  headRight.className = "msg-card-head-right";

  const meta = document.createElement("span");
  meta.className = "msg-meta mono";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-ghost btn-xs msg-copy-btn";
  copyBtn.textContent = "Копировать";
  copyBtn.setAttribute("aria-label", "Копировать ответ");
  copyBtn.hidden = true;

  headRight.append(meta, copyBtn);
  head.append(headLeft, headRight);

  const bodyContainer = document.createElement("div");
  bodyContainer.className = "msg-card-body";

  const toolCallsContainer = document.createElement("div");
  toolCallsContainer.className = "msg-tool-calls";

  const actionsContainer = document.createElement("div");
  actionsContainer.className = "msg-card-actions";
  actionsContainer.hidden = true;

  card.append(head, bodyContainer, toolCallsContainer, actionsContainer);
  row.appendChild(card);

  const entry = {
    node: row,
    card,
    headLeft,
    meta,
    copyBtn,
    copyTextSource: "",
    bodyContainer,
    toolCallsContainer,
    actionsContainer,
    continueBtn: null,
    lastActionKey: "",
    msgId: msg.id != null && msg.id !== "" ? String(msg.id) : "",
    wasLastAssistant: Boolean(isLastAssistant),
    streamingBadge: null,
    interruptedBadge: null,
    thinkingDetails: null,
    thinkingLabel: null,
    thinkingMeta: null,
    thinkingPre: null,
    programmaticThinkingOpen: null,
    lastThinkingText: "",
    mdRoot: null,
    mdBlocks: [],
    caretEl: null,
  };
  copyBtn.addEventListener("click", () => {
    copyText(entry.copyTextSource || "", copyBtn);
  });
  updateAssistantCardNode(entry, msg, { isLastAssistant });
  return entry;
}

export function syncMessageActionButtons() {
  const canTrigger = canTriggerMessagePromptAction();
  const msgs = store.state.messages;
  const lastAssistantIdx = findLastAssistantIndex(msgs);
  for (let i = 0; i < msgs.length; i += 1) {
    const msg = msgs[i];
    if (!msg) continue;
    const id = msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${i}`;
    const entry = store.renderedMessageCache.get(id);
    if (!entry) continue;
    const role = msg.role || "assistant";
    if (role === "assistant" && entry.card) {
      const isLast = i === lastAssistantIdx;
      const shouldShowForSessionLimit =
        isLast && Boolean(store.state.session.step_limit_reached) && !msg.streaming;
      if (
        Boolean(entry.continueBtn) !==
          Boolean(
            !msg.streaming &&
              (msg.step_limit ||
                msg.truncated ||
                msg.finish_reason === "length" ||
                msg.finish_reason === "max_tokens" ||
                shouldShowForSessionLimit)
          ) ||
        Boolean(entry.wasLastAssistant) !== isLast
      ) {
        updateAssistantCardNode(entry, { ...msg, id }, { bodyOnly: true, isLastAssistant: isLast });
        entry.fp = buildMessageFingerprint(
          { ...msg, id },
          { isLastAssistant: isLast }
        );
      } else if (entry.continueBtn) {
        entry.continueBtn.disabled = !canTrigger;
      }
    } else if (role === "error" && entry.retryBtn) {
      entry.retryBtn.disabled = !canTrigger;
    }
  }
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
  const lastAssistantIdx = findLastAssistantIndex(store.state.messages);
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

    const isLastAssistant = idx === lastAssistantIdx;
    const normalizedMsg = { ...msg, id };
    const fp = buildMessageFingerprint(normalizedMsg, { isLastAssistant });
    const existing = store.renderedMessageCache.get(id);

    if (!existing || !existing.node.isConnected || !existing.card || !existing.bodyContainer) {
      const entry = createMessageEntry(normalizedMsg, { msgIndex: idx, isLastAssistant });
      if (existing && existing.node.isConnected) {
        existing.node.replaceWith(entry.node);
      } else {
        let anchor = null;
        for (let j = idx + 1; j < store.state.messages.length; j += 1) {
          const nextMsg = store.state.messages[j];
          const nextId = nextMsg?.id != null && nextMsg.id !== "" ? String(nextMsg.id) : `idx_${j}`;
          const nextEntry = store.renderedMessageCache.get(nextId);
          if (nextEntry?.node && nextEntry.node.parentNode === els.messagesList) {
            anchor = nextEntry.node;
            break;
          }
        }
        els.messagesList.insertBefore(entry.node, anchor);
      }
      entry.fp = fp;
      entry.msgRef = msg;
      store.renderedMessageCache.set(id, entry);
      didUpdate = true;
    } else if (existing.fp !== fp) {
      updateAssistantCardNode(existing, normalizedMsg, { bodyOnly: true, isLastAssistant });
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

export function handleReasoningDelta(payload) {
  const res = applyReasoningDelta(payload);
  if (!res || !res.applied) return;

  if (els.messagesList) {
    els.messagesList.setAttribute("aria-busy", "true");
  }
  if (res.phaseChanged) {
    messageCallbacks.onPhaseChange();
  }
  if (els.emptyState && !els.emptyState.hidden) {
    els.emptyState.hidden = true;
    els.messagesList.hidden = false;
    store.pendingStreamForceScroll = true;
  }
  scheduleStreamingFlush();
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

function setReadinessState(el, stateCls) {
  if (!el) return;
  el.classList.remove("is-ok", "is-warn", "is-err", "is-info");
  if (stateCls) el.classList.add(stateCls);
}

function summarizeScopeReadiness(rawContent) {
  const withoutComments = String(rawContent || "").replace(/<!--[\s\S]*?-->/g, "");
  const lines = withoutComments
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
  if (lines.length === 0) return "";
  const first = lines[0].replace(/^[-*]\s+/, "").trim();
  return first.length > 68 ? `${first.slice(0, 65)}...` : first;
}

export function renderPreFlightReadiness() {
  if (els.readinessKey && els.readinessKeyText) {
    const provider = normalizeProvider(
      store.draftFlags.provider ||
        store.state.session?.flags?.provider ||
        store.state.health?.llm?.provider
    );
    const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.aimlapi;
    const keyMeta = getLlmKeyMeta(store.state.health.llm, provider);
    const hasKey = hasActiveLlmApiKey();
    if (hasKey) {
      setReadinessState(els.readinessKey, "is-ok");
      els.readinessKeyText.textContent = `${meta.title}: ключ готов`;
    } else {
      setReadinessState(els.readinessKey, "is-warn");
      els.readinessKeyText.textContent = `${meta.title}: задать ключ`;
    }
    els.readinessKey.title = hasKey
      ? `${meta.title} (${keyMeta.label}) — нажать, чтобы открыть настройки LLM`
      : `Требуется API-ключ ${meta.envVar} — нажать для ввода`;
  }

  if (els.readinessDocker && els.readinessDockerText) {
    const docker = store.state.health.docker || {};
    if (docker.building || store.inFlight.build) {
      setReadinessState(els.readinessDocker, "is-info");
      els.readinessDockerText.textContent = "Docker: сборка образа...";
    } else if (!docker.image_exists) {
      setReadinessState(els.readinessDocker, "is-err");
      els.readinessDockerText.textContent = "Docker: образ не собран";
    } else if (docker.image_stale) {
      setReadinessState(els.readinessDocker, "is-warn");
      els.readinessDockerText.textContent = "Docker: образ устарел";
    } else if (!docker.ok) {
      setReadinessState(els.readinessDocker, "is-err");
      els.readinessDockerText.textContent = "Docker: ошибка";
    } else {
      setReadinessState(els.readinessDocker, "is-ok");
      els.readinessDockerText.textContent = "Docker: готов";
    }
  }

  if (els.readinessScope && els.readinessScopeText) {
    const loaded = Boolean(store.initialStateLoaded);
    els.readinessScope.disabled = !loaded;
    if (!loaded) {
      setReadinessState(els.readinessScope, "");
      els.readinessScopeText.textContent = "SCOPE.md: загрузка...";
      els.readinessScope.title = "Загрузка SCOPE.md";
    } else {
      const summary = summarizeScopeReadiness(store.state.scope.content);
      if (summary) {
        setReadinessState(els.readinessScope, "is-ok");
        els.readinessScopeText.textContent = `SCOPE.md: ${summary}`;
        els.readinessScope.title = `Активный SCOPE.md: ${summary} (нажать для редактирования)`;
      } else {
        setReadinessState(els.readinessScope, "is-info");
        els.readinessScopeText.textContent = "SCOPE.md: без ограничений";
        els.readinessScope.title = "SCOPE.md пуст (разрешены публичные и локальные цели) — нажать для редактирования";
      }
    }
  }
}

let suppressNextAutoScroll = false;
let windowBannerState = null;
const dayDividerCache = new Map();

function getOrCreateWindowBanner(visibleCount, totalCount) {
  if (!windowBannerState) {
    const node = document.createElement("div");
    node.className = "msg-history-banner";
    node.setAttribute("role", "status");

    const textEl = document.createElement("span");
    textEl.className = "msg-history-banner-text";

    const actions = document.createElement("div");
    actions.className = "msg-history-banner-actions";

    const moreBtn = document.createElement("button");
    moreBtn.type = "button";
    moreBtn.className = "btn btn-secondary btn-xs msg-window-more-btn";
    moreBtn.textContent = "Показать ещё 100";

    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "btn btn-ghost btn-xs msg-window-all-btn";
    allBtn.textContent = "Показать все";

    const expandBy = (nextLimit) => {
      const scrollEl = els.chatScroll;
      const prevHeight = scrollEl ? scrollEl.scrollHeight : 0;
      const prevTop = scrollEl ? scrollEl.scrollTop : 0;
      store.messagesVisibleLimit = nextLimit;
      suppressNextAutoScroll = true;
      renderMessages();
      if (scrollEl) {
        const delta = scrollEl.scrollHeight - prevHeight;
        if (delta > 0) scrollEl.scrollTop = prevTop + delta;
      }
      updateJumpToBottomVisibility();
    };

    moreBtn.addEventListener("click", () => {
      const total = store.state.messages.length;
      const curLimit = Math.max(100, Number(store.messagesVisibleLimit) || 100);
      expandBy(Math.min(total, curLimit + 100));
    });
    allBtn.addEventListener("click", () => {
      expandBy(store.state.messages.length);
    });

    actions.append(moreBtn, allBtn);
    node.append(textEl, actions);
    windowBannerState = { node, textEl, moreBtn, allBtn };
  }
  windowBannerState.textEl.textContent = `Показаны последние ${visibleCount} из ${totalCount} сообщений`;
  return windowBannerState.node;
}

function getOrCreateDayDivider(key, ts) {
  let entry = dayDividerCache.get(key);
  if (!entry) {
    const node = document.createElement("div");
    node.className = "msg-day-divider";
    node.setAttribute("role", "separator");
    const pill = document.createElement("span");
    pill.className = "msg-day-divider-pill";
    node.appendChild(pill);
    entry = { node, pill };
    dayDividerCache.set(key, entry);
  }
  entry.pill.textContent = formatDayDividerLabel(ts);
  return entry.node;
}

export function renderMessages() {
  const msgs = store.state.messages;
  const hasMessages = msgs.length > 0;
  const suppressScroll = suppressNextAutoScroll;
  suppressNextAutoScroll = false;

  if (els.messagesList) {
    els.messagesList.setAttribute(
      "aria-busy",
      store.state.session.phase === "streaming" || store.state.session.phase === "thinking"
        ? "true"
        : "false"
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
    renderPreFlightReadiness();
    if (els.emptyPrompts) els.emptyPrompts.hidden = false;
    if (els.emptyPromptsLabel) {
      els.emptyPromptsLabel.textContent =
        st === "running"
          ? "Примеры задач (вставить в поле ввода):"
          : "Подготовить первый запрос (вставить в поле ввода):";
    }
    if (els.emptyStatusHint) {
      const imageLabel = String(store.state.health.docker?.image || "").trim();
      const imageSuffix = imageLabel ? ` ${imageLabel}` : "";
      const hasApiKey = hasActiveLlmApiKey();
      els.emptyStatusHint.textContent =
        st === "running"
          ? hasApiKey
            ? "Сессия активна. Выберите сценарий или введите запрос ниже."
            : "Сессия активна. Задайте API-ключ, чтобы отправлять запросы."
          : st === "starting"
            ? "Идёт запуск Docker-контейнеров и инициализация MCP-серверов..."
            : imgMissing
              ? `Docker-образ${imageSuffix} ещё не собран. Соберите образ и запустите сессию.`
              : "Сессия остановлена. Проверьте готовность и запустите среду.";
    }

    if (els.messagesList && (els.messagesList.childElementCount > 0 || store.renderedMessageCache.size > 0)) {
      els.messagesList.replaceChildren();
      store.renderedMessageCache.clear();
    }
    dayDividerCache.clear();
    store.toolOpenState.clear();
    store.thinkingOpenState.clear();
    updateJumpToBottomVisibility();
    return;
  }

  const wasNearBottom = isScrolledNearBottom(els.chatScroll);
  const visibleLimit = Math.max(100, Number(store.messagesVisibleLimit) || 100);
  const startIdx = msgs.length > 120 ? Math.max(0, msgs.length - visibleLimit) : 0;
  const seenIds = new Set();
  const usedDividerKeys = new Set();
  const lastAssistantIdx = findLastAssistantIndex(msgs);
  let changedOrAdded = false;

  const activeIds = new Set();
  for (let index = startIdx; index < msgs.length; index += 1) {
    const msg = msgs[index];
    activeIds.add(msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${index}`);
  }
  for (const [id, entry] of store.renderedMessageCache.entries()) {
    if (!activeIds.has(id)) {
      if (entry.node.isConnected) entry.node.remove();
      store.renderedMessageCache.delete(id);
    }
  }

  const desiredNodes = [];
  if (startIdx > 0) {
    desiredNodes.push(getOrCreateWindowBanner(msgs.length - startIdx, msgs.length));
  }

  let prevDayKey = "";
  for (let index = startIdx; index < msgs.length; index += 1) {
    const msg = msgs[index];
    const id = msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${index}`;
    seenIds.add(id);

    const dayKey = getDayKey(msg.ts);
    if (prevDayKey && dayKey && prevDayKey !== dayKey) {
      const dividerKey = `${prevDayKey}->${dayKey}`;
      usedDividerKeys.add(dividerKey);
      desiredNodes.push(getOrCreateDayDivider(dividerKey, msg.ts));
    }
    if (dayKey) {
      prevDayKey = dayKey;
    }

    const role = msg.role || "assistant";
    const isLastAssistant = role === "assistant" && index === lastAssistantIdx;
    const retryPrompt = role === "error" ? findUserPromptForError(index) : "";
    const existing = store.renderedMessageCache.get(id);
    let entryNode = existing?.node;
    const actionContextChanged =
      existing &&
      role === "assistant" &&
      Boolean(existing.wasLastAssistant) !== isLastAssistant &&
      Boolean(store.state.session.step_limit_reached);

    if (
      existing &&
      existing.msgRef === msg &&
      existing.node.isConnected &&
      !actionContextChanged &&
      (role !== "error" || existing.retryPrompt === retryPrompt)
    ) {
      // Exact object reference and action context unchanged — skip fingerprint rebuild
    } else {
      const fp = buildMessageFingerprint({ ...msg, id }, { isLastAssistant, retryPrompt });
      if (!existing || existing.fp !== fp || !existing.node.isConnected) {
        if (
          existing &&
          existing.node.isConnected &&
          existing.card &&
          existing.bodyContainer &&
          role === "assistant"
        ) {
          updateAssistantCardNode(existing, { ...msg, id }, { isLastAssistant });
          existing.fp = fp;
          existing.msgRef = msg;
          entryNode = existing.node;
        } else {
          const entry = createMessageEntry(
            { ...msg, id },
            { msgIndex: index, isLastAssistant }
          );
          entry.fp = fp;
          entry.msgRef = msg;
          if (existing && existing.node.isConnected) {
            existing.node.replaceWith(entry.node);
          }
          store.renderedMessageCache.set(id, entry);
          entryNode = entry.node;
        }
        changedOrAdded = true;
      } else {
        existing.msgRef = msg;
      }
    }

    if (entryNode) {
      desiredNodes.push(entryNode);
    }
  }

  for (const [id, entry] of store.renderedMessageCache.entries()) {
    if (!seenIds.has(id)) {
      if (entry.node.isConnected) entry.node.remove();
      store.renderedMessageCache.delete(id);
    }
  }
  for (const [key, entry] of dayDividerCache.entries()) {
    if (!usedDividerKeys.has(key)) {
      if (entry.node.isConnected) entry.node.remove();
      dayDividerCache.delete(key);
    }
  }

  if (els.messagesList) {
    const desiredSet = new Set(desiredNodes);
    for (const child of Array.from(els.messagesList.children || [])) {
      if (!desiredSet.has(child)) {
        child.remove();
      }
    }
    desiredNodes.forEach((node, pos) => {
      if (els.messagesList.children[pos] !== node) {
        const anchor = els.messagesList.children[pos] || null;
        els.messagesList.insertBefore(node, anchor);
      }
    });
    while (els.messagesList.children.length > desiredNodes.length) {
      els.messagesList.lastElementChild?.remove();
    }
  }

  syncMessageActionButtons();

  if (!suppressScroll && changedOrAdded && wasNearBottom) {
    scrollChatToBottom();
  } else {
    updateJumpToBottomVisibility();
  }
}

export { renderMarkdown };
