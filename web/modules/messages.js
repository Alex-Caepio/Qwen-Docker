import { els } from "./dom.js";
import {
  cancelFrame,
  copyText,
  formatTimestamp,
  getToolCategory,
  parseArguments,
  scheduleFrame,
} from "./utils.js";
import {
  renderMarkdown,
  renderMarkdownBlock,
  splitMarkdownBlocks,
} from "./markdown.js";
import { store } from "./state.js";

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

function buildMessageFingerprint(msg) {
  return JSON.stringify([
    msg.id,
    msg.role,
    msg.content,
    msg.name || "",
    msg.approved,
    Boolean(msg.auto_approved),
    msg.ts || "",
    Boolean(msg.streaming),
    msg.arguments || null,
    msg.tool_calls || null,
  ]);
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

/**
 * Incrementally update an assistant message's Markdown body during streaming,
 * preserving earlier completed top-level blocks (text selection, scroll, copy buttons)
 * and re-rendering only the trailing changed block(s).
 */
function renderAssistantBodyIncremental(entry, content, isStreaming) {
  const bodyContainer = entry.bodyContainer;
  const text = String(content ?? "");
  const hasText = Boolean(text.trim());

  if (!hasText && !isStreaming) {
    detachCaret(entry.caretEl);
    entry.mdRoot = null;
    entry.mdBlocks = [];
    bodyContainer.replaceChildren();
    bodyContainer.hidden = true;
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
      entry.mdBlocks.push({ raw: block.raw, el });
    }
  }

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
    entry.meta.textContent = formatTimestamp(msg.ts);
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

    const previewText =
      argsObj.command ||
      argsObj.url ||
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
    const defaultOpen = msg.approved === false || (lineCount <= 6 && outputText.length <= 360);
    if (!store.toolOpenState.has(msg.id)) {
      store.toolOpenState.set(msg.id, defaultOpen);
    }
    details.open = Boolean(store.toolOpenState.get(msg.id));
    details.addEventListener("toggle", () => {
      if (msg.id) store.toolOpenState.set(msg.id, details.open);
    });

    const summary = document.createElement("summary");
    summary.textContent = `Результат выполнения (${lineCount} строк, ${outputText.length} симв.)`;
    details.appendChild(summary);

    const wrap = document.createElement("div");
    wrap.className = "tool-output-wrap";

    if (msg.arguments && Object.keys(argsObj).length > 0) {
      const argsPre = document.createElement("pre");
      argsPre.className = "tool-args-block mono";
      argsPre.textContent = JSON.stringify(argsObj, null, 2);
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

    wrap.append(bar, outPre);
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
    if (els.emptyPrompts) els.emptyPrompts.hidden = st !== "running";
    if (els.emptyStatusHint) {
      els.emptyStatusHint.textContent =
        st === "running"
          ? "Сессия активна. Выберите готовый сценарий или введите запрос ниже."
          : st === "starting"
            ? "Идёт запуск Docker-контейнеров и инициализация MCP-серверов..."
            : imgMissing
              ? "Docker-образ qwen-caido:1 ещё не собран. Соберите образ и запустите сессию."
              : "Сессия остановлена. Проверьте параметры слева и запустите контейнерную среду.";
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
