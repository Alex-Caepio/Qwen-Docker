import { $ } from "./dom.js";
import { renderMarkdown } from "./markdown.js";
import { store } from "./state.js";
import { apiPost } from "./transport.js";
import { handleBranchSession } from "./session_actions.js";
import { bindDialogBackdropClose } from "./utils.js";
import { openMobileSidebar, syncBackgroundInertness } from "./modals.js";

const labels = {
  "commands-title": ["Команды чата", "Chat commands"],
  "command-history": ["История", "History"],
  "command-cost": ["Расходы", "Usage and costs"],
  "command-copy": ["Изменить копию", "Edit a copy"],
  "command-compare": ["Сравнить ответы", "Compare replies"],
  "font-label": ["Шрифт чата", "Chat font size"],
  "copy-label": ["Сообщение в текущем диалоге", "Message in the current chat"],
  "copy-note": [
    "В историю попадёт копия текстовой переписки до выбранного сообщения включительно. Запрос модели не отправляется.",
    "Save a separate text transcript through the edited message. No request goes to the model.",
  ],
  "copy-submit": ["Сохранить копию", "Save a copy"],
  "compare-note": [
    "Выберите два готовых ответа из истории. Новых запросов к моделям не будет.",
    "Select two existing replies. This does not send new requests to models.",
  ],
  "export-heading": ["Проверить перед скачиванием", "Review before downloading"],
  "export-log-label-text": ["Добавить журнал событий в JSON", "Include event log in JSON"],
  "export-note": [
    "Проверьте сообщения и вложенные данные перед передачей файла другим людям.",
    "Review messages and embedded details before sharing this file.",
  ],
  "export-close": ["Отмена", "Cancel"],
  "export-confirm": ["Скачать", "Download"],
  "commands-shortcuts-title": ["Горячие клавиши", "Keyboard shortcuts"],
  "shortcut-commands": ["Команды (открыть/закрыть)", "Toggle commands"],
  "shortcut-send": ["Отправить запрос", "Send prompt"],
  "shortcut-newline": ["Перенос строки", "New line"],
  "shortcut-approve": ["Разрешить / отклонить инструмент", "Approve / deny tool"],
  "shortcut-browser-blur": ["Вернуть фокус из браузера", "Release browser focus"],
};

export function plainTurns(messages, role) {
  const turns = [];
  for (const [index, msg] of (Array.isArray(messages) ? messages : []).entries()) {
    if (!msg || msg.attachment_turn) break;
    if (!["user", "assistant"].includes(msg.role) || msg.tool_calls?.length || msg.streaming) break;
    if (msg.role === role && msg.content) turns.push({ index, text: String(msg.content), id: msg.id });
  }
  return turns;
}

/**
 * Collect non-streaming turns of a role across the entire chat, skipping tool/attachment turns.
 * @param {Array} messages
 * @param {string} [role]
 * @returns {Array<{index: number, text: string, id: unknown}>}
 */
export function compareTurns(messages, role = "assistant") {
  const turns = [];
  for (const [index, msg] of (Array.isArray(messages) ? messages : []).entries()) {
    if (!msg || msg.streaming) continue;
    if (msg.attachment_turn || msg.tool_calls?.length) continue;
    if (msg.role === role && msg.content) {
      turns.push({ index, text: String(msg.content), id: msg.id });
    }
  }
  return turns;
}

function matchLines(lines, otherLines) {
  const remaining = new Map();
  for (const line of otherLines) remaining.set(line, (remaining.get(line) ?? 0) + 1);
  let shared = 0;
  const unmatched = [];
  for (const line of lines) {
    const count = remaining.get(line);
    if (count) {
      remaining.set(line, count - 1);
      shared++;
    } else if (line.trim()) {
      unmatched.push(line);
    }
  }
  return { shared, unmatched };
}

function options(select, choices) {
  select.replaceChildren(...choices.map(([value, name]) => {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = name;
    return opt;
  }));
}

function preference(key, choices) {
  const input = $(key);
  try {
    const saved = localStorage.getItem(key);
    if (choices.includes(saved)) input.value = saved;
  } catch { /* Browser storage is optional. */ }
  input.addEventListener("change", () => {
    try { localStorage.setItem(key, input.value); } catch { /* Tab only. */ }
  });
  return input;
}

export function bindCommands(openHistory, refreshHistory) {
  const dialog = $("chat-commands");
  if (!dialog) return;
  bindDialogBackdropClose(dialog, "cancel");
  const status = $("command-status");
  const size = preference("chat-size", ["14", "16", "18"]);
  const lang = preference("commands-language", ["ru", "en"]);
  const text = (ru, en) => lang.value === "en" ? en : ru;
  function localize() {
    dialog.lang = lang.value;
    for (const [id, pair] of Object.entries(labels)) {
      const node = $(id);
      if (node) node.textContent = text(...pair);
    }
    const openBtn = $("open-commands");
    if (openBtn) openBtn.textContent = text("Команды · Ctrl+K", "Commands · Ctrl+K");
    $("compare-session-a")?.setAttribute("aria-label", text("Диалог A", "Chat A"));
    $("compare-session-b")?.setAttribute("aria-label", text("Диалог B", "Chat B"));
    $("compare-turn-a")?.setAttribute("aria-label", text("Ответ A", "Reply A"));
    $("compare-turn-b")?.setAttribute("aria-label", text("Ответ B", "Reply B"));
  }
  const updateSize = () => { document.documentElement.dataset.chatSize = size.value; };
  size.addEventListener("change", updateSize);
  lang.addEventListener("change", localize);
  updateSize();
  localize();

  let revision = 0;
  let source = "";
  let turns = [];
  const compareTexts = { a: "", b: "" };
  const exportCache = new Map();
  const copyTurn = $("copy-turn");
  const edit = $("copy-text");
  const sides = ["a", "b"];
  function renderCompareDiff() {
    const diffBox = $("compare-diff-summary");
    if (!diffBox) return;
    if (!compareTexts.a || !compareTexts.b) {
      diffBox.hidden = true;
      diffBox.replaceChildren();
      return;
    }
    const linesA = compareTexts.a.split("\n");
    const linesB = compareTexts.b.split("\n");
    const { shared: sameCount, unmatched: removed } = matchLines(linesA, linesB);
    const { unmatched: added } = matchLines(linesB, linesA);
    const summaryLine = document.createElement("div");
    summaryLine.className = "compare-diff-meta mono";
    summaryLine.textContent = text(
      `Сравнение строк: общих ${sameCount} • − ${removed.length} (A) • + ${added.length} (B)`,
      `Line diff: ${sameCount} shared • − ${removed.length} (A) • + ${added.length} (B)`
    );
    const nodes = [summaryLine];
    const diffLines = [
      ...removed.slice(0, 6).map((l) => ({ cls: "compare-diff-del", prefix: "− ", text: l })),
      ...added.slice(0, 6).map((l) => ({ cls: "compare-diff-add", prefix: "+ ", text: l })),
    ];
    if (diffLines.length) {
      const pre = document.createElement("div");
      pre.className = "compare-diff-lines mono";
      for (const item of diffLines) {
        const lineEl = document.createElement("div");
        lineEl.className = item.cls;
        lineEl.textContent = `${item.prefix}${item.text}`;
        pre.appendChild(lineEl);
      }
      nodes.push(pre);
    }
    diffBox.replaceChildren(...nodes);
    diffBox.hidden = false;
  }
  function reset() {
    revision++;
    turns = [];
    compareTexts.a = "";
    compareTexts.b = "";
    status.textContent = "";
    $("chat-copy").hidden = $("chat-compare").hidden = true;
    edit.value = "";
    copyTurn.replaceChildren();
    for (const side of sides) {
      $("compare-session-" + side).replaceChildren();
      $("compare-turn-" + side).replaceChildren();
      $("compare-turn-" + side).onchange = null;
      $("compare-answer-" + side).replaceChildren();
    }
    const diffBox = $("compare-diff-summary");
    if (diffBox) {
      diffBox.hidden = true;
      diffBox.replaceChildren();
    }
  }
  dialog.addEventListener("close", () => {
    exportCache.clear();
    reset();
    syncBackgroundInertness();
  });
  $("open-commands").addEventListener("click", () => {
    exportCache.clear();
    $("command-copy").disabled = store.state.session.history_backend !== "sqlite";
    $("command-compare").disabled = !store.state.sessions.length;
    dialog.showModal();
    syncBackgroundInertness();
    const seq = revision;
    refreshHistory().then(() => {
      if (seq === revision) $("command-compare").disabled = !store.state.sessions.length;
    });
  });
  $("commands-close").addEventListener("click", () => dialog.close());
  $("command-history").addEventListener("click", () => {
    const returnFocusEl = $("open-commands");
    dialog.close();
    openHistory({ returnFocusTo: returnFocusEl });
  });
  $("command-cost").addEventListener("click", () => {
    dialog.close();
    if (typeof window.matchMedia === "function" && window.matchMedia("(max-width: 960px)").matches) {
      openMobileSidebar();
    }
    $("chat-data").open = true;
    $("chat-data").scrollIntoView({ block: "nearest" });
    $("chat-data").querySelector("summary").focus();
  });
  $("command-copy").addEventListener("click", () => {
    reset();
    source = store.state.session.active_session_id;
    turns = plainTurns(store.state.messages, "user");
    if (!turns.length) {
      status.textContent = text("Нет доступных текстовых сообщений.", "No plain text messages available.");
      return;
    }
    $("chat-copy").hidden = false;
    options(copyTurn, turns.map((turn, i) => [i, turn.text.slice(0, 100)]));
    copyTurn.value = String(turns.length - 1);
    copyTurn.onchange();
    edit.focus();
  });
  copyTurn.onchange = () => { edit.value = turns[Number(copyTurn.value)].text; };
  $("copy-submit").addEventListener("click", async () => {
    const turn = turns[Number(copyTurn.value)];
    const seq = revision;
    $("copy-submit").disabled = true;
    try {
      await handleBranchSession({
        id: source,
        messageId: turn.id,
        index: turn.index,
        text: edit.value,
      });
      await Promise.resolve(refreshHistory?.()).catch(() => {});
      if (revision !== seq) return;
      exportCache.clear();
      reset();
      $("command-compare").disabled = !store.state.sessions.length;
      status.textContent = text("Копия сохранена в истории.", "Copy saved to history.");
    } catch (error) {
      if (seq === revision) status.textContent = error.message;
    } finally {
      $("copy-submit").disabled = false;
    }
  });

  function applySideData(side, data, id, seq) {
    const sessions = $("compare-session-" + side);
    const replies = $("compare-turn-" + side);
    const answer = $("compare-answer-" + side);
    if (seq !== revision || sessions.value !== id) return;
    const list = compareTurns(data?.messages, "assistant");
    if (!list.length) {
      compareTexts[side] = "";
      answer.textContent = text("Нет текстовых ответов.", "No plain text replies.");
      renderCompareDiff();
      return;
    }
    options(replies, list.map((item, i) => [i, item.text.slice(0, 80)]));
    replies.value = String(list.length - 1);
    replies.onchange = () => {
      const replyText = list[Number(replies.value)].text;
      compareTexts[side] = replyText;
      answer.replaceChildren(renderMarkdown(replyText));
      renderCompareDiff();
    };
    replies.onchange();
  }

  function loadSide(side) {
    const sessions = $("compare-session-" + side);
    const replies = $("compare-turn-" + side);
    const answer = $("compare-answer-" + side);
    const id = sessions.value;
    const seq = revision;
    compareTexts[side] = "";
    renderCompareDiff();
    answer.textContent = "…";
    replies.onchange = null;
    replies.replaceChildren();
    if (!id) {
      answer.textContent = "";
      return;
    }
    if (exportCache.has(id)) {
      applySideData(side, exportCache.get(id), id, seq);
      return;
    }
    apiPost("/api/sessions/export", { id }).then((data) => {
      exportCache.set(id, data);
      applySideData(side, data, id, seq);
    }).catch((error) => {
      if (seq === revision && sessions.value === id) answer.textContent = error.message;
    });
  }
  $("command-compare").addEventListener("click", () => {
    reset();
    $("chat-compare").hidden = false;
    const untitled = text("Сессия без названия", "Untitled chat");
    const choices = store.state.sessions.map((s) => [s.id, [s.model, s.title || untitled].filter(Boolean).join(" · ")]);
    sides.forEach((side, i) => {
      const select = $("compare-session-" + side);
      options(select, choices);
      const idx = Math.min(i, choices.length - 1);
      select.selectedIndex = idx;
      if (choices[idx]) select.value = choices[idx][0];
      select.onchange = () => loadSide(side);
      if (choices.length) loadSide(side);
    });
  });
}
