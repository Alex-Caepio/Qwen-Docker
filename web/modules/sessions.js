import { LLM_PROVIDER_META, normalizeProvider } from "./constants.js";
import { els } from "./dom.js";
import { canTriggerNewChat } from "./flags.js";
import { store } from "./state.js";
import { formatBytes, formatDateTime, formatRuPlural } from "./utils.js";

const DEFAULT_SESSION_CALLBACKS = {
  onOrganizeSession: () => {},
  onLoadSession: () => {},
  onRenameSession: () => {},
  onDeleteSession: () => {},
  onExportSession: () => {},
};

const sessionCallbacks = { ...DEFAULT_SESSION_CALLBACKS };

export function registerSessionCallbacks(nextCallbacks) {
  Object.assign(sessionCallbacks, nextCallbacks);
}

export function resetSessionCallbacksForTest() {
  Object.assign(sessionCallbacks, DEFAULT_SESSION_CALLBACKS);
}

export function isSessionTurnBusy(curState = store.state) {
  const st = curState?.session?.status;
  const ph = curState?.session?.phase;
  return (
    st === "starting" ||
    Boolean(curState?.session?.attachment_busy) ||
    (st === "running" && ph !== "idle") ||
    Boolean(curState?.pending_approval)
  );
}

export function filterSessions(sessions, rawQuery = "", matches = new Set()) {
  const list = Array.isArray(sessions) ? sessions : [];
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) return list;
  return list.filter((item) => {
    if (!item || typeof item !== "object") return false;
    const title = String(item.title || "").toLowerCase();
    const preview = String(item.preview || "").toLowerCase();
    const model = String(item.model || "").toLowerCase();
    const provider = String(item.provider || "").toLowerCase();
    const providerTitle = String(
      LLM_PROVIDER_META[normalizeProvider(item.provider)]?.title || ""
    ).toLowerCase();
    return (
      matches.has(item.id) ||
      String(item.folder || "").toLowerCase().includes(q) ||
      String(item.tags || "").toLowerCase().includes(q) ||
      title.includes(q) ||
      preview.includes(q) ||
      model.includes(q) ||
      provider.includes(q) ||
      providerTitle.includes(q)
    );
  });
}

export function buildExportFilename(sessionMeta, exportedAt, ext) {
  const rawTitle = String(
    sessionMeta?.title || sessionMeta?.active_session_title || ""
  ).trim();
  const slug = rawTitle
    .toLowerCase()
    .replace(/[^a-zа-яё0-9_-]+/gi, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  const datePart = String(exportedAt || new Date().toISOString()).slice(0, 10) || "export";
  const prefix = slug ? `qwen-${slug}-${datePart}` : `qwen-session-${datePart}`;
  const cleanExt = String(ext || "md").replace(/[^a-z0-9]/gi, "") || "md";
  return `${prefix}.${cleanExt}`;
}

export function downloadTextFile(content, mimeType, filename) {
  if (
    typeof Blob === "undefined" ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function" ||
    typeof document === "undefined"
  ) {
    return false;
  }
  const blob = new Blob([String(content ?? "")], {
    type: mimeType || "text/plain;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename || "qwen-export.txt";
  link.className = "sr-only-copy";
  document.body?.appendChild?.(link);
  link.click();
  link.remove?.();
  setTimeout(() => URL.revokeObjectURL?.(url), 1000);
  return true;
}

export function renderSessionsBadge() {
  if (!els.sessionsBadge) return;
  const count = Array.isArray(store.state.sessions) ? store.state.sessions.length : 0;
  els.sessionsBadge.hidden = count <= 0;
  if (count > 0) {
    els.sessionsBadge.textContent = count > 99 ? "99+" : String(count);
  }
}

function createMetaSpan(text, extraClass = "") {
  const span = document.createElement("span");
  span.className = `session-card-meta-item ${extraClass}`.trim();
  span.textContent = text;
  return span;
}

export function historyPage(list, { filter, query, matches, page }) {
  const size = 10;
  const items = filterSessions(list, query, matches).filter((item) => {
    if (filter === "archived") return item.archived;
    if (filter === "pinned") return item.pinned;
    return filter === "all" || !item.archived;
  });
  items.sort((a, b) => Number(b.pinned) - Number(a.pinned));
  const pages = Math.ceil(items.length / size);
  const index = Math.max(0, Math.min(page || 0, pages - 1));
  return { items: items.slice(index * size, (index + 1) * size), index, pages, total: items.length };
}

function addOrganizationControls(actions, session) {
  function add(label, onClick) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-ghost btn-xs";
    button.textContent = label;
    button.addEventListener("click", onClick);
    actions.appendChild(button);
  }
  const change = (patch) => sessionCallbacks.onOrganizeSession(session.id, patch);
  add(session.pinned ? "Открепить" : "Закрепить", () => change({ pinned: !session.pinned }));
  add(session.archived ? "Из архива" : "В архив", () => change({ archived: !session.archived }));
  add("Папка и теги", () => {
    const folder = window.prompt("Название папки (до 120 символов)", session.folder);
    if (folder === null) return;
    const tags = window.prompt("Теги через запятую (до 120 символов)", session.tags);
    if (tags !== null) change({ folder, tags });
  });
}

function buildSessionCard(session, { activeId, isTurnBusy }) {
  const isActive =
    Boolean(session.is_active) || (Boolean(activeId) && session.id === activeId);
  const isRenaming = store.sessionsRenamingId === session.id;
  const displayTitle = session.title || "Сессия без названия";

  const card = document.createElement("article");
  card.className = `session-card${isActive ? " is-active" : ""}`;
  card.setAttribute("role", "listitem");
  card.dataset.sessionId = session.id;

  const head = document.createElement("div");
  head.className = "session-card-head";

  let renameInput = null;
  if (isRenaming) {
    const form = document.createElement("form");
    form.className = "session-rename-form";

    renameInput = document.createElement("input");
    renameInput.type = "text";
    renameInput.className = "text-input session-rename-input";
    renameInput.maxLength = 120;
    renameInput.value = session.title || "";
    renameInput.placeholder = "Название сессии...";
    renameInput.disabled = Boolean(store.inFlight.sessionRename);
    renameInput.setAttribute("aria-label", "Новое название сессии");

    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.className = "btn btn-primary btn-xs session-rename-save-btn";
    saveBtn.textContent = "Сохранить";
    saveBtn.disabled = Boolean(store.inFlight.sessionRename);

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-ghost btn-xs session-rename-cancel-btn";
    cancelBtn.textContent = "Отмена";
    cancelBtn.disabled = Boolean(store.inFlight.sessionRename);

    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      sessionCallbacks.onRenameSession(session.id, renameInput.value);
    });
    renameInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation?.();
        store.sessionsRenamingId = "";
        renderSessionsModal({ force: true, restoreRenameFocusId: session.id });
      }
    });
    cancelBtn.addEventListener("click", () => {
      store.sessionsRenamingId = "";
      renderSessionsModal({ force: true, restoreRenameFocusId: session.id });
    });

    form.append(renameInput, saveBtn, cancelBtn);
    head.appendChild(form);
  } else {
    const titleWrap = document.createElement("div");
    titleWrap.className = "session-card-title-wrap";

    const titleEl = document.createElement("strong");
    titleEl.className = "session-card-title";
    titleEl.textContent = displayTitle;
    titleWrap.appendChild(titleEl);

    if (isActive) {
      const badge = document.createElement("span");
      badge.className = "badge badge-cyan session-active-badge";
      badge.textContent = "Текущая";
      titleWrap.appendChild(badge);
    }
    head.appendChild(titleWrap);
  }

  const meta = document.createElement("div");
  meta.className = "session-card-meta";

  const formattedTs = formatDateTime(session.updated_at || session.created_at);
  if (formattedTs) {
    meta.appendChild(createMetaSpan(formattedTs, "mono"));
  }

  const prov = normalizeProvider(session.provider);
  const provTitle = LLM_PROVIDER_META[prov]?.title || prov;
  const modelText = String(session.model || "").trim();
  const providerModelLabel = modelText ? `${provTitle} · ${modelText}` : provTitle;
  meta.appendChild(createMetaSpan(providerModelLabel, modelText ? "mono" : ""));

  const msgCount = Number(session.message_count) || 0;
  meta.appendChild(
    createMetaSpan(
      `${msgCount} ${formatRuPlural(msgCount, "сообщение", "сообщения", "сообщений")}`
    )
  );
  meta.appendChild(
    createMetaSpan(`${formatBytes(session.history_bytes || 0)} байт`, "mono")
  );

  if (session.pinned) meta.appendChild(createMetaSpan("Закреплено"));
  if (session.archived) meta.appendChild(createMetaSpan("Архив"));
  if (session.folder) meta.appendChild(createMetaSpan(session.folder));
  if (session.tags) meta.appendChild(createMetaSpan(session.tags));
  card.append(head, meta);

  const previewText = String(session.preview || "").trim();
  if (previewText) {
    const preview = document.createElement("p");
    preview.className = "session-card-preview";
    preview.textContent = previewText;
    card.appendChild(preview);
  }

  const actions = document.createElement("div");
  actions.className = "session-card-actions";

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = "btn btn-primary btn-xs session-open-btn";
  openBtn.textContent = "Открыть";
  openBtn.disabled = isTurnBusy || Boolean(store.inFlight.sessionLoad);
  if (isTurnBusy) {
    openBtn.title = "Дождитесь завершения текущего хода или подтверждения инструмента";
  }
  openBtn.addEventListener("click", () => {
    sessionCallbacks.onLoadSession(session.id);
  });

  const exportMdBtn = document.createElement("button");
  exportMdBtn.type = "button";
  exportMdBtn.className = "btn btn-secondary btn-xs session-export-md-btn";
  exportMdBtn.textContent = "Экспорт (.md)";
  exportMdBtn.disabled = Boolean(store.inFlight.sessionExport);
  exportMdBtn.addEventListener("click", () => {
    sessionCallbacks.onExportSession(session.id, "md");
  });

  const exportJsonBtn = document.createElement("button");
  exportJsonBtn.type = "button";
  exportJsonBtn.className = "btn btn-secondary btn-xs session-export-json-btn";
  exportJsonBtn.textContent = "JSON";
  exportJsonBtn.disabled = Boolean(store.inFlight.sessionExport);
  exportJsonBtn.addEventListener("click", () => {
    sessionCallbacks.onExportSession(session.id, "json");
  });

  const renameBtn = document.createElement("button");
  renameBtn.type = "button";
  renameBtn.className = "btn btn-ghost btn-xs session-rename-btn";
  renameBtn.textContent = "Переименовать";
  renameBtn.hidden = isRenaming;
  renameBtn.disabled = Boolean(store.inFlight.sessionRename);
  renameBtn.addEventListener("click", () => {
    store.sessionsRenamingId = session.id;
    renderSessionsModal({ force: true });
  });

  const deleteBtn = document.createElement("button");
  deleteBtn.type = "button";
  deleteBtn.className = "btn btn-danger-outline btn-xs session-delete-btn";
  deleteBtn.textContent = "Удалить";
  deleteBtn.disabled =
    Boolean(store.inFlight.sessionDelete) || (isActive && isTurnBusy);
  deleteBtn.addEventListener("click", () => {
    sessionCallbacks.onDeleteSession(session.id, displayTitle);
  });

  actions.append(openBtn, exportMdBtn, exportJsonBtn, renameBtn);
  if (store.state.session.history_backend === "sqlite") addOrganizationControls(actions, session);
  actions.appendChild(deleteBtn);
  card.appendChild(actions);

  return { card, renameInput };
}

export function renderSessionsModal({
  force = false,
  restoreRenameFocusId = "",
} = {}) {
  renderSessionsBadge();

  const query = String(store.sessionsSearchQuery || "");
  if (
    els.sessionsSearchInput &&
    (typeof document === "undefined" || document.activeElement !== els.sessionsSearchInput) &&
    els.sessionsSearchInput.value !== query
  ) {
    els.sessionsSearchInput.value = query;
  }
  if (els.sessionsSearchClearBtn) {
    els.sessionsSearchClearBtn.hidden = !query.trim();
  }

  const hasMessages = Array.isArray(store.state.messages) && store.state.messages.length > 0;
  const persistenceDisabled = store.sessionsPersistenceEnabled === false || store.state.session.save_status === "disabled";
  if (els.sessionsSaveCurrentBtn) {
    els.sessionsSaveCurrentBtn.disabled =
      (!hasMessages && store.state.session.save_status !== "error") ||
      persistenceDisabled || Boolean(store.inFlight.sessionSave);
  }
  if (els.sessionsNewChatBtn) {
    els.sessionsNewChatBtn.disabled = !canTriggerNewChat();
  }

  if (!els.sessionsList || !els.sessionsEmpty) return;

  if (persistenceDisabled) {
    els.sessionsEmpty.hidden = false;
    els.sessionsEmpty.textContent =
      "Сохранение истории отключено на сервере.";
    els.sessionsList.hidden = true;
    els.sessionsList.replaceChildren();
    return;
  }

  const allSessions = Array.isArray(store.state.sessions) ? store.state.sessions : [];
  const result = historyPage(allSessions, {
    query, matches: store.sessionsMatches, filter: store.sessionsFilter, page: store.sessionsPage,
  });
  store.sessionsPage = result.index;
  const filtered = result.items;
  if (els.sessionsFilter) {
    els.sessionsFilter.hidden = store.state.session.history_backend !== "sqlite";
    els.sessionsFilter.value = store.sessionsFilter;
  }
  if (els.sessionsPageLabel) {
    els.sessionsPageLabel.textContent = result.pages > 1
      ? `Стр. ${result.index + 1} из ${result.pages} · Всего ${result.total}`
      : `Диалогов: ${result.total}`;
  }
  if (els.sessionsPrev) els.sessionsPrev.hidden = result.index === 0;
  if (els.sessionsNext) els.sessionsNext.hidden = result.index + 1 >= result.pages;

  if (filtered.length === 0) {
    els.sessionsEmpty.hidden = false;
    els.sessionsEmpty.textContent =
      allSessions.length === 0
        ? "Сохранённых сессий пока нет. Отправьте сообщение или нажмите «Сохранить текущую»."
        : query.trim() ? `По запросу «${query.trim()}» сессии не найдены.` : "В этом разделе пока нет диалогов.";
    els.sessionsList.hidden = true;
    els.sessionsList.replaceChildren();
    return;
  }

  els.sessionsEmpty.hidden = true;
  els.sessionsList.hidden = false;

  const activeInput =
    typeof document !== "undefined" &&
    document.activeElement &&
    els.sessionsList.contains(document.activeElement) &&
    document.activeElement.classList?.contains("session-rename-input")
      ? document.activeElement
      : null;

  if (
    !force &&
    activeInput &&
    store.sessionsRenamingId &&
    filtered.some((s) => s.id === store.sessionsRenamingId)
  ) {
    return;
  }

  const activeId = String(store.state.session?.active_session_id || "");
  const isTurnBusy = isSessionTurnBusy(store.state);
  const frag = document.createDocumentFragment();
  let focusedRenameInput = null;

  for (const session of filtered) {
    const { card, renameInput } = buildSessionCard(session, { activeId, isTurnBusy });
    frag.appendChild(card);
    if (renameInput) {
      focusedRenameInput = renameInput;
    }
  }

  els.sessionsList.replaceChildren(frag);

  if (focusedRenameInput) {
    focusedRenameInput.focus?.();
    focusedRenameInput.select?.();
  } else if (restoreRenameFocusId) {
    const targetCard = Array.from(els.sessionsList.children || []).find(
      (el) => el?.dataset?.sessionId === restoreRenameFocusId
    );
    const renameBtn = targetCard?.querySelector?.(".session-rename-btn");
    renameBtn?.focus?.();
  }
}
