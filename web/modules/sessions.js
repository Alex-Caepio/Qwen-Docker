import { LLM_PROVIDER_META, normalizeProvider } from "./constants.js";
import { els } from "./dom.js";
import { canTriggerNewChat } from "./flags.js";
import { store } from "./state.js";
import {
  formatBytes,
  formatDateTime,
  formatHumanBytes,
  formatRelativeDateTime,
  formatRuPlural,
} from "./utils.js";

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

/**
 * Trigger a browser file download for an arbitrary Blob object via temporary object URL.
 * @param {Blob} blob
 * @param {string} [filename]
 * @returns {boolean}
 */
export function downloadBlobFile(blob, filename = "qwen-export.bin") {
  if (
    !blob ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function" ||
    typeof document === "undefined"
  ) {
    return false;
  }
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename || "qwen-export.bin";
  link.className = "sr-only-copy";
  document.body?.appendChild?.(link);
  link.click();
  link.remove?.();
  setTimeout(() => URL.revokeObjectURL?.(url), 1000);
  return true;
}

export function downloadTextFile(content, mimeType, filename) {
  if (typeof Blob === "undefined") return false;
  const blob = new Blob([String(content ?? "")], {
    type: mimeType || "text/plain;charset=utf-8",
  });
  return downloadBlobFile(blob, filename || "qwen-export.txt");
}

export function renderSessionsBadge() {
  if (!els.sessionsBadge) return;
  const count = Array.isArray(store.state.sessions) ? store.state.sessions.length : 0;
  els.sessionsBadge.hidden = count <= 0;
  if (count > 0) {
    els.sessionsBadge.textContent = count > 999 ? "999+" : String(count);
    els.sessionsBadge.title = `Сохранённых сессий: ${count}`;
  } else {
    els.sessionsBadge.title = "";
  }
}

function splitTags(rawTags) {
  const seen = new Set();
  const out = [];
  for (const part of String(rawTags || "").split(",")) {
    const clean = part.trim();
    const key = clean.toLowerCase();
    if (clean && !seen.has(key)) {
      seen.add(key);
      out.push(clean);
    }
  }
  return out;
}

function getSessionTimeMs(session) {
  const raw = String(session?.updated_at || session?.created_at || "").trim();
  if (!raw) return Number.NaN;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : Number.NaN;
}

export function getSessionGroupLabel(session, now = new Date()) {
  if (session?.pinned) return "Закреплённые";
  const ms = getSessionTimeMs(session);
  if (!Number.isFinite(ms)) return "Ранее";
  const d = new Date(ms);
  const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const yesterdayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).getTime();
  const weekStart = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 6).getTime();
  if (ms >= todayStart) return "Сегодня";
  if (ms >= yesterdayStart) return "Вчера";
  if (ms >= weekStart) return "На этой неделе";
  if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth()) {
    return "В этом месяце";
  }
  const monthYear = d
    .toLocaleDateString("ru-RU", { month: "long", year: "numeric" })
    .replace(/\s*г\.$/, "")
    .trim();
  return monthYear ? monthYear[0].toUpperCase() + monthYear.slice(1) : "Ранее";
}

function appendHighlightedText(parent, text, query) {
  const raw = String(text || "");
  const needle = String(query || "").trim().toLowerCase();
  if (!needle) {
    parent.appendChild(document.createTextNode(raw));
    return;
  }
  const lower = raw.toLowerCase();
  let pos = 0;
  let matchIdx = lower.indexOf(needle, pos);
  if (matchIdx === -1) {
    parent.appendChild(document.createTextNode(raw));
    return;
  }
  while (matchIdx !== -1) {
    if (matchIdx > pos) {
      parent.appendChild(document.createTextNode(raw.slice(pos, matchIdx)));
    }
    const mark = document.createElement("mark");
    mark.textContent = raw.slice(matchIdx, matchIdx + needle.length);
    parent.appendChild(mark);
    pos = matchIdx + needle.length;
    matchIdx = lower.indexOf(needle, pos);
  }
  if (pos < raw.length) {
    parent.appendChild(document.createTextNode(raw.slice(pos)));
  }
}

function createMetaSpan(text, extraClass = "", title = "") {
  const span = document.createElement("span");
  span.className = `session-card-meta-item ${extraClass}`.trim();
  span.textContent = text;
  if (title) span.title = title;
  return span;
}

export function historyPage(
  list,
  {
    filter,
    query,
    matches,
    page,
    sort = "updated",
    pageSize = 10,
    activeChip = null,
  } = {}
) {
  const parsedSize = Number(pageSize);
  const size = [10, 25, 50].includes(parsedSize) ? parsedSize : 10;
  const chipType = activeChip?.type;
  const chipValue = String(activeChip?.value || "").trim();
  const chipLower = chipValue.toLowerCase();

  const items = filterSessions(list, query, matches).filter((item) => {
    if (filter === "archived") {
      if (!item.archived) return false;
    } else if (filter === "pinned") {
      if (!item.pinned) return false;
    } else if (filter !== "all" && item.archived) {
      return false;
    }
    if (chipType === "folder" && chipValue) {
      return String(item.folder || "").trim() === chipValue;
    }
    if (chipType === "tag" && chipLower) {
      return splitTags(item.tags).some((t) => t.toLowerCase() === chipLower);
    }
    return true;
  });

  const compareUpdatedDesc = (a, b) => {
    const ta = getSessionTimeMs(a);
    const tb = getSessionTimeMs(b);
    if (Number.isFinite(ta) && Number.isFinite(tb)) return tb - ta;
    if (Number.isFinite(tb)) return 1;
    if (Number.isFinite(ta)) return -1;
    return 0;
  };

  if (sort === "messages") {
    items.sort((a, b) => {
      const diff = (Number(b.message_count) || 0) - (Number(a.message_count) || 0);
      return diff !== 0 ? diff : compareUpdatedDesc(a, b);
    });
  } else if (sort === "size") {
    items.sort((a, b) => {
      const diff = (Number(b.history_bytes) || 0) - (Number(a.history_bytes) || 0);
      return diff !== 0 ? diff : compareUpdatedDesc(a, b);
    });
  } else if (sort === "oldest") {
    items.sort((a, b) => {
      const pinDiff = Number(Boolean(b.pinned)) - Number(Boolean(a.pinned));
      if (pinDiff !== 0) return pinDiff;
      const ta = getSessionTimeMs(a);
      const tb = getSessionTimeMs(b);
      if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb;
      if (Number.isFinite(ta)) return -1;
      if (Number.isFinite(tb)) return 1;
      return 0;
    });
  } else {
    items.sort((a, b) => {
      const pinDiff = Number(Boolean(b.pinned)) - Number(Boolean(a.pinned));
      return pinDiff !== 0 ? pinDiff : compareUpdatedDesc(a, b);
    });
  }

  const pages = Math.ceil(items.length / size);
  const index = pages > 0 ? Math.max(0, Math.min(page || 0, pages - 1)) : 0;
  return {
    items: items.slice(index * size, (index + 1) * size),
    index,
    pages,
    total: items.length,
    pageSize: size,
  };
}

function toggleChipFilter(type, value) {
  const clean = String(value || "").trim();
  if (!clean) return;
  const cur = store.sessionsActiveChip;
  if (cur && cur.type === type && cur.value.toLowerCase() === clean.toLowerCase()) {
    store.sessionsActiveChip = null;
  } else {
    store.sessionsActiveChip = { type, value: clean };
  }
  store.sessionsPage = 0;
  if (els.sessionsBody) els.sessionsBody.scrollTop = 0;
  renderSessionsModal({ force: true });
}

function addOrganizationControls(actions, session, isOrganizing) {
  function add(label, onClick, extraClass = "") {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `btn btn-ghost btn-xs ${extraClass}`.trim();
    button.textContent = label;
    button.disabled = Boolean(store.inFlight.sessionOrganize);
    button.addEventListener("click", onClick);
    actions.appendChild(button);
  }
  const change = (patch) => sessionCallbacks.onOrganizeSession(session.id, patch);
  add(session.pinned ? "Открепить" : "Закрепить", () => change({ pinned: !session.pinned }), "session-pin-btn");
  add(session.archived ? "Из архива" : "В архив", () => change({ archived: !session.archived }), "session-archive-btn");
  const orgBtn = document.createElement("button");
  orgBtn.type = "button";
  orgBtn.className = "btn btn-ghost btn-xs session-organize-btn";
  orgBtn.textContent = "Папка и теги";
  orgBtn.hidden = isOrganizing;
  orgBtn.disabled = Boolean(store.inFlight.sessionOrganize);
  orgBtn.addEventListener("click", () => {
    store.sessionsRenamingId = "";
    store.sessionsOrganizingId = session.id;
    renderSessionsModal({ force: true });
  });
  actions.appendChild(orgBtn);
}

function findOpenCardForm(listEl, formSelector, sessionId) {
  if (!listEl || !sessionId) return null;
  const form = listEl.querySelector?.(formSelector);
  if (!form || form.closest?.(".session-card")?.dataset?.sessionId !== sessionId) return null;
  return form;
}

function buildSessionCard(
  session,
  { activeId, isTurnBusy, searchQuery = "", snippet = "", renameDraft = null, organizeDraft = null }
) {
  const isActive =
    Boolean(session.is_active) || (Boolean(activeId) && session.id === activeId);
  const isRenaming = store.sessionsRenamingId === session.id;
  const isOrganizing = store.sessionsOrganizingId === session.id;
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
    renameInput.value =
      renameDraft && renameDraft.id === session.id && renameDraft.title !== undefined
        ? renameDraft.title
        : session.title || "";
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

  const rawTs = session.updated_at || session.created_at;
  const formattedTs = formatRelativeDateTime(rawTs);
  if (formattedTs) {
    const fullTs = formatDateTime(rawTs);
    meta.appendChild(createMetaSpan(formattedTs, "mono", fullTs || String(rawTs || "")));
  }

  const prov = normalizeProvider(session.provider);
  const provTitle = LLM_PROVIDER_META[prov]?.title || prov;
  const modelText = String(session.model || "").trim();
  const providerModelLabel = modelText ? `${provTitle} · ${modelText}` : provTitle;
  meta.appendChild(createMetaSpan(providerModelLabel, modelText ? "mono" : ""));

  const msgCount = Number(session.message_count) || 0;
  const userCount = Number(session.user_message_count) || 0;
  const msgLabel =
    userCount > 0
      ? `${msgCount} ${formatRuPlural(msgCount, "сообщение", "сообщения", "сообщений")} · ${userCount} ${formatRuPlural(userCount, "запрос", "запроса", "запросов")}`
      : `${msgCount} ${formatRuPlural(msgCount, "сообщение", "сообщения", "сообщений")}`;
  meta.appendChild(createMetaSpan(msgLabel));

  const rawBytes = Number(session.history_bytes) || 0;
  meta.appendChild(
    createMetaSpan(formatHumanBytes(rawBytes), "mono", `${formatBytes(rawBytes)} байт`)
  );

  card.append(head, meta);

  const tags = splitTags(session.tags);
  const folderName = String(session.folder || "").trim();
  if (session.pinned || session.archived || folderName || tags.length > 0) {
    const chips = document.createElement("div");
    chips.className = "session-card-chips";
    if (session.pinned) {
      const pinChip = document.createElement("span");
      pinChip.className = "badge badge-cyan session-chip";
      pinChip.textContent = "Закреплено";
      chips.appendChild(pinChip);
    }
    if (session.archived) {
      const archChip = document.createElement("span");
      archChip.className = "badge badge-neutral session-chip";
      archChip.textContent = "Архив";
      chips.appendChild(archChip);
    }
    if (folderName) {
      const activeFolder =
        store.sessionsActiveChip?.type === "folder" &&
        store.sessionsActiveChip.value === folderName;
      const folderBtn = document.createElement("button");
      folderBtn.type = "button";
      folderBtn.dataset.chipValue = folderName;
      folderBtn.className = `chip-btn session-chip session-chip-folder${activeFolder ? " is-active" : ""}`;
      folderBtn.textContent = folderName;
      folderBtn.title = `Фильтровать по папке «${folderName}»`;
      folderBtn.setAttribute("aria-pressed", activeFolder ? "true" : "false");
      folderBtn.addEventListener("click", () => toggleChipFilter("folder", folderName));
      chips.appendChild(folderBtn);
    }
    for (const tag of tags) {
      const activeTag =
        store.sessionsActiveChip?.type === "tag" &&
        store.sessionsActiveChip.value.toLowerCase() === tag.toLowerCase();
      const tagBtn = document.createElement("button");
      tagBtn.type = "button";
      tagBtn.dataset.chipValue = tag.toLowerCase();
      tagBtn.className = `chip-btn session-chip session-chip-tag${activeTag ? " is-active" : ""}`;
      tagBtn.textContent = `#${tag}`;
      tagBtn.title = `Фильтровать по тегу #${tag}`;
      tagBtn.setAttribute("aria-pressed", activeTag ? "true" : "false");
      tagBtn.addEventListener("click", () => toggleChipFilter("tag", tag));
      chips.appendChild(tagBtn);
    }
    card.appendChild(chips);
  }

  const previewText = String(session.preview || "").trim();
  if (previewText) {
    const preview = document.createElement("p");
    preview.className = "session-card-preview";
    appendHighlightedText(preview, previewText, searchQuery);
    card.appendChild(preview);
  }

  const snippetText = String(snippet || "").trim();
  if (searchQuery.trim() && snippetText) {
    const snippetEl = document.createElement("p");
    snippetEl.className = "session-card-snippet";
    const prefix = document.createElement("span");
    prefix.className = "session-card-snippet-label";
    prefix.textContent = "Совпадение: ";
    snippetEl.appendChild(prefix);
    appendHighlightedText(snippetEl, snippetText, searchQuery);
    card.appendChild(snippetEl);
  }

  let folderInput = null;
  if (isOrganizing) {
    const orgForm = document.createElement("form");
    orgForm.className = "session-organize-form";

    folderInput = document.createElement("input");
    folderInput.type = "text";
    folderInput.className = "text-input session-folder-input";
    folderInput.maxLength = 120;
    folderInput.value =
      organizeDraft && organizeDraft.id === session.id && organizeDraft.folder !== undefined
        ? organizeDraft.folder
        : session.folder || "";
    folderInput.placeholder = "Папка (до 120 символов)";
    folderInput.setAttribute("list", "sessions-folder-list");
    folderInput.setAttribute("aria-label", "Папка сессии");
    folderInput.disabled = Boolean(store.inFlight.sessionOrganize);

    const tagsInput = document.createElement("input");
    tagsInput.type = "text";
    tagsInput.className = "text-input session-tags-input";
    tagsInput.maxLength = 120;
    tagsInput.value =
      organizeDraft && organizeDraft.id === session.id && organizeDraft.tags !== undefined
        ? organizeDraft.tags
        : session.tags || "";
    tagsInput.placeholder = "Теги через запятую";
    tagsInput.setAttribute("aria-label", "Теги сессии");
    tagsInput.disabled = Boolean(store.inFlight.sessionOrganize);

    const orgSaveBtn = document.createElement("button");
    orgSaveBtn.type = "submit";
    orgSaveBtn.className = "btn btn-primary btn-xs session-organize-save-btn";
    orgSaveBtn.textContent = "Сохранить";
    orgSaveBtn.disabled = Boolean(store.inFlight.sessionOrganize);

    const orgCancelBtn = document.createElement("button");
    orgCancelBtn.type = "button";
    orgCancelBtn.className = "btn btn-ghost btn-xs session-organize-cancel-btn";
    orgCancelBtn.textContent = "Отмена";
    orgCancelBtn.disabled = Boolean(store.inFlight.sessionOrganize);

    const cancelOrganize = () => {
      store.sessionsOrganizingId = "";
      renderSessionsModal({ force: true, restoreOrganizeFocusId: session.id });
    };
    const onOrgKeydown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation?.();
        cancelOrganize();
      }
    };
    folderInput.addEventListener("keydown", onOrgKeydown);
    tagsInput.addEventListener("keydown", onOrgKeydown);
    orgCancelBtn.addEventListener("click", cancelOrganize);
    orgForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      sessionCallbacks.onOrganizeSession(session.id, {
        folder: folderInput.value,
        tags: tagsInput.value,
      });
    });

    orgForm.append(folderInput, tagsInput, orgSaveBtn, orgCancelBtn);
    card.appendChild(orgForm);
  }

  const actions = document.createElement("div");
  actions.className = "session-card-actions";

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = `btn ${isActive ? "btn-secondary" : "btn-primary"} btn-xs session-open-btn`;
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
    store.sessionsOrganizingId = "";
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
  if (store.state.session.history_backend === "sqlite") {
    addOrganizationControls(actions, session, isOrganizing);
  }
  actions.appendChild(deleteBtn);
  card.appendChild(actions);

  return { card, renameInput, folderInput };
}

const SESSION_CARD_FOCUS_SELECTORS = [
  ".session-rename-input",
  ".session-rename-save-btn",
  ".session-rename-cancel-btn",
  ".session-folder-input",
  ".session-tags-input",
  ".session-organize-save-btn",
  ".session-organize-cancel-btn",
  ".session-open-btn",
  ".session-export-md-btn",
  ".session-export-json-btn",
  ".session-rename-btn",
  ".session-organize-btn",
  ".session-delete-btn",
];

function buildSessionCardSignature(session, { activeId, isTurnBusy, searchQuery, snippet }) {
  const isActive =
    Boolean(session.is_active) || (Boolean(activeId) && session.id === activeId);
  return JSON.stringify([
    session.id,
    isActive,
    isTurnBusy,
    store.sessionsRenamingId === session.id,
    store.sessionsOrganizingId === session.id,
    session.title || "",
    session.model || "",
    session.updated_at || "",
    session.message_count ?? "",
    session.history_bytes ?? "",
    session.folder || "",
    session.tags || "",
    store.sessionsActiveChip?.type,
    store.sessionsActiveChip?.value,
    Boolean(session.pinned),
    Boolean(session.archived),
    searchQuery || "",
    snippet || "",
    store.state.session.history_backend || "",
    Boolean(store.inFlight.sessionLoad),
    Boolean(store.inFlight.sessionExport),
    Boolean(store.inFlight.sessionRename),
    Boolean(store.inFlight.sessionOrganize),
    Boolean(store.inFlight.sessionDelete),
  ]);
}

function captureListFocusState(listEl, activeEl) {
  if (!listEl || !activeEl || !listEl.contains?.(activeEl)) return null;
  let card = activeEl;
  while (card && card !== listEl && !card.classList?.contains("session-card")) {
    card = card.parentNode;
  }
  const sessionId = card?.dataset?.sessionId;
  if (!sessionId) return null;
  for (const selector of SESSION_CARD_FOCUS_SELECTORS) {
    if (card.querySelector?.(selector) === activeEl) {
      return {
        sessionId,
        selector,
        selectionStart: typeof activeEl.selectionStart === "number" ? activeEl.selectionStart : null,
        selectionEnd: typeof activeEl.selectionEnd === "number" ? activeEl.selectionEnd : null,
      };
    }
  }
  if (activeEl.dataset?.chipValue) {
    return {
      sessionId,
      chipSelector: activeEl.classList.contains("session-chip-tag") ? ".session-chip-tag" : ".session-chip-folder",
      chipValue: activeEl.dataset.chipValue,
    };
  }
  return null;
}

export function renderSessionsModal({
  force = false,
  restoreRenameFocusId = "",
  restoreOrganizeFocusId = "",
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

  const hasMessages = Array.isArray(store.state.messages) && store.state.messages.length > 0;
  const persistenceDisabled =
    store.sessionsPersistenceEnabled === false || store.state.session.save_status === "disabled";
  if (els.sessionsSaveCurrentBtn) {
    els.sessionsSaveCurrentBtn.disabled =
      (!hasMessages && store.state.session.save_status !== "error") ||
      persistenceDisabled ||
      Boolean(store.inFlight.sessionSave);
  }
  if (els.sessionsNewChatBtn) {
    els.sessionsNewChatBtn.disabled = !canTriggerNewChat();
  }
  if (els.sessionsSearchInput) {
    els.sessionsSearchInput.disabled = persistenceDisabled;
  }
  if (els.sessionsSearchClearBtn) {
    els.sessionsSearchClearBtn.hidden = persistenceDisabled || !query.trim();
  }

  if (!els.sessionsList || !els.sessionsEmpty) return;

  if (persistenceDisabled) {
    if (els.sessionsFilter) els.sessionsFilter.hidden = true;
    if (els.sessionsSort) els.sessionsSort.hidden = true;
    if (els.sessionsPageSize) els.sessionsPageSize.hidden = true;
    if (els.sessionsSearchStatus) els.sessionsSearchStatus.hidden = true;
    if (els.sessionsPageLabel) {
      els.sessionsPageLabel.hidden = true;
      els.sessionsPageLabel.textContent = "";
    }
    if (els.sessionsPrev) els.sessionsPrev.hidden = true;
    if (els.sessionsNext) els.sessionsNext.hidden = true;
    if (els.sessionsActiveChip) els.sessionsActiveChip.hidden = true;
    if (els.sessionsPaginationBottom) els.sessionsPaginationBottom.hidden = true;
    els.sessionsEmpty.hidden = false;
    els.sessionsEmpty.textContent = "Сохранение истории отключено на сервере.";
    els.sessionsList.hidden = true;
    els.sessionsList.replaceChildren();
    return;
  }

  const allSessions = Array.isArray(store.state.sessions) ? store.state.sessions : [];
  if (els.sessionsFolderList) {
    const folders = Array.from(
      new Set(allSessions.map((s) => String(s?.folder || "").trim()).filter(Boolean))
    ).sort((a, b) => a.localeCompare(b, "ru"));
    els.sessionsFolderList.replaceChildren(
      ...folders.map((folder) => {
        const opt = document.createElement("option");
        opt.value = folder;
        return opt;
      })
    );
  }

  const isSqlite = store.state.session.history_backend === "sqlite";
  if (els.sessionsFilter) {
    els.sessionsFilter.hidden = !isSqlite;
    els.sessionsFilter.value = store.sessionsFilter;
  }
  if (els.sessionsSort) {
    els.sessionsSort.hidden = false;
    els.sessionsSort.value = store.sessionsSort || "updated";
  }
  if (els.sessionsPageSize) {
    els.sessionsPageSize.hidden = false;
    els.sessionsPageSize.value = String(store.sessionsPageSize || 10);
  }
  if (els.sessionsSearchStatus) {
    els.sessionsSearchStatus.hidden = !(store.sessionsSearching && query.trim());
  }
  if (els.sessionsActiveChip) {
    const chip = store.sessionsActiveChip;
    els.sessionsActiveChip.hidden = !(chip && chip.value);
    if (chip && chip.value && els.sessionsActiveChipLabel) {
      els.sessionsActiveChipLabel.textContent =
        chip.type === "folder" ? `Папка: ${chip.value}` : `Тег: #${chip.value}`;
    }
  }

  const result = historyPage(allSessions, {
    query,
    matches: store.sessionsMatches,
    filter: store.sessionsFilter,
    sort: store.sessionsSort,
    pageSize: store.sessionsPageSize,
    page: store.sessionsPage,
    activeChip: store.sessionsActiveChip,
  });
  store.sessionsPage = result.index;
  const filtered = result.items;

  const pageText =
    result.pages > 1
      ? `Стр. ${result.index + 1} из ${result.pages} · Всего ${result.total}`
      : `Диалогов: ${result.total}`;
  if (els.sessionsPageLabel) {
    els.sessionsPageLabel.hidden = false;
    els.sessionsPageLabel.textContent = pageText;
  }
  if (els.sessionsPrev) els.sessionsPrev.hidden = result.index === 0;
  if (els.sessionsNext) els.sessionsNext.hidden = result.index + 1 >= result.pages;

  if (els.sessionsPaginationBottom) {
    els.sessionsPaginationBottom.hidden = result.pages <= 1;
    if (els.sessionsPageLabelBottom) els.sessionsPageLabelBottom.textContent = pageText;
    if (els.sessionsPrevBottom) els.sessionsPrevBottom.hidden = result.index === 0;
    if (els.sessionsNextBottom) els.sessionsNextBottom.hidden = result.index + 1 >= result.pages;
  }

  const activeEl = typeof document !== "undefined" ? document.activeElement : null;
  const activeInList = Boolean(activeEl && els.sessionsList.contains(activeEl));
  if (filtered.length === 0) {
    els.sessionsEmpty.hidden = false;
    els.sessionsEmpty.textContent =
      allSessions.length === 0
        ? "Сохранённых сессий пока нет. Отправьте сообщение или нажмите «Сохранить текущую»."
        : store.sessionsSearching && query.trim()
          ? "Поиск по истории диалогов..."
          : query.trim()
            ? `По запросу «${query.trim()}» сессии не найдены.`
            : store.sessionsActiveChip
              ? "По выбранному фильтру папки или тега диалогов не найдено."
              : "В этом разделе пока нет диалогов.";
    els.sessionsList.hidden = true;
    els.sessionsList.replaceChildren();
    if (activeInList) els.sessionsSearchInput?.focus();
    return;
  }

  els.sessionsEmpty.hidden = true;
  els.sessionsList.hidden = false;

  const activeRenameInput =
    activeInList && activeEl.classList?.contains("session-rename-input") ? activeEl : null;
  const activeOrganizeInput =
    activeInList &&
    (activeEl.classList?.contains("session-folder-input") ||
      activeEl.classList?.contains("session-tags-input"))
      ? activeEl
      : null;

  if (
    !force &&
    ((activeRenameInput &&
      store.sessionsRenamingId &&
      filtered.some((s) => s.id === store.sessionsRenamingId)) ||
      (activeOrganizeInput &&
        store.sessionsOrganizingId &&
        filtered.some((s) => s.id === store.sessionsOrganizingId)))
  ) {
    return;
  }

  const activeId = String(store.state.session?.active_session_id || "");
  const isTurnBusy = isSessionTurnBusy(store.state);
  const sortMode = store.sessionsSort || "updated";
  const groupByDate = sortMode === "updated" || sortMode === "oldest";
  const now = new Date();
  let lastGroupLabel = "";
  let focusedRenameInput = null;
  let focusedFolderInput = null;
  const savedCardFocus =
    !restoreRenameFocusId && !restoreOrganizeFocusId
      ? captureListFocusState(els.sessionsList, activeEl)
      : null;

  const existingCardsById = new Map();
  for (const child of Array.from(els.sessionsList.children || [])) {
    if (child?.classList?.contains("session-card") && child.dataset?.sessionId) {
      existingCardsById.set(child.dataset.sessionId, child);
    }
  }

  const renameFormEl = findOpenCardForm(
    els.sessionsList,
    ".session-rename-form",
    store.sessionsRenamingId
  );
  const renameDraft = renameFormEl
    ? {
        id: store.sessionsRenamingId,
        title: renameFormEl.querySelector?.(".session-rename-input")?.value,
      }
    : null;
  const orgFormEl = findOpenCardForm(
    els.sessionsList,
    ".session-organize-form",
    store.sessionsOrganizingId
  );
  const organizeDraft = orgFormEl
    ? {
        id: store.sessionsOrganizingId,
        folder: orgFormEl.querySelector?.(".session-folder-input")?.value,
        tags: orgFormEl.querySelector?.(".session-tags-input")?.value,
      }
    : null;

  const nextNodes = [];
  for (const session of filtered) {
    if (groupByDate) {
      const groupLabel = getSessionGroupLabel(session, now);
      if (groupLabel && groupLabel !== lastGroupLabel) {
        lastGroupLabel = groupLabel;
        const heading = document.createElement("div");
        heading.className = "session-group-heading";
        heading.setAttribute("role", "presentation");
        heading.textContent = groupLabel;
        nextNodes.push(heading);
      }
    }
    const snippet = store.sessionsSnippets?.get?.(session.id) || "";
    const sig = buildSessionCardSignature(session, {
      activeId,
      isTurnBusy,
      searchQuery: query,
      snippet,
    });
    const existingCard = existingCardsById.get(session.id);
    if (
      existingCard &&
      existingCard.dataset?.renderSig === sig &&
      store.sessionsRenamingId !== session.id &&
      store.sessionsOrganizingId !== session.id
    ) {
      nextNodes.push(existingCard);
      continue;
    }
    const { card, renameInput, folderInput } = buildSessionCard(session, {
      activeId,
      isTurnBusy,
      searchQuery: query,
      snippet,
      renameDraft,
      organizeDraft,
    });
    card.dataset.renderSig = sig;
    nextNodes.push(card);
    if (renameInput) focusedRenameInput = renameInput;
    if (folderInput) focusedFolderInput = folderInput;
  }

  const currentChildren = Array.from(els.sessionsList.children || []);
  const sameNodeOrder =
    currentChildren.length === nextNodes.length &&
    currentChildren.every((node, i) => node === nextNodes[i]);
  if (!sameNodeOrder) {
    els.sessionsList.replaceChildren(...nextNodes);
  }

  if (focusedRenameInput && !activeRenameInput) {
    focusedRenameInput.focus?.();
    focusedRenameInput.select?.();
  } else if (focusedFolderInput && !activeOrganizeInput) {
    focusedFolderInput.focus?.();
    focusedFolderInput.select?.();
  } else if (restoreRenameFocusId || restoreOrganizeFocusId) {
    const targetId = restoreRenameFocusId || restoreOrganizeFocusId;
    const selector = restoreRenameFocusId ? ".session-rename-btn" : ".session-organize-btn";
    const targetCard = Array.from(els.sessionsList.querySelectorAll(".session-card") || []).find(
      (el) => el?.dataset?.sessionId === targetId
    );
    targetCard?.querySelector?.(selector)?.focus?.();
  } else if (savedCardFocus) {
    const targetCard = Array.from(els.sessionsList.querySelectorAll(".session-card") || []).find(
      (el) => el?.dataset?.sessionId === savedCardFocus.sessionId
    );
    let focusEl = savedCardFocus.selector
      ? targetCard?.querySelector?.(savedCardFocus.selector)
      : Array.from(targetCard?.querySelectorAll(savedCardFocus.chipSelector) || [])
          .find((button) => button.dataset.chipValue === savedCardFocus.chipValue);
    if (!focusEl && savedCardFocus.chipSelector) {
      const open = targetCard?.querySelector(".session-open-btn");
      focusEl = open && !open.disabled && !open.hidden ? open : els.sessionsSearchInput;
    }
    if (focusEl && !focusEl.disabled && !focusEl.hidden && document.activeElement !== focusEl) {
      focusEl.focus?.();
      if (
        typeof savedCardFocus.selectionStart === "number" &&
        typeof focusEl.setSelectionRange === "function"
      ) {
        try {
          focusEl.setSelectionRange(savedCardFocus.selectionStart, savedCardFocus.selectionEnd);
        } catch (_) {
          /* ignore */
        }
      }
    }
  }
}
