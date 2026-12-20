import { previewExport } from "./chat_data.js";
import { els } from "./dom.js";
import { renderMessages, scrollChatToBottom } from "./messages.js";
import { closeMobileSidebar, closeModal, openModal } from "./modals.js";
import {
  buildExportFilename,
  downloadTextFile,
  isSessionTurnBusy,
  registerSessionCallbacks,
  renderSessionsModal,
} from "./sessions.js";
import { normalizeSessionsList, resetChatLocalState, store } from "./state.js";
import { apiGet, apiPost } from "./transport.js";
import { openConfirmDialog, showToast } from "./utils.js";
import { renderComposer, renderFlags, renderSessionAndBudget } from "./views.js";

export function setHistoryPage(index) {
  store.sessionsPage = index;
  if (els.sessionsBody) els.sessionsBody.scrollTop = 0;
  renderSessionsModal({ force: true });
}

export async function runSessionSearch(query, { resetPage = true, editedId = "" } = {}) {
  const reqSeq = ++store.sessionsSearchSeq;
  const trimmed = String(query || "").trim();
  if (!trimmed || store.state.session.history_backend !== "sqlite") {
    store.sessionsSearching = false;
    return;
  }
  store.sessionsSearching = true;
  if (editedId) {
    // Discard the old metadata match even if search fails. Wait for possible
    // message-text matches before rendering so the last page doesn't disappear.
    store.sessionsMatches.delete(editedId);
    store.sessionsSnippets.delete(editedId);
  } else if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal({ force: true });
  }
  try {
    const data = await apiPost("/api/sessions/search", { query, include_snippets: true });
    if (reqSeq !== store.sessionsSearchSeq || store.sessionsSearchQuery !== query) return;
    store.sessionsMatches = new Set(Array.isArray(data?.ids) ? data.ids : []);
    const rawSnippets = data?.snippets && typeof data.snippets === "object" ? data.snippets : {};
    store.sessionsSnippets = new Map(
      Object.entries(rawSnippets).map(([k, v]) => [String(k), String(v || "")])
    );
  } catch (error) {
    if (reqSeq === store.sessionsSearchSeq && store.sessionsSearchQuery === query) {
      showToast(error.message, "error");
    }
  } finally {
    if (reqSeq === store.sessionsSearchSeq) {
      store.sessionsSearching = false;
      if (els.sessionsModal && !els.sessionsModal.hidden) {
        if (resetPage) setHistoryPage(0);
        else renderSessionsModal({ force: true });
      }
    }
  }
}

export async function handleRefreshSessions({ quiet = true } = {}) {
  const reqSeq = ++store.sessionsFetchSeq;
  // Snapshots and sessions events replace the list even without another GET.
  const previousList = store.state.sessions;
  try {
    const data = await apiGet("/api/sessions");
    if (reqSeq !== store.sessionsFetchSeq || previousList !== store.state.sessions) return false;
    if (data && typeof data === "object") {
      // The list has no messages. Only switch chats with their matching state.
      if (
        typeof data.active_session_id === "string" &&
        data.active_session_id !== store.state.session.active_session_id
      ) return false;
      if (Array.isArray(data.sessions)) {
        store.state.sessions = normalizeSessionsList(data.sessions);
      }
      if (typeof data.active_session_title === "string") {
        store.state.session.active_session_title = data.active_session_title;
      }
      if (typeof data.persistence_enabled === "boolean") {
        store.sessionsPersistenceEnabled = data.persistence_enabled;
      }
      renderSessionAndBudget();
      if (els.sessionsModal && !els.sessionsModal.hidden) {
        renderSessionsModal({ force: true });
      }
      if (
        String(store.sessionsSearchQuery || "").trim() &&
        store.state.session.history_backend === "sqlite"
      ) {
        await runSessionSearch(store.sessionsSearchQuery, { resetPage: false });
      }
    }
    return true;
  } catch (err) {
    if (reqSeq !== store.sessionsFetchSeq) return false;
    if (!quiet) {
      showToast(`Не удалось загрузить историю сессий: ${err.message}`, "error");
    }
    return false;
  }
}

export async function handleOpenSessionsModal({ returnFocusTo = null } = {}) {
  const focusTarget =
    returnFocusTo && typeof returnFocusTo.focus === "function" ? returnFocusTo : null;
  openModal(els.sessionsModal, focusTarget ? { returnFocusTo: focusTarget } : undefined);
  if (store.initialStateLoaded && !store.authFailed) {
    await handleRefreshSessions({ quiet: true });
  }
}

export async function handleSaveCurrentSession(title = undefined) {
  if (store.inFlight.sessionSave) return false;
  if (!store.state.messages?.length && store.state.session.save_status !== "error") {
    showToast("Нет сообщений для сохранения.", "amber");
    return false;
  }

  store.inFlight.sessionSave = true;
  renderSessionAndBudget();
  try {
    const payload =
      typeof title === "string" && title.trim() ? { title: title.trim() } : {};
    const data = await apiPost("/api/sessions/save", payload);
    if (data?.persisted === false) {
      showToast("История отключена. Диалог доступен только в памяти.", "amber");
      return false;
    }
    const savedTitle = String(
      data?.session?.title || store.state.session?.active_session_title || ""
    ).trim();
    if (els.sessionsModal && !els.sessionsModal.hidden) {
      await handleRefreshSessions({ quiet: true });
    }
    showToast(
      savedTitle ? `Сессия сохранена: «${savedTitle}»` : "Сессия сохранена.",
      "ok"
    );
    return true;
  } catch (err) {
    showToast(`Не удалось сохранить сессию: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.sessionSave = false;
    renderSessionAndBudget();
  }
}

export async function handleLoadSession(sessionId) {
  if (store.inFlight.sessionLoad) return false;
  const id = String(sessionId || "").trim();
  if (!id) return false;
  if (isSessionTurnBusy(store.state)) {
    showToast(
      "Дождитесь завершения текущего хода или подтверждения инструмента.",
      "amber"
    );
    return false;
  }

  const fromUnsavedChat = !store.state.session.active_session_id;
  store.inFlight.sessionLoad = true;
  if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal();
  }
  try {
    const data = await apiPost("/api/sessions/load", { id });
    if (fromUnsavedChat) resetChatLocalState();
    closeModal(els.sessionsModal);
    closeMobileSidebar({ restoreFocus: false });
    renderFlags();
    renderMessages();
    scrollChatToBottom();
    const loadedTitle = String(
      store.state.session?.active_session_title || ""
    ).trim();
    if (data?.synced_live) {
      showToast(
        loadedTitle
          ? `Сессия «${loadedTitle}» загружена в контейнер.`
          : "Сессия загружена в контейнер.",
        "ok"
      );
    } else {
      showToast(
        loadedTitle
          ? `Сессия «${loadedTitle}» восстановлена.`
          : "Сессия восстановлена.",
        "ok"
      );
    }
    return true;
  } catch (err) {
    showToast(`Не удалось загрузить сессию: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.sessionLoad = false;
    renderSessionAndBudget();
    renderComposer();
  }
}

export async function handleRenameSession(sessionId, rawTitle) {
  if (store.inFlight.sessionRename) return false;
  const id = String(sessionId || "").trim();
  const title = String(rawTitle || "").trim();
  if (!id) return false;
  if (!title) {
    showToast("Введите непустое название сессии.", "amber");
    return false;
  }
  if (title.length > 120) {
    showToast("Название сессии не должно превышать 120 символов.", "amber");
    return false;
  }

  const wasRenaming = store.sessionsRenamingId === id;
  let renamedOk = false;
  store.inFlight.sessionRename = true;
  if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal();
  }
  try {
    await apiPost("/api/sessions/rename", { id, title });
    renamedOk = true;
    store.sessionsRenamingId = "";
    await runSessionSearch(store.sessionsSearchQuery, { resetPage: false, editedId: id });
    showToast(`Сессия переименована: «${title}»`, "ok");
    return true;
  } catch (err) {
    showToast(`Не удалось переименовать сессию: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.sessionRename = false;
    renderSessionAndBudget();
    if (els.sessionsModal && !els.sessionsModal.hidden) {
      renderSessionsModal({
        force: true,
        ...(renamedOk && wasRenaming ? { restoreRenameFocusId: id } : {}),
      });
    }
  }
}

export async function handleDeleteSession(
  sessionId,
  { skipConfirm = false, title = "" } = {}
) {
  if (store.inFlight.sessionDelete) return false;
  const id = String(sessionId || "").trim();
  if (!id) return false;

  if (!skipConfirm) {
    const label =
      String(title || "").trim() ||
      store.state.sessions.find((s) => s.id === id)?.title ||
      "Сессия без названия";
    const confirmed = await openConfirmDialog({
      title: "Удалить сессию?",
      message: `Удалить сохранённую сессию «${label}»? Это действие нельзя отменить.`,
      confirmLabel: "Удалить",
      danger: true,
    });
    if (!confirmed) return false;
  }

  store.inFlight.sessionDelete = true;
  if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal();
  }
  try {
    await apiPost("/api/sessions/delete", { id });
    if (store.sessionsRenamingId === id) {
      store.sessionsRenamingId = "";
    }
    if (store.sessionsOrganizingId === id) {
      store.sessionsOrganizingId = "";
    }
    renderMessages();
    showToast("Сессия удалена.", "ok");
    return true;
  } catch (err) {
    showToast(`Не удалось удалить сессию: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.sessionDelete = false;
    renderSessionAndBudget();
    renderComposer();
    if (els.sessionsModal && !els.sessionsModal.hidden) {
      renderSessionsModal({ force: true });
    }
  }
}

async function exportSessionFromEndpoint(path, payload, format = "md") {
  if (store.inFlight.sessionExport) return false;
  const normalizedFormat = format === "json" ? "json" : "md";
  store.inFlight.sessionExport = true;
  renderSessionAndBudget();
  try {
    const data = await apiPost(path, payload);
    const metaForName = {
      ...(store.state.session || {}),
      ...(data?.session && typeof data.session === "object" ? data.session : {}),
    };
    const filename = buildExportFilename(
      metaForName,
      data?.exported_at,
      normalizedFormat
    );
    const text = await previewExport(data, normalizedFormat);
    if (text === null) return false;
    const type = normalizedFormat === "json" ? "application/json" : "text/markdown";
    if (!downloadTextFile(text, type + ";charset=utf-8", filename)) {
      throw new Error("Скачивание недоступно в этом браузере.");
    }
    showToast("Файл подготовлен к скачиванию.", "ok");
    return true;
  } catch (err) {
    showToast(`Не удалось экспортировать сессию: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.sessionExport = false;
    renderSessionAndBudget();
  }
}

export async function handleExportSession(sessionId = null, format = "md") {
  const payload = sessionId ? { id: String(sessionId).trim() } : {};
  return exportSessionFromEndpoint("/api/sessions/export", payload, format);
}

export async function handleChatExport(format = "md") {
  return exportSessionFromEndpoint("/api/chat/export", {}, format);
}

/**
 * Branch a saved session from a specific editable user turn via POST /api/sessions/branch.
 * @param {{id: string, messageId?: string, index: number, text: string}} opts
 * @returns {Promise<object>}
 */
export async function handleBranchSession({ id, messageId, index, text } = {}) {
  return apiPost("/api/sessions/branch", {
    id,
    message_id: messageId,
    index,
    text,
  });
}

/**
 * Bind session history modal, search, pagination, export, and card CRUD callbacks.
 * @param {{onNewChat?: () => Promise<boolean>}} [opts]
 */
export function bindSessionActionEvents({ onNewChat } = {}) {
  registerSessionCallbacks({
    onOrganizeSession: async (id, patch) => {
      if (store.inFlight.sessionOrganize) return;
      const wasOrganizing = store.sessionsOrganizingId === id;
      let organizedOk = false;
      store.inFlight.sessionOrganize = true;
      if (els.sessionsModal && !els.sessionsModal.hidden) {
        renderSessionsModal();
      }
      try {
        await apiPost("/api/sessions/organize", { id, ...patch });
        organizedOk = true;
        if (wasOrganizing) store.sessionsOrganizingId = "";
        if ("folder" in patch || "tags" in patch) {
          await runSessionSearch(store.sessionsSearchQuery, { resetPage: false, editedId: id });
        }
      } catch (error) {
        showToast(error.message, "error");
      } finally {
        store.inFlight.sessionOrganize = false;
        if (els.sessionsModal && !els.sessionsModal.hidden) {
          renderSessionsModal({
            force: true,
            ...(organizedOk && wasOrganizing ? { restoreOrganizeFocusId: id } : {}),
          });
        }
      }
    },
    onLoadSession: handleLoadSession,
    onRenameSession: handleRenameSession,
    onDeleteSession: (id, title) => handleDeleteSession(id, { title }),
    onExportSession: handleExportSession,
  });

  els.openSessionsBtn?.addEventListener("click", handleOpenSessionsModal);
  els.sessionsSaveCurrentBtn?.addEventListener("click", () => handleSaveCurrentSession());
  els.sessionsNewChatBtn?.addEventListener("click", async () => {
    const ok = typeof onNewChat === "function" ? await onNewChat() : false;
    if (ok) closeModal(els.sessionsModal);
  });
  els.sessionsPrev?.addEventListener("click", () => setHistoryPage(store.sessionsPage - 1));
  els.sessionsNext?.addEventListener("click", () => setHistoryPage(store.sessionsPage + 1));
  els.sessionsPrevBottom?.addEventListener("click", () => setHistoryPage(store.sessionsPage - 1));
  els.sessionsNextBottom?.addEventListener("click", () => setHistoryPage(store.sessionsPage + 1));
  els.sessionsFilter?.addEventListener("change", () => {
    store.sessionsFilter = els.sessionsFilter.value;
    setHistoryPage(0);
  });
  els.sessionsSort?.addEventListener("change", () => {
    store.sessionsSort = els.sessionsSort.value || "updated";
    setHistoryPage(0);
  });
  els.sessionsPageSize?.addEventListener("change", () => {
    const nextSize = Number(els.sessionsPageSize.value);
    store.sessionsPageSize = [10, 25, 50].includes(nextSize) ? nextSize : 10;
    setHistoryPage(0);
  });
  els.sessionsActiveChipClear?.addEventListener("click", () => {
    store.sessionsActiveChip = null;
    setHistoryPage(0);
  });
  let searchTimer;
  els.sessionsSearchInput?.addEventListener("input", () => {
    clearTimeout(searchTimer);
    const prevQuery = String(store.sessionsSearchQuery || "");
    const query = els.sessionsSearchInput.value || "";
    const trimmed = query.trim();
    store.sessionsSearchQuery = query;
    if (!trimmed) {
      store.sessionsSearchSeq += 1;
      store.sessionsSearching = false;
      store.sessionsMatches = new Set();
      store.sessionsSnippets = new Map();
      setHistoryPage(0);
      return;
    }
    if (store.state.session.history_backend === "sqlite") {
      const prevTrimmed = prevQuery.trim().toLowerCase();
      if (!prevTrimmed || !trimmed.toLowerCase().startsWith(prevTrimmed)) {
        store.sessionsMatches = new Set();
        store.sessionsSnippets = new Map();
      }
      store.sessionsSearching = true;
      setHistoryPage(0);
      searchTimer = setTimeout(() => {
        runSessionSearch(query, { resetPage: true });
      }, 200);
      return;
    }
    store.sessionsSearching = false;
    store.sessionsMatches = new Set();
    store.sessionsSnippets = new Map();
    setHistoryPage(0);
  });
  els.sessionsSearchClearBtn?.addEventListener("click", () => {
    clearTimeout(searchTimer);
    store.sessionsSearchSeq += 1;
    store.sessionsSearching = false;
    store.sessionsSearchQuery = "";
    store.sessionsMatches = new Set();
    store.sessionsSnippets = new Map();
    store.sessionsPage = 0;
    if (els.sessionsSearchInput) {
      els.sessionsSearchInput.value = "";
      els.sessionsSearchInput.focus();
    }
    renderSessionsModal({ force: true });
  });
}
