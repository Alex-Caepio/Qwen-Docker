import { bindCommands } from "./chat_commands.js";
import { bindAttachments } from "./attachments.js";
import { bindChatData, previewExport } from "./chat_data.js";
import {
  APPROVAL_SHORTCUT_DEBOUNCE_MS,
  LLM_PROVIDER_META,
  SCOPE_TEMPLATES,
  normalizeNullableNumber,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { els } from "./dom.js";
import {
  canRememberLlmKey,
  clearCloudModelsCache,
  dedupeModelList,
  getBaseUrlConfirmationState,
  getLlmKeyMeta,
  hasActiveLlmApiKey,
  reconcileSubmittedFlags,
} from "./flags.js";
import {
  copyText,
  isBrowserViewportTarget,
  isEditableTarget,
  showToast,
  toggleTheme,
} from "./utils.js";
import { normalizeSessionsList, store, updateActiveSessionId } from "./state.js";
import {
  apiGet,
  apiPost,
  handleSseIndicatorClick,
  submitReauthToken,
} from "./transport.js";
import {
  registerMessageCallbacks,
  renderMessages,
  scrollChatToBottom,
  updateJumpToBottomVisibility,
} from "./messages.js";
import {
  buildExportFilename,
  downloadTextFile,
  isSessionTurnBusy,
  registerSessionCallbacks,
  renderSessionsModal,
} from "./sessions.js";
import {
  bindModalBackdropGuards,
  closeMobileSidebar,
  closeModal,
  hasOpenModal,
  isMobileSidebarOpen,
  openMobileSidebar,
  openModal,
  openScopeModal,
  syncScopeOriginalContent,
  updateScopeStats,
} from "./modals.js";
import {
  renderApprovalDock,
  renderBypassControls,
  renderComposer,
  renderEmptyErrorBanner,
  renderFlags,
  renderHealth,
  renderModelDatalist,
  renderPhaseBanner,
  renderSessionAndBudget,
} from "./views.js";

export function collectFlagsPayload(flags = store.draftFlags) {
  const provider = normalizeProvider(flags.provider);
  return {
    provider,
    model: String(flags.model || "").trim(),
    base_url: String(flags.base_url || "").trim(),
    network: Boolean(flags.network),
    login: Boolean(flags.login),
    security: normalizeSecurityMode(flags.security),
    bypass_permissions: Boolean(flags.bypass_permissions),
    host_network: Boolean(flags.host_network),
    local_llm_uds: Boolean(flags.local_llm_uds),
    max_steps: normalizeNullableNumber(flags.max_steps),
    read_timeout: normalizeNullableNumber(flags.read_timeout),
    max_tokens: normalizeNullableNumber(flags.max_tokens),
    history_limit: normalizeNullableNumber(flags.history_limit),
    token_limit: normalizeNullableNumber(flags.token_limit),
    temperature: normalizeNullableNumber(flags.temperature),
  };
}

export async function handleRefreshModels({ quiet = false } = {}) {
  const provider = normalizeProvider(store.draftFlags.provider);
  const baseUrl = String(store.draftFlags.base_url || "").trim();
  const { cacheKey, serverUrl, isDefaultUrl, isServerUrl, isCustomUrl, isConfirmed } =
    getBaseUrlConfirmationState(provider, baseUrl);
  if (quiet && isCustomUrl && !isConfirmed) {
    renderModelDatalist();
    return;
  }
  if (quiet && isDefaultUrl && serverUrl && !isServerUrl) {
    renderModelDatalist();
    return;
  }
  if (quiet && !getLlmKeyMeta(store.state.health.llm, provider).isSet) {
    renderModelDatalist();
    return;
  }

  const reqSeq = ++store.modelsFetchSeq;

  store.inFlight.models = true;
  renderModelDatalist();

  try {
    let data;
    if (baseUrl) {
      const payload = {
        provider,
        base_url: baseUrl,
      };
      if (!quiet || (isCustomUrl && isConfirmed)) {
        payload.confirm_base_url = true;
      }
      data = await apiPost("/api/llm/models", payload);
      if (!quiet && isCustomUrl && data?.ok) {
        store.confirmedBaseUrls.add(cacheKey);
      }
    } else {
      const qs = new URLSearchParams({ provider });
      data = await apiGet(`/api/llm/models?${qs.toString()}`);
    }
    if (reqSeq !== store.modelsFetchSeq) return;

    const deduped = dedupeModelList(data?.models);
    if (data?.ok) {
      store.modelsCache.set(cacheKey, { models: deduped, ok: true, error: "" });
    } else {
      const prev = store.modelsCache.get(cacheKey);
      const errMsg = String(data?.error || "ошибка сервера").trim();
      const modelsToKeep = deduped.length > 0 ? deduped : (prev?.models || []);
      store.modelsCache.set(cacheKey, { models: modelsToKeep, ok: false, error: errMsg });
    }
    if (!quiet) {
      if (data && data.ok === false) {
        showToast(
          `Не удалось получить список моделей: ${data.error || "ошибка сервера"}`,
          "amber"
        );
      } else {
        showToast(`Загружено моделей: ${deduped.length}`, "ok");
      }
    }
  } catch (err) {
    if (reqSeq !== store.modelsFetchSeq) return;
    const prev = store.modelsCache.get(cacheKey);
    const fallback = dedupeModelList(err?.data?.models);
    const errMsg = String(err?.data?.error || err?.message || "ошибка запроса").trim();
    const modelsToKeep = fallback.length > 0 ? fallback : (prev?.models || []);
    store.modelsCache.set(cacheKey, { models: modelsToKeep, ok: false, error: errMsg });
    if (!quiet) {
      showToast(`Ошибка загрузки списка моделей: ${err.message}`, "error");
    }
  } finally {
    if (reqSeq === store.modelsFetchSeq) {
      store.inFlight.models = false;
      renderModelDatalist();
    }
  }
}

export async function handleLlmKeySave() {
  if (store.inFlight.llmKey || !els.llmApiKeyInput) return;
  const raw = els.llmApiKeyInput.value;
  const key = String(raw || "").trim();
  if (!key) {
    showToast("Введите API-ключ или нажмите «Сбросить».", "amber");
    return;
  }

  const provider = normalizeProvider(store.draftFlags.provider);
  const remember = canRememberLlmKey() && Boolean(els.llmKeyRemember?.checked);
  const baseUrl = String(store.draftFlags.base_url || "").trim();
  store.inFlight.llmKey = true;
  renderFlags();
  try {
    await apiPost("/api/llm/key", { provider, api_key: key, remember, base_url: baseUrl });
    els.llmApiKeyInput.value = "";
    clearCloudModelsCache();
    showToast(remember ? "API-ключ сохранён в хранилище ОС." : "API-ключ применён до остановки сервера.", "ok");
    handleRefreshModels({ quiet: true });
  } catch (err) {
    showToast(`Ошибка сохранения API-ключа: ${err.message}`, "error");
  } finally {
    store.inFlight.llmKey = false;
    renderFlags();
    renderComposer();
  }
}

export async function handleLlmKeyClear() {
  if (store.inFlight.llmKey) return;
  if (els.llmApiKeyInput) els.llmApiKeyInput.value = "";
  const provider = normalizeProvider(store.draftFlags.provider);
  store.inFlight.llmKey = true;
  renderFlags();
  try {
    const remember = canRememberLlmKey();
    await apiPost("/api/llm/key", { provider, api_key: "", remember });
    clearCloudModelsCache();
    renderModelDatalist();
    showToast(remember ? "Ключ провайдера сброшен, сохранённая копия удалена." : "API-ключ сессии сброшен.", "ok");
  } catch (err) {
    showToast(`Ошибка сброса API-ключа: ${err.message}`, "error");
  } finally {
    store.inFlight.llmKey = false;
    renderFlags();
    renderComposer();
  }
}

export function clearBypassConfirmPending() {
  if (store.bypassConfirmTimerId !== null) {
    clearTimeout(store.bypassConfirmTimerId);
    store.bypassConfirmTimerId = null;
  }
  store.bypassConfirmPending = false;
}

export async function handleBypassToggle(nextEnabled) {
  clearBypassConfirmPending();
  const target = Boolean(nextEnabled);
  if (store.inFlight.bypass) {
    renderFlags();
    return;
  }

  const prevValue = Boolean(store.draftFlags.bypass_permissions);
  store.inFlight.bypass = true;
  store.draftFlags.bypass_permissions = target;
  renderFlags();

  try {
    const data = await apiPost("/api/session/bypass", { enabled: target });
    if (data && data.session && data.health) {
      store.draftFlags.bypass_permissions = Boolean(store.state.session.flags.bypass_permissions);
    } else {
      store.state.session.flags.bypass_permissions = target;
      store.draftFlags.bypass_permissions = target;
    }
    showToast(
      target
        ? "Bypass Permissions включён: инструменты выполняются автоматически."
        : "Bypass Permissions выключен: требуется подтверждение каждого инструмента.",
      target ? "amber" : "ok"
    );
  } catch (err) {
    store.draftFlags.bypass_permissions = prevValue;
    showToast(`Не удалось переключить Bypass: ${err.message}`, "error");
  } finally {
    store.inFlight.bypass = false;
    renderFlags();
  }
}

export async function handleComposerBypassClick() {
  if (store.inFlight.bypass) return;
  if (Boolean(store.draftFlags.bypass_permissions)) {
    await handleBypassToggle(false);
    return;
  }
  if (!store.bypassConfirmPending) {
    clearBypassConfirmPending();
    store.bypassConfirmPending = true;
    store.bypassConfirmTimerId = setTimeout(() => {
      store.bypassConfirmTimerId = null;
      if (store.bypassConfirmPending) {
        store.bypassConfirmPending = false;
        renderBypassControls();
      }
    }, 4500);
    renderBypassControls();
    return;
  }
  await handleBypassToggle(true);
}

export async function handleSessionStart() {
  if (store.inFlight.start) return;
  for (const inputEl of [
    els.flagMaxSteps,
    els.flagReadTimeout,
    els.flagMaxTokens,
    els.flagHistoryLimit,
    els.flagTokenLimit,
    els.flagTemperature,
  ]) {
    if (
      inputEl &&
      String(inputEl.value ?? "").trim() !== "" &&
      typeof inputEl.checkValidity === "function" &&
      !inputEl.checkValidity()
    ) {
      if (els.launchFlagsDetails) els.launchFlagsDetails.open = true;
      if (els.advancedFlagsDetails) els.advancedFlagsDetails.open = true;
      inputEl.reportValidity?.();
      inputEl.focus?.();
      return;
    }
  }
  const submitted = collectFlagsPayload();
  const requestPayload = {
    ...submitted,
    preserve_messages:
      Array.isArray(store.state.messages) && store.state.messages.length > 0,
  };
  let isCustomUrl = false;
  let customCacheKey = "";

  if (submitted.base_url) {
    const info = getBaseUrlConfirmationState(submitted.provider, submitted.base_url);
    isCustomUrl = info.isCustomUrl;
    customCacheKey = info.cacheKey;
    if (info.isCustomUrl && !info.isConfirmed) {
      const ok =
        typeof window !== "undefined" && typeof window.confirm === "function"
          ? window.confirm(
              `Подтвердить отправку запросов и API-ключа на пользовательский Base URL?\n\n${submitted.base_url}`
            )
          : true;
      if (!ok) return;
    }
    requestPayload.confirm_base_url = true;
  }

  store.inFlight.start = true;
  renderSessionAndBudget();
  try {
    await apiPost("/api/session/start", requestPayload);
    if (isCustomUrl && customCacheKey) {
      store.confirmedBaseUrls.add(customCacheKey);
    }
    reconcileSubmittedFlags(submitted);
    renderFlags();
    closeMobileSidebar({ restoreFocus: false });
  } catch (err) {
    showToast(`Не удалось запустить сессию: ${err.message}`, "error");
  } finally {
    store.inFlight.start = false;
    renderSessionAndBudget();
  }
}

export async function handleSessionStop() {
  if (store.inFlight.stop) return;
  store.inFlight.stop = true;
  renderSessionAndBudget();
  try {
    await apiPost("/api/session/stop", {});
  } catch (err) {
    showToast(`Не удалось остановить сессию: ${err.message}`, "error");
  } finally {
    store.inFlight.stop = false;
    renderSessionAndBudget();
  }
}

export async function handleNewChat() {
  if (store.inFlight.newChat || store.inFlight.prompt || store.state.session.attachment_busy) return false;
  store.inFlight.newChat = true;
  renderSessionAndBudget();
  renderComposer();
  try {
    await apiPost("/api/chat/new", {});
    store.composerFiles = [];
    store.toolOpenState.clear();
    store.thinkingOpenState.clear();
    store.messagesVisibleLimit = 100;
    store.sessionsRenamingId = "";
    store.sessionsOrganizingId = "";
    renderMessages();
    showToast("Открыт новый чат.", "ok");
    return true;
  } catch (err) {
    showToast(`Ошибка сброса чата: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.newChat = false;
    renderSessionAndBudget();
    renderComposer();
  }
}

function setHistoryPage(index) {
  store.sessionsPage = index;
  if (els.sessionsBody) els.sessionsBody.scrollTop = 0;
  renderSessionsModal({ force: true });
}

async function runSessionSearch(query, { resetPage = true } = {}) {
  const reqSeq = ++store.sessionsSearchSeq;
  const trimmed = String(query || "").trim();
  if (!trimmed || store.state.session.history_backend !== "sqlite") {
    store.sessionsSearching = false;
    return;
  }
  store.sessionsSearching = true;
  if (els.sessionsModal && !els.sessionsModal.hidden) {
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
  try {
    const data = await apiGet("/api/sessions");
    if (reqSeq !== store.sessionsFetchSeq) return false;
    if (data && typeof data === "object") {
      if (Array.isArray(data.sessions)) {
        store.state.sessions = normalizeSessionsList(data.sessions);
      }
      if (typeof data.active_session_id === "string") {
        updateActiveSessionId(data.active_session_id);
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

export async function handleOpenSessionsModal() {
  openModal(els.sessionsModal);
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

  store.inFlight.sessionLoad = true;
  if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal();
  }
  try {
    const data = await apiPost("/api/sessions/load", { id });
    store.sessionsRenamingId = "";
    store.sessionsOrganizingId = "";
    store.messagesVisibleLimit = 100;
    store.toolOpenState.clear();
    store.thinkingOpenState.clear();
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
    const confirmed =
      typeof window !== "undefined" && typeof window.confirm === "function"
        ? window.confirm(
            `Удалить сохранённую сессию «${label}»? Это действие нельзя отменить.`
          )
        : true;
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

export async function handleCancelTurn() {
  if (store.inFlight.cancel) return;
  const st = store.state.session.status;
  const ph = store.state.session.phase;
  if (st !== "running" || ph === "idle" || ph === "waiting_approval") return;

  store.inFlight.cancel = true;
  renderPhaseBanner();
  try {
    await apiPost("/api/chat/cancel", {});
  } catch (err) {
    showToast(`Не удалось остановить ход: ${err.message}`, "error");
  } finally {
    store.inFlight.cancel = false;
    renderPhaseBanner();
  }
}

export async function handleRefreshHealth() {
  if (store.inFlight.refresh) return;
  store.inFlight.refresh = true;
  if (els.refreshHealthBtn) {
    els.refreshHealthBtn.classList.add("is-spinning");
    els.refreshHealthBtn.disabled = true;
  }
  if (els.recheckApparmorBtn) {
    els.recheckApparmorBtn.disabled = true;
  }
  try {
    await apiPost("/api/health/refresh", {});
  } catch (err) {
    showToast(`Ошибка проверки сервисов: ${err.message}`, "error");
  } finally {
    store.inFlight.refresh = false;
    if (els.refreshHealthBtn) {
      els.refreshHealthBtn.classList.remove("is-spinning");
      els.refreshHealthBtn.disabled = false;
    }
    if (els.recheckApparmorBtn) {
      els.recheckApparmorBtn.disabled = false;
    }
  }
}

export async function handleBuildImage() {
  if (store.inFlight.build || store.state.health.docker.building) return;
  const noCache = Boolean(els.buildNoCache?.checked);
  const imageLabel = String(store.state.health.docker?.image || "").trim();
  const imageSuffix = imageLabel ? ` ${imageLabel}` : "";
  store.inFlight.build = true;
  renderHealth();
  try {
    await apiPost("/api/build", noCache ? { no_cache: true } : {});
    openModal(els.logsModal);
    showToast(
      `Запущена сборка Docker-образа${imageSuffix}${noCache ? " (без кэша)" : ""}`,
      "ok"
    );
  } catch (err) {
    showToast(`Ошибка запуска сборки: ${err.message}`, "error");
  } finally {
    store.inFlight.build = false;
    renderHealth();
  }
}

export async function submitApproval(allow) {
  const pending = store.state.pending_approval;
  if (!pending) return;
  if (store.approvalSubmittingId === pending.id) return;

  const approvalId = pending.id;
  store.approvalSubmittingId = approvalId;
  if (els.approveYesBtn) els.approveYesBtn.disabled = true;
  if (els.approveNoBtn) els.approveNoBtn.disabled = true;

  try {
    await apiPost("/api/chat/approve", { id: approvalId, allow: Boolean(allow) });
  } catch (err) {
    store.approvalSubmittingId = null;
    if (els.approveYesBtn) els.approveYesBtn.disabled = false;
    if (els.approveNoBtn) els.approveNoBtn.disabled = false;
    showToast(`Ошибка подтверждения инструмента: ${err.message}`, "error");
  }
}

export function autoResizeComposer() {
  const ta = els.composerInput;
  if (!ta) return;
  ta.style.height = "auto";
  ta.style.height = `${Math.min(180, Math.max(24, ta.scrollHeight))}px`;
}

export async function sendChatPrompt(rawText, { clearComposer = false } = {}) {
  const raw = String(rawText ?? "");
  const files = clearComposer ? store.composerFiles : [];
  if ((!raw.trim() && !files.length) || files.some((file) => !file.data)) return false;
  if (store.state.session.attachment_busy || store.inFlight.newChat) return false;

  if (store.state.session.status !== "running") {
    showToast("Сначала запустите сессию.", "error");
    return false;
  }
  if (store.state.pending_approval || store.state.session.phase !== "idle") {
    showToast("Дождитесь завершения текущего шага или подтвердите инструмент.", "error");
    return false;
  }
  if (!hasActiveLlmApiKey()) {
    const activeProvider = normalizeProvider(
      store.state.session?.flags?.provider || store.state.health?.llm?.provider
    );
    const keyEnv = LLM_PROVIDER_META[activeProvider]?.envVar || "API-ключ";
    showToast(
      `Не задан API-ключ (${keyEnv}). Введите ключ в панели LLM и нажмите «Применить».`,
      "amber"
    );
    if (els.sidebar?.inert) {
      openMobileSidebar();
    }
    els.llmApiKeyInput?.focus();
    return false;
  }
  if (store.inFlight.prompt) return false;

  store.inFlight.prompt = true;
  store.lastPromptSentAt = Date.now();
  renderComposer();
  try {
    if (files.length) {
      await apiPost("/api/chat/attachments", {
        session_id: store.state.session.active_session_id,
        text: raw,
        files: files.map(({ name, data }) => ({ name, data })),
      });
      if (store.composerFiles === files) store.composerFiles = [];
    } else {
      await apiPost("/api/chat/prompt", { text: raw });
    }
    if (clearComposer && els.composerInput?.value === raw) {
      els.composerInput.value = "";
      autoResizeComposer();
    }
    return true;
  } catch (err) {
    showToast(`Ошибка отправки сообщения: ${err.message}`, "error");
    return false;
  } finally {
    store.inFlight.prompt = false;
    renderComposer();
  }
}

export async function handleContinueTurn() {
  return sendChatPrompt("продолжай", { clearComposer: false });
}

export async function handleRetryPrompt(promptText) {
  const text = String(promptText ?? "");
  if (!text.trim()) return false;
  return sendChatPrompt(text, { clearComposer: false });
}

export async function handleComposerSubmit() {
  if (!els.composerInput) return;
  const raw = els.composerInput.value;
  const trimmed = raw.trim();
  if (!trimmed && !store.composerFiles.length) return;

  if (trimmed === "/new") {
    if (store.composerFiles.length) {
      showToast("Перед командой /new уберите вложения.", "amber");
      return;
    }
    els.composerInput.value = "";
    autoResizeComposer();
    renderComposer();
    await handleNewChat();
    return;
  }

  await sendChatPrompt(raw, { clearComposer: true });
}

export async function handleScopeSave() {
  if (store.inFlight.scopeSave || !els.scopeEditorTextarea) return;
  store.inFlight.scopeSave = true;
  if (els.scopeSaveBtn) els.scopeSaveBtn.disabled = true;
  const content = els.scopeEditorTextarea.value;
  try {
    await apiPost("/api/scope", { content });
    syncScopeOriginalContent(content);
    closeModal(els.scopeModal, { force: true });
    showToast("SCOPE.md сохранён.", "ok");
  } catch (err) {
    showToast(`Не удалось сохранить SCOPE.md: ${err.message}`, "error");
  } finally {
    store.inFlight.scopeSave = false;
    updateScopeStats();
  }
}

export function switchDraftProvider(nextProviderRaw) {
  const prevProv = normalizeProvider(store.draftFlags.provider);
  const nextProv = normalizeProvider(nextProviderRaw);

  store.providerDrafts[prevProv] = {
    model: String(store.draftFlags.model ?? ""),
    base_url: String(store.draftFlags.base_url ?? ""),
  };

  const nextSaved = store.providerDrafts[nextProv] || { model: "", base_url: "" };
  store.draftFlags = {
    ...store.draftFlags,
    provider: nextProv,
    model: nextSaved.model,
    base_url: nextSaved.base_url,
  };
}

export function handleGlobalKeydown(ev) {
  if (ev.isComposing || (typeof document !== "undefined" && document.querySelector("dialog[open]"))) return;
  if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && !ev.repeat &&
      (ev.code === "KeyK" || ev.key?.toLowerCase() === "k") && !hasOpenModal() &&
      !isBrowserViewportTarget(ev.target) && !store.state.pending_approval) {
    ev.preventDefault();
    document.getElementById("open-commands")?.click();
    return;
  }

  const hasPendingApproval = Boolean(store.state.pending_approval);

  if (ev.key === "Escape") {
    if (els.sessionsModal && !els.sessionsModal.hidden) {
      ev.preventDefault();
      if (store.sessionsRenamingId) {
        const prevId = store.sessionsRenamingId;
        store.sessionsRenamingId = "";
        renderSessionsModal({ force: true, restoreRenameFocusId: prevId });
        return;
      }
      if (store.sessionsOrganizingId) {
        const prevId = store.sessionsOrganizingId;
        store.sessionsOrganizingId = "";
        renderSessionsModal({ force: true, restoreOrganizeFocusId: prevId });
        return;
      }
      closeModal(els.sessionsModal);
      return;
    }
    if (els.logsModal && !els.logsModal.hidden) {
      ev.preventDefault();
      closeModal(els.logsModal);
      return;
    }
    if (els.scopeModal && !els.scopeModal.hidden) {
      ev.preventDefault();
      closeModal(els.scopeModal);
      return;
    }
    if (isMobileSidebarOpen()) {
      ev.preventDefault();
      closeMobileSidebar();
      return;
    }
    if (store.bypassConfirmPending) {
      ev.preventDefault();
      clearBypassConfirmPending();
      renderBypassControls();
      return;
    }
    if (hasPendingApproval && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.repeat) {
      if (isBrowserViewportTarget(ev.target)) {
        return;
      }
      if (ev.target?.tagName === "SELECT") {
        return;
      }
      if (Date.now() - store.approvalAppearedAt < APPROVAL_SHORTCUT_DEBOUNCE_MS) {
        return;
      }
      if (isEditableTarget(ev.target)) {
        if (typeof ev.target.blur === "function") {
          ev.target.blur();
        }
        return;
      }
      if (
        els.approvalJsonDetails?.open &&
        ev.target &&
        (ev.target === els.approvalJsonDetails ||
          (typeof els.approvalJsonDetails.contains === "function" &&
            els.approvalJsonDetails.contains(ev.target)))
      ) {
        ev.preventDefault();
        els.approvalJsonDetails.open = false;
        els.approvalJsonDetails.querySelector?.("summary")?.focus?.();
        return;
      }
      ev.preventDefault();
      submitApproval(false);
      return;
    }
    if (ev.target && typeof ev.target.blur === "function" && isEditableTarget(ev.target)) {
      ev.target.blur();
      return;
    }
  }

  if (hasOpenModal() || isMobileSidebarOpen()) return;
  if (!hasPendingApproval) return;
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;

  if (isEditableTarget(ev.target) || isBrowserViewportTarget(ev.target)) {
    return;
  }

  const key = String(ev.key || "").toLowerCase();
  const isApproveKey = key === "y" || key === "н";
  const isDenyKey = key === "n" || key === "т";

  if (!isApproveKey && !isDenyKey) return;

  const sinceAppeared = Date.now() - store.approvalAppearedAt;
  if (sinceAppeared < APPROVAL_SHORTCUT_DEBOUNCE_MS) return;

  ev.preventDefault();
  submitApproval(isApproveKey);
}

export function bindEvents() {
  bindAttachments(renderComposer);
  bindChatData();
  bindCommands(handleOpenSessionsModal, handleRefreshSessions);
  els.themeToggleBtn?.addEventListener("click", toggleTheme);
  els.sseIndicator?.addEventListener("click", handleSseIndicatorClick);
  els.reauthForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const raw = els.reauthTokenInput ? els.reauthTokenInput.value : "";
    if (els.reauthTokenInput) els.reauthTokenInput.value = "";
    submitReauthToken(raw);
  });

  els.sidebarToggleBtn?.addEventListener("click", openMobileSidebar);
  els.sidebarCloseBtn?.addEventListener("click", () => closeMobileSidebar());
  els.sidebarBackdrop?.addEventListener("click", () => closeMobileSidebar());
  els.llmSetupDetails?.addEventListener("toggle", () => {
    if (!store.suppressDisclosureSync) store.llmSetupUserToggled = true;
  });
  els.mcpToolsDetails?.addEventListener("toggle", () => {
    if (!store.suppressDisclosureSync) store.mcpToolsUserToggled = true;
  });

  els.chatScroll?.addEventListener("scroll", updateJumpToBottomVisibility, { passive: true });
  els.jumpToBottomBtn?.addEventListener("click", () => {
    scrollChatToBottom();
    els.composerInput?.focus();
  });

  els.refreshHealthBtn?.addEventListener("click", handleRefreshHealth);
  if (els.copyApparmorCmdBtn && els.apparmorCmd) {
    els.copyApparmorCmdBtn.addEventListener("click", () => {
      copyText((els.apparmorCmd.textContent || "").trim(), els.copyApparmorCmdBtn);
    });
  }
  els.switchUnconfinedBtn?.addEventListener("click", () => {
    store.draftFlags = {
      ...store.draftFlags,
      security: "unconfined",
    };
    renderFlags();
  });
  els.recheckApparmorBtn?.addEventListener("click", handleRefreshHealth);
  els.dismissApparmorBtn?.addEventListener("click", () => {
    store.apparmorBannerDismissed = true;
    renderFlags();
  });
  els.buildImageBtn?.addEventListener("click", handleBuildImage);
  els.emptyBuildBtn?.addEventListener("click", handleBuildImage);

  const onFlagChange = () => {
    const provider = normalizeProvider(els.flagProvider?.value);
    const model = els.flagModel?.value ?? "";
    const baseUrl = els.flagBaseUrl?.value ?? "";
    store.providerDrafts[provider] = { model, base_url: baseUrl };
    store.draftFlags = {
      ...store.draftFlags,
      provider,
      model,
      base_url: baseUrl,
      network: Boolean(els.flagNetwork?.checked),
      login: Boolean(els.flagLogin?.checked),
      security: normalizeSecurityMode(els.flagSecurity?.value),
      host_network: Boolean(els.flagHostNetwork?.checked),
      local_llm_uds: Boolean(els.flagLocalLlmUds?.checked),
      max_steps: normalizeNullableNumber(els.flagMaxSteps?.value),
      read_timeout: normalizeNullableNumber(els.flagReadTimeout?.value),
      max_tokens: normalizeNullableNumber(els.flagMaxTokens?.value),
      history_limit: normalizeNullableNumber(els.flagHistoryLimit?.value),
      token_limit: normalizeNullableNumber(els.flagTokenLimit?.value),
      temperature: normalizeNullableNumber(els.flagTemperature?.value),
    };
    renderFlags();
  };

  els.flagProvider?.addEventListener("change", () => {
    if (els.llmApiKeyInput) els.llmApiKeyInput.value = "";
    switchDraftProvider(els.flagProvider.value);
    renderFlags();
    handleRefreshModels({ quiet: true });
  });
  els.flagModel?.addEventListener("input", onFlagChange);
  els.flagModel?.addEventListener("change", onFlagChange);
  els.flagModelClearBtn?.addEventListener("click", () => {
    if (!els.flagModel) return;
    els.flagModel.value = "";
    onFlagChange();
    els.flagModel.focus();
  });
  els.flagBaseUrl?.addEventListener("input", onFlagChange);
  els.flagBaseUrl?.addEventListener("change", onFlagChange);
  els.refreshModelsBtn?.addEventListener("click", () => handleRefreshModels({ quiet: false }));

  els.llmKeyForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    handleLlmKeySave();
  });
  els.llmKeyClearBtn?.addEventListener("click", handleLlmKeyClear);
  els.llmKeyRemember?.addEventListener("change", renderFlags);

  els.flagNetwork?.addEventListener("change", onFlagChange);
  els.flagLogin?.addEventListener("change", onFlagChange);
  els.flagSecurity?.addEventListener("change", onFlagChange);
  els.flagHostNetwork?.addEventListener("change", onFlagChange);
  els.flagLocalLlmUds?.addEventListener("change", onFlagChange);
  for (const numInput of [
    els.flagMaxSteps,
    els.flagReadTimeout,
    els.flagMaxTokens,
    els.flagHistoryLimit,
    els.flagTokenLimit,
    els.flagTemperature,
  ]) {
    numInput?.addEventListener("input", onFlagChange);
    numInput?.addEventListener("change", onFlagChange);
  }
  registerMessageCallbacks({
    onContinueTurn: handleContinueTurn,
    onRetryPrompt: handleRetryPrompt,
  });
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
  els.flagBypass?.addEventListener("change", () => {
    handleBypassToggle(els.flagBypass.checked);
  });
  els.composerBypassBtn?.addEventListener("click", handleComposerBypassClick);
  els.composerBypassDisableBtn?.addEventListener("click", () => {
    handleBypassToggle(false);
  });

  els.sessionStartBtn?.addEventListener("click", handleSessionStart);
  els.emptyStartBtn?.addEventListener("click", handleSessionStart);
  els.sessionStopBtn?.addEventListener("click", handleSessionStop);
  els.cancelTurnBtn?.addEventListener("click", handleCancelTurn);
  els.chatNewBtn?.addEventListener("click", handleNewChat);
  els.composerNewBtn?.addEventListener("click", handleNewChat);
  els.scopeApplyNewBtn?.addEventListener("click", handleNewChat);
  els.sessionSaveBtn?.addEventListener("click", () => handleSaveCurrentSession());
  els.chatExportBtn?.addEventListener("click", () => handleChatExport("md"));

  els.editScopeBtn?.addEventListener("click", openScopeModal);
  els.emptyScopeBtn?.addEventListener("click", openScopeModal);
  els.readinessScope?.addEventListener("click", openScopeModal);
  els.emptyErrorLogsBtn?.addEventListener("click", () => openModal(els.logsModal));
  els.emptyErrorDismiss?.addEventListener("click", () => {
    store.mobileErrorDismissedKey = String(store.state.session.last_error || "").trim();
    renderEmptyErrorBanner();
  });
  els.scopeEditorTextarea?.addEventListener("input", updateScopeStats);
  els.scopeSaveBtn?.addEventListener("click", handleScopeSave);

  document.querySelectorAll(".scope-template-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.template;
      const nextTemplate = SCOPE_TEMPLATES[key];
      if (nextTemplate === undefined || !els.scopeEditorTextarea) return;
      const currentVal = els.scopeEditorTextarea.value;
      if (currentVal !== nextTemplate) {
        const isCustomNonEmpty =
          currentVal.trim() !== "" && !Object.values(SCOPE_TEMPLATES).includes(currentVal);
        if (
          isCustomNonEmpty &&
          typeof window !== "undefined" &&
          typeof window.confirm === "function" &&
          !window.confirm("Перезаписать текущее содержимое SCOPE.md выбранным шаблоном?")
        ) {
          return;
        }
        els.scopeEditorTextarea.value = nextTemplate;
        updateScopeStats();
      }
      els.scopeEditorTextarea.focus();
    });
  });

  document.querySelectorAll(".prompt-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!els.composerInput) return;
      els.composerInput.value = btn.dataset.prompt || "";
      autoResizeComposer();
      renderComposer();
      els.composerInput.focus();
    });
  });

  els.openSessionsBtn?.addEventListener("click", handleOpenSessionsModal);
  els.sessionsSaveCurrentBtn?.addEventListener("click", () => handleSaveCurrentSession());
  els.sessionsNewChatBtn?.addEventListener("click", async () => {
    const ok = await handleNewChat();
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

  els.openLogsBtn?.addEventListener("click", () => openModal(els.logsModal));
  els.logsCopyBtn?.addEventListener("click", () => {
    const filtered =
      store.activeLogFilter === "all"
        ? store.state.logs
        : store.state.logs.filter((l) => (l.source || "server") === store.activeLogFilter);
    if (filtered.length === 0) {
      showToast("Нет записей для копирования.", "amber");
      return;
    }
    const formatted = filtered
      .map((l) => `${formatTimestamp(l.ts)} [${l.source || "log"}] ${l.text || ""}`)
      .join("\n");
    copyText(formatted, els.logsCopyBtn);
  });

  bindModalBackdropGuards();

  els.approveYesBtn?.addEventListener("click", () => submitApproval(true));
  els.approveNoBtn?.addEventListener("click", () => submitApproval(false));

  const focusLlmKeyInput = () => {
    if (els.sidebar?.inert) {
      openMobileSidebar();
    }
    if (els.llmSetupDetails) {
      store.llmSetupUserToggled = true;
      els.llmSetupDetails.open = true;
    }
    els.llmApiKeyInput?.scrollIntoView?.({ behavior: "smooth", block: "center" });
    els.llmApiKeyInput?.focus();
  };

  els.composerKeyFocusBtn?.addEventListener("click", focusLlmKeyInput);
  els.readinessKey?.addEventListener("click", focusLlmKeyInput);
  els.healthLlmFocusBtn?.addEventListener("click", focusLlmKeyInput);

  els.composerForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    handleComposerSubmit();
  });
  els.composerInput?.addEventListener("input", () => {
    autoResizeComposer();
    renderComposer();
  });
  els.composerInput?.addEventListener("keydown", (ev) => {
    if (ev.isComposing || (typeof document !== "undefined" && document.querySelector("dialog[open]"))) return;
  if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && !ev.repeat &&
      (ev.code === "KeyK" || ev.key?.toLowerCase() === "k") && !hasOpenModal() &&
      !isBrowserViewportTarget(ev.target) && !store.state.pending_approval) {
    ev.preventDefault();
    document.getElementById("open-commands")?.click();
    return;
  }
    if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) {
      ev.preventDefault();
      handleComposerSubmit();
      return;
    }
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      handleComposerSubmit();
    }
  });

  document.addEventListener("keydown", handleGlobalKeydown);
}
