import {
  SCOPE_TEMPLATES,
  normalizeBaseUrlForCompare,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { els } from "./dom.js";
import {
  copyText,
  isEditableTarget,
  isInteractiveTarget,
  showToast,
  toggleTheme,
} from "./utils.js";
import {
  clearCloudModelsCache,
  dedupeModelList,
  reconcileSubmittedFlags,
  store,
} from "./state.js";
import { apiGet, apiPost, handleSseIndicatorClick } from "./transport.js";
import { scrollChatToBottom, updateJumpToBottomVisibility } from "./messages.js";
import {
  bindModalBackdropGuards,
  closeMobileSidebar,
  closeModal,
  hasOpenModal,
  isMobileSidebarOpen,
  openMobileSidebar,
  openModal,
  openScopeModal,
  renderCaidoLoginModal,
  syncScopeOriginalContent,
  updateScopeStats,
} from "./modals.js";
import {
  renderComposer,
  renderFlags,
  renderHealth,
  renderModelDatalist,
  renderSessionAndBudget,
} from "./views.js";

export function collectFlagsPayload(flags = store.draftFlags) {
  const provider = normalizeProvider(flags.provider);
  const payload = {
    provider,
    model: String(flags.model || "").trim(),
    caido: Boolean(flags.caido),
    network: Boolean(flags.network),
    proxy: Boolean(flags.proxy),
    login: Boolean(flags.login),
    security: normalizeSecurityMode(flags.security),
    bypass_permissions: Boolean(flags.bypass_permissions),
  };
  if (provider === "ollama") {
    payload.base_url = "";
  } else {
    payload.base_url = String(flags.base_url || "").trim();
  }
  return payload;
}

export async function handleRefreshModels({ quiet = false } = {}) {
  const provider = normalizeProvider(store.draftFlags.provider);
  const baseUrl =
    provider === "ollama" ? "" : String(store.draftFlags.base_url || "").trim();
  const cacheKey = `${provider}|${normalizeBaseUrlForCompare(baseUrl)}`;
  const reqSeq = ++store.modelsFetchSeq;

  store.inFlight.models = true;
  renderModelDatalist();

  try {
    let data;
    if (baseUrl) {
      data = await apiPost("/api/llm/models", {
        provider,
        base_url: baseUrl,
        confirm_base_url: true,
      });
    } else {
      const qs = new URLSearchParams({ provider });
      data = await apiGet(`/api/llm/models?${qs.toString()}`);
    }
    if (reqSeq !== store.modelsFetchSeq) return;

    const deduped = dedupeModelList(data?.models);
    if (deduped.length > 0 || data?.ok) {
      store.modelsCache.set(cacheKey, { models: deduped, ok: Boolean(data?.ok) });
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
    const fallback = dedupeModelList(err?.data?.models);
    if (fallback.length > 0 && !store.modelsCache.has(cacheKey)) {
      store.modelsCache.set(cacheKey, { models: fallback, ok: false });
    }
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
  els.llmApiKeyInput.value = "";
  if (!key) {
    showToast("Введите API-ключ или нажмите «Сбросить».", "amber");
    return;
  }

  store.inFlight.llmKey = true;
  renderFlags();
  try {
    await apiPost("/api/llm/key", { api_key: key });
    clearCloudModelsCache();
    showToast("API-ключ сохранён в памяти сервера.", "ok");
    if (normalizeProvider(store.draftFlags.provider) !== "ollama") {
      handleRefreshModels({ quiet: true });
    }
  } catch (err) {
    showToast(`Ошибка сохранения API-ключа: ${err.message}`, "error");
  } finally {
    store.inFlight.llmKey = false;
    renderFlags();
  }
}

export async function handleLlmKeyClear() {
  if (store.inFlight.llmKey) return;
  if (els.llmApiKeyInput) els.llmApiKeyInput.value = "";
  store.inFlight.llmKey = true;
  renderFlags();
  try {
    await apiPost("/api/llm/key", { api_key: "" });
    clearCloudModelsCache();
    renderModelDatalist();
    showToast("API-ключ сессии сброшен.", "ok");
  } catch (err) {
    showToast(`Ошибка сброса API-ключа: ${err.message}`, "error");
  } finally {
    store.inFlight.llmKey = false;
    renderFlags();
  }
}

export async function handleBypassToggle(nextEnabled) {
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

export async function handleSessionStart() {
  if (store.inFlight.start) return;
  const submitted = collectFlagsPayload();
  store.inFlight.start = true;
  renderSessionAndBudget();
  try {
    await apiPost("/api/session/start", submitted);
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
  if (store.inFlight.newChat) return;
  store.inFlight.newChat = true;
  renderSessionAndBudget();
  renderComposer();
  try {
    await apiPost("/api/chat/new", {});
    store.toolOpenState.clear();
    showToast("История чата очищена, SCOPE.md перечитан.", "ok");
  } catch (err) {
    showToast(`Ошибка сброса чата: ${err.message}`, "error");
  } finally {
    store.inFlight.newChat = false;
    renderSessionAndBudget();
    renderComposer();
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
  store.inFlight.build = true;
  renderHealth();
  try {
    await apiPost("/api/build", {});
    openModal(els.logsModal);
    showToast("Запущена сборка Docker-образа qwen-caido:1", "ok");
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

export async function handleComposerSubmit() {
  if (!els.composerInput) return;
  const raw = els.composerInput.value;
  const trimmed = raw.trim();
  if (!trimmed) return;

  if (trimmed === "/new") {
    els.composerInput.value = "";
    autoResizeComposer();
    renderComposer();
    await handleNewChat();
    return;
  }

  if (store.state.session.status !== "running") {
    showToast("Сначала запустите сессию.", "error");
    return;
  }
  if (store.state.pending_approval || store.state.session.phase !== "idle") {
    showToast("Дождитесь завершения текущего шага или подтвердите инструмент.", "error");
    return;
  }
  if (store.inFlight.prompt) return;

  store.inFlight.prompt = true;
  store.lastPromptSentAt = Date.now();
  renderComposer();
  try {
    await apiPost("/api/chat/prompt", { text: raw });
    els.composerInput.value = "";
    autoResizeComposer();
  } catch (err) {
    showToast(`Ошибка отправки сообщения: ${err.message}`, "error");
  } finally {
    store.inFlight.prompt = false;
    renderComposer();
  }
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
    if (els.scopeSaveBtn) els.scopeSaveBtn.disabled = false;
  }
}

export async function handleCaidoLoginStart() {
  if (store.inFlight.caidoStart) return;
  store.inFlight.caidoStart = true;
  renderCaidoLoginModal();
  try {
    await apiPost("/api/caido-login", {});
  } catch (err) {
    showToast(`Ошибка запуска авторизации Caido: ${err.message}`, "error");
  } finally {
    store.inFlight.caidoStart = false;
    renderCaidoLoginModal();
  }
}

export async function handleCaidoLoginStop() {
  if (store.inFlight.caidoStop) return;
  store.inFlight.caidoStop = true;
  renderCaidoLoginModal();
  try {
    await apiPost("/api/caido-login/stop", {});
  } catch (err) {
    showToast(`Ошибка остановки авторизации Caido: ${err.message}`, "error");
  } finally {
    store.inFlight.caidoStop = false;
    renderCaidoLoginModal();
  }
}

export function switchDraftProvider(nextProviderRaw) {
  const prevProv = normalizeProvider(store.draftFlags.provider);
  const nextProv = normalizeProvider(nextProviderRaw);

  store.providerDrafts[prevProv] = {
    model: String(store.draftFlags.model ?? ""),
    base_url: prevProv === "ollama" ? "" : String(store.draftFlags.base_url ?? ""),
  };

  const nextSaved = store.providerDrafts[nextProv] || { model: "", base_url: "" };
  store.draftFlags = {
    ...store.draftFlags,
    provider: nextProv,
    model: nextSaved.model,
    base_url: nextProv === "ollama" ? "" : nextSaved.base_url,
  };
}

export function handleGlobalKeydown(ev) {
  if (ev.isComposing) return;

  if (ev.key === "Escape") {
    if (els.logsModal && !els.logsModal.hidden) {
      ev.preventDefault();
      closeModal(els.logsModal);
      return;
    }
    if (els.caidoLoginModal && !els.caidoLoginModal.hidden) {
      ev.preventDefault();
      closeModal(els.caidoLoginModal);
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
    if (ev.target && typeof ev.target.blur === "function" && isEditableTarget(ev.target)) {
      ev.target.blur();
      return;
    }
  }

  if (hasOpenModal() || isMobileSidebarOpen()) return;
  if (!store.state.pending_approval) return;
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;

  if (
    isInteractiveTarget(ev.target, {
      allowButtons: [els.approveYesBtn, els.approveNoBtn].filter(Boolean),
    })
  ) {
    return;
  }

  const key = String(ev.key || "").toLowerCase();
  const isApproveKey = key === "y" || key === "н";
  const isDenyKey = key === "n" || key === "т" || ev.key === "Escape";

  if (!isApproveKey && !isDenyKey) return;

  const sinceAppeared = Date.now() - store.approvalAppearedAt;
  if (sinceAppeared < 180) return;

  ev.preventDefault();
  submitApproval(isApproveKey);
}

export function bindEvents() {
  els.themeToggleBtn?.addEventListener("click", toggleTheme);
  els.sseIndicator?.addEventListener("click", handleSseIndicatorClick);

  els.sidebarToggleBtn?.addEventListener("click", openMobileSidebar);
  els.sidebarCloseBtn?.addEventListener("click", () => closeMobileSidebar());
  els.sidebarBackdrop?.addEventListener("click", () => closeMobileSidebar());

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
    const baseUrl = provider === "ollama" ? "" : (els.flagBaseUrl?.value ?? "");
    store.providerDrafts[provider] = { model, base_url: baseUrl };
    store.draftFlags = {
      ...store.draftFlags,
      provider,
      model,
      base_url: baseUrl,
      caido: Boolean(els.flagCaido?.checked),
      network: Boolean(els.flagNetwork?.checked),
      proxy: Boolean(els.flagProxy?.checked),
      login: Boolean(els.flagLogin?.checked),
      security: normalizeSecurityMode(els.flagSecurity?.value),
    };
    renderFlags();
  };

  els.flagProvider?.addEventListener("change", () => {
    switchDraftProvider(els.flagProvider.value);
    renderFlags();
    handleRefreshModels({ quiet: true });
  });
  els.flagModel?.addEventListener("input", onFlagChange);
  els.flagModel?.addEventListener("change", onFlagChange);
  els.flagBaseUrl?.addEventListener("input", onFlagChange);
  els.flagBaseUrl?.addEventListener("change", onFlagChange);
  els.refreshModelsBtn?.addEventListener("click", () => handleRefreshModels({ quiet: false }));

  els.llmKeyForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    handleLlmKeySave();
  });
  els.llmKeyClearBtn?.addEventListener("click", handleLlmKeyClear);

  els.flagCaido?.addEventListener("change", onFlagChange);
  els.flagNetwork?.addEventListener("change", onFlagChange);
  els.flagProxy?.addEventListener("change", onFlagChange);
  els.flagLogin?.addEventListener("change", onFlagChange);
  els.flagSecurity?.addEventListener("change", onFlagChange);
  els.flagBypass?.addEventListener("change", () => {
    handleBypassToggle(els.flagBypass.checked);
  });
  els.composerBypassBtn?.addEventListener("click", () => {
    handleBypassToggle(!Boolean(store.draftFlags.bypass_permissions));
  });

  els.sessionStartBtn?.addEventListener("click", handleSessionStart);
  els.emptyStartBtn?.addEventListener("click", handleSessionStart);
  els.sessionStopBtn?.addEventListener("click", handleSessionStop);
  els.chatNewBtn?.addEventListener("click", handleNewChat);
  els.composerNewBtn?.addEventListener("click", handleNewChat);
  els.scopeApplyNewBtn?.addEventListener("click", handleNewChat);

  els.editScopeBtn?.addEventListener("click", openScopeModal);
  els.emptyScopeBtn?.addEventListener("click", openScopeModal);
  els.scopeEditorTextarea?.addEventListener("input", updateScopeStats);
  els.scopeSaveBtn?.addEventListener("click", handleScopeSave);

  document.querySelectorAll(".scope-template-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.template;
      if (SCOPE_TEMPLATES[key] !== undefined && els.scopeEditorTextarea) {
        els.scopeEditorTextarea.value = SCOPE_TEMPLATES[key];
        updateScopeStats();
        els.scopeEditorTextarea.focus();
      }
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

  const openCaidoModal = () => openModal(els.caidoLoginModal);
  els.openCaidoLoginBtn?.addEventListener("click", openCaidoModal);
  els.inlineCaidoLoginBtn?.addEventListener("click", openCaidoModal);
  els.caidoLoginStartBtn?.addEventListener("click", handleCaidoLoginStart);
  els.caidoLoginStopBtn?.addEventListener("click", handleCaidoLoginStop);
  els.caidoLoginRefreshBtn?.addEventListener("click", handleRefreshHealth);
  els.caidoCopyUrlBtn?.addEventListener("click", () =>
    copyText(store.state.caido_login.url || "", els.caidoCopyUrlBtn)
  );
  els.caidoCopyCodeBtn?.addEventListener("click", () =>
    copyText(store.state.caido_login.code || "", els.caidoCopyCodeBtn)
  );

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

  els.composerForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    handleComposerSubmit();
  });
  els.composerInput?.addEventListener("input", () => {
    autoResizeComposer();
    renderComposer();
  });
  els.composerInput?.addEventListener("keydown", (ev) => {
    if (ev.isComposing) return;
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
