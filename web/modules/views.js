import { refreshUsageIfChanged } from "./chat_data.js";
import { renderAttachments } from "./attachments.js";
import { formatAssessmentProgressText } from "./assessment_helpers.js";
import {
  LLM_PROVIDER_META,
  normalizeNullableNumber,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { els } from "./dom.js";
import {
  canRememberLlmKey,
  canTriggerNewChat,
  computeFlagsDiffState,
  getBaseUrlConfirmationState,
  getLlmKeyMeta,
  getModelOptionsFor,
  hasActiveLlmApiKey,
} from "./flags.js";
import {
  getApparmorBannerState,
  getSecurityHint,
  isApparmorMissing,
} from "./security_hints.js";
import { formatBytes, formatElapsed, getToolCategory, parseArguments } from "./utils.js";
import { store } from "./state.js";
import { renderMessages, renderPreFlightReadiness, syncMessageActionButtons } from "./messages.js";
import {
  renderLogsBadge,
  renderLogsModal,
} from "./modals.js";
import {
  renderSessionsBadge,
  renderSessionsModal,
} from "./sessions.js";

export function renderPhaseTimersOnly() {
  const formatted = formatElapsed(Date.now() - store.phaseStartedAt);
  if (els.headerPhaseTimer) els.headerPhaseTimer.textContent = formatted;
  if (els.phaseBannerTimer) els.phaseBannerTimer.textContent = formatted;
}

export function renderHeader() {
  const st = store.state.session.status;
  const ph = store.state.session.phase;

  if (els.sessionStatusPill) {
    els.sessionStatusPill.className = `status-pill status-${st}`;
  }
  const statusLabels = {
    stopped: "Остановлена",
    starting: "Запуск...",
    running: "Активна",
    error: "Ошибка",
  };
  if (els.sessionStatusText) {
    els.sessionStatusText.textContent = statusLabels[st] || st;
  }

  const showPhase = st === "starting" || (st === "running" && ph !== "idle");
  if (els.headerPhasePill) {
    els.headerPhasePill.hidden = !showPhase;
    if (showPhase) {
      const label =
        st === "starting"
          ? "Запуск MCP..."
          : ph === "waiting_approval"
            ? "Ожидает подтверждения..."
            : ph === "waiting_takeover"
              ? "Ожидает управления..."
              : ph === "running_tool"
                ? "Выполняет инструмент..."
                : ph === "streaming"
                  ? "Генерирует ответ..."
                  : "Думает...";
      if (els.headerPhaseLabel) els.headerPhaseLabel.textContent = label;
      els.headerPhasePill.classList.toggle(
        "phase-waiting",
        ph === "waiting_approval" || ph === "waiting_takeover"
      );
      els.headerPhasePill.classList.toggle("phase-streaming", ph === "streaming");
      renderPhaseTimersOnly();
    }
  }
  syncBrowserHeaderButton();
}

export function syncBrowserHeaderButton() {
  const st = store.state.session.status;
  const ph = store.state.session.phase;
  const browserTakeover = Boolean(st === "running" && store.state.session.browser_takeover);
  if (els.toggleBrowserBtn) {
    els.toggleBrowserBtn.setAttribute("aria-pressed", String(Boolean(store.browserPaneOpen)));
    els.toggleBrowserBtn.classList.toggle("is-takeover", browserTakeover);
    els.toggleBrowserBtn.title = browserTakeover
      ? "Встроенный браузер (ручное управление активно)"
      : "Встроенный браузер";
  }
  if (els.browserBadge) {
    els.browserBadge.hidden = !(
      st === "running" &&
      (store.state.session.browser_enabled || ph === "waiting_takeover")
    );
    els.browserBadge.classList.toggle("is-takeover", browserTakeover);
  }
}

function renderLlmKeyControls() {
  const busy = Boolean(store.inFlight.llmKey);
  const canSave = canRememberLlmKey();
  if (els.llmKeyRememberRow) els.llmKeyRememberRow.hidden = !canSave;
  if (els.llmKeyRemember) els.llmKeyRemember.disabled = busy || !canSave;
  if (els.llmKeyStorageHint) {
    const storage = store.state.health.llm?.key_storage;
    let hint = "Ключ действует до остановки сервера. Ранее сохранённый ключ останется до сброса.";
    if (storage === "temporary") {
      hint = "Временный режим. Ключ действует до остановки сервера.";
    } else if (!canSave) {
      hint = "Системное хранилище недоступно. Ключ действует до остановки сервера.";
    } else if (els.llmKeyRemember?.checked) {
      hint = storage === "locked"
        ? "Не удалось прочитать хранилище ОС. Разблокируйте его или снимите отметку для разового входа."
        : "В хранилище ОС сохраняется один ключ на провайдера для указанного адреса API. «Сбросить» удалит его.";
    }
    if (els.llmKeyStorageHint.textContent !== hint) els.llmKeyStorageHint.textContent = hint;
  }
  if (els.llmKeySaveBtn) els.llmKeySaveBtn.disabled = busy;
  if (els.llmKeyClearBtn) els.llmKeyClearBtn.disabled = busy;
  if (els.llmApiKeyInput) els.llmApiKeyInput.disabled = busy;
}

export function renderModelDatalist() {
  const provider = normalizeProvider(store.draftFlags.provider);
  const baseUrl = String(store.draftFlags.base_url || "").trim();
  const { models, fromServer, serverCount, error } = getModelOptionsFor(provider, baseUrl);
  const listKey = JSON.stringify([provider, baseUrl, ...models]);

  if (listKey !== store.lastRenderedModelListKey && els.llmModelList) {
    store.lastRenderedModelListKey = listKey;
    const opts = models.map((id) => {
      const opt = document.createElement("option");
      opt.value = id;
      return opt;
    });
    els.llmModelList.replaceChildren(...opts);
  }

  if (els.refreshModelsBtn) {
    els.refreshModelsBtn.classList.toggle("is-spinning", Boolean(store.inFlight.models));
    els.refreshModelsBtn.disabled = Boolean(store.inFlight.models);
  }

  if (els.llmModelHint) {
    const { isCustomUrl, isConfirmed } = getBaseUrlConfirmationState(provider, baseUrl);
    els.llmModelHint.classList.remove("is-warn", "is-ok");
    if (store.inFlight.models) {
      els.llmModelHint.textContent = "Обновление списка моделей...";
    } else if (error) {
      els.llmModelHint.textContent = `Не удалось загрузить модели: ${error}`;
      els.llmModelHint.classList.add("is-warn");
    } else if (fromServer) {
      els.llmModelHint.textContent = `Найдено моделей: ${serverCount} (пусто — по умолчанию)`;
      els.llmModelHint.classList.add("is-ok");
    } else if (isCustomUrl && !isConfirmed) {
      els.llmModelHint.textContent =
        "Нажмите «Обновить список» для подтверждения и загрузки моделей с указанного URL";
    } else {
      els.llmModelHint.textContent = "Оставьте пустым для модели по умолчанию";
    }
  }
}

function renderApparmorBanner() {
  if (!els.apparmorBanner) return;
  const banner = getApparmorBannerState();
  const bannerKey = banner.stateTag || `${banner.apparmorLoaded}:${banner.securityMode}`;
  if (store.lastApparmorBannerKey !== null && store.lastApparmorBannerKey !== bannerKey) {
    store.apparmorBannerDismissed = false;
  }
  store.lastApparmorBannerKey = bannerKey;

  const shouldShow = banner.visible && !store.apparmorBannerDismissed;
  els.apparmorBanner.hidden = !shouldShow;
  els.apparmorBanner.classList.toggle("is-info", banner.variant === "info");
  els.apparmorBanner.classList.toggle("is-warn", banner.variant === "warn");

  if (banner.variant === "info") {
    els.apparmorBanner.setAttribute("role", "status");
    els.apparmorBanner.setAttribute("aria-live", "polite");
  } else {
    els.apparmorBanner.setAttribute("role", "alert");
    els.apparmorBanner.removeAttribute("aria-live");
  }

  if (els.apparmorBannerTitle && banner.title) {
    els.apparmorBannerTitle.textContent = banner.title;
  }
  if (els.apparmorIconInfo) {
    els.apparmorIconInfo.hidden = banner.variant !== "info";
  }
  if (els.apparmorIconWarn) {
    els.apparmorIconWarn.hidden = banner.variant === "info";
  }
  if (els.apparmorBannerCmdRow) {
    els.apparmorBannerCmdRow.hidden = !banner.showCmd;
  }
  if (els.copyApparmorCmdBtn) {
    els.copyApparmorCmdBtn.classList.toggle("btn-amber", banner.variant === "warn");
    els.copyApparmorCmdBtn.classList.toggle("btn-secondary", banner.variant !== "warn");
  }
  if (els.recheckApparmorBtn) {
    els.recheckApparmorBtn.hidden = !banner.showRecheck;
  }
  if (els.switchUnconfinedBtn) {
    els.switchUnconfinedBtn.hidden = !banner.showSwitchUnconfined;
  }
  if (els.dismissApparmorBtn) {
    const dismissLabel =
      banner.variant === "info" ? "Скрыть уведомление" : "Скрыть предупреждение";
    els.dismissApparmorBtn.title = dismissLabel;
    els.dismissApparmorBtn.setAttribute("aria-label", dismissLabel);
  }
}

export function renderHealth() {
  const { llm, docker } = store.state.health;
  const provider = normalizeProvider(
    (llm && llm.provider) || store.state.session?.flags?.provider
  );
  const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.aimlapi;

  if (els.healthLlmTitle) els.healthLlmTitle.textContent = meta.title;

  const keyMeta = getLlmKeyMeta(llm, provider);
  if (els.healthLlmPills) els.healthLlmPills.hidden = !keyMeta.isSet;
  if (els.healthLlmKey) {
    els.healthLlmKey.className = keyMeta.pillCls;
    els.healthLlmKey.textContent = keyMeta.label;
  }
  if (els.healthLlmFocusBtn) {
    els.healthLlmFocusBtn.hidden = keyMeta.isSet;
  }

  let llmState = "err";
  let llmBadgeCls = "badge-red";
  let llmBadgeText = "Недоступен";

  if (!keyMeta.isSet) {
    llmState = "warn";
    llmBadgeCls = "badge-amber";
    llmBadgeText = "Ключ не задан";
  } else if (llm && llm.ok) {
    llmState = "ok";
    llmBadgeCls = "badge-ok";
    llmBadgeText = "Готов";
  }

  const llmModel =
    (llm && llm.model) ||
    store.state.session?.flags?.model ||
    meta.defaultModel ||
    "—";
  const llmUrl =
    (llm && llm.url) ||
    store.state.session?.flags?.base_url ||
    meta.defaultBaseUrl;
  const llmDetail =
    (llm && llm.detail) ||
    (!keyMeta.isSet ? `Переменная ${meta.envVar}` : llmUrl || "");

  if (els.healthLlm) els.healthLlm.dataset.state = llmState;
  if (els.healthLlmBadge) {
    els.healthLlmBadge.className = `badge ${llmBadgeCls}`;
    els.healthLlmBadge.textContent = llmBadgeText;
  }
  if (els.healthLlmModel) {
    els.healthLlmModel.textContent = llmModel;
    els.healthLlmModel.title = llmUrl ? `${llmModel} (${llmUrl})` : llmModel;
  }
  if (els.healthLlmDetail) {
    els.healthLlmDetail.textContent = llmDetail;
    els.healthLlmDetail.classList.toggle("is-err", llmState === "err");
  }

  // Docker
  let dockerState = "ok";
  let dockerBadgeCls = "badge-ok";
  let dockerBadgeText = "Готов";
  if (docker.building) {
    dockerState = "warn";
    dockerBadgeCls = "badge-cyan";
    dockerBadgeText = "Сборка...";
  } else if (!docker.image_exists) {
    dockerState = "err";
    dockerBadgeCls = "badge-red";
    dockerBadgeText = "Образ отсутствует";
  } else if (docker.image_stale) {
    dockerState = "warn";
    dockerBadgeCls = "badge-amber";
    dockerBadgeText = "Образ устарел";
  } else if (!docker.ok) {
    dockerState = "err";
    dockerBadgeCls = "badge-red";
    dockerBadgeText = "Ошибка Docker";
  }

  if (els.healthDocker) els.healthDocker.dataset.state = dockerState;
  if (els.healthDockerBadge) {
    els.healthDockerBadge.className = `badge ${dockerBadgeCls}`;
    els.healthDockerBadge.textContent = dockerBadgeText;
  }
  if (els.healthDockerImage) els.healthDockerImage.textContent = docker.image || "—";
  const apparmorEnabled = docker.apparmor_enabled !== false;
  const apparmorLoaded = apparmorEnabled && Boolean(docker.apparmor_loaded);
  const restrictUserns = Boolean(docker.apparmor_restrict_userns);
  const usernsDisabled = Boolean(docker.unprivileged_userns_disabled);
  const apparmorMissing = isApparmorMissing(docker);
  if (els.healthDockerApparmor) {
    els.healthDockerApparmor.className = apparmorLoaded
      ? "mini-pill is-ok"
      : usernsDisabled || (apparmorMissing && restrictUserns)
        ? "mini-pill is-warn"
        : !apparmorEnabled || apparmorMissing
          ? "mini-pill is-info"
          : "mini-pill";
    els.healthDockerApparmor.textContent = apparmorLoaded
      ? "AppArmor: загружен"
      : usernsDisabled
        ? "userns отключён"
        : !apparmorEnabled
          ? "browser-seccomp (без AppArmor)"
          : apparmorMissing && restrictUserns
            ? "нужен AppArmor (userns)"
            : apparmorMissing
              ? "browser-seccomp (без sudo)"
              : "browser-seccomp";
  }
  if (els.healthDockerDetail) {
    els.healthDockerDetail.textContent = docker.detail || "";
    els.healthDockerDetail.classList.toggle("is-err", dockerState === "err");
  }
  renderApparmorBanner();

  const building = Boolean(docker.building || store.inFlight.build);
  if (els.buildImageBtn) {
    els.buildImageBtn.disabled = building;
    els.buildImageBtn.classList.toggle("btn-amber", !building && (!docker.image_exists || docker.image_stale));
    els.buildImageBtn.classList.toggle("btn-secondary", building || (docker.image_exists && !docker.image_stale));
  }
  if (els.buildNoCache) {
    els.buildNoCache.disabled = building;
  }
  if (els.buildImageBtnText) {
    els.buildImageBtnText.textContent = building
      ? "Сборка образа..."
      : !docker.image_exists
        ? "Собрать образ"
        : docker.image_stale
          ? "Пересобрать (устарел)"
          : "Пересобрать образ";
  }
  if (!store.state.messages.length) {
    renderPreFlightReadiness();
  }
}

export function renderBypassControls() {
  const enabled = Boolean(store.draftFlags.bypass_permissions);
  const busy = Boolean(store.inFlight.bypass);
  const confirming = !enabled && Boolean(store.bypassConfirmPending);

  if (els.flagBypass) {
    els.flagBypass.checked = enabled;
    els.flagBypass.disabled = busy;
  }
  if (els.flagBypassWarning) {
    els.flagBypassWarning.hidden = !enabled;
  }
  if (els.composerBypassBanner) {
    els.composerBypassBanner.hidden = !enabled;
  }
  if (els.composerBypassDisableBtn) {
    els.composerBypassDisableBtn.disabled = busy;
  }
  if (els.composerBypassBtn) {
    els.composerBypassBtn.disabled = busy;
    els.composerBypassBtn.classList.toggle("is-active", enabled);
    els.composerBypassBtn.classList.toggle("is-confirming", confirming);
    els.composerBypassBtn.setAttribute("aria-pressed", enabled ? "true" : "false");
    els.composerBypassBtn.title = enabled
      ? "Bypass Permissions: ВКЛ — инструменты запускаются автоматически (нажмите, чтобы выключить)"
      : confirming
        ? "Нажмите ещё раз для включения Bypass Permissions (или Esc для отмены)"
        : "Bypass Permissions: ВЫКЛ — каждый инструмент требует подтверждения [y/N] (нажмите, чтобы включить)";
    els.composerBypassBtn.setAttribute(
      "aria-label",
      enabled
        ? "Bypass: ВКЛ — выключить авто-подтверждение инструментов"
        : confirming
          ? "Подтвердить включение Bypass Permissions"
          : "Bypass: ВЫКЛ — включить авто-подтверждение инструментов"
    );
  }
  if (els.composerBypassText) {
    els.composerBypassText.textContent = enabled
      ? "Bypass: ВКЛ"
      : confirming
        ? "Подтвердить Bypass?"
        : "Bypass: ВЫКЛ";
  }
}

export function syncFlagsInputs() {
  const provider = normalizeProvider(store.draftFlags.provider);
  const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.aimlapi;

  if (els.flagProvider && els.flagProvider.value !== provider) {
    els.flagProvider.value = provider;
  }

  const modelVal = String(store.draftFlags.model ?? "");
  if (els.flagModel) {
    if (els.flagModel.value !== modelVal) {
      els.flagModel.value = modelVal;
    }
    els.flagModel.placeholder = meta.modelPlaceholder;
  }
  if (els.flagModelClearBtn) {
    els.flagModelClearBtn.hidden = !modelVal.trim();
  }

  const baseUrlVal = String(store.draftFlags.base_url ?? "");
  if (els.flagBaseUrl) {
    if (els.flagBaseUrl.value !== baseUrlVal) {
      els.flagBaseUrl.value = baseUrlVal;
    }
    els.flagBaseUrl.placeholder = meta.defaultBaseUrl;
  }

  if (els.flagNetwork) els.flagNetwork.checked = Boolean(store.draftFlags.network);
  if (els.flagLogin) els.flagLogin.checked = Boolean(store.draftFlags.login);
  if (els.flagHostNetwork) els.flagHostNetwork.checked = Boolean(store.draftFlags.host_network);
  if (els.flagLocalLlmUds) els.flagLocalLlmUds.checked = Boolean(store.draftFlags.local_llm_uds);

  const securityMode = normalizeSecurityMode(store.draftFlags.security);
  if (els.flagSecurity && els.flagSecurity.value !== securityMode) {
    els.flagSecurity.value = securityMode;
  }

  const numericFlagInputs = [
    ["max_steps", els.flagMaxSteps],
    ["read_timeout", els.flagReadTimeout],
    ["max_tokens", els.flagMaxTokens],
    ["history_limit", els.flagHistoryLimit],
    ["token_limit", els.flagTokenLimit],
    ["temperature", els.flagTemperature],
  ];
  for (const [key, inputEl] of numericFlagInputs) {
    if (!inputEl || inputEl.validity?.badInput) continue;
    const val = normalizeNullableNumber(store.draftFlags[key]);
    const targetStr = val === null ? "" : String(val);
    const curRaw = String(inputEl.value ?? "").trim();
    if (targetStr === "") {
      if (curRaw !== "") inputEl.value = "";
    } else if (curRaw === "" || Number(curRaw) !== Number(targetStr)) {
      inputEl.value = targetStr;
    }
  }
}

export function renderFlags() {
  const provider = normalizeProvider(store.draftFlags.provider);
  const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.aimlapi;

  syncFlagsInputs();

  if (els.llmBaseUrlGroup) els.llmBaseUrlGroup.hidden = false;

  if (els.llmKeySection) els.llmKeySection.hidden = false;
  const keyMeta = getLlmKeyMeta(store.state.health.llm, provider);
  if (els.llmKeyStatus) {
    els.llmKeyStatus.className = keyMeta.badgeCls;
    els.llmKeyStatus.textContent = keyMeta.label;
  }
  if (els.llmApiKeyInput) {
    els.llmApiKeyInput.placeholder = keyMeta.keySource === "saved"
      ? "Введите новый ключ для замены…"
      : `Введите API-ключ (${meta.envVar})...`;
  }
  if (els.llmKeyRequiredHint) {
    els.llmKeyRequiredHint.hidden = true;
  }
  renderLlmKeyControls();
  renderModelDatalist();

  const securityMode = normalizeSecurityMode(store.draftFlags.security);

  if (els.flagNetworkWarning) els.flagNetworkWarning.hidden = !store.draftFlags.network;

  const secHint = getSecurityHint(securityMode, store.state.health.docker);
  if (els.securityEffectiveHint) {
    els.securityEffectiveHint.textContent = secHint.text;
    els.securityEffectiveHint.classList.toggle("is-ok", secHint.cls === "is-ok");
    els.securityEffectiveHint.classList.toggle("is-info", secHint.cls === "is-info");
    els.securityEffectiveHint.classList.toggle("is-warn", secHint.cls === "is-warn");
  }

  const isRunning = store.state.session.status === "running";
  const { isLlmDiff, isDiff } = computeFlagsDiffState();
  if (els.flagsDirtyBadge) els.flagsDirtyBadge.hidden = !(isRunning && isDiff);
  if (els.llmRestartHint) els.llmRestartHint.hidden = !(isRunning && isLlmDiff);

  if (els.llmSetupSummary) {
    const keyLabel = keyMeta.isSet ? keyMeta.label : "нужен ключ";
    els.llmSetupSummary.textContent = `${meta.title} • ${keyLabel}${isRunning && isLlmDiff ? " • Нужен рестарт" : ""}`;
  }
  if (els.llmSetupDetails && store.initialStateLoaded && !store.llmSetupUserToggled) {
    const llmNeedsAttention =
      !keyMeta.isSet ||
      (isRunning && isLlmDiff) ||
      Boolean(store.state.health?.llm && store.state.health.llm.ok === false);
    if (els.llmSetupDetails.open !== llmNeedsAttention) {
      store.suppressDisclosureSync = true;
      try {
        els.llmSetupDetails.open = llmNeedsAttention;
      } finally {
        store.suppressDisclosureSync = false;
      }
    }
  }

  renderBypassControls();
  renderApparmorBanner();
  if (!store.state.messages.length) {
    renderPreFlightReadiness();
  }
}

export function renderEmptyErrorBanner() {
  const errText = String(store.state.session.last_error || "").trim();
  if (!errText) {
    store.mobileErrorDismissedKey = "";
  }
  if (els.emptyErrorBanner && els.emptyErrorText) {
    const visible = Boolean(errText && store.mobileErrorDismissedKey !== errText);
    els.emptyErrorBanner.hidden = !visible;
    els.emptyErrorText.textContent = visible ? errText : "";
  }
}

export function renderSessionAndBudget() {
  refreshUsageIfChanged();
  const st = store.state.session.status;
  const isRunning = st === "running";
  const isStarting = st === "starting";

  if (els.sessionStartBtn) els.sessionStartBtn.disabled = isStarting || store.inFlight.start;
  if (els.sessionStartLabel) {
    els.sessionStartLabel.textContent = isStarting
      ? "Запуск..."
      : isRunning
        ? "Перезапустить"
        : "Запустить";
  }

  if (els.sessionStopBtn) {
    els.sessionStopBtn.disabled = (st === "stopped" && !isStarting) || store.inFlight.stop;
  }

  const canNewChat = canTriggerNewChat();
  if (els.chatNewBtn) els.chatNewBtn.disabled = !canNewChat;
  if (els.scopeApplyNewBtn) els.scopeApplyNewBtn.disabled = !canNewChat;

  const activeTitle = String(store.state.session?.active_session_title || "").trim();
  if (els.sessionActiveTitle) {
    els.sessionActiveTitle.hidden = !activeTitle;
    els.sessionActiveTitle.textContent = activeTitle;
    els.sessionActiveTitle.title = activeTitle;
  }

  const hasMessages =
    Array.isArray(store.state.messages) && store.state.messages.length > 0;
  const saveStatus = store.inFlight.sessionSave ? "saving" : store.state.session.save_status;
  const persistenceDisabled = saveStatus === "disabled" || store.sessionsPersistenceEnabled === false;
  if (els.sessionSaveStatus) {
    const status = persistenceDisabled ? "disabled" : saveStatus;
    const label = {
      saving: "Сохранение…",
      saved: hasMessages ? "Последняя запись на диск успешна" : "",
      pending: "Есть несохранённые изменения",
      error: "Ошибка записи на диск. Повторите сохранение.",
      disabled: "История не записывается на диск",
    }[status] || "";
    els.sessionSaveStatus.hidden = !label;
    els.sessionSaveStatus.textContent = label;
    els.sessionSaveStatus.dataset.status = status || "idle";
  }
  if (els.sessionSaveBtn) {
    els.sessionSaveBtn.disabled =
      (!hasMessages && saveStatus !== "error") || persistenceDisabled || Boolean(store.inFlight.sessionSave);
  }
  if (els.chatExportBtn) {
    els.chatExportBtn.disabled =
      !hasMessages || Boolean(store.inFlight.sessionExport);
  }
  renderSessionsBadge();
  if (els.sessionsModal && !els.sessionsModal.hidden) {
    renderSessionsModal();
  }

  if (els.sessionLastError) {
    if (store.state.session.last_error) {
      els.sessionLastError.hidden = false;
      els.sessionLastError.textContent = store.state.session.last_error;
    } else {
      els.sessionLastError.hidden = true;
      els.sessionLastError.textContent = "";
    }
  }
  renderEmptyErrorBanner();

  const used = Math.max(0, Number(store.state.session.history_bytes) || 0);
  const limit = Math.max(
    1,
    Number(store.state.session.history_limit) ||
      normalizeNullableNumber(store.state.session.flags?.history_limit) ||
      768000
  );
  const pct = Math.min(100, Math.round((used / limit) * 100));

  if (els.contextBudgetPct) els.contextBudgetPct.textContent = `${pct}%`;
  if (els.contextBudgetText) els.contextBudgetText.textContent = `${formatBytes(used)} / ${formatBytes(limit)} байт`;
  if (els.contextBudgetBar) {
    els.contextBudgetBar.setAttribute("aria-valuenow", String(pct));
    els.contextBudgetBar.setAttribute(
      "aria-valuetext",
      `${formatBytes(used)} из ${formatBytes(limit)} байт (${pct}%)`
    );
  }
  if (els.contextBudgetFill) {
    els.contextBudgetFill.style.width = `${pct}%`;
    els.contextBudgetFill.classList.remove("level-ok", "level-warn", "level-danger");
    if (pct >= 90) {
      els.contextBudgetFill.classList.add("level-danger");
    } else if (pct >= 75) {
      els.contextBudgetFill.classList.add("level-warn");
    } else {
      els.contextBudgetFill.classList.add("level-ok");
    }
  }

  const step = Math.max(0, Number(store.state.session.step) || 0);
  const maxSteps =
    Number(store.state.session.max_steps) ||
    normalizeNullableNumber(store.state.session.flags?.max_steps) ||
    300;
  const stepLimitReached = Boolean(store.state.session.step_limit_reached);
  if (els.sessionStepProgress) {
    const showStep = isRunning && (step > 0 || stepLimitReached);
    els.sessionStepProgress.hidden = !showStep;
    els.sessionStepProgress.textContent = showStep
      ? stepLimitReached
        ? `Шаг ${step} / ${maxSteps} • лимит шагов`
        : `Шаг ${step} / ${maxSteps}`
      : "";
  }
}

export function renderMcpTools() {
  const container = els.mcpToolsContainer;
  if (!container) return;
  const servers = store.state.session.mcp_servers || {};
  const toolsList = store.state.session.tools || [];
  const memoKey = JSON.stringify([servers, toolsList]);
  if (memoKey === store.lastRenderedMcpToolsKey) return;
  store.lastRenderedMcpToolsKey = memoKey;

  const groupMap = new Map();
  const assigned = new Set();
  for (const [label, list] of Object.entries(servers)) {
    if (!Array.isArray(list) || list.length === 0) continue;
    const groupTools = [];
    for (const tool of list) {
      if (typeof tool !== "string" || !tool || assigned.has(tool)) continue;
      assigned.add(tool);
      groupTools.push(tool);
    }
    if (groupTools.length > 0) {
      groupMap.set(label, groupTools);
    }
  }
  for (const tool of toolsList) {
    if (typeof tool !== "string" || !tool || assigned.has(tool)) continue;
    assigned.add(tool);
    const cat = getToolCategory(tool);
    const key = cat.label === "MCP" ? "Прочие" : cat.label;
    if (!groupMap.has(key)) groupMap.set(key, []);
    groupMap.get(key).push(tool);
  }
  const entries = Array.from(groupMap.entries()).filter(([, list]) => list.length > 0);

  const preferredOrder = ["Shell", "Playwright", "Аудит"];
  entries.sort(([a], [b]) => {
    const ia = preferredOrder.indexOf(a);
    const ib = preferredOrder.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });

  const totalCount = entries.reduce((sum, [, list]) => sum + list.length, 0);
  if (els.toolsTotalBadge) els.toolsTotalBadge.textContent = String(totalCount);
  if (els.mcpToolsDetails && !store.mcpToolsUserToggled && totalCount === 0 && els.mcpToolsDetails.open) {
    store.suppressDisclosureSync = true;
    try {
      els.mcpToolsDetails.open = false;
    } finally {
      store.suppressDisclosureSync = false;
    }
  }

  container.replaceChildren();
  if (entries.length === 0) {
    const p = document.createElement("p");
    p.className = "muted-empty";
    p.textContent = "Инструменты станут доступны после запуска сессии.";
    container.appendChild(p);
    return;
  }

  for (const [label, tools] of entries) {
    const group = document.createElement("div");
    group.className = "tool-group";

    const head = document.createElement("div");
    head.className = "tool-group-head";

    const badge = document.createElement("span");
    const low = label.toLowerCase();
    const cls =
      low === "shell"
        ? "cat-shell"
        : low === "playwright"
          ? "cat-playwright"
          : "cat-mcp";
    badge.className = `cat-badge ${cls}`;
    badge.textContent = label;

    const count = document.createElement("span");
    count.className = "count-badge";
    count.textContent = String(tools.length);

    head.append(badge, count);

    const chips = document.createElement("div");
    chips.className = "tool-chips";
    for (const name of tools) {
      const chip = document.createElement("code");
      chip.className = "tool-chip";
      chip.textContent = name;
      chips.appendChild(chip);
    }

    group.append(head, chips);
    container.appendChild(group);
  }
}

export function renderScopeCard() {
  const loaded = Boolean(store.initialStateLoaded);
  const content = store.state.scope.content || "";
  if (els.scopePreview) {
    els.scopePreview.textContent = !loaded
      ? "Загрузка..."
      : content.trim()
        ? content
        : "(файл SCOPE.md пуст)";
  }
  if (els.editScopeBtn) {
    els.editScopeBtn.disabled = !loaded;
  }
  const dirty = Boolean(store.state.scope.dirty_since_session);
  if (els.scopeDirtyBadge) els.scopeDirtyBadge.hidden = !dirty;
  if (els.scopeApplyNewBtn) {
    els.scopeApplyNewBtn.hidden = !(dirty && store.state.session.status === "running");
    els.scopeApplyNewBtn.disabled = !canTriggerNewChat();
  }
  if (!store.state.messages.length) {
    renderPreFlightReadiness();
  }
}

export function renderPhaseBanner() {
  const st = store.state.session.status;
  const ph = store.state.session.phase;
  const active = st === "starting" || (st === "running" && ph !== "idle");
  if (els.phaseBanner) {
    els.phaseBanner.hidden = !active;
  }
  if (!active) {
    if (els.cancelTurnBtn) els.cancelTurnBtn.hidden = true;
    if (els.phaseReturnBrowserBtn) els.phaseReturnBrowserBtn.hidden = true;
    if (els.phaseBannerStep) {
      els.phaseBannerStep.hidden = true;
      els.phaseBannerStep.textContent = "";
    }
    return;
  }

  const canCancel =
    st === "running" &&
    (ph === "thinking" || ph === "streaming" || ph === "running_tool" || ph === "waiting_takeover");
  if (els.cancelTurnBtn) {
    els.cancelTurnBtn.hidden = !canCancel;
    els.cancelTurnBtn.disabled = Boolean(store.inFlight.cancel);
  }
  if (els.phaseReturnBrowserBtn) {
    const showReturn = st === "running" && ph === "waiting_takeover";
    els.phaseReturnBrowserBtn.hidden = !showReturn;
    els.phaseReturnBrowserBtn.disabled = Boolean(store.inFlight.browserTakeover);
  }

  els.phaseBanner.classList.toggle(
    "phase-waiting",
    ph === "waiting_approval" || ph === "waiting_takeover"
  );
  els.phaseBanner.classList.toggle("phase-streaming", ph === "streaming");
  if (st === "starting") {
    els.phaseBannerTitle.textContent = "Запуск контейнеров и MCP-серверов...";
    els.phaseBannerSub.textContent = "Подготовка Shell, Playwright и выбранных расширений";
  } else if (ph === "waiting_approval") {
    els.phaseBannerTitle.textContent = "Ожидает подтверждения...";
    els.phaseBannerSub.textContent = "Проверьте инструмент и параметры перед запуском";
  } else if (ph === "waiting_takeover") {
    els.phaseBannerTitle.textContent = "Пауза: браузер у пользователя";
    els.phaseBannerSub.textContent =
      "Выполните нужное действие в браузере и нажмите «Вернуть агенту»";
  } else if (ph === "running_tool") {
    els.phaseBannerTitle.textContent = "Выполняет инструмент...";
    const activeAssess = store.activeAssessment;
    const progressText = activeAssess?.progress
      ? formatAssessmentProgressText(activeAssess.progress, { includeMode: false })
      : "";
    els.phaseBannerSub.textContent =
      activeAssess && activeAssess.source === "chat"
        ? progressText
          ? `Выполняется проверка (${String(activeAssess.mode || "http")}): ${progressText}`
          : `Выполняется проверка (${String(activeAssess.mode || "http")})…`
        : "Ожидание результата выполнения MCP-команды";
  } else if (ph === "streaming") {
    els.phaseBannerTitle.textContent = "Генерация ответа...";
    els.phaseBannerSub.textContent = "Токены поступают в реальном времени";
  } else {
    const activeProvider = normalizeProvider(
      (store.state.health.llm && store.state.health.llm.provider) ||
        store.state.session?.flags?.provider
    );
    els.phaseBannerTitle.textContent = "Думает...";
    els.phaseBannerSub.textContent =
      activeProvider === "openai"
        ? "OpenAI / Compatible API формирует ответ"
        : "AI/ML API формирует ответ";
  }

  const step = Math.max(0, Number(store.state.session.step) || 0);
  const maxSteps =
    Number(store.state.session.max_steps) ||
    normalizeNullableNumber(store.state.session.flags?.max_steps) ||
    300;
  const showStep = st === "running" && step > 0;
  if (els.phaseBannerStep) {
    els.phaseBannerStep.hidden = !showStep;
    els.phaseBannerStep.textContent = showStep ? `Шаг ${step} / ${maxSteps}` : "";
  } else if (showStep && els.phaseBannerSub) {
    els.phaseBannerSub.textContent = `${els.phaseBannerSub.textContent} • Шаг ${step} / ${maxSteps}`;
  }

  renderPhaseTimersOnly();
}

export function renderApprovalDock() {
  const pending = store.state.pending_approval;
  if (!els.approvalDock) return;
  els.approvalDock.hidden = !pending;
  if (!pending) {
    store.lastRenderedApprovalKey = "";
    return;
  }

  const locked = store.approvalSubmittingId === pending.id;
  if (els.approveYesBtn) els.approveYesBtn.disabled = locked;
  if (els.approveNoBtn) els.approveNoBtn.disabled = locked;

  const networkEnabled = Boolean(store.state.session.flags.network);
  const argsObj = parseArguments(pending.arguments);
  const serializedArgs = JSON.stringify(argsObj, null, 2);
  const memoKey = JSON.stringify([pending.id || "", pending.name || "", serializedArgs, networkEnabled]);
  if (memoKey === store.lastRenderedApprovalKey) {
    return;
  }
  store.lastRenderedApprovalKey = memoKey;

  const cat = getToolCategory(pending.name);
  if (els.approvalCategoryBadge) {
    els.approvalCategoryBadge.className = `cat-badge ${cat.cls}`;
    els.approvalCategoryBadge.textContent = cat.label;
  }
  if (els.approvalToolName) els.approvalToolName.textContent = pending.name || "tool";
  if (els.approvalNetworkWarn) {
    els.approvalNetworkWarn.hidden = !(cat.id === "shell" && networkEnabled);
  }

  if (els.approvalHighlights) els.approvalHighlights.replaceChildren();

  const isAssessmentRun = pending.name === "assessment_run";
  const reqMethod = String(argsObj.request_method || "").trim().toUpperCase();
  const extractSummaryMethods = (rawSummary) => {
    const text = String(rawSummary || "").trim();
    if (!text) return [];
    const found = [];
    for (const seg of text.split(/[;|,\n]+/)) {
      const stripped = seg.trim().replace(/^(?:owner|other|setup)\s*[:=]\s*/i, "");
      const m = stripped.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/i);
      if (m) {
        const upper = m[1].toUpperCase();
        if (!found.includes(upper)) found.push(upper);
      }
    }
    return found;
  };
  const rawSummaryMethods = extractSummaryMethods(argsObj.raw_request_summary);
  const setupSummaryMethods = extractSummaryMethods(argsObj.setup_summary);
  const mutatingMethods = new Set(["POST", "PUT", "PATCH", "DELETE"]);
  const hasMutatingRequestMethod =
    mutatingMethods.has(reqMethod) || rawSummaryMethods.some((m) => mutatingMethods.has(m));
  const isExplicitGet =
    !hasMutatingRequestMethod && (reqMethod === "GET" || rawSummaryMethods.includes("GET"));
  const checksList = Array.isArray(argsObj.checks) ? argsObj.checks : [];
  const paramLoc = String(argsObj.parameter_location || "").trim().toLowerCase();
  const hasJsonBodyKeys = Array.isArray(argsObj.json_body_keys) && argsObj.json_body_keys.length > 0;
  const mutatingReasons = [];
  for (const methodName of [reqMethod, ...rawSummaryMethods, ...setupSummaryMethods]) {
    if (mutatingMethods.has(methodName) && !mutatingReasons.includes(methodName)) {
      mutatingReasons.push(methodName);
    }
  }
  for (const chk of checksList) {
    if (
      (chk === "nosql_operator" ||
        chk === "mass_assignment" ||
        (chk === "graphql_schema" && !isExplicitGet) ||
        (chk === "ssrf_probe" && (paramLoc === "json" || paramLoc === "form" || hasJsonBodyKeys))) &&
      !mutatingReasons.includes(chk)
    ) {
      mutatingReasons.push(chk);
    }
  }

  const appendHighlightBox = ({ label, value, cls, badgeText = "" }) => {
    const box = document.createElement("div");
    box.className = `highlight-box ${cls}`;
    const lbl = document.createElement("span");
    lbl.className = "highlight-label";
    lbl.textContent = label;
    if (badgeText) {
      const warnBadge = document.createElement("span");
      warnBadge.className = "badge badge-amber";
      warnBadge.textContent = badgeText;
      lbl.append(" ", warnBadge);
    }
    const pre = document.createElement("pre");
    pre.className = "highlight-value mono";
    pre.textContent = value;
    box.append(lbl, pre);
    els.approvalHighlights?.appendChild(box);
  };

  let hasHighlight = false;
  if (isAssessmentRun && mutatingReasons.length > 0) {
    hasHighlight = true;
    appendHighlightBox({
      label: "Внимание: изменяющая проверка",
      value: `Запрос может изменить состояние цели (${mutatingReasons.join(", ")})`,
      cls: "is-command",
      badgeText: "State-Changing",
    });
  }

  const baseSpecs = [
    { key: "command", label: "Команда Bash", cls: "is-command" },
    { key: "url", label: "URL", cls: "is-url" },
    { key: "raw", label: "Сырой HTTP-запрос", cls: "is-accent" },
    { key: "function", label: "JS-выражение", cls: "is-url" },
  ];
  const assessmentSpecs = [
    { key: "mode", label: "Режим проверки", cls: "is-accent" },
    { key: "request_method", label: "HTTP-метод", cls: "is-command" },
    { key: "content_type", label: "Content-Type", cls: "is-accent" },
    { key: "url", label: "URL", cls: "is-url" },
    { key: "owner_url", label: "URL владельца (owner_url)", cls: "is-url" },
    { key: "other_url", label: "URL второй записи (other_url)", cls: "is-url" },
    { key: "checks", label: "Проверки API", cls: "is-accent" },
    { key: "scenarios", label: "Сценарии", cls: "is-accent" },
    { key: "access_kind", label: "Тип доступа", cls: "is-accent" },
    { key: "include_unauth", label: "Сравнение без авторизации", cls: "is-accent" },
    { key: "parameter", label: "Параметр", cls: "is-url" },
    { key: "field", label: "Поле JSON", cls: "is-command" },
    { key: "readback_url", label: "URL чтения (readback_url)", cls: "is-url" },
    { key: "body_keys", label: "Ключи тела (body_keys)", cls: "is-command" },
    { key: "json_body_keys", label: "Ключи JSON (json_body_keys)", cls: "is-command" },
    { key: "raw_request_summary", label: "Сырой запрос (raw_request)", cls: "is-accent" },
    { key: "setup_summary", label: "Подготовка (setup_request)", cls: "is-command" },
  ];
  const highlightSpecs = isAssessmentRun ? assessmentSpecs : baseSpecs;

  for (const spec of highlightSpecs) {
    const rawVal = argsObj[spec.key];
    if (rawVal === undefined || rawVal === null || rawVal === "") continue;
    if (typeof rawVal === "boolean" && !rawVal) continue;
    if (Array.isArray(rawVal) && rawVal.length === 0) continue;
    hasHighlight = true;
    let formattedVal =
      typeof rawVal === "boolean"
        ? "Да (без токена)"
        : typeof rawVal === "string"
          ? rawVal
          : Array.isArray(rawVal) && rawVal.every((item) => typeof item === "string")
            ? rawVal.join(", ")
            : JSON.stringify(rawVal, null, 2);
    if (spec.key === "request_method" && argsObj.parameter_location) {
      formattedVal = `${formattedVal} (${argsObj.parameter_location})`;
    }
    const warnBadge =
      isAssessmentRun && spec.key === "request_method" && mutatingMethods.has(reqMethod)
        ? "Изменяющий метод"
        : "";
    appendHighlightBox({
      label: spec.label,
      value: formattedVal,
      cls: spec.cls,
      badgeText: warnBadge,
    });
  }

  if (isAssessmentRun) {
    const credFlags = [
      ["has_authorization", "Authorization"],
      ["has_cookie", "Cookie"],
      ["has_custom_headers", "Custom Headers"],
      ["has_owner_creds", "Owner creds"],
      ["has_other_creds", "Other creds"],
    ]
      .filter(([flagKey]) => argsObj[flagKey] === true)
      .map(([, label]) => label);
    if (credFlags.length > 0) {
      hasHighlight = true;
      appendHighlightBox({
        label: "Учётные данные и заголовки",
        value: credFlags.join(", "),
        cls: "is-command",
        badgeText: "Secrets Redacted",
      });
    }
  }

  if (els.approvalHighlights) els.approvalHighlights.hidden = !hasHighlight;
  if (els.approvalArgsJson) els.approvalArgsJson.textContent = serializedArgs;
  if (!hasHighlight && els.approvalJsonDetails) {
    els.approvalJsonDetails.open = true;
  }
}

export function renderComposer() {
  const st = store.state.session.status;
  const ph = store.state.session.phase;
  const canNewChat = canTriggerNewChat();
  const trimmed = String(els.composerInput?.value || "").trim();
  const isSlashNew = trimmed === "/new";
  const hasText = Boolean(trimmed);
  const hasFiles = store.composerFiles.length > 0;
  const hasApiKey = hasActiveLlmApiKey();
  const activeProvider = normalizeProvider(
    store.state.session?.flags?.provider || store.state.health?.llm?.provider
  );
  const activeMeta = LLM_PROVIDER_META[activeProvider] || LLM_PROVIDER_META.aimlapi;

  renderAttachments(renderComposer, store.state.session.flags.model || activeMeta.defaultModel);
  const canSend = isSlashNew
    ? canNewChat && !hasFiles
    : st === "running" &&
      ph === "idle" &&
      !store.state.pending_approval &&
      !store.state.session.attachment_busy &&
      !store.inFlight.newChat &&
      !store.inFlight.prompt &&
      (hasText || hasFiles) &&
      store.composerFiles.every((file) => file.data) &&
      hasApiKey;

  if (els.composerSendBtn) els.composerSendBtn.disabled = !canSend;
  if (els.composerNewBtn) els.composerNewBtn.disabled = !canNewChat;

  if (els.composerKeyWarning) {
    els.composerKeyWarning.hidden = !(st === "running" && !hasApiKey);
  }
  if (els.composerKeyWarningText && st === "running" && !hasApiKey) {
    els.composerKeyWarningText.textContent = `Для отправки запроса укажите API-ключ (${activeMeta.envVar}) в панели управления.`;
  }

  if (els.composerInput) {
    if (st !== "running") {
      els.composerInput.placeholder =
        st === "starting"
          ? "Сессия запускается, подождите..."
          : "Сначала запустите сессию...";
    } else if (store.state.pending_approval || ph === "waiting_approval") {
      els.composerInput.placeholder =
        "Подтвердите или отклоните запуск инструмента выше (Y / N / Esc)...";
    } else if (ph === "waiting_takeover") {
      els.composerInput.placeholder =
        "Пауза: браузер у пользователя — завершите действие и нажмите «Вернуть агенту»...";
    } else if (ph === "streaming") {
      els.composerInput.placeholder = "Qwen генерирует ответ... Можно подготовить следующий запрос";
    } else if (ph !== "idle") {
      els.composerInput.placeholder = "Qwen выполняет задачу... Можно подготовить следующий запрос";
    } else if (!hasApiKey) {
      els.composerInput.placeholder = `Укажите API-ключ (${activeMeta.envVar}) в панели слева...`;
    } else if (hasFiles) {
      els.composerInput.placeholder = "Задайте вопрос или отправьте файлы для краткого описания…";
    } else {
      els.composerInput.placeholder = "Введите задачу для Qwen...";
    }
    if (!els.composerInput.value) {
      els.composerInput.style.height = "";
    }
  }
  renderBypassControls();
  syncMessageActionButtons();
}

export function renderAuthBanner() {
  if (!els.authErrorBanner) return;
  els.authErrorBanner.hidden = !store.authFailed;
}

export function renderAll() {
  renderAuthBanner();
  renderHeader();
  renderHealth();
  renderFlags();
  renderSessionAndBudget();
  renderMcpTools();
  renderScopeCard();
  renderPhaseBanner();
  renderMessages();
  renderApprovalDock();
  renderComposer();
  renderLogsBadge();
  if (els.logsModal && !els.logsModal.hidden) {
    renderLogsModal();
  }
}
