import {
  MAX_ASSETS,
  MAX_CHECKS,
  findMatchingAsset,
  formatAssessmentProgressText,
  normalizeChatAssessmentEvent,
  sanitizeNonSecretUrl,
} from "./assessment_helpers.js";
import { createSseSyncClient, ensureCookielessTabToken } from "./sse_client.js";
import {
  buildApiHeaders,
  buildAuthorizedHeaders,
  captureCsrfToken,
  clearAuthTokens,
  getAuthToken,
  isCookielessMode,
  readJsonResponse,
  recoverCookieRejectionAuth,
  requestAuthTokenFromTabs,
  requestJsonWithSessionError,
  setCookielessMode,
  setMemoryAuthToken,
  subscribeTabAssessmentEvents,
} from "./transport.js";

/**
 * Create the live SSE/BroadcastChannel sync, watchdog, auth recovery, and lifecycle controller
 * for the standalone /assessment page.
 * @param {object} ctx
 * @returns {{cleanup: () => void, syncReady: Promise<void>, handleAuthError: (detail?: string) => void, importChatAssessments: () => Promise<number>, isUnloading: () => boolean}}
 */
export function createAssessmentSyncController({
  el,
  enableLiveSync,
  getReport,
  getAssetId,
  selectAsset,
  addFindings,
  save,
  render,
  message,
  loadAssessmentCatalog,
  loadScopeViewer,
  renderScopeViewer,
  isBusy,
  onProgress = null,
}) {
  const seenChatRunIds = new Set();
  const seenStartedRunIds = new Set();
  const seenProgressKeyByRun = new Map();
  const seenProgressSeqByRun = new Map();
  let sseUnloading = false;
  let authBannerVisible = false;
  let attemptedTabRecovery = false;
  let unsubscribeTabSync = null;
  let pollInFlight = false;
  let lastPollStateSeq = 0;
  let lastPollAt = 0;
  const connection = el("connection");
  const reconnect = el("reconnect");
  const statusText = {
    connecting: "Подключение…",
    connected: "Синхронизация включена",
    fallback: "Периодическое обновление",
    disconnected: "Нет связи с сервером",
  };
  function showConnectionStatus(status) {
    if (!connection || !enableLiveSync || sseUnloading || authBannerVisible) return;
    connection.hidden = false;
    if (connection.dataset.status === status) return;
    connection.dataset.status = status;
    el("connection-status").textContent = statusText[status];
    reconnect.hidden = status !== "fallback" && status !== "disconnected";
  }

  const showAuthBanner = (detail = "") => {
    authBannerVisible = true;
    if (connection) connection.hidden = true;
    const banner = el("auth-banner");
    if (banner) banner.hidden = false;
    const detailEl = el("auth-detail");
    if (detailEl && detail) detailEl.textContent = detail;
  };

  const hideAuthBanner = () => {
    authBannerVisible = false;
    const banner = el("auth-banner");
    if (banner) banner.hidden = true;
  };

  let resetSyncClient = () => {};

  const handleAuthError = (detail = "") => {
    clearAuthTokens();
    resetSyncClient();
    showAuthBanner(
      detail ||
        "Сессионный токен недействителен или cookie заблокированы. Откройте ссылку из терминала или введите токен:"
    );
  };

  const tryRecoverTabToken = async () => {
    if (attemptedTabRecovery) return "";
    attemptedTabRecovery = true;
    return ensureCookielessTabToken({
      isCookieless: () => true,
      getToken: () => "",
      requestTabToken: requestAuthTokenFromTabs,
      setToken: setMemoryAuthToken,
      isAborted: () => sseUnloading,
      timeoutMs: 200,
    });
  };

  const recordChatAssessment = (payload, { quiet = false } = {}) => {
    if (payload.status === "cancelled" || payload.cancelled === true) {
      const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
      if (runId) {
        if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
        seenChatRunIds.add(runId);
      }
      if (!quiet) message("sync", "Проверка из чата отменена.", false);
      return false;
    }
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    if (runId && seenChatRunIds.has(runId)) return false;
    if (runId) {
      if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
      seenChatRunIds.add(runId);
    }
    const normalized = normalizeChatAssessmentEvent(payload);
    if (!normalized) return false;

    if (normalized.outcomes.length === 0 && normalized.findings.length === 0) {
      if (!quiet) {
        const errNote = payload.error ? `: ${payload.error}` : "";
        message(
          "sync",
          `Проверка из чата завершена (${payload.status || "error"})${errNote}.`,
          payload.status === "error"
        );
      }
      return false;
    }

    const report = getReport();
    const assetId = getAssetId();
    let targetAsset = normalized.url
      ? findMatchingAsset(report.assets, normalized.url, assetId)
      : report.assets.find((item) => item.id === assetId) || null;

    let createdAsset = false;
    if (!targetAsset) {
      if (report.assets.length >= MAX_ASSETS) {
        if (!quiet) message("sync", `Результаты чата не записаны: достигнут лимит активов (${MAX_ASSETS}).`, true);
        return false;
      }
      targetAsset = {
        id: crypto.randomUUID(),
        name: (normalized.origin || "chat-target").slice(0, 160),
        scope: "Добавлен автоматически из чата",
      };
      report.assets.push(targetAsset);
      createdAsset = true;
    }

    let added = 0;
    try {
      added = addFindings(normalized.findings, targetAsset.id, "active");
    } catch (error) {
      if (!quiet) message("sync", error.message, true);
      return false;
    }

    if (report.checks.length >= MAX_CHECKS) {
      if (!quiet) message("sync", `История проверок заполнена (${MAX_CHECKS}).`, true);
      save();
      render();
      return false;
    }

    report.checks.push({
      assetId: targetAsset.id,
      kind: "active",
      at: normalized.at,
      count: normalized.findings.length,
      summary: normalized.summary,
      outcomes: normalized.outcomes,
      ...(normalized.method ? { method: normalized.method } : {}),
      ...(normalized.comparison ? { comparison: normalized.comparison } : {}),
      ...(normalized.spec_summary ? { spec_summary: normalized.spec_summary } : {}),
    });
    if (!assetId || (createdAsset && !report.assets.some((item) => item.id === assetId))) {
      selectAsset(targetAsset.id, { resetInputs: false });
    }
    save();
    render();
    if (!quiet) {
      message(
        "sync",
        `Синхронизация из чата (${targetAsset.name}): запросов ${normalized.requests}, срабатываний ${normalized.findings.length}, новых находок ${added}.`
      );
    }
    return true;
  };

  let importChatInFlight = false;
  const parseToolJson = (raw) => {
    if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw;
    if (typeof raw !== "string" || !raw.trim().startsWith("{")) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  };
  const toIsoTimestamp = (rawTs) => {
    if (typeof rawTs === "string" && rawTs.trim()) return rawTs.trim();
    if (typeof rawTs === "number" && Number.isFinite(rawTs)) {
      const ms = rawTs > 1e12 ? rawTs : rawTs * 1000;
      return new Date(ms).toISOString();
    }
    return undefined;
  };
  const importChatAssessments = async () => {
    if (sseUnloading || importChatInFlight || isBusy()) return 0;
    const btn = el("import-chat");
    importChatInFlight = true;
    if (btn) btn.disabled = true;
    message("sync", "Загрузка проверок из истории чата…");
    try {
      const stateData = await requestJsonWithSessionError("/api/state", {
        method: "GET",
        credentials: "same-origin",
        headers: buildAuthorizedHeaders({}, { includeCsrf: false }),
      });
      if (sseUnloading) return 0;
      if (isBusy()) {
        message("sync", "Импорт отложен. Повторите его после завершения текущей операции.", true);
        return 0;
      }
      captureCsrfToken(stateData);
      const msgs = Array.isArray(stateData?.messages) ? stateData.messages : [];
      const callArgsById = new Map();
      for (const m of msgs) {
        if (!m || typeof m !== "object" || !Array.isArray(m.tool_calls)) continue;
        for (const tc of m.tool_calls) {
          const fn = tc?.function || tc;
          if (fn?.name !== "assessment_run") continue;
          const args = parseToolJson(fn?.arguments);
          if (tc?.id && args) callArgsById.set(String(tc.id), args);
        }
      }
      const existingCheckKeys = new Set(
        (getReport().checks || []).map((c) => `${c?.at || ""}|${c?.summary || ""}`)
      );
      let importedCount = 0;
      for (const m of msgs) {
        if (!m || m.role !== "tool" || m.name !== "assessment_run") continue;
        const resultObj = parseToolJson(m.content);
        if (!resultObj || resultObj.cancelled === true || resultObj.status === "cancelled") continue;
        const args = parseToolJson(m.arguments) || (m.tool_call_id ? callArgsById.get(String(m.tool_call_id)) : null) || {};
        const merged = {
          ...args,
          ...resultObj,
          source: "chat",
          run_id: resultObj.run_id || m.tool_call_id || m.id || "",
          ...(toIsoTimestamp(resultObj.timestamp || m.ts || m.timestamp)
            ? { timestamp: toIsoTimestamp(resultObj.timestamp || m.ts || m.timestamp) }
            : {}),
        };
        const preview = normalizeChatAssessmentEvent(merged);
        if (!preview) continue;
        const dedupKey = `${preview.at}|${preview.summary}`;
        if (existingCheckKeys.has(dedupKey)) continue;
        if (recordChatAssessment(merged, { quiet: true })) {
          existingCheckKeys.add(dedupKey);
          importedCount += 1;
        }
      }
      message(
        "sync",
        importedCount > 0
          ? `Импортировано проверок из чата: ${importedCount}.`
          : "Новых проверок из чата в текущей истории не найдено."
      );
      return importedCount;
    } catch (error) {
      if (!sseUnloading) {
        message("sync", error.message, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
      return 0;
    } finally {
      importChatInFlight = false;
      if (btn) btn.disabled = isBusy();
    }
  };

  const handleSyncEvent = (eventName, payload) => {
    if (!payload || typeof payload !== "object") return;
    if (eventName === "scope" && el("scope-viewer")?.open) {
      const scopeDoc = payload.scope && typeof payload.scope === "object" ? payload.scope : payload;
      if (typeof scopeDoc.content === "string") {
        renderScopeViewer(scopeDoc);
      }
      return;
    }
    if (payload.source !== "chat" && payload.source !== "ui") return;
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    const safeUrl = typeof payload.url === "string" ? sanitizeNonSecretUrl(payload.url) : "";
    const modeLabel = payload.mode ? ` (${payload.mode})` : "";
    const urlLabel = safeUrl ? `: ${safeUrl}` : "";

    if (eventName === "assessment_started") {
      if (runId) {
        if (seenStartedRunIds.has(runId)) return;
        if (seenStartedRunIds.size >= 500) seenStartedRunIds.clear();
        seenStartedRunIds.add(runId);
      }
      if (payload.source === "chat") {
        message("sync", `Чат запустил проверку${modeLabel}${urlLabel}…`);
      } else if (!isBusy()) {
        message("sync", `Другая вкладка запустила проверку${modeLabel}${urlLabel}…`);
      }
      return;
    }
    if (eventName === "assessment_progress") {
      if (runId) {
        const seq = Number(payload.state_seq);
        if (Number.isFinite(seq) && seq > 0) {
          const prevSeq = seenProgressSeqByRun.get(runId) || 0;
          if (seq < prevSeq) return;
          seenProgressSeqByRun.set(runId, seq);
        }
        const sig = [
          Number(payload.completed) || 0,
          Number(payload.total) || 0,
          Number(payload.requests) || 0,
          Number(payload.findings_count) || 0,
          typeof payload.check === "string" ? payload.check : "",
          typeof payload.check_status === "string" ? payload.check_status : "",
        ].join("|");
        if (seenProgressKeyByRun.get(runId) === sig) return;
        if (seenProgressKeyByRun.size >= 500) {
          seenProgressKeyByRun.clear();
          seenProgressSeqByRun.clear();
        }
        seenProgressKeyByRun.set(runId, sig);
      }
      const progressSummary = formatAssessmentProgressText(payload, { includeMode: true });
      onProgress?.({ ...payload, summary: progressSummary, finished: false });
      if (payload.source === "chat") {
        message("sync", `Чат выполняет проверку${urlLabel}: ${progressSummary || "выполняется…"}`);
      } else if (!isBusy()) {
        message("sync", `Другая вкладка выполняет проверку${urlLabel}: ${progressSummary || "выполняется…"}`);
      }
      return;
    }
    if (eventName === "assessment_finished") {
      if (runId) {
        seenProgressKeyByRun.delete(runId);
        seenProgressSeqByRun.delete(runId);
      }
      onProgress?.({ ...payload, finished: true });
      if (payload.source === "chat") {
        recordChatAssessment(payload);
      } else if (!isBusy()) {
        const cancelled = payload.status === "cancelled" || payload.cancelled === true;
        message(
          "sync",
          cancelled
            ? "Проверка в другой вкладке отменена."
            : `Проверка в другой вкладке завершена${modeLabel}${urlLabel}.`
        );
      }
    }
  };

  const pollAssessmentOnce = async () => {
    if (sseUnloading || authBannerVisible || pollInFlight) return false;
    pollInFlight = true;
    try {
      const path =
        lastPollStateSeq > 0
          ? `/api/state?since_seq=${encodeURIComponent(lastPollStateSeq)}`
          : "/api/state";
      const res = await fetch(path, {
        method: "GET",
        credentials: "same-origin",
        headers: buildApiHeaders({}, { includeAuth: true, includeCsrf: false }),
      });
      lastPollAt = Date.now();
      if (sseUnloading || authBannerVisible) return false;
      if (res.status === 401 || res.status === 403) {
        const recovered = await tryRecoverTabToken();
        if (sseUnloading) return false;
        if (recovered) {
          connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
        } else {
          handleAuthError();
        }
        return false;
      }
      const { data } = await readJsonResponse(res);
      if (!res.ok || !data || typeof data !== "object") return false;
      captureCsrfToken(data);
      const seq = Number(data.state_seq);
      if (Number.isFinite(seq) && seq > 0) {
        lastPollStateSeq = seq;
      }
      if (!data.unchanged && data.scope && typeof data.scope === "object" && el("scope-viewer")?.open) {
        renderScopeViewer(data.scope);
      }
      return true;
    } catch (_) {
      lastPollAt = Date.now();
      return false;
    } finally {
      pollInFlight = false;
    }
  };

  const sseClient = createSseSyncClient({
    path: "/api/events",
    events: [
      "snapshot",
      "state",
      "heartbeat",
      "resync",
      "assessment_started",
      "assessment_progress",
      "assessment_finished",
      "scope",
    ],
    steadyRetryIntervalMs: 4000,
    exhaustBackoffOnFallback: false,
    shouldRun: () => !sseUnloading && !authBannerVisible,
    getToken: getAuthToken,
    isCookieless: isCookielessMode,
    buildSseHeaders: () =>
      buildApiHeaders({ Accept: "text/event-stream", "Cache-Control": "no-cache" }, { includeAuth: true, includeCsrf: false }),
    pollOnce: async () => {
      const ok = await pollAssessmentOnce();
      if (sseClient.isPolling() && !sseClient.isConnected()) {
        showConnectionStatus(ok ? "fallback" : "disconnected");
      }
      return ok;
    },
    onStatusChange: showConnectionStatus,
    isPollInFlight: () => pollInFlight,
    shouldImmediateFallbackFetch: (checkStateNow) =>
      Boolean(checkStateNow) || Date.now() - lastPollAt >= 800,
    onBeforeConnectedEvent: ({ useFetchStream }) => {
      if (!useFetchStream && isCookielessMode()) {
        setCookielessMode(false);
      }
      attemptedTabRecovery = false;
      hideAuthBanner();
    },
    onEvent: (eventName, rawData) => {
      if (eventName === "snapshot" || eventName === "state") {
        try {
          const parsed = JSON.parse(rawData);
          captureCsrfToken(parsed);
          const seq = Number(parsed?.state_seq);
          if (Number.isFinite(seq) && seq > 0) lastPollStateSeq = seq;
        } catch (_) {
          /* ignore */
        }
        return;
      }
      if (eventName === "resync") {
        void loadAssessmentCatalog();
        if (el("scope-viewer")?.open) void loadScopeViewer({ quiet: true });
        return;
      }
      if (
        eventName === "assessment_started" ||
        eventName === "assessment_progress" ||
        eventName === "assessment_finished" ||
        eventName === "scope"
      ) {
        try {
          handleSyncEvent(eventName, JSON.parse(rawData));
        } catch (_) {
          /* ignore */
        }
      }
    },
    onUnauthorizedFetch: async () => {
      const recovered = await tryRecoverTabToken();
      if (sseUnloading) return;
      if (recovered) {
        connectAssessmentSse({ forceHeaderAuth: true });
      } else {
        handleAuthError();
      }
    },
    onSourceErrorBeforeConnect: async () => {
      const recovery = await recoverCookieRejectionAuth({
        timeoutMs: 200,
        recoverTabToken: tryRecoverTabToken,
      });
      if (sseUnloading) return true;
      if (recovery.rejected) {
        if (recovery.token) {
          connectAssessmentSse({ forceHeaderAuth: true });
        } else {
          handleAuthError();
        }
        return true;
      }
      return false;
    },
  });

  resetSyncClient = () => sseClient.reset();

  function connectAssessmentSse({ forceHeaderAuth = false } = {}) {
    sseClient.connect({ forceHeaderAuth });
  }

  const reconnectNow = () => {
    if (!enableLiveSync || sseUnloading || authBannerVisible || reconnect.hidden) return;
    sseClient.reset();
    connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
  };
  reconnect?.addEventListener("click", reconnectNow);

  el("reauth-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = el("reauth-token-input");
    const raw = String(input?.value || "").trim();
    if (!raw) {
      showAuthBanner("Введите токен авторизации из терминала.");
      input?.focus?.();
      return;
    }
    const submitBtn = el("reauth-submit");
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await fetch("/api/state", {
        method: "GET",
        credentials: "same-origin",
        headers: buildApiHeaders({ "X-Qwen-Token": raw }, { includeAuth: false, includeCsrf: false }),
      });
      const { data } = await readJsonResponse(res);
      if (!res.ok) {
        if (res.status === 401 || res.status === 403) {
          handleAuthError("Неверный токен авторизации (403). Проверьте токен из терминала.");
          return;
        }
        showAuthBanner(`Ошибка проверки токена: HTTP ${res.status}`);
        return;
      }
      setMemoryAuthToken(raw, { persist: isCookielessMode() });
      captureCsrfToken(data);
      if (input) input.value = "";
      attemptedTabRecovery = false;
      hideAuthBanner();
      connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
      void loadAssessmentCatalog();
      if (el("scope-viewer")?.open) {
        void loadScopeViewer({ quiet: true });
      }
    } catch (err) {
      showAuthBanner(`Не удалось связаться с сервером: ${err.message}`);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  const onPageHide = () => {
    sseUnloading = true;
    sseClient.reset();
  };
  const onPageShow = (ev) => {
    if (ev?.persisted || sseUnloading) {
      sseUnloading = false;
      attemptedTabRecovery = false;
      if (enableLiveSync && !authBannerVisible) {
        if (typeof unsubscribeTabSync !== "function") {
          unsubscribeTabSync = subscribeTabAssessmentEvents(handleSyncEvent);
        }
        connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
        void loadAssessmentCatalog();
        if (el("scope-viewer")?.open) {
          void loadScopeViewer({ quiet: true });
        }
      }
    }
  };
  const onVisibilityChange = () => {
    if (sseUnloading || authBannerVisible || typeof document === "undefined") return;
    if (document.hidden) {
      if (sseClient.isPolling()) {
        sseClient.scheduleNextPoll(sseClient.getPollIntervalMs());
      }
      return;
    }
    if (sseClient.isPolling()) {
      sseClient.startPolling({ immediate: Date.now() - lastPollAt >= 800 });
    }
    if (enableLiveSync && !sseClient.hasActiveSource() && !sseUnloading && !authBannerVisible) {
      sseClient.clearRetryTimer();
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
    }
  };
  const cleanup = () => {
    onPageHide();
    reconnect?.removeEventListener("click", reconnectNow);
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
    }
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", onVisibilityChange);
    }
    if (typeof unsubscribeTabSync === "function") {
      unsubscribeTabSync();
      unsubscribeTabSync = null;
    }
  };

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", onVisibilityChange);
  }

  let syncReady = Promise.resolve();
  if (enableLiveSync) {
    unsubscribeTabSync = subscribeTabAssessmentEvents(handleSyncEvent);
    syncReady = (async () => {
      if (sseUnloading) return;
      if (isCookielessMode() && !getAuthToken()) {
        const tok = await tryRecoverTabToken();
        if (sseUnloading) return;
        if (!tok) {
          showAuthBanner(
            "Сессионный токен не найден в текущей вкладке. Введите токен из терминала или откройте рабочую область по ссылке запуска:"
          );
          return;
        }
      }
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
      void loadAssessmentCatalog();
    })();
  }

  return {
    cleanup,
    syncReady,
    handleAuthError,
    importChatAssessments,
    isUnloading: () => sseUnloading,
  };
}
