import {
  MAX_ASSETS,
  MAX_CHECKS,
  normalizeChatAssessmentEvent,
  sanitizeNonSecretUrl,
} from "./assessment_helpers.js";
import {
  POLL_INTERVAL_HIDDEN_MS,
  POLL_INTERVAL_VISIBLE_MS,
  SSE_CONNECT_TIMEOUT_MS,
  SSE_HEARTBEAT_TIMEOUT_MS,
  SSE_TRANSIENT_BACKOFF_MS,
} from "./constants.js";
import {
  buildApiHeaders,
  captureCsrfToken,
  clearAuthTokens,
  getAuthToken,
  isCookielessMode,
  openFetchSseConnection,
  readJsonResponse,
  requestAuthTokenFromTabs,
  setCookielessMode,
  setMemoryAuthToken,
  subscribeTabAssessmentEvents,
  verifyCookieRejection,
} from "./transport.js";

/**
 * Create the live SSE/BroadcastChannel sync, watchdog, auth recovery, and lifecycle controller
 * for the standalone /assessment page.
 * @param {object} ctx
 * @returns {{cleanup: () => void, syncReady: Promise<void>, handleAuthError: (detail?: string) => void, isUnloading: () => boolean}}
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
}) {
  const seenChatRunIds = new Set();
  const seenStartedRunIds = new Set();
  let sseHandle = null;
  let sseRetryTimer = null;
  let sseWatchdogTimer = null;
  let sseHeartbeatTimer = null;
  let sseConnected = false;
  let sseTransientRetries = 0;
  let sseUnloading = false;
  let authBannerVisible = false;
  let attemptedTabRecovery = false;
  let unsubscribeTabSync = null;
  let pollTimer = null;
  let pollActive = false;
  let pollInFlight = false;
  let lastPollStateSeq = 0;
  let lastPollAt = 0;

  const showAuthBanner = (detail = "") => {
    authBannerVisible = true;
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

  const clearSseWatchdogs = () => {
    if (sseWatchdogTimer !== null) {
      clearTimeout(sseWatchdogTimer);
      sseWatchdogTimer = null;
    }
    if (sseHeartbeatTimer !== null) {
      clearTimeout(sseHeartbeatTimer);
      sseHeartbeatTimer = null;
    }
  };

  const stopAssessmentPolling = () => {
    pollActive = false;
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  };

  const closeAssessmentSse = () => {
    sseConnected = false;
    clearSseWatchdogs();
    if (sseRetryTimer !== null) {
      clearTimeout(sseRetryTimer);
      sseRetryTimer = null;
    }
    if (sseHandle) {
      try {
        sseHandle.close();
      } catch (_) {
        /* ignore */
      }
      sseHandle = null;
    }
  };

  const handleAuthError = (detail = "") => {
    clearAuthTokens();
    stopAssessmentPolling();
    closeAssessmentSse();
    showAuthBanner(
      detail ||
        "Сессионный токен недействителен или cookie заблокированы. Откройте ссылку из терминала или введите токен:"
    );
  };

  const tryRecoverTabToken = async () => {
    if (attemptedTabRecovery) return "";
    attemptedTabRecovery = true;
    const tok = await requestAuthTokenFromTabs({ timeoutMs: 200 });
    if (tok) {
      setMemoryAuthToken(tok, { persist: false });
      return tok;
    }
    return "";
  };

  const recordChatAssessment = (payload) => {
    if (payload.status === "cancelled" || payload.cancelled === true) {
      const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
      if (runId) {
        if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
        seenChatRunIds.add(runId);
      }
      message("sync", "Проверка из чата отменена.", false);
      return;
    }
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    if (runId && seenChatRunIds.has(runId)) return;
    if (runId) {
      if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
      seenChatRunIds.add(runId);
    }
    const normalized = normalizeChatAssessmentEvent(payload);
    if (!normalized) return;

    if (normalized.outcomes.length === 0 && normalized.findings.length === 0) {
      const errNote = payload.error ? `: ${payload.error}` : "";
      message(
        "sync",
        `Проверка из чата завершена (${payload.status || "error"})${errNote}.`,
        payload.status === "error"
      );
      return;
    }

    const report = getReport();
    const assetId = getAssetId();
    let targetAsset = normalized.url
      ? report.assets.find((a) => {
          try {
            return (
              /^https?:\/\//i.test(a?.name || "") &&
              new URL(a.name).origin.toLowerCase() === normalized.origin.toLowerCase()
            );
          } catch {
            return false;
          }
        }) ||
        report.assets.find((a) => {
          try {
            const parsed = new URL(normalized.url);
            const cleaned = String(a?.name || "").trim().toLowerCase().replace(/\/+$/, "");
            return cleaned === parsed.host.toLowerCase() || (!parsed.port && cleaned === parsed.hostname.toLowerCase());
          } catch {
            return false;
          }
        })
      : report.assets.find((item) => item.id === assetId) || null;

    let createdAsset = false;
    if (!targetAsset) {
      if (report.assets.length >= MAX_ASSETS) {
        message("sync", `Результаты чата не записаны: достигнут лимит активов (${MAX_ASSETS}).`, true);
        return;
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
      message("sync", error.message, true);
      return;
    }

    if (report.checks.length >= MAX_CHECKS) {
      message("sync", `История проверок заполнена (${MAX_CHECKS}).`, true);
      save();
      render();
      return;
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
      selectAsset(targetAsset.id);
    }
    save();
    render();
    message(
      "sync",
      `Синхронизация из чата (${targetAsset.name}): запросов ${normalized.requests}, срабатываний ${normalized.findings.length}, новых находок ${added}.`
    );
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
    if (eventName === "assessment_finished") {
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

  const getAssessmentPollDelay = () =>
    typeof document !== "undefined" && document.hidden
      ? POLL_INTERVAL_HIDDEN_MS
      : POLL_INTERVAL_VISIBLE_MS;

  const pollAssessmentOnce = async () => {
    if (sseUnloading || authBannerVisible || pollInFlight) return;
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
      if (sseUnloading || authBannerVisible) return;
      if (res.status === 401 || res.status === 403) {
        const recovered = await tryRecoverTabToken();
        if (sseUnloading) return;
        if (recovered) {
          connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
        } else {
          handleAuthError();
        }
        return;
      }
      const { data } = await readJsonResponse(res);
      if (!res.ok || !data || typeof data !== "object") return;
      captureCsrfToken(data);
      const seq = Number(data.state_seq);
      if (Number.isFinite(seq) && seq > 0) {
        lastPollStateSeq = seq;
      }
      if (!data.unchanged && data.scope && typeof data.scope === "object" && el("scope-viewer")?.open) {
        renderScopeViewer(data.scope);
      }
    } catch (_) {
      lastPollAt = Date.now();
    } finally {
      pollInFlight = false;
    }
  };

  const scheduleNextAssessmentPoll = (delayMs = getAssessmentPollDelay()) => {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (!pollActive || sseUnloading || authBannerVisible) return;
    pollTimer = setTimeout(async () => {
      pollTimer = null;
      if (!pollActive || sseUnloading || authBannerVisible) return;
      await pollAssessmentOnce();
      if (pollActive && !sseUnloading && !authBannerVisible) {
        scheduleNextAssessmentPoll(getAssessmentPollDelay());
      }
    }, delayMs);
  };

  const startAssessmentPolling = ({ immediate = false } = {}) => {
    if (sseUnloading || authBannerVisible) return;
    const wasActive = pollActive;
    pollActive = true;
    if (immediate) {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
      void pollAssessmentOnce().then(() => {
        if (pollActive && !sseUnloading && !authBannerVisible) {
          scheduleNextAssessmentPoll(getAssessmentPollDelay());
        }
      });
      return;
    }
    if (!wasActive || pollTimer === null) {
      scheduleNextAssessmentPoll(getAssessmentPollDelay());
    }
  };

  const scheduleSseReconnect = ({ forceHeaderAuth = false, fallbackImmediate = false } = {}) => {
    if (sseUnloading || authBannerVisible || sseRetryTimer !== null) return;
    const inBackoffExhausted = sseTransientRetries >= SSE_TRANSIENT_BACKOFF_MS.length;
    const delay = inBackoffExhausted
      ? 4000
      : SSE_TRANSIENT_BACKOFF_MS[sseTransientRetries++];
    if (inBackoffExhausted || fallbackImmediate) {
      startAssessmentPolling({ immediate: fallbackImmediate || Date.now() - lastPollAt >= 800 });
    }
    sseRetryTimer = setTimeout(() => {
      sseRetryTimer = null;
      if (!sseUnloading && !authBannerVisible) {
        connectAssessmentSse({ forceHeaderAuth: forceHeaderAuth || isCookielessMode() });
      }
    }, delay);
  };

  const resetHeartbeatWatchdog = (handle, useFetchAuth) => {
    if (sseHeartbeatTimer !== null) {
      clearTimeout(sseHeartbeatTimer);
      sseHeartbeatTimer = null;
    }
    if (sseHandle !== handle || sseUnloading) return;
    sseHeartbeatTimer = setTimeout(() => {
      sseHeartbeatTimer = null;
      if (sseHandle !== handle || sseUnloading) return;
      closeAssessmentSse();
      scheduleSseReconnect({
        forceHeaderAuth: useFetchAuth || isCookielessMode(),
        fallbackImmediate: true,
      });
    }, SSE_HEARTBEAT_TIMEOUT_MS);
  };

  const markAssessmentSseActivity = (handle, useFetchAuth) => {
    if (sseHandle !== handle || sseUnloading) return;
    sseConnected = true;
    sseTransientRetries = 0;
    attemptedTabRecovery = false;
    stopAssessmentPolling();
    if (sseWatchdogTimer !== null) {
      clearTimeout(sseWatchdogTimer);
      sseWatchdogTimer = null;
    }
    hideAuthBanner();
    resetHeartbeatWatchdog(handle, useFetchAuth);
  };

  const connectAssessmentSse = ({ forceHeaderAuth = false } = {}) => {
    if (sseUnloading) return;
    closeAssessmentSse();
    const token = getAuthToken();
    const useFetchStream = Boolean(token && (forceHeaderAuth || isCookielessMode()));

    if (useFetchStream) {
      const abortCtrl = new AbortController();
      const handle = {
        close() {
          abortCtrl.abort();
        },
      };
      sseHandle = handle;
      sseWatchdogTimer = setTimeout(() => {
        sseWatchdogTimer = null;
        if (sseHandle !== handle || sseConnected || sseUnloading) return;
        closeAssessmentSse();
        scheduleSseReconnect({ forceHeaderAuth: true, fallbackImmediate: true });
      }, SSE_CONNECT_TIMEOUT_MS);
      openFetchSseConnection({
        path: "/api/events",
        signal: abortCtrl.signal,
        shouldContinue: () => sseHandle === handle && !sseUnloading && !abortCtrl.signal.aborted,
        onOpen: () => markAssessmentSseActivity(handle, true),
        onComment: () => markAssessmentSseActivity(handle, true),
        onEvent: (eventName, rawData) => {
          if (sseHandle !== handle) return;
          markAssessmentSseActivity(handle, true);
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
          if (eventName === "assessment_started" || eventName === "assessment_finished" || eventName === "scope") {
            try {
              handleSyncEvent(eventName, JSON.parse(rawData));
            } catch (_) {
              /* ignore */
            }
          }
        },
        onUnauthorized: async () => {
          if (sseHandle !== handle || sseUnloading) return;
          const recovered = await tryRecoverTabToken();
          if (sseHandle !== handle || sseUnloading) return;
          if (recovered) {
            connectAssessmentSse({ forceHeaderAuth: true });
          } else {
            handleAuthError();
          }
        },
        onFallback: () => {
          if (sseHandle === handle) {
            closeAssessmentSse();
            scheduleSseReconnect({ forceHeaderAuth: true, fallbackImmediate: true });
          }
        },
        onDisconnect: () => {
          if (sseHandle === handle) {
            closeAssessmentSse();
            scheduleSseReconnect({ forceHeaderAuth: true });
          }
        },
      });
      return;
    }

    if (typeof EventSource !== "function") {
      startAssessmentPolling({ immediate: true });
      return;
    }
    const source = new EventSource("/api/events");
    const handle = {
      close() {
        source.onerror = null;
        source.close();
      },
    };
    sseHandle = handle;
    sseWatchdogTimer = setTimeout(() => {
      sseWatchdogTimer = null;
      if (sseHandle !== handle || sseConnected || sseUnloading) return;
      closeAssessmentSse();
      scheduleSseReconnect({ forceHeaderAuth: false, fallbackImmediate: true });
    }, SSE_CONNECT_TIMEOUT_MS);
    source.addEventListener("open", () => markAssessmentSseActivity(handle, false));
    for (const evName of ["snapshot", "state"]) {
      source.addEventListener(evName, (ev) => {
        if (sseHandle !== handle) return;
        markAssessmentSseActivity(handle, false);
        try {
          const parsed = JSON.parse(ev.data);
          captureCsrfToken(parsed);
          const seq = Number(parsed?.state_seq);
          if (Number.isFinite(seq) && seq > 0) lastPollStateSeq = seq;
        } catch (_) {
          /* ignore */
        }
      });
    }
    source.addEventListener("heartbeat", () => markAssessmentSseActivity(handle, false));
    source.addEventListener("resync", () => {
      if (sseHandle !== handle) return;
      markAssessmentSseActivity(handle, false);
      void loadAssessmentCatalog();
      if (el("scope-viewer")?.open) void loadScopeViewer({ quiet: true });
    });
    for (const evName of ["assessment_started", "assessment_finished", "scope"]) {
      source.addEventListener(evName, (ev) => {
        if (sseHandle !== handle) return;
        markAssessmentSseActivity(handle, false);
        try {
          handleSyncEvent(evName, JSON.parse(ev.data));
        } catch (_) {
          /* ignore */
        }
      });
    }
    source.onerror = async () => {
      if (sseHandle !== handle || sseUnloading) return;
      closeAssessmentSse();
      const check = await verifyCookieRejection();
      if (sseUnloading) return;
      if (check.rejected) {
        setCookielessMode(true);
        const existing = getAuthToken();
        const recovered = existing || (await tryRecoverTabToken());
        if (sseUnloading) return;
        if (recovered) {
          if (existing) setMemoryAuthToken(existing, { persist: true });
          connectAssessmentSse({ forceHeaderAuth: true });
        } else {
          handleAuthError();
        }
        return;
      }
      scheduleSseReconnect({ forceHeaderAuth: false });
    };
  };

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
    stopAssessmentPolling();
    closeAssessmentSse();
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
      if (pollActive) {
        scheduleNextAssessmentPoll(POLL_INTERVAL_HIDDEN_MS);
      }
      return;
    }
    if (pollActive) {
      startAssessmentPolling({ immediate: Date.now() - lastPollAt >= 800 });
    }
    if (enableLiveSync && !sseHandle && !sseRetryTimer) {
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
    }
  };
  const cleanup = () => {
    onPageHide();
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
    isUnloading: () => sseUnloading,
  };
}
