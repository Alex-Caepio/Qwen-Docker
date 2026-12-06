import {
  DEFAULT_STATE,
  POLL_INTERVAL_HIDDEN_MS,
  POLL_INTERVAL_VISIBLE_MS,
  SSE_CONNECT_TIMEOUT_MS,
  SSE_HEARTBEAT_TIMEOUT_MS,
  SSE_RETRY_INTERVAL_MS,
  TOKEN_STORAGE_KEY,
} from "./constants.js";
import { els } from "./dom.js";
import { showToast } from "./utils.js";
import { applyState, appendLog, normalizeHealth, store } from "./state.js";

let memoryAuthToken = "";
let memoryCsrfToken = "";
let cookielessMode = false;
let authInvalidated = false;

let sseSource = null;
let sseStatus = "connecting"; // connecting | connected | fallback | disconnected
let sseConnected = false;
let sseWatchdogId = null;
let sseHeartbeatTimerId = null;
let sseRetryTimerId = null;
let initialFetchBackupTimerId = null;
let pollTimerId = null;
let pollActive = false;
let stateFetchInFlight = false;
let lastStateOk = null;
let lastStateFetchAt = 0;
let isPageUnloading = false;

const transportCallbacks = {
  onAssistantDelta: () => {},
  onRenderHealth: () => {},
  onRenderFlags: () => {},
  onRenderMessages: () => {},
  onRenderScopeCard: () => {},
  onRenderCaidoLoginModal: () => {},
  onCancelStreamingFlush: () => {},
};

export function registerTransportCallbacks(nextCallbacks) {
  Object.assign(transportCallbacks, nextCallbacks);
}

function clearSessionStorageToken() {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch (_) {
    /* ignore storage errors */
  }
}

function persistCookielessToken(token) {
  if (!token || !cookielessMode) return;
  try {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch (_) {
    /* ignore storage errors */
  }
}

export function initAuthToken() {
  cookielessMode = typeof navigator !== "undefined" && navigator.cookieEnabled === false;

  let urlToken = "";
  try {
    const params = new URLSearchParams(window.location.search);
    urlToken = params.get("token") || "";
    if (urlToken) {
      params.delete("token");
      const qs = params.toString();
      const cleanUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash || ""}`;
      if (typeof window.history?.replaceState === "function") {
        window.history.replaceState(null, "", cleanUrl);
      }
    }
  } catch (_) {
    /* ignore URL parse errors */
  }

  if (urlToken) {
    memoryAuthToken = urlToken;
    if (cookielessMode) {
      persistCookielessToken(urlToken);
    } else {
      clearSessionStorageToken();
    }
    return;
  }

  if (cookielessMode) {
    try {
      const saved = sessionStorage.getItem(TOKEN_STORAGE_KEY);
      if (saved) memoryAuthToken = saved;
    } catch (_) {
      /* ignore storage errors */
    }
  } else {
    clearSessionStorageToken();
  }
}

export function getAuthToken() {
  if (memoryAuthToken) return memoryAuthToken;
  if (cookielessMode) {
    try {
      const saved = sessionStorage.getItem(TOKEN_STORAGE_KEY);
      if (saved) return saved;
    } catch (_) {
      /* ignore storage errors */
    }
  }
  return "";
}

export function getCsrfToken() {
  return memoryCsrfToken;
}

export function buildApiHeaders(extra = {}, { includeAuth = true, includeCsrf = false } = {}) {
  const headers = { Accept: "application/json", ...extra };
  if (includeAuth) {
    const token = getAuthToken();
    if (token) {
      headers["X-Qwen-Token"] = token;
    }
  }
  if (includeCsrf && memoryCsrfToken) {
    headers["X-Qwen-CSRF"] = memoryCsrfToken;
  }
  return headers;
}

function buildApiError(res, data, text) {
  const detail = data?.error || data?.detail || data?.message || text || `HTTP ${res.status}`;
  const err = new Error(detail);
  err.status = res.status;
  err.data = data;
  return err;
}

function captureCsrfToken(data) {
  if (data && typeof data === "object" && typeof data.csrf_token === "string" && data.csrf_token) {
    memoryCsrfToken = data.csrf_token;
  }
}

export function handleAuthFailure(message) {
  if (authInvalidated) return;
  authInvalidated = true;
  clearInitialFetchBackup();
  closeSSE();
  stopPolling();
  clearSseRetryTimer();
  lastStateOk = false;
  setSseStatus("disconnected");
  showToast(
    message ||
      "Ошибка авторизации (403). Откройте URL с ?token=... из терминала для повторного входа.",
    "error"
  );
}

export async function apiGet(path, { skipAuthHeader = false } = {}) {
  const res = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers: buildApiHeaders({}, { includeAuth: !skipAuthHeader, includeCsrf: false }),
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (_) {
    data = null;
  }
  if (!res.ok) {
    throw buildApiError(res, data, text);
  }
  captureCsrfToken(data);
  return data;
}

export async function apiPost(path, body = {}) {
  if (!getAuthToken() && !memoryCsrfToken && !authInvalidated) {
    await fetchState({ quiet: true });
  }
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: buildApiHeaders(
      { "Content-Type": "application/json" },
      { includeAuth: true, includeCsrf: true }
    ),
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (_) {
    data = null;
  }
  if (!res.ok) {
    const err = buildApiError(res, data, text);
    if (res.status === 403 && !path.startsWith("/api/llm/models")) {
      handleAuthFailure();
    }
    throw err;
  }
  captureCsrfToken(data);
  if (data && typeof data === "object") {
    const nextState =
      data.session && data.health
        ? data
        : data.state && data.state.session && data.state.health
          ? data.state
          : null;
    if (nextState) {
      captureCsrfToken(nextState);
      applyState(nextState, {
        preventStartingRegression: path === "/api/session/start",
      });
    } else {
      if (data.health && typeof data.health === "object") {
        store.state.health = normalizeHealth(data.health);
        transportCallbacks.onRenderHealth();
        transportCallbacks.onRenderFlags();
        transportCallbacks.onRenderMessages();
        if (els.caidoLoginModal && !els.caidoLoginModal.hidden) {
          transportCallbacks.onRenderCaidoLoginModal();
        }
      }
      if (typeof data.content === "string" && "dirty_since_session" in data) {
        store.state.scope = { ...DEFAULT_STATE.scope, ...data };
        transportCallbacks.onRenderScopeCard();
      }
    }
  }
  return data;
}

export async function fetchState({ quiet = false } = {}) {
  if (authInvalidated) return false;
  if (stateFetchInFlight) return lastStateOk === true;
  stateFetchInFlight = true;
  const prevStatus = sseStatus;
  try {
    const data = await apiGet("/api/state");
    lastStateOk = true;
    lastStateFetchAt = Date.now();
    clearInitialFetchBackup();
    if (data && typeof data === "object") {
      captureCsrfToken(data);
      applyState(data);
    }
    if (sseStatus === "disconnected") {
      setSseStatus("fallback");
      if (!sseSource && !isPageUnloading && !authInvalidated) {
        connectSSE({ silent: true });
      }
    }
    return true;
  } catch (err) {
    lastStateOk = false;
    lastStateFetchAt = Date.now();
    if (err.status === 403) {
      handleAuthFailure();
      return false;
    }
    if (sseStatus === "fallback" || sseStatus === "disconnected" || (sseStatus === "connecting" && !sseConnected)) {
      setSseStatus("disconnected");
    }
    if (!quiet || (prevStatus === "fallback" && sseStatus === "disconnected")) {
      showToast(`Ошибка загрузки состояния: ${err.message}`, "error");
    }
    return false;
  } finally {
    stateFetchInFlight = false;
  }
}

export function setSseStatus(status) {
  sseStatus = status;
  if (!els.sseIndicator) return;
  els.sseIndicator.classList.remove(
    "sse-connected",
    "sse-connecting",
    "sse-fallback",
    "sse-disconnected"
  );
  els.sseIndicator.classList.add(`sse-${status}`);
  const labelMap = {
    connected: "Подключено",
    connecting: "Подключение...",
    fallback: "Опрос HTTP",
    disconnected: "Нет связи",
  };
  const titleMap = {
    connected:
      "SSE-соединение активно (обновления в реальном времени). Нажмите для повторного подключения.",
    connecting: "Установка SSE-соединения с сервером... Нажмите для повторной попытки.",
    fallback:
      "SSE не ответил (проверьте прокси браузера для 127.0.0.1, например Caido на 127.0.0.1:8080) — активен опрос HTTP. Нажмите для повтора SSE.",
    disconnected:
      "Нет связи с сервером (SSE и опрос /api/state недоступны). Нажмите для повторной попытки.",
  };
  const text = labelMap[status] || status;
  const title = titleMap[status] || text;
  const span = els.sseIndicator.querySelector(".sse-text");
  if (span) span.textContent = text;
  els.sseIndicator.title = title;
  els.sseIndicator.setAttribute("aria-label", `Статус подключения: ${text}`);
}

function clearInitialFetchBackup() {
  if (initialFetchBackupTimerId !== null) {
    clearTimeout(initialFetchBackupTimerId);
    initialFetchBackupTimerId = null;
  }
}

function clearSseWatchdog() {
  if (sseWatchdogId !== null) {
    clearTimeout(sseWatchdogId);
    sseWatchdogId = null;
  }
}

function clearSseHeartbeatWatchdog() {
  if (sseHeartbeatTimerId !== null) {
    clearTimeout(sseHeartbeatTimerId);
    sseHeartbeatTimerId = null;
  }
}

function resetSseHeartbeatWatchdog(source) {
  clearSseHeartbeatWatchdog();
  if (isPageUnloading || authInvalidated || sseSource !== source) return;
  sseHeartbeatTimerId = setTimeout(() => {
    sseHeartbeatTimerId = null;
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    enterFallbackMode({ checkStateNow: true });
  }, SSE_HEARTBEAT_TIMEOUT_MS);
}

function clearSseRetryTimer() {
  if (sseRetryTimerId !== null) {
    clearTimeout(sseRetryTimerId);
    sseRetryTimerId = null;
  }
}

export function closeSSE() {
  clearSseWatchdog();
  clearSseHeartbeatWatchdog();
  if (sseSource) {
    try {
      sseSource.onerror = null;
      sseSource.close();
    } catch (_) {
      /* ignore */
    }
    sseSource = null;
  }
}

function getPollIntervalMs() {
  return typeof document !== "undefined" && document.hidden
    ? POLL_INTERVAL_HIDDEN_MS
    : POLL_INTERVAL_VISIBLE_MS;
}

export function stopPolling() {
  pollActive = false;
  if (pollTimerId !== null) {
    clearTimeout(pollTimerId);
    pollTimerId = null;
  }
}

export function scheduleNextPoll(delayMs = getPollIntervalMs()) {
  if (pollTimerId !== null) {
    clearTimeout(pollTimerId);
    pollTimerId = null;
  }
  if (!pollActive || isPageUnloading || authInvalidated) return;
  pollTimerId = setTimeout(async () => {
    pollTimerId = null;
    if (!pollActive || isPageUnloading || authInvalidated) return;
    await fetchState({ quiet: true });
    if (pollActive && !isPageUnloading && !authInvalidated) {
      scheduleNextPoll(getPollIntervalMs());
    }
  }, delayMs);
}

export function startPolling({ immediate = false } = {}) {
  if (isPageUnloading || authInvalidated) return;
  const wasActive = pollActive;
  pollActive = true;
  if (immediate && !stateFetchInFlight) {
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
    fetchState({ quiet: true }).then(() => {
      if (pollActive && !isPageUnloading && !authInvalidated) {
        scheduleNextPoll(getPollIntervalMs());
      }
    });
    return;
  }
  if (!wasActive || pollTimerId === null) {
    scheduleNextPoll(getPollIntervalMs());
  }
}

function scheduleSseRetry() {
  clearSseRetryTimer();
  if (isPageUnloading || authInvalidated) return;
  sseRetryTimerId = setTimeout(() => {
    sseRetryTimerId = null;
    if (isPageUnloading || authInvalidated || sseConnected) return;
    connectSSE({ silent: true });
  }, SSE_RETRY_INTERVAL_MS);
}

function markSseConnected(source) {
  sseConnected = true;
  clearInitialFetchBackup();
  clearSseWatchdog();
  clearSseRetryTimer();
  stopPolling();
  setSseStatus("connected");
  resetSseHeartbeatWatchdog(source);
}

function enterFallbackMode({ checkStateNow = false } = {}) {
  closeSSE();
  const shouldFetchNow =
    !stateFetchInFlight &&
    (checkStateNow || Date.now() - lastStateFetchAt >= 1000);
  sseConnected = false;
  const nextStatus = lastStateOk === false ? "disconnected" : "fallback";
  setSseStatus(nextStatus);
  startPolling({ immediate: shouldFetchNow });
  scheduleSseRetry();
}

function buildSseUrl(useTokenQuery) {
  if (!useTokenQuery) return "/api/events";
  const token = getAuthToken();
  if (!token) return "/api/events";
  return `/api/events?token=${encodeURIComponent(token)}`;
}

async function verifyCookieRejection() {
  try {
    await apiGet("/api/state", { skipAuthHeader: true });
    return { rejected: false, reachable: true };
  } catch (err) {
    if (err.status === 403) {
      return { rejected: true, reachable: true };
    }
    return { rejected: false, reachable: false };
  }
}

export function connectSSE({ silent = false, forceTokenQuery = false } = {}) {
  if (isPageUnloading || authInvalidated) return;
  closeSSE();
  clearSseRetryTimer();
  sseConnected = false;

  const token = getAuthToken();
  const useTokenQuery = Boolean(token && (forceTokenQuery || cookielessMode));

  if (!silent) {
    setSseStatus("connecting");
  }

  const source = new EventSource(buildSseUrl(useTokenQuery));
  sseSource = source;

  sseWatchdogId = setTimeout(() => {
    sseWatchdogId = null;
    if (sseSource !== source || sseConnected || isPageUnloading || authInvalidated) return;
    enterFallbackMode({ checkStateNow: true });
  }, SSE_CONNECT_TIMEOUT_MS);

  const onConnectedEvent = () => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    if (!useTokenQuery) {
      cookielessMode = false;
      clearSessionStorageToken();
    }
    if (!sseConnected) {
      markSseConnected(source);
    } else {
      resetSseHeartbeatWatchdog(source);
    }
  };

  source.addEventListener("open", onConnectedEvent);

  source.addEventListener("snapshot", (ev) => {
    onConnectedEvent();
    try {
      const data = JSON.parse(ev.data);
      captureCsrfToken(data);
      applyState(data);
    } catch (_) {
      /* ignore parse errors */
    }
  });

  source.addEventListener("state", (ev) => {
    onConnectedEvent();
    try {
      const data = JSON.parse(ev.data);
      captureCsrfToken(data);
      applyState(data);
    } catch (_) {
      /* ignore */
    }
  });

  source.addEventListener("assistant_delta", (ev) => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    onConnectedEvent();
    try {
      const data = JSON.parse(ev.data);
      transportCallbacks.onAssistantDelta(data);
    } catch (_) {
      /* ignore */
    }
  });

  source.addEventListener("log", (ev) => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    onConnectedEvent();
    try {
      const entry = JSON.parse(ev.data);
      appendLog(entry);
    } catch (_) {
      /* ignore */
    }
  });

  source.addEventListener("heartbeat", (ev) => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    onConnectedEvent();
    try {
      const data = JSON.parse(ev.data);
      const beatSeq = Number(data?.state_seq);
      if (Number.isFinite(beatSeq) && beatSeq > store.lastStateSeq) {
        fetchState({ quiet: true });
      }
    } catch (_) {
      /* ignore */
    }
  });

  source.addEventListener("resync", () => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    onConnectedEvent();
    fetchState({ quiet: true });
  });

  source.onerror = async () => {
    if (sseSource !== source || isPageUnloading || authInvalidated) return;
    if (!sseConnected && !useTokenQuery && getAuthToken()) {
      const check = await verifyCookieRejection();
      if (sseSource !== source || isPageUnloading || authInvalidated) return;
      if (check.rejected) {
        cookielessMode = true;
        persistCookielessToken(getAuthToken());
        connectSSE({ silent, forceTokenQuery: true });
        return;
      }
    }
    if (!sseConnected && useTokenQuery) {
      const ok = await fetchState({ quiet: true });
      if (authInvalidated || sseSource !== source || isPageUnloading) return;
      if (!ok) {
        enterFallbackMode({ checkStateNow: false });
        return;
      }
    }
    enterFallbackMode({ checkStateNow: true });
  };
}

export function startInitialSync() {
  clearInitialFetchBackup();
  connectSSE();
  initialFetchBackupTimerId = setTimeout(() => {
    initialFetchBackupTimerId = null;
    if (!store.initialStateLoaded && !isPageUnloading && !authInvalidated) {
      fetchState({ quiet: true });
    }
  }, 900);
}

export function handleSseIndicatorClick() {
  if (isPageUnloading) return;
  authInvalidated = false;
  stopPolling();
  clearSseRetryTimer();
  lastStateOk = null;
  fetchState({ quiet: false });
  connectSSE({ silent: false });
}

export function teardownSseOnPageHide() {
  isPageUnloading = true;
  clearInitialFetchBackup();
  transportCallbacks.onCancelStreamingFlush();
  closeSSE();
  stopPolling();
  clearSseRetryTimer();
}

export function bindLifecycleEvents() {
  document.addEventListener("visibilitychange", () => {
    if (isPageUnloading || authInvalidated) return;
    if (!document.hidden) {
      if (pollActive) {
        startPolling({ immediate: Date.now() - lastStateFetchAt >= 800 });
      }
      if ((sseStatus === "fallback" || sseStatus === "disconnected") && !sseSource) {
        clearSseRetryTimer();
        connectSSE({ silent: true });
      }
    } else if (pollActive) {
      scheduleNextPoll(POLL_INTERVAL_HIDDEN_MS);
    }
  });

  window.addEventListener("pagehide", teardownSseOnPageHide);
  window.addEventListener("pageshow", (ev) => {
    if (ev.persisted || isPageUnloading) {
      isPageUnloading = false;
      if (!authInvalidated) {
        fetchState({ quiet: true });
        connectSSE({ silent: false });
      }
    }
  });
}

export function getTransportDebugState() {
  return {
    sseStatus,
    sseConnected,
    cookielessMode,
    authInvalidated,
    hasCsrfToken: Boolean(memoryCsrfToken),
  };
}
