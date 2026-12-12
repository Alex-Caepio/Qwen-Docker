import {
  DEFAULT_STATE,
  POLL_INTERVAL_HIDDEN_MS,
  POLL_INTERVAL_VISIBLE_MS,
  SSE_CONNECT_TIMEOUT_MS,
  SSE_HEARTBEAT_TIMEOUT_MS,
  SSE_RETRY_INTERVAL_MS,
  SSE_TRANSIENT_BACKOFF_MS,
  TOKEN_STORAGE_KEY,
} from "./constants.js";
import { els } from "./dom.js";
import { showToast } from "./utils.js";
import {
  appendLog,
  applyIncrementalEvent,
  applyState,
  normalizeHealth,
  normalizeSessionsList,
  store,
  updateActiveSessionId,
} from "./state.js";

const TAB_SYNC_CHANNEL_NAME = "qwen-ui-tab-sync";

let memoryAuthToken = "";
let memoryCsrfToken = "";
let cookielessMode = false;
let authInvalidated = false;
let syncChannel = null;
let syncChannelListener = null;
const syncAssessmentListeners = new Set();

let sseSource = null;
let sseStatus = "connecting"; // connecting | connected | fallback | disconnected
let sseConnected = false;
let sseTransientRetries = 0;
let sseWatchdogId = null;
let sseHeartbeatTimerId = null;
let sseRetryTimerId = null;
let resyncFallbackTimerId = null;
let initialFetchBackupTimerId = null;
let pollTimerId = null;
let pollActive = false;
let stateFetchPromise = null;
let lastStateOk = null;
let lastStateFetchAt = 0;
let isPageUnloading = false;

const transportCallbacks = {
  onAssistantDelta: () => {},
  onReasoningDelta: () => {},
  onRenderAuthBanner: () => {},
  onRenderHealth: () => {},
  onRenderFlags: () => {},
  onRenderMessages: () => {},
  onRenderScopeCard: () => {},
  onRenderComposer: () => {},
  onRenderSessions: () => {},
  onCancelStreamingFlush: () => {},
  onAuthFailure: () => {},
  onPageHide: () => {},
  onPageShow: () => {},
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

function ensureSyncChannel() {
  if (syncChannel) return syncChannel;
  if (typeof BroadcastChannel !== "function") return null;
  try {
    const ch = new BroadcastChannel(TAB_SYNC_CHANNEL_NAME);
    syncChannelListener = (event) => {
      const msg = event?.data;
      if (!msg || typeof msg !== "object") return;
      if (
        msg.type === "auth-token-request" &&
        typeof msg.requestId === "string" &&
        msg.requestId
      ) {
        const token = getAuthToken();
        if (token && !authInvalidated) {
          try {
            ch.postMessage({
              type: "auth-token-response",
              requestId: msg.requestId,
              token,
            });
          } catch (_) {
            /* ignore closed channel */
          }
        }
        return;
      }
      if (
        msg.type === "sse-assessment-event" &&
        (msg.eventName === "assessment_started" || msg.eventName === "assessment_finished") &&
        msg.payload &&
        typeof msg.payload === "object"
      ) {
        for (const listener of syncAssessmentListeners) {
          try {
            listener(msg.eventName, msg.payload);
          } catch (_) {
            /* ignore listener error */
          }
        }
      }
    };
    if (typeof ch.addEventListener === "function") {
      ch.addEventListener("message", syncChannelListener);
    } else {
      ch.onmessage = syncChannelListener;
    }
    syncChannel = ch;
    return ch;
  } catch (_) {
    return null;
  }
}

export function isCookielessMode() {
  return Boolean(cookielessMode);
}

export function setCookielessMode(enabled) {
  cookielessMode = Boolean(enabled);
  if (cookielessMode && memoryAuthToken) {
    persistCookielessToken(memoryAuthToken);
  } else if (!cookielessMode) {
    clearSessionStorageToken();
  }
}

export function setMemoryAuthToken(token, { persist = false } = {}) {
  const clean = String(token || "").trim();
  if (!clean) return false;
  memoryAuthToken = clean;
  authInvalidated = false;
  store.authFailed = false;
  if (persist && cookielessMode) {
    persistCookielessToken(clean);
  }
  ensureSyncChannel();
  return true;
}

export function clearAuthTokens() {
  memoryAuthToken = "";
  memoryCsrfToken = "";
  clearSessionStorageToken();
}

export function requestAuthTokenFromTabs({ timeoutMs = 250 } = {}) {
  const ch = ensureSyncChannel();
  if (!ch) return Promise.resolve("");
  const requestId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `req-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  return new Promise((resolve) => {
    let settled = false;
    let timerId = null;
    const usesAddListener = typeof ch.addEventListener === "function";
    let chainedPrev = null;
    let chainedWrapper = null;
    const finish = (token) => {
      if (settled) return;
      settled = true;
      if (timerId !== null) clearTimeout(timerId);
      if (usesAddListener && typeof ch.removeEventListener === "function") {
        ch.removeEventListener("message", onResponse);
      } else if (chainedWrapper && ch.onmessage === chainedWrapper) {
        ch.onmessage = chainedPrev;
      }
      resolve(token);
    };
    const onResponse = (event) => {
      const msg = event?.data;
      if (
        msg &&
        msg.type === "auth-token-response" &&
        msg.requestId === requestId &&
        typeof msg.token === "string" &&
        msg.token.trim()
      ) {
        finish(msg.token.trim());
      }
    };
    if (usesAddListener) {
      ch.addEventListener("message", onResponse);
    } else {
      chainedPrev = ch.onmessage;
      chainedWrapper = (ev) => {
        if (typeof chainedPrev === "function") chainedPrev(ev);
        onResponse(ev);
      };
      ch.onmessage = chainedWrapper;
    }
    timerId = setTimeout(() => finish(""), Math.max(0, Number(timeoutMs) || 0));
    try {
      ch.postMessage({ type: "auth-token-request", requestId });
    } catch (_) {
      finish("");
    }
  });
}

export function subscribeTabAssessmentEvents(listener) {
  if (typeof listener !== "function") return () => {};
  ensureSyncChannel();
  syncAssessmentListeners.add(listener);
  return () => syncAssessmentListeners.delete(listener);
}

function broadcastAssessmentSseEvent(eventName, payload) {
  const ch = ensureSyncChannel();
  if (!ch || !payload || typeof payload !== "object") return;
  try {
    ch.postMessage({ type: "sse-assessment-event", eventName, payload });
  } catch (_) {
    /* ignore */
  }
}

export function initAuthToken() {
  cookielessMode = typeof navigator !== "undefined" && navigator.cookieEnabled === false;

  let urlToken = "";
  try {
    const params = new URLSearchParams(window.location.search);
    const hasTokenParam = params.has("token");
    const hasCodeParam = params.has("code");
    urlToken = params.get("token") || "";
    if (hasTokenParam || hasCodeParam) {
      params.delete("token");
      params.delete("code");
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
    ensureSyncChannel();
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
  ensureSyncChannel();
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

export function buildApiError(res, data, text) {
  const trimmedText = typeof text === "string" ? text.trim() : "";
  const safeText = trimmedText && !trimmedText.startsWith("<") ? trimmedText : "";
  const detail = data?.error || data?.detail || data?.message || safeText || `HTTP ${res.status}`;
  const err = new Error(detail);
  err.status = res.status;
  err.data = data;
  return err;
}

export async function readJsonResponse(res) {
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (_) {
    data = null;
  }
  return { data, text };
}

export function captureCsrfToken(data) {
  if (data && typeof data === "object" && typeof data.csrf_token === "string" && data.csrf_token) {
    memoryCsrfToken = data.csrf_token;
  }
}

/**
 * Merge auth/CSRF tokens onto request headers, honoring custom token/header callbacks.
 * @param {object} [baseHeaders]
 * @param {object} [opts]
 * @returns {Record<string, string>}
 */
export function buildAuthorizedHeaders(
  baseHeaders = {},
  { includeCsrf = false, csrfToken = "", getToken = getAuthToken, headersBuilder = buildApiHeaders } = {}
) {
  const headers = headersBuilder(baseHeaders, { includeAuth: true, includeCsrf });
  if (!headers["X-Qwen-Token"]) {
    const token = getToken();
    if (token) headers["X-Qwen-Token"] = token;
  }
  if (includeCsrf && csrfToken && !headers["X-Qwen-CSRF"]) {
    headers["X-Qwen-CSRF"] = csrfToken;
  }
  return headers;
}

/**
 * Fetch JSON with session/error normalization without forcing workbench global auth teardown.
 * @param {string} path
 * @param {RequestInit} init
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function requestJsonWithSessionError(
  path,
  init,
  {
    fetchImpl = fetch,
    sessionErrorMessage = "Не удалось получить доступ с текущим токеном сессии. Откройте рабочую область по ссылке запуска.",
  } = {}
) {
  const response = await fetchImpl(path, init);
  const { data, text } = await readJsonResponse(response);
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      const err = new Error(data?.error || sessionErrorMessage);
      err.status = response.status;
      throw err;
    }
    if (data?.error || data?.detail || data?.message) {
      throw buildApiError(response, data, text);
    }
    const trimmed = typeof text === "string" ? text.trim() : "";
    const messageText = trimmed && !trimmed.startsWith("<") ? trimmed : `Ошибка HTTP ${response.status}`;
    const err = new Error(messageText);
    err.status = response.status;
    err.data = data;
    throw err;
  }
  if (!data || typeof data !== "object") {
    throw new Error(`Ошибка HTTP ${response.status}`);
  }
  return data;
}

/**
 * Ensure a CSRF token is available, optionally forcing a GET /api/state refresh.
 * @param {object} [opts]
 * @returns {Promise<string>}
 */
export async function ensureCsrfToken({
  fetchImpl = fetch,
  getToken = getAuthToken,
  getCsrf = getCsrfToken,
  headersBuilder = buildApiHeaders,
  signal = undefined,
  forceRefresh = false,
} = {}) {
  let csrfToken = getCsrf();
  if (!forceRefresh && csrfToken) return csrfToken;
  const stateHeaders = buildAuthorizedHeaders({}, { includeCsrf: false, getToken, headersBuilder });
  const stateData = await requestJsonWithSessionError(
    "/api/state",
    {
      method: "GET",
      credentials: "same-origin",
      headers: stateHeaders,
      ...(signal ? { signal } : {}),
    },
    {
      fetchImpl,
      sessionErrorMessage: "Не удалось получить токен сессии. Откройте рабочую область по ссылке запуска.",
    }
  );
  if (typeof stateData.csrf_token === "string" && stateData.csrf_token) {
    captureCsrfToken(stateData);
    csrfToken = stateData.csrf_token;
  }
  return csrfToken;
}

/**
 * Execute an authenticated JSON POST with CSRF injection and one-shot stale-CSRF recovery.
 * @param {string} path
 * @param {object} payload
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
export async function authorizedPostJson(
  path,
  payload,
  {
    fetchImpl = fetch,
    getToken = getAuthToken,
    getCsrf = getCsrfToken,
    headersBuilder = buildApiHeaders,
    signal = undefined,
    refreshState = false,
  } = {}
) {
  if (signal?.aborted) {
    const err = new Error("Запрос отменён.");
    err.name = "AbortError";
    throw err;
  }
  const sendWithCsrf = (tokenValue) =>
    requestJsonWithSessionError(
      path,
      {
        method: "POST",
        credentials: "same-origin",
        headers: buildAuthorizedHeaders(
          { "Content-Type": "application/json" },
          { includeCsrf: true, csrfToken: tokenValue, getToken, headersBuilder }
        ),
        body: JSON.stringify(payload),
        ...(signal ? { signal } : {}),
      },
      { fetchImpl }
    );
  const csrfToken = await ensureCsrfToken({
    fetchImpl,
    getToken,
    getCsrf,
    headersBuilder,
    signal,
    forceRefresh: refreshState,
  });
  try {
    return await sendWithCsrf(csrfToken);
  } catch (err) {
    if (!refreshState && err?.status === 403) {
      const nextCsrf = await ensureCsrfToken({
        fetchImpl,
        getToken,
        getCsrf,
        headersBuilder,
        signal,
        forceRefresh: true,
      });
      if (nextCsrf && nextCsrf !== csrfToken) {
        return sendWithCsrf(nextCsrf);
      }
    }
    throw err;
  }
}

export function handleAuthFailure(message) {
  if (authInvalidated) return;
  authInvalidated = true;
  store.authFailed = true;
  memoryAuthToken = "";
  clearSessionStorageToken();
  clearInitialFetchBackup();
  clearResyncFallbackTimer();
  closeSSE();
  stopPolling();
  clearSseRetryTimer();
  lastStateOk = false;
  setSseStatus("disconnected");
  if (els.authErrorDetail && message) {
    els.authErrorDetail.textContent = message;
  }
  transportCallbacks.onRenderAuthBanner();
  transportCallbacks.onAuthFailure();
  showToast(
    message ||
      "Ошибка авторизации (403). Введите токен или откройте URL с ?token=... из терминала для повторного входа.",
    "error"
  );
}

export function submitReauthToken(rawToken) {
  const token = String(rawToken || "").trim();
  if (!token) {
    showToast("Введите токен авторизации из терминала.", "amber");
    els.reauthTokenInput?.focus();
    return;
  }
  memoryAuthToken = token;
  if (cookielessMode) {
    persistCookielessToken(token);
  }
  authInvalidated = false;
  store.authFailed = false;
  sseTransientRetries = 0;
  transportCallbacks.onRenderAuthBanner();
  stopPolling();
  clearSseRetryTimer();
  lastStateOk = null;
  fetchState({ quiet: false });
  connectSSE({ silent: false });
}

export async function apiGet(path, { skipAuthHeader = false } = {}) {
  const res = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers: buildApiHeaders({}, { includeAuth: !skipAuthHeader, includeCsrf: false }),
  });
  const { data, text } = await readJsonResponse(res);
  if (!res.ok) {
    if (!skipAuthHeader && (res.status === 401 || res.status === 403)) {
      handleAuthFailure();
    }
    throw buildApiError(res, data, text);
  }
  captureCsrfToken(data);
  return data;
}

export async function apiPost(path, body = {}) {
  let didPrefetchState = false;
  if (!getAuthToken() && !memoryCsrfToken && !authInvalidated) {
    didPrefetchState = true;
    await fetchState({ quiet: true });
    if (authInvalidated) {
      const err = new Error("Требуется авторизация (403)");
      err.status = 403;
      throw err;
    }
  }
  const sendPost = async () => {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: buildApiHeaders(
        { "Content-Type": "application/json" },
        { includeAuth: true, includeCsrf: true }
      ),
      body: JSON.stringify(body),
    });
    const { data, text } = await readJsonResponse(res);
    return { res, data, text };
  };

  let { res, data, text } = await sendPost();
  if (res.status === 403 && !didPrefetchState && !authInvalidated) {
    const prevCsrf = memoryCsrfToken;
    await fetchState({ quiet: true });
    if (!authInvalidated && memoryCsrfToken && memoryCsrfToken !== prevCsrf) {
      ({ res, data, text } = await sendPost());
    }
  }
  if (!res.ok) {
    const err = buildApiError(res, data, text);
    if (res.status === 401 || res.status === 403) {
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
        transportCallbacks.onRenderComposer();
        transportCallbacks.onRenderMessages();
      }
      if (typeof data.content === "string" && "dirty_since_session" in data) {
        store.state.scope = { ...DEFAULT_STATE.scope, ...data };
        transportCallbacks.onRenderScopeCard();
      }
      if (Array.isArray(data.sessions)) {
        store.state.sessions = normalizeSessionsList(data.sessions);
        if (data.session && typeof data.session === "object") {
          if (typeof data.session.id === "string" && data.session.is_active) {
            updateActiveSessionId(data.session.id);
          }
          if (
            typeof data.session.title === "string" &&
            (data.session.is_active ||
              (data.session.id && data.session.id === store.state.session.active_session_id))
          ) {
            store.state.session.active_session_title = data.session.title;
          }
        }
        transportCallbacks.onRenderSessions();
      }
    }
  }
  return data;
}

export async function fetchState({ quiet = false, useSinceSeq = false } = {}) {
  if (authInvalidated) return false;
  if (stateFetchPromise) return stateFetchPromise;
  const prevStatus = sseStatus;
  const reqPath =
    useSinceSeq && store.lastStateSeq > 0
      ? `/api/state?since_seq=${encodeURIComponent(store.lastStateSeq)}`
      : "/api/state";
  stateFetchPromise = (async () => {
    try {
      const data = await apiGet(reqPath);
      lastStateOk = true;
      lastStateFetchAt = Date.now();
      clearInitialFetchBackup();
      if (data && typeof data === "object") {
        captureCsrfToken(data);
        if (
          !data.unchanged &&
          (data.session || data.health || Number.isFinite(Number(data.state_seq)))
        ) {
          applyState(data);
        }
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
      if (err.status === 401 || err.status === 403) {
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
      stateFetchPromise = null;
    }
  })();
  return stateFetchPromise;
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
    disconnected: store.authFailed ? "Нужен вход" : "Нет связи",
  };
  const titleMap = {
    connected:
      "SSE-соединение активно (обновления в реальном времени). Нажмите для повторного подключения.",
    connecting: "Установка SSE-соединения с сервером... Нажмите для повторной попытки.",
    fallback:
      "SSE не ответил — активен опрос HTTP. Нажмите для повтора SSE.",
    disconnected: store.authFailed
      ? "Ошибка авторизации (403). Введите токен в баннере ниже или откройте URL из терминала."
      : "Нет связи с сервером (SSE и опрос /api/state недоступны). Нажмите для повторной попытки.",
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
    enterFallbackMode({
      checkStateNow: true,
      forceHeaderAuth: source?.kind === "fetch" || cookielessMode,
    });
  }, SSE_HEARTBEAT_TIMEOUT_MS);
}

function clearResyncFallbackTimer() {
  if (resyncFallbackTimerId !== null) {
    clearTimeout(resyncFallbackTimerId);
    resyncFallbackTimerId = null;
  }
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
  clearResyncFallbackTimer();
  if (sseSource) {
    try {
      if (typeof sseSource.close === "function") {
        sseSource.close();
      }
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
    await fetchState({ quiet: true, useSinceSeq: true });
    if (pollActive && !isPageUnloading && !authInvalidated) {
      scheduleNextPoll(getPollIntervalMs());
    }
  }, delayMs);
}

export function startPolling({ immediate = false } = {}) {
  if (isPageUnloading || authInvalidated) return;
  const wasActive = pollActive;
  pollActive = true;
  if (immediate && !stateFetchPromise) {
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
    fetchState({ quiet: true, useSinceSeq: true }).then(() => {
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

function scheduleSseRetry({ forceHeaderAuth = false } = {}) {
  clearSseRetryTimer();
  if (isPageUnloading || authInvalidated) return;
  sseRetryTimerId = setTimeout(() => {
    sseRetryTimerId = null;
    if (isPageUnloading || authInvalidated || sseConnected) return;
    connectSSE({ silent: true, forceHeaderAuth: forceHeaderAuth || cookielessMode });
  }, SSE_RETRY_INTERVAL_MS);
}

function markSseConnected(source) {
  sseConnected = true;
  sseTransientRetries = 0;
  clearInitialFetchBackup();
  clearSseWatchdog();
  clearSseRetryTimer();
  stopPolling();
  setSseStatus("connected");
  resetSseHeartbeatWatchdog(source);
}

function handleSseDisconnect({ forceHeaderAuth = false, silent = false } = {}) {
  if (isPageUnloading || authInvalidated) return;
  const wasConnected = sseConnected;
  closeSSE();
  sseConnected = false;

  if (sseTransientRetries < SSE_TRANSIENT_BACKOFF_MS.length) {
    const delay = SSE_TRANSIENT_BACKOFF_MS[sseTransientRetries];
    sseTransientRetries += 1;
    if (!silent || wasConnected) {
      setSseStatus("connecting");
    }
    clearSseRetryTimer();
    sseRetryTimerId = setTimeout(() => {
      sseRetryTimerId = null;
      if (isPageUnloading || authInvalidated || sseConnected) return;
      connectSSE({ silent: true, forceHeaderAuth: forceHeaderAuth || cookielessMode });
    }, delay);
    return;
  }

  enterFallbackMode({ checkStateNow: true, forceHeaderAuth });
}

function enterFallbackMode({ checkStateNow = false, forceHeaderAuth = false } = {}) {
  closeSSE();
  sseTransientRetries = SSE_TRANSIENT_BACKOFF_MS.length;
  const shouldFetchNow =
    !stateFetchPromise &&
    (checkStateNow || Date.now() - lastStateFetchAt >= 1000);
  sseConnected = false;
  const nextStatus = lastStateOk === false ? "disconnected" : "fallback";
  setSseStatus(nextStatus);
  startPolling({ immediate: shouldFetchNow });
  scheduleSseRetry({ forceHeaderAuth });
}

export function createSseFrameParser({ onEvent, onComment } = {}) {
  let rawBuffer = "";
  let lineBuffer = "";
  let eventName = "";
  let dataLines = [];

  const dispatchFrame = () => {
    if (dataLines.length === 0) {
      eventName = "";
      return;
    }
    const name = eventName || "message";
    const data = dataLines.join("\n");
    eventName = "";
    dataLines = [];
    if (typeof onEvent === "function") {
      onEvent(name, data);
    }
  };

  const processLine = (line) => {
    if (line === "") {
      dispatchFrame();
      return;
    }
    if (line.startsWith(":")) {
      if (typeof onComment === "function") {
        onComment(line.slice(1));
      }
      return;
    }
    const colonIdx = line.indexOf(":");
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    if (field === "event") {
      eventName = value;
    } else if (field === "data") {
      dataLines.push(value);
    }
  };

  return {
    push(chunk, { flush = false } = {}) {
      if (chunk) {
        rawBuffer += chunk;
      }
      if (!rawBuffer && !flush) return;

      let ready = rawBuffer;
      if (!flush && rawBuffer.endsWith("\r")) {
        ready = rawBuffer.slice(0, -1);
        rawBuffer = "\r";
      } else {
        rawBuffer = "";
      }

      if (ready) {
        lineBuffer += ready.replace(/\r\n?/g, "\n");
        let nlIdx;
        while ((nlIdx = lineBuffer.indexOf("\n")) !== -1) {
          const line = lineBuffer.slice(0, nlIdx);
          lineBuffer = lineBuffer.slice(nlIdx + 1);
          processLine(line);
        }
      }

      if (flush && lineBuffer.length > 0) {
        processLine(lineBuffer);
        lineBuffer = "";
      }
    },
  };
}

const INCREMENTAL_SSE_EVENTS = new Set([
  "health",
  "scope",
  "session_status",
  "message",
  "sessions",
  "assessment_started",
  "assessment_finished",
]);

function dispatchSseEvent(eventName, rawData) {
  if (eventName === "snapshot" || eventName === "state") {
    clearResyncFallbackTimer();
    try {
      const data = JSON.parse(rawData);
      captureCsrfToken(data);
      applyState(data);
    } catch (_) {
      /* ignore parse errors */
    }
    return;
  }
  if (INCREMENTAL_SSE_EVENTS.has(eventName)) {
    try {
      const data = JSON.parse(rawData);
      captureCsrfToken(data);
      applyIncrementalEvent(eventName, data);
      if (eventName === "assessment_started" || eventName === "assessment_finished") {
        broadcastAssessmentSseEvent(eventName, data);
      }
    } catch (_) {
      /* ignore parse errors */
    }
    return;
  }
  if (eventName === "assistant_delta" || eventName === "reasoning_delta") {
    try {
      const data = JSON.parse(rawData);
      const deltaSeq = Number(data?.state_seq);
      const knownSeq = Math.max(store.lastStateSeq || 0, store.lastDeltaSeq || 0);
      if (Number.isFinite(deltaSeq) && deltaSeq > 0 && knownSeq > 0 && deltaSeq <= knownSeq) {
        return;
      }
      if (eventName === "reasoning_delta") {
        transportCallbacks.onReasoningDelta(data);
      } else {
        transportCallbacks.onAssistantDelta(data);
      }
    } catch (_) {
      /* ignore */
    }
    return;
  }
  if (eventName === "log") {
    try {
      const entry = JSON.parse(rawData);
      appendLog(entry);
    } catch (_) {
      /* ignore */
    }
    return;
  }
  if (eventName === "heartbeat") {
    try {
      const data = JSON.parse(rawData);
      const beatSeq = Number(data?.state_seq);
      const knownSeq = Math.max(store.lastStateSeq || 0, store.lastDeltaSeq || 0);
      if (Number.isFinite(beatSeq) && beatSeq > knownSeq) {
        fetchState({ quiet: true });
      }
    } catch (_) {
      /* ignore */
    }
    return;
  }
  if (eventName === "resync") {
    clearResyncFallbackTimer();
    resyncFallbackTimerId = setTimeout(() => {
      resyncFallbackTimerId = null;
      if (!isPageUnloading && !authInvalidated) {
        fetchState({ quiet: true });
      }
    }, 400);
  }
}

export async function verifyCookieRejection() {
  try {
    await apiGet("/api/state", { skipAuthHeader: true });
    return { rejected: false, reachable: true };
  } catch (err) {
    if (err.status === 401 || err.status === 403) {
      return { rejected: true, reachable: true };
    }
    return { rejected: false, reachable: false };
  }
}

export async function openFetchSseConnection({
  path = "/api/events",
  signal,
  shouldContinue = () => !signal?.aborted,
  onOpen,
  onComment,
  onEvent,
  onUnauthorized,
  onFallback,
  onDisconnect,
} = {}) {
  let reader = null;
  try {
    const res = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: buildApiHeaders(
        { Accept: "text/event-stream", "Cache-Control": "no-cache" },
        { includeAuth: true, includeCsrf: false }
      ),
      ...(signal ? { signal } : {}),
    });
    if (!shouldContinue()) return;
    if (res.status === 401 || res.status === 403) {
      onUnauthorized?.(res.status);
      return;
    }
    if (!res.ok || !res.body || typeof res.body.getReader !== "function") {
      onFallback?.(res.status);
      return;
    }

    onOpen?.();
    reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    const parser = createSseFrameParser({
      onComment: (c) => {
        if (!shouldContinue()) return;
        onComment?.(c);
      },
      onEvent: (eventName, dataStr) => {
        if (!shouldContinue()) return;
        onEvent?.(eventName, dataStr);
      },
    });

    while (true) {
      const { done, value } = await reader.read();
      if (!shouldContinue()) {
        try {
          await reader.cancel();
        } catch (_) {
          /* ignore */
        }
        return;
      }
      if (done) {
        parser.push(decoder.decode(), { flush: true });
        break;
      }
      if (value) {
        parser.push(decoder.decode(value, { stream: true }), { flush: false });
      }
    }

    if (shouldContinue()) {
      onDisconnect?.();
    }
  } catch (_) {
    if (signal?.aborted || !shouldContinue()) {
      return;
    }
    onDisconnect?.();
  } finally {
    if (reader) {
      try {
        reader.releaseLock();
      } catch (_) {
        /* ignore */
      }
    }
  }
}

async function connectFetchSSE(handle, abortCtrl, onConnectedEvent) {
  const shouldContinue = () =>
    sseSource === handle && !isPageUnloading && !authInvalidated && !abortCtrl.signal.aborted;
  await openFetchSseConnection({
    path: "/api/events",
    signal: abortCtrl.signal,
    shouldContinue,
    onOpen: onConnectedEvent,
    onComment: onConnectedEvent,
    onEvent: (eventName, dataStr) => {
      onConnectedEvent();
      dispatchSseEvent(eventName, dataStr);
    },
    onUnauthorized: () => handleAuthFailure(),
    onFallback: () => enterFallbackMode({ checkStateNow: true, forceHeaderAuth: true }),
    onDisconnect: () => handleSseDisconnect({ forceHeaderAuth: true, silent: true }),
  });
}

export function connectSSE({ silent = false, forceHeaderAuth = false } = {}) {
  if (isPageUnloading || authInvalidated) return;
  closeSSE();
  clearSseRetryTimer();
  sseConnected = false;

  const token = getAuthToken();
  const useHeaderStream = Boolean(token && (forceHeaderAuth || cookielessMode));

  if (!silent) {
    setSseStatus("connecting");
  }

  let handle;
  const onConnectedEvent = () => {
    if (sseSource !== handle || isPageUnloading || authInvalidated) return;
    if (store.authFailed) {
      store.authFailed = false;
      transportCallbacks.onRenderAuthBanner();
    }
    if (!useHeaderStream) {
      cookielessMode = false;
      clearSessionStorageToken();
    }
    if (!sseConnected) {
      markSseConnected(handle);
    } else {
      resetSseHeartbeatWatchdog(handle);
    }
  };

  if (useHeaderStream) {
    const abortCtrl = new AbortController();
    handle = {
      kind: "fetch",
      close() {
        abortCtrl.abort();
      },
    };
    sseSource = handle;
    sseWatchdogId = setTimeout(() => {
      sseWatchdogId = null;
      if (sseSource !== handle || sseConnected || isPageUnloading || authInvalidated) return;
      enterFallbackMode({ checkStateNow: true, forceHeaderAuth: true });
    }, SSE_CONNECT_TIMEOUT_MS);
    connectFetchSSE(handle, abortCtrl, onConnectedEvent);
    return;
  }

  const source = new EventSource("/api/events");
  handle = {
    kind: "eventsource",
    close() {
      source.onerror = null;
      source.close();
    },
  };
  sseSource = handle;

  sseWatchdogId = setTimeout(() => {
    sseWatchdogId = null;
    if (sseSource !== handle || sseConnected || isPageUnloading || authInvalidated) return;
    enterFallbackMode({ checkStateNow: true });
  }, SSE_CONNECT_TIMEOUT_MS);

  source.addEventListener("open", onConnectedEvent);

  for (const eventName of [
    "snapshot",
    "state",
    "health",
    "scope",
    "session_status",
    "message",
    "sessions",
    "assistant_delta",
    "reasoning_delta",
    "log",
    "heartbeat",
    "resync",
    "assessment_started",
    "assessment_finished",
  ]) {
    source.addEventListener(eventName, (ev) => {
      if (sseSource !== handle || isPageUnloading || authInvalidated) return;
      onConnectedEvent();
      dispatchSseEvent(eventName, ev.data);
    });
  }

  source.onerror = async () => {
    if (sseSource !== handle || isPageUnloading || authInvalidated) return;
    if (!sseConnected && getAuthToken()) {
      const check = await verifyCookieRejection();
      if (sseSource !== handle || isPageUnloading || authInvalidated) return;
      if (check.rejected) {
        cookielessMode = true;
        persistCookielessToken(getAuthToken());
        connectSSE({ silent, forceHeaderAuth: true });
        return;
      }
    }
    handleSseDisconnect({ forceHeaderAuth: false, silent });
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
  const wasAuthFailed = authInvalidated || store.authFailed;
  authInvalidated = false;
  store.authFailed = false;
  sseTransientRetries = 0;
  transportCallbacks.onRenderAuthBanner();
  stopPolling();
  clearSseRetryTimer();
  lastStateOk = null;
  if (wasAuthFailed && !getAuthToken()) {
    setSseStatus("connecting");
    fetchState({ quiet: false }).then((ok) => {
      if (ok && !sseSource && !isPageUnloading && !authInvalidated) {
        connectSSE({ silent: false });
      } else if (!ok && (authInvalidated || store.authFailed)) {
        els.reauthTokenInput?.focus();
      }
    });
    return;
  }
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
  transportCallbacks.onPageHide();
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
        transportCallbacks.onPageShow(ev);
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

export function resetTransportStateForTest() {
  clearInitialFetchBackup();
  clearResyncFallbackTimer();
  closeSSE();
  stopPolling();
  clearSseRetryTimer();
  if (syncChannel) {
    try {
      if (typeof syncChannel.removeEventListener === "function" && syncChannelListener) {
        syncChannel.removeEventListener("message", syncChannelListener);
      }
      if (typeof syncChannel.close === "function") {
        syncChannel.close();
      }
    } catch (_) {
      /* ignore */
    }
    syncChannel = null;
    syncChannelListener = null;
  }
  syncAssessmentListeners.clear();
  memoryAuthToken = "";
  memoryCsrfToken = "";
  cookielessMode = false;
  authInvalidated = false;
  sseStatus = "connecting";
  sseConnected = false;
  sseTransientRetries = 0;
  stateFetchPromise = null;
  lastStateOk = null;
  lastStateFetchAt = 0;
  isPageUnloading = false;
}
