import {
  POLL_INTERVAL_HIDDEN_MS,
  POLL_INTERVAL_VISIBLE_MS,
  SSE_CONNECT_TIMEOUT_MS,
  SSE_HEARTBEAT_TIMEOUT_MS,
  SSE_RETRY_INTERVAL_MS,
  SSE_TRANSIENT_BACKOFF_MS,
} from "./constants.js";

/**
 * Create an incremental SSE wire frame parser supporting multi-line `data:`, `event:`,
 * comments (`:`), and split `\r\n` boundaries across streamed chunks.
 * @param {{onEvent?: (name: string, data: string) => void, onComment?: (comment: string) => void}} [opts]
 * @returns {{push: (chunk: string, opts?: {flush?: boolean}) => void}}
 */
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

/**
 * Open a fetch-backed SSE stream using caller-provided headers (for cookieless `X-Qwen-Token` auth).
 * @param {object} opts
 * @returns {Promise<void>}
 */
export async function openFetchSseConnection({
  path = "/api/events",
  signal,
  shouldContinue = () => !signal?.aborted,
  buildHeaders = () => ({ Accept: "text/event-stream", "Cache-Control": "no-cache" }),
  fetchImpl = fetch,
  onOpen,
  onComment,
  onEvent,
  onUnauthorized,
  onFallback,
  onDisconnect,
} = {}) {
  let reader = null;
  try {
    const res = await fetchImpl(path, {
      method: "GET",
      credentials: "same-origin",
      headers: typeof buildHeaders === "function" ? buildHeaders() : buildHeaders,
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

/**
 * Probe whether `/api/state` rejects cookie-only authentication and recover/persist a session token.
 * Shared between `transport.js` and `assessment_sync.js`.
 * @param {object} opts
 * @returns {Promise<{rejected: boolean, reachable: boolean, token: string, recoveredFromTab: boolean}>}
 */
export async function resolveCookieRejectionAuth({
  probe,
  setCookieless,
  getToken,
  persistToken,
  recoverTabToken,
}) {
  const check = await probe();
  if (!check.rejected) {
    return { ...check, token: "", recoveredFromTab: false };
  }
  setCookieless?.(true);
  const existing = typeof getToken === "function" ? getToken() : "";
  if (existing) {
    persistToken?.(existing);
    return { ...check, token: existing, recoveredFromTab: false };
  }
  const recovered = typeof recoverTabToken === "function" ? await recoverTabToken() : "";
  return { ...check, token: recovered || "", recoveredFromTab: Boolean(recovered) };
}

/**
 * Recover a cookieless session token from sibling tabs if missing in memory/sessionStorage.
 * Shared across `app.js` initial startup and `assessment_sync.js`.
 * @param {object} opts
 * @returns {Promise<string>}
 */
export async function ensureCookielessTabToken({
  isCookieless,
  getToken,
  requestTabToken,
  setToken,
  isAborted = () => false,
  onMissingToken,
  timeoutMs = 200,
}) {
  if (!isCookieless?.() || getToken?.()) {
    return getToken?.() || "";
  }
  const tok = await requestTabToken({ timeoutMs });
  if (isAborted()) return "";
  if (tok) {
    setToken?.(tok, { persist: false });
    return tok;
  }
  if (!getToken?.()) {
    onMissingToken?.();
  }
  return getToken?.() || "";
}

/**
 * Create a unified EventSource + fetch-SSE + HTTP fallback polling controller with watchdogs
 * and bounded transient backoff, used by both `transport.js` and `assessment_sync.js`.
 * @param {object} opts
 */
export function createSseSyncClient({
  path = "/api/events",
  events = [],
  connectTimeoutMs = SSE_CONNECT_TIMEOUT_MS,
  heartbeatTimeoutMs = SSE_HEARTBEAT_TIMEOUT_MS,
  transientBackoffMs = SSE_TRANSIENT_BACKOFF_MS,
  steadyRetryIntervalMs = SSE_RETRY_INTERVAL_MS,
  pollVisibleMs = POLL_INTERVAL_VISIBLE_MS,
  pollHiddenMs = POLL_INTERVAL_HIDDEN_MS,
  exhaustBackoffOnFallback = true,
  shouldRun = () => true,
  getToken = () => "",
  isCookieless = () => false,
  buildSseHeaders = () => ({ Accept: "text/event-stream", "Cache-Control": "no-cache" }),
  pollOnce = async () => false,
  isPollInFlight = () => false,
  shouldImmediateFallbackFetch = () => true,
  onBeforeConnectedEvent,
  onConnected,
  onStatusChange,
  onEvent,
  onUnauthorizedFetch,
  onSourceErrorBeforeConnect,
} = {}) {
  let sseSource = null;
  let sseConnected = false;
  let sseTransientRetries = 0;
  let sseWatchdogId = null;
  let sseHeartbeatTimerId = null;
  let sseRetryTimerId = null;
  let pollTimerId = null;
  let pollActive = false;

  const clearWatchdog = () => {
    if (sseWatchdogId !== null) {
      clearTimeout(sseWatchdogId);
      sseWatchdogId = null;
    }
  };

  const clearHeartbeatWatchdog = () => {
    if (sseHeartbeatTimerId !== null) {
      clearTimeout(sseHeartbeatTimerId);
      sseHeartbeatTimerId = null;
    }
  };

  const clearRetryTimer = () => {
    if (sseRetryTimerId !== null) {
      clearTimeout(sseRetryTimerId);
      sseRetryTimerId = null;
    }
  };

  const getPollIntervalMs = () =>
    typeof document !== "undefined" && document.hidden ? pollHiddenMs : pollVisibleMs;

  const stopPolling = () => {
    pollActive = false;
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
  };

  const scheduleNextPoll = (delayMs = getPollIntervalMs()) => {
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
    if (!pollActive || !shouldRun()) return;
    pollTimerId = setTimeout(async () => {
      pollTimerId = null;
      if (!pollActive || !shouldRun()) return;
      await pollOnce();
      if (pollActive && shouldRun()) {
        scheduleNextPoll(getPollIntervalMs());
      }
    }, delayMs);
  };

  const startPolling = ({ immediate = false } = {}) => {
    if (!shouldRun()) return;
    const wasActive = pollActive;
    pollActive = true;
    if (immediate && !isPollInFlight()) {
      if (pollTimerId !== null) {
        clearTimeout(pollTimerId);
        pollTimerId = null;
      }
      Promise.resolve(pollOnce()).then(() => {
        if (pollActive && shouldRun()) {
          scheduleNextPoll(getPollIntervalMs());
        }
      });
      return;
    }
    if (!wasActive || pollTimerId === null) {
      scheduleNextPoll(getPollIntervalMs());
    }
  };

  const close = () => {
    clearWatchdog();
    clearHeartbeatWatchdog();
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
  };

  const scheduleRetry = ({ delayMs = steadyRetryIntervalMs, forceHeaderAuth = false } = {}) => {
    clearRetryTimer();
    if (!shouldRun()) return;
    sseRetryTimerId = setTimeout(() => {
      sseRetryTimerId = null;
      if (!shouldRun() || sseConnected) return;
      connect({ silent: true, forceHeaderAuth: forceHeaderAuth || isCookieless() });
    }, delayMs);
  };

  const enterFallbackMode = ({ checkStateNow = false, forceHeaderAuth = false } = {}) => {
    close();
    if (exhaustBackoffOnFallback) {
      sseTransientRetries = transientBackoffMs.length;
    }
    const shouldFetchNow =
      !isPollInFlight() && Boolean(shouldImmediateFallbackFetch(checkStateNow));
    sseConnected = false;
    onStatusChange?.("fallback");
    startPolling({ immediate: shouldFetchNow });
    const delayMs =
      sseTransientRetries < transientBackoffMs.length
        ? transientBackoffMs[sseTransientRetries++]
        : steadyRetryIntervalMs;
    scheduleRetry({ delayMs, forceHeaderAuth });
  };

  const handleDisconnect = ({ forceHeaderAuth = false, silent = false } = {}) => {
    if (!shouldRun()) return;
    const wasConnected = sseConnected;
    close();
    sseConnected = false;

    if (sseTransientRetries < transientBackoffMs.length) {
      const delayMs = transientBackoffMs[sseTransientRetries++];
      if (!silent || wasConnected) {
        onStatusChange?.("connecting");
      }
      scheduleRetry({ delayMs, forceHeaderAuth });
      return;
    }

    enterFallbackMode({ checkStateNow: true, forceHeaderAuth });
  };

  const resetHeartbeatWatchdog = (handle, useFetchStream) => {
    clearHeartbeatWatchdog();
    if (!shouldRun() || sseSource !== handle) return;
    sseHeartbeatTimerId = setTimeout(() => {
      sseHeartbeatTimerId = null;
      if (sseSource !== handle || !shouldRun()) return;
      enterFallbackMode({
        checkStateNow: true,
        forceHeaderAuth: useFetchStream || isCookieless(),
      });
    }, heartbeatTimeoutMs);
  };

  const markConnected = (handle, useFetchStream) => {
    sseConnected = true;
    sseTransientRetries = 0;
    clearWatchdog();
    clearRetryTimer();
    stopPolling();
    onStatusChange?.("connected");
    onConnected?.({ source: handle, useFetchStream });
    resetHeartbeatWatchdog(handle, useFetchStream);
  };

  const connect = ({ silent = false, forceHeaderAuth = false } = {}) => {
    if (!shouldRun()) return;
    close();
    clearRetryTimer();
    sseConnected = false;

    const token = getToken();
    const useFetchStream = Boolean(token && (forceHeaderAuth || isCookieless()));

    if (!silent) {
      onStatusChange?.("connecting");
    }

    let handle;
    const onConnectedEvent = () => {
      if (sseSource !== handle || !shouldRun()) return;
      onBeforeConnectedEvent?.({ source: handle, useFetchStream });
      if (!sseConnected) {
        markConnected(handle, useFetchStream);
      } else {
        resetHeartbeatWatchdog(handle, useFetchStream);
      }
    };

    if (useFetchStream) {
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
        if (sseSource !== handle || sseConnected || !shouldRun()) return;
        enterFallbackMode({ checkStateNow: true, forceHeaderAuth: true });
      }, connectTimeoutMs);
      void openFetchSseConnection({
        path,
        signal: abortCtrl.signal,
        shouldContinue: () => sseSource === handle && shouldRun() && !abortCtrl.signal.aborted,
        buildHeaders: buildSseHeaders,
        onOpen: onConnectedEvent,
        onComment: onConnectedEvent,
        onEvent: (eventName, rawData) => {
          if (sseSource !== handle || !shouldRun()) return;
          onConnectedEvent();
          onEvent?.(eventName, rawData, { source: handle, useFetchStream: true });
        },
        onUnauthorized: () => {
          if (sseSource !== handle || !shouldRun()) return;
          onUnauthorizedFetch?.();
        },
        onFallback: () => {
          if (sseSource !== handle || !shouldRun()) return;
          enterFallbackMode({ checkStateNow: true, forceHeaderAuth: true });
        },
        onDisconnect: () => {
          if (sseSource !== handle || !shouldRun()) return;
          handleDisconnect({ forceHeaderAuth: true, silent: true });
        },
      });
      return;
    }

    if (typeof EventSource !== "function") {
      startPolling({ immediate: true });
      return;
    }

    const source = new EventSource(path);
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
      if (sseSource !== handle || sseConnected || !shouldRun()) return;
      enterFallbackMode({ checkStateNow: true, forceHeaderAuth: false });
    }, connectTimeoutMs);

    source.addEventListener("open", onConnectedEvent);
    for (const eventName of events) {
      source.addEventListener(eventName, (ev) => {
        if (sseSource !== handle || !shouldRun()) return;
        onConnectedEvent();
        onEvent?.(eventName, ev.data, { source: handle, useFetchStream: false });
      });
    }

    source.onerror = async () => {
      if (sseSource !== handle || !shouldRun()) return;
      if (!sseConnected && typeof onSourceErrorBeforeConnect === "function") {
        const handled = await onSourceErrorBeforeConnect({
          silent,
          isCurrent: () => sseSource === handle && shouldRun(),
        });
        if (handled) return;
        if (sseSource !== handle || !shouldRun()) return;
      }
      handleDisconnect({ forceHeaderAuth: false, silent });
    };
  };

  return {
    connect,
    close,
    clearRetryTimer,
    startPolling,
    stopPolling,
    scheduleNextPoll,
    getPollIntervalMs,
    resetTransientRetries: () => {
      sseTransientRetries = 0;
    },
    isConnected: () => sseConnected,
    isPolling: () => pollActive,
    hasActiveSource: () => Boolean(sseSource),
    reset: () => {
      close();
      stopPolling();
      clearRetryTimer();
      sseConnected = false;
      sseTransientRetries = 0;
    },
  };
}
