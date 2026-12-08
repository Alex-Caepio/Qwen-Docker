/**
 * Embedded VNC Browser pane controller:
 * - Lazy single-use WebSocket ticket authentication (/api/browser/ws-ticket -> /api/browser/ws)
 * - Read-only observation vs interactive Takeover mode (/api/browser/takeover)
 * - Canvas pointer/keyboard/clipboard forwarding with modal, privacy-mask, and blur safety guards
 * - Auto-open on browser tool / waiting_takeover, backoff reconnect, and bfcache/auth teardown
 */

import { els } from "./dom.js";
import { hasOpenModal } from "./modals.js";
import { applyState, store } from "./state.js";
import { apiPost } from "./transport.js";
import { VncClient, domEventToKeysym } from "./vnc_client.js";
import { renderHeader, renderPhaseBanner } from "./views.js";

const RECONNECT_DELAYS_MS = [800, 1500, 3000, 5000];

const boundTargets = new WeakSet();
const boundDocs = new WeakSet();
const boundWins = new WeakSet();

let vncClient = null;
let connGen = 0;
let connecting = false;
let retryAttempt = 0;
let retryTimerId = null;
let authStopped = false;
let pointerMask = 0;
let wheelResetTimerId = null;
let lastErrorDetail = "";

function clearRetryTimer() {
  if (retryTimerId !== null) {
    clearTimeout(retryTimerId);
    retryTimerId = null;
  }
}

function clearWheelTimer() {
  if (wheelResetTimerId !== null) {
    clearTimeout(wheelResetTimerId);
    wheelResetTimerId = null;
  }
}

function disconnectVnc({ clearError = false } = {}) {
  connGen += 1;
  connecting = false;
  pointerMask = 0;
  clearRetryTimer();
  clearWheelTimer();
  if (clearError) {
    lastErrorDetail = "";
  }
  if (vncClient) {
    vncClient.disconnect();
  }
}

function isBrowserActiveInSession() {
  return (
    store.state.session.status === "running" &&
    Boolean(store.state.session.browser_enabled)
  );
}

function canForwardCanvasInput() {
  return Boolean(
    store.browserPaneOpen &&
      isBrowserActiveInSession() &&
      store.state.session.browser_takeover &&
      !store.browserMasked &&
      !hasOpenModal() &&
      vncClient &&
      vncClient.state === "connected"
  );
}

function ensureVncClient() {
  const canvas = els.browserCanvas;
  if (!canvas) return null;
  if (vncClient && vncClient.canvas === canvas) {
    return vncClient;
  }
  if (vncClient) {
    vncClient.disconnect();
  }
  vncClient = new VncClient(canvas, {
    readOnly: !canForwardCanvasInput(),
    onStateChange: (nextState, detail) => {
      if (nextState === "connected") {
        retryAttempt = 0;
        lastErrorDetail = "";
        clearRetryTimer();
        if (vncClient && (store.browserMasked || (typeof document !== "undefined" && document.hidden))) {
          vncClient.setPaused(true);
        }
      } else if (nextState === "error" && detail) {
        lastErrorDetail = detail;
      }
      renderBrowserUiOnly();
      if (nextState === "disconnected" || nextState === "error") {
        scheduleReconnectIfNeeded();
      }
    },
    onResize: () => {
      renderBrowserUiOnly();
    },
    onClipboard: (text) => {
      if (
        typeof navigator !== "undefined" &&
        navigator.clipboard &&
        typeof navigator.clipboard.writeText === "function" &&
        typeof text === "string" &&
        text.length > 0 &&
        canForwardCanvasInput()
      ) {
        navigator.clipboard.writeText(text).catch(() => {});
      }
    },
    onError: (msg) => {
      lastErrorDetail = msg || "";
      renderBrowserUiOnly();
    },
  });
  return vncClient;
}

function scheduleReconnectIfNeeded() {
  if (
    !store.browserPaneOpen ||
    store.authFailed ||
    authStopped ||
    !isBrowserActiveInSession() ||
    (typeof document !== "undefined" && document.hidden)
  ) {
    clearRetryTimer();
    return;
  }
  if (connecting || retryTimerId !== null) return;
  if (vncClient && (vncClient.state === "connected" || vncClient.state === "connecting" || vncClient.state === "handshaking")) {
    return;
  }
  const idx = Math.min(retryAttempt, RECONNECT_DELAYS_MS.length - 1);
  const delay = RECONNECT_DELAYS_MS[idx];
  retryAttempt += 1;
  retryTimerId = setTimeout(() => {
    retryTimerId = null;
    connectWithTicket();
  }, delay);
}

async function connectWithTicket() {
  if (
    connecting ||
    !store.browserPaneOpen ||
    store.authFailed ||
    authStopped ||
    !isBrowserActiveInSession() ||
    (typeof document !== "undefined" && document.hidden)
  ) {
    return;
  }
  const client = ensureVncClient();
  if (!client) return;
  if (
    client.state === "connected" ||
    client.state === "connecting" ||
    client.state === "handshaking"
  ) {
    return;
  }

  clearRetryTimer();
  const myGen = ++connGen;
  connecting = true;
  renderBrowserUiOnly();

  try {
    const resp = await apiPost("/api/browser/ws-ticket", {});
    if (
      myGen !== connGen ||
      !store.browserPaneOpen ||
      store.authFailed ||
      authStopped ||
      !isBrowserActiveInSession()
    ) {
      return;
    }
    const ticket = typeof resp?.ticket === "string" ? resp.ticket : "";
    if (!ticket) {
      throw new Error("Сервер не выдал одноразовый WebSocket-тикет");
    }
    const loc =
      typeof window !== "undefined" && window.location
        ? window.location
        : { protocol: "http:", host: "127.0.0.1" };
    const wsProto = loc.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${wsProto}//${loc.host}/api/browser/ws?ticket=${encodeURIComponent(ticket)}`;
    client.setReadOnly(!canForwardCanvasInput());
    client.connect(wsUrl);
  } catch (err) {
    if (myGen !== connGen) return;
    lastErrorDetail = err?.message || "Не удалось подключиться к VNC";
    renderBrowserUiOnly();
    scheduleReconnectIfNeeded();
  } finally {
    if (myGen === connGen) {
      connecting = false;
    }
  }
}

function computeCanvasPoint(ev) {
  const canvas = els.browserCanvas;
  if (!canvas || !vncClient || vncClient.width <= 0 || vncClient.height <= 0) {
    return null;
  }
  const rect =
    typeof canvas.getBoundingClientRect === "function"
      ? canvas.getBoundingClientRect()
      : { left: 0, top: 0, width: canvas.width, height: canvas.height };
  if (!rect || rect.width <= 0 || rect.height <= 0) {
    return null;
  }
  const nx = Math.max(0, Math.min(1, (Number(ev.clientX) - rect.left) / rect.width));
  const ny = Math.max(0, Math.min(1, (Number(ev.clientY) - rect.top) / rect.height));
  return {
    x: Math.round(nx * vncClient.width),
    y: Math.round(ny * vncClient.height),
  };
}

function mouseButtonBit(button) {
  if (button === 0) return 1;
  if (button === 1) return 2;
  if (button === 2) return 4;
  return 0;
}

function updateFocusReleaseBtn() {
  if (!els.browserReleaseFocusBtn) return;
  const focused =
    typeof document !== "undefined" &&
    els.browserCanvas &&
    document.activeElement === els.browserCanvas;
  els.browserReleaseFocusBtn.hidden = !focused;
}

function releaseCanvasFocus() {
  if (vncClient) {
    vncClient.releaseAllKeys();
  }
  pointerMask = 0;
  const canvas = els.browserCanvas;
  if (canvas && typeof canvas.blur === "function") {
    canvas.blur();
  }
  if (els.composerInput && typeof els.composerInput.focus === "function" && !els.composerInput.disabled) {
    els.composerInput.focus();
  } else if (els.toggleBrowserBtn && typeof els.toggleBrowserBtn.focus === "function") {
    els.toggleBrowserBtn.focus();
  }
  updateFocusReleaseBtn();
}

function renderBrowserUiOnly() {
  const session = store.state.session;
  const st = session.status;
  const ph = session.phase;
  const browserEnabled = Boolean(session.browser_enabled);
  const takeover = Boolean(session.browser_takeover);
  const vncState = vncClient ? vncClient.state : "disconnected";
  const isConnected = st === "running" && browserEnabled && vncState === "connected";

  if (els.appShell) {
    els.appShell.classList.toggle("browser-open", Boolean(store.browserPaneOpen));
  }
  if (els.browserPane) {
    els.browserPane.hidden = !store.browserPaneOpen;
    els.browserPane.classList.toggle("is-connected", isConnected);
    els.browserPane.classList.toggle("is-takeover", takeover);
  }
  if (els.toggleBrowserBtn) {
    els.toggleBrowserBtn.setAttribute("aria-pressed", String(Boolean(store.browserPaneOpen)));
  }
  if (els.browserBadge) {
    els.browserBadge.hidden = !(
      st === "running" &&
      (browserEnabled || ph === "waiting_takeover")
    );
  }

  if (els.browserPaneStatusText) {
    if (st !== "running" && st !== "starting") {
      els.browserPaneStatusText.textContent = "Браузер не запущен";
    } else if (!browserEnabled && st === "running") {
      els.browserPaneStatusText.textContent = "Недоступен (seccomp)";
    } else if (takeover) {
      els.browserPaneStatusText.textContent = "Ручное управление (Takeover)";
    } else if (isConnected) {
      els.browserPaneStatusText.textContent = "Прямой эфир · Наблюдение";
    } else {
      els.browserPaneStatusText.textContent = "Подключение к экрану...";
    }
  }

  if (els.browserPaneActivity) {
    const activeTool = session.active_tool;
    const toolName = activeTool && typeof activeTool.name === "string" ? activeTool.name : "";
    if (st === "running" && toolName.startsWith("browser_")) {
      const target = typeof activeTool.target === "string" ? activeTool.target : "";
      els.browserPaneActivity.textContent = target ? `${toolName}: ${target}` : toolName;
      els.browserPaneActivity.hidden = false;
    } else {
      els.browserPaneActivity.textContent = "";
      els.browserPaneActivity.hidden = true;
    }
  }

  if (els.browserTakeoverBtn) {
    els.browserTakeoverBtn.disabled =
      Boolean(store.inFlight.browserTakeover) || !(st === "running" && browserEnabled);
    els.browserTakeoverBtn.setAttribute("aria-pressed", String(takeover));
    const span =
      typeof els.browserTakeoverBtn.querySelector === "function"
        ? els.browserTakeoverBtn.querySelector("span")
        : null;
    if (span) {
      span.textContent = takeover ? "Вернуть агенту" : "Перехватить";
    } else {
      els.browserTakeoverBtn.textContent = takeover ? "Вернуть агенту" : "Перехватить";
    }
  }

  if (els.browserHideInputBtn) {
    els.browserHideInputBtn.setAttribute("aria-pressed", String(Boolean(store.browserMasked)));
    const span =
      typeof els.browserHideInputBtn.querySelector === "function"
        ? els.browserHideInputBtn.querySelector("span")
        : null;
    if (span) {
      span.textContent = store.browserMasked ? "Показать экран" : "Скрыть экран";
    } else {
      els.browserHideInputBtn.textContent = store.browserMasked ? "Показать экран" : "Скрыть экран";
    }
  }

  if (els.browserPrivacyOverlay) {
    els.browserPrivacyOverlay.hidden = !store.browserMasked;
  }

  if (els.browserOfflineOverlay) {
    els.browserOfflineOverlay.hidden = isConnected;
    if (!isConnected && els.browserOfflineTitle && els.browserOfflineSub) {
      if (st === "stopped" || st === "stopping" || st === "error") {
        els.browserOfflineTitle.textContent = "Встроенный браузер не запущен";
        els.browserOfflineSub.textContent =
          "Запустите сессию в режиме auto или unconfined, чтобы видеть действия агента в реальном времени.";
      } else if (st === "starting") {
        els.browserOfflineTitle.textContent = "Запуск контейнера браузера...";
        els.browserOfflineSub.textContent = "Ожидаем готовности виртуального дисплея и VNC-сокета.";
      } else if (!browserEnabled) {
        els.browserOfflineTitle.textContent = "Встроенный браузер отключён в режиме seccomp";
        els.browserOfflineSub.textContent =
          "Переключите изоляцию на auto или unconfined и перезапустите сессию для просмотра Chromium.";
      } else if (store.authFailed || authStopped) {
        els.browserOfflineTitle.textContent = "Требуется повторная авторизация";
        els.browserOfflineSub.textContent =
          "Введите токен сессии на баннере сверху, чтобы возобновить подключение.";
      } else if (connecting || vncState === "connecting" || vncState === "handshaking") {
        els.browserOfflineTitle.textContent = "Подключение к экрану браузера...";
        els.browserOfflineSub.textContent = "Устанавливаем защищённый VNC-канал через локальный сервер.";
      } else {
        els.browserOfflineTitle.textContent = "Соединение с экраном приостановлено";
        els.browserOfflineSub.textContent =
          lastErrorDetail || "Ожидаем повторного подключения к виртуальному дисплею...";
      }
    }
  }

  if (els.browserPaneResolution) {
    if (vncClient && vncClient.width > 0 && vncClient.height > 0) {
      els.browserPaneResolution.textContent = `${vncClient.width}×${vncClient.height}`;
    } else {
      els.browserPaneResolution.textContent = "—";
    }
  }

  if (els.browserPaneHint) {
    els.browserPaneHint.textContent = takeover
      ? "Режим ручного управления · Ввод передаётся в браузер · Ctrl+Shift+Esc освобождает фокус"
      : "Режим наблюдения · Нажмите «Перехватить» для ввода · Ctrl+Shift+Esc освобождает фокус";
  }

  updateFocusReleaseBtn();
}

export async function renderBrowserPane() {
  const session = store.state.session;
  const st = session.status;
  const ph = session.phase;
  const browserEnabled = Boolean(session.browser_enabled);

  if (st === "stopped" || st === "error" || !browserEnabled) {
    store.browserAutoOpenedKey = "";
    store.browserUserDismissedKey = "";
  } else if (st === "running" && browserEnabled && !store.authFailed && !authStopped) {
    const toolName = String(session.active_tool?.name || "");
    if (ph === "waiting_takeover" && !store.browserPaneOpen) {
      store.browserPaneOpen = true;
    } else if (
      toolName.startsWith("browser_") &&
      !store.browserPaneOpen &&
      store.browserAutoOpenedKey !== "active" &&
      store.browserUserDismissedKey !== "active"
    ) {
      store.browserAutoOpenedKey = "active";
      store.browserPaneOpen = true;
    }
  }

  if (vncClient) {
    vncClient.setReadOnly(!canForwardCanvasInput());
    if (vncClient.state === "connected") {
      vncClient.setPaused(Boolean(store.browserMasked) || (typeof document !== "undefined" && Boolean(document.hidden)));
    }
  }

  renderBrowserUiOnly();

  const shouldConnect = Boolean(
    store.browserPaneOpen &&
      !store.authFailed &&
      !authStopped &&
      st === "running" &&
      browserEnabled &&
      (typeof document === "undefined" || !document.hidden)
  );

  if (!shouldConnect) {
    if (!store.browserPaneOpen || store.authFailed || authStopped || st !== "running" || !browserEnabled) {
      disconnectVnc({ clearError: st !== "running" || !browserEnabled });
      renderBrowserUiOnly();
    }
    return;
  }

  await connectWithTicket();
}

export async function openBrowserPane({ userInitiated = false } = {}) {
  store.browserPaneOpen = true;
  if (userInitiated) {
    store.browserUserDismissedKey = "";
  }
  await renderBrowserPane();
}

export function closeBrowserPane({ userInitiated = false } = {}) {
  store.browserPaneOpen = false;
  if (userInitiated && isBrowserActiveInSession()) {
    store.browserUserDismissedKey = "active";
  }
  disconnectVnc({ clearError: true });
  renderBrowserUiOnly();
  renderHeader();
}

export async function toggleBrowserPane() {
  if (store.browserPaneOpen) {
    closeBrowserPane({ userInitiated: true });
    return;
  }
  await openBrowserPane({ userInitiated: true });
}

export function setBrowserMasked(masked) {
  store.browserMasked = Boolean(masked);
  if (store.browserMasked && vncClient) {
    vncClient.releaseAllKeys();
    pointerMask = 0;
  }
  if (vncClient) {
    vncClient.setReadOnly(!canForwardCanvasInput());
    vncClient.setPaused(store.browserMasked || (typeof document !== "undefined" && Boolean(document.hidden)));
  }
  renderBrowserUiOnly();
}

export async function toggleBrowserTakeover(nextEnabled = !Boolean(store.state.session.browser_takeover)) {
  const desired = Boolean(nextEnabled);
  if (!isBrowserActiveInSession() || store.inFlight.browserTakeover) return;
  if (!desired && vncClient) {
    vncClient.releaseAllKeys();
    pointerMask = 0;
  }
  store.inFlight.browserTakeover = true;
  renderBrowserUiOnly();
  renderPhaseBanner();
  try {
    const res = await apiPost("/api/browser/takeover", { enabled: desired });
    if (res && (typeof res.state_seq === "number" || res.session)) {
      applyState(res);
    } else {
      store.state.session.browser_takeover = desired;
    }
    if (desired && !store.browserPaneOpen) {
      store.browserPaneOpen = true;
    }
  } catch (err) {
    lastErrorDetail = err?.message || "Не удалось переключить управление браузером";
  } finally {
    store.inFlight.browserTakeover = false;
    if (vncClient) {
      vncClient.setReadOnly(!canForwardCanvasInput());
    }
    renderBrowserUiOnly();
    renderHeader();
    renderPhaseBanner();
  }
}

export function handleBrowserAuthFailure() {
  authStopped = true;
  disconnectVnc();
  renderBrowserUiOnly();
}

export function handleBrowserPageHide() {
  disconnectVnc();
  renderBrowserUiOnly();
}

export function handleBrowserPageShow() {
  if (!store.authFailed) {
    authStopped = false;
  }
  renderBrowserPane();
}

export function resetBrowserPaneForTest() {
  authStopped = false;
  lastErrorDetail = "";
  retryAttempt = 0;
  disconnectVnc({ clearError: true });
  vncClient = null;
}

function bindCanvasEvents(canvas) {
  if (!canvas || boundTargets.has(canvas)) return;
  boundTargets.add(canvas);

  canvas.addEventListener("focus", () => {
    updateFocusReleaseBtn();
  });

  canvas.addEventListener("blur", () => {
    pointerMask = 0;
    if (vncClient) {
      vncClient.releaseAllKeys();
    }
    updateFocusReleaseBtn();
  });

  canvas.addEventListener("contextmenu", (ev) => {
    if (canForwardCanvasInput()) {
      ev.preventDefault();
    }
  });

  canvas.addEventListener("mousedown", (ev) => {
    if (typeof canvas.focus === "function") {
      canvas.focus();
    }
    if (!canForwardCanvasInput()) return;
    ev.preventDefault();
    const pt = computeCanvasPoint(ev);
    if (!pt) return;
    pointerMask |= mouseButtonBit(ev.button);
    vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
  });

  canvas.addEventListener("mouseup", (ev) => {
    if (!canForwardCanvasInput()) {
      pointerMask = 0;
      return;
    }
    ev.preventDefault();
    const pt = computeCanvasPoint(ev);
    pointerMask &= ~mouseButtonBit(ev.button);
    if (pt) {
      vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
    }
  });

  canvas.addEventListener("mousemove", (ev) => {
    if (!canForwardCanvasInput()) return;
    const pt = computeCanvasPoint(ev);
    if (!pt) return;
    vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
  });

  canvas.addEventListener("wheel", (ev) => {
    if (!canForwardCanvasInput()) return;
    ev.preventDefault();
    const pt = computeCanvasPoint(ev);
    if (!pt) return;
    let wheelBit = 0;
    if (Math.abs(ev.deltaY) >= Math.abs(ev.deltaX)) {
      if (ev.deltaY < 0) wheelBit = 8;
      else if (ev.deltaY > 0) wheelBit = 16;
    } else if (ev.deltaX < 0) {
      wheelBit = 32;
    } else if (ev.deltaX > 0) {
      wheelBit = 64;
    }
    if (!wheelBit) return;
    clearWheelTimer();
    vncClient.sendPointerEvent(pt.x, pt.y, pointerMask | wheelBit);
    wheelResetTimerId = setTimeout(() => {
      wheelResetTimerId = null;
      if (canForwardCanvasInput()) {
        vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
      }
    }, 10);
  });

  canvas.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey && ev.shiftKey && ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      releaseCanvasFocus();
      return;
    }
    if (!canForwardCanvasInput()) return;
    const keysym = domEventToKeysym(ev);
    if (!keysym) return;
    ev.preventDefault();
    ev.stopPropagation();
    vncClient.sendKeyEvent(keysym, true);
  });

  canvas.addEventListener("keyup", (ev) => {
    if (!canForwardCanvasInput()) return;
    const keysym = domEventToKeysym(ev);
    if (!keysym) return;
    ev.preventDefault();
    ev.stopPropagation();
    vncClient.sendKeyEvent(keysym, false);
  });

  canvas.addEventListener("paste", (ev) => {
    if (!canForwardCanvasInput()) return;
    const text = ev.clipboardData?.getData("text/plain");
    if (typeof text === "string" && text.length > 0) {
      ev.preventDefault();
      vncClient.sendClientCutText(text);
    }
  });
}

function bindButtonClick(el, fn) {
  if (!el || boundTargets.has(el)) return;
  boundTargets.add(el);
  el.addEventListener("click", fn);
}

export function initBrowserPane() {
  bindButtonClick(els.toggleBrowserBtn, () => {
    toggleBrowserPane();
  });
  bindButtonClick(els.browserCloseBtn, () => {
    closeBrowserPane({ userInitiated: true });
  });
  bindButtonClick(els.browserTakeoverBtn, () => {
    toggleBrowserTakeover();
  });
  bindButtonClick(els.phaseReturnBrowserBtn, () => {
    toggleBrowserTakeover(false);
  });
  bindButtonClick(els.browserHideInputBtn, () => {
    setBrowserMasked(!store.browserMasked);
  });
  bindButtonClick(els.browserReleaseFocusBtn, () => {
    releaseCanvasFocus();
  });

  bindCanvasEvents(els.browserCanvas);

  if (typeof document !== "undefined" && !boundDocs.has(document)) {
    boundDocs.add(document);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        if (vncClient) {
          vncClient.releaseAllKeys();
          if (vncClient.state === "connected") {
            vncClient.setPaused(true);
          }
        }
        pointerMask = 0;
        clearRetryTimer();
      } else {
        renderBrowserPane();
      }
    });
  }

  if (typeof window !== "undefined" && !boundWins.has(window)) {
    boundWins.add(window);
    window.addEventListener("blur", () => {
      pointerMask = 0;
      if (vncClient) {
        vncClient.releaseAllKeys();
      }
    });
  }

  renderBrowserUiOnly();
}
