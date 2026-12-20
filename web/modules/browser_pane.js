/**
 * Embedded VNC Browser pane controller:
 * - Lazy single-use WebSocket ticket authentication (/api/browser/ws-ticket -> /api/browser/ws)
 * - Read-only observation vs interactive Takeover mode (/api/browser/takeover)
 * - Canvas pointer/keyboard/clipboard forwarding with modal, privacy-mask, and blur safety guards
 * - Auto-open on browser tool / waiting_takeover, backoff reconnect, and bfcache/auth teardown
 */

import { attachFilesToComposer } from "./attachments.js";
import { buildAssessmentHandoffUrl, sanitizeNonSecretUrl } from "./assessment_helpers.js";
import { els } from "./dom.js";
import { hasOpenModal, syncBackgroundInertness } from "./modals.js";
import { applyState, store } from "./state.js";
import { apiPost } from "./transport.js";
import { copyText, showToast } from "./utils.js";
import { VncClient, domEventToKeysym, isPureLatin1 } from "./vnc_client.js";
import { renderHeader, renderPhaseBanner, syncBrowserHeaderButton } from "./views.js";

const RECONNECT_DELAYS_MS = [800, 1600, 3200, 6400, 12800, 25000];
const MAX_AUTO_RECONNECT_ATTEMPTS = RECONNECT_DELAYS_MS.length;

const boundTargets = new WeakSet();
const boundDocs = new WeakSet();
const boundWins = new WeakSet();

let vncClient = null;
let connGen = 0;
let connecting = false;
let retryAttempt = 0;
let reconnectExhausted = false;
let retryTimerId = null;
let authStopped = false;
let pointerMask = 0;
let wheelResetTimerId = null;
let pendingWheelReleasePoint = null;
let lastErrorDetail = "";
let takeoverRequestPromise = null;
let releaseTakeoverPending = false;
let latestRemoteClipboard = "";
let lastObservedBrowserUrl = "";
let pastePopoverOpen = false;
let fullscreenActive = false;
let dragSplitterActive = false;
let splitterPointerId = null;
let paneWidthPx = null;
let topbarResizeObserver = null;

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
  pendingWheelReleasePoint = null;
}

function flushPendingWheelRelease() {
  if (wheelResetTimerId !== null) {
    clearTimeout(wheelResetTimerId);
    wheelResetTimerId = null;
  }
  const pt = pendingWheelReleasePoint;
  pendingWheelReleasePoint = null;
  if (pt && canForwardCanvasInput()) {
    vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
  }
}

function disconnectVnc({ clearError = false } = {}) {
  connGen += 1;
  connecting = false;
  pointerMask = 0;
  latestRemoteClipboard = "";
  clearRetryTimer();
  clearWheelTimer();
  if (clearError) {
    lastErrorDetail = "";
    reconnectExhausted = false;
  }
  if (vncClient) {
    vncClient.disconnect();
  }
}

function syncTopbarHeightVar() {
  const height = els.topbar?.getBoundingClientRect?.().height;
  if (els.appShell?.style && typeof height === "number" && height > 0) {
    els.appShell.style.setProperty("--topbar-height", `${Math.ceil(height)}px`);
  }
}

function setPaneWidth(nextWidth = paneWidthPx) {
  if (!els.appShell?.style || !els.browserPane || els.browserPane.hidden || isBrowserFullscreenActive()) return;
  const winWidth = window.innerWidth || 1440;
  if (winWidth <= 1200) return;
  const grid = els.browserPane.closest(".workspace-grid");
  const style = grid && window.getComputedStyle(grid);
  const sidebar = parseFloat(style?.getPropertyValue?.("--browser-sidebar-width")) || 356;
  const chatMin = parseFloat(style?.getPropertyValue?.("--browser-chat-min-width")) || 360;
  const gap = parseFloat(style?.columnGap) || 0;
  const available = (grid?.clientWidth || winWidth) - sidebar - chatMin - 2 * gap;
  const minWidth = 360;
  const maxWidth = Math.max(minWidth, Math.min(960, Math.floor(available)));
  if (nextWidth === null) {
    paneWidthPx = null;
    els.appShell.style.removeProperty("--browser-pane-width");
  } else {
    paneWidthPx = Math.max(minWidth, Math.min(maxWidth, Math.round(nextWidth)));
    els.appShell.style.setProperty("--browser-pane-width", `${paneWidthPx}px`);
  }
  const width = paneWidthPx ?? Math.round(els.browserPane.getBoundingClientRect().width);
  els.browserSplitter?.setAttribute("aria-valuemin", String(minWidth));
  els.browserSplitter?.setAttribute("aria-valuemax", String(maxWidth));
  els.browserSplitter?.setAttribute("aria-valuenow", String(width));
}

function isBrowserFullscreenActive() {
  if (typeof document !== "undefined" && document.fullscreenElement) {
    return document.fullscreenElement === els.browserPane;
  }
  return fullscreenActive;
}

function typeRemoteText(text) {
  if (!vncClient || !canForwardCanvasInput() || typeof text !== "string" || !text) {
    return false;
  }
  vncClient.typeUnicodeText(text);
  return true;
}

function sendRemoteClipboardText(text) {
  if (!vncClient || !canForwardCanvasInput() || typeof text !== "string" || !text) {
    return false;
  }
  if (!isPureLatin1(text)) {
    showToast(
      "X11 буфер поддерживает только Latin-1: для кириллицы и символов используйте «Ввести текст».",
      "amber"
    );
  }
  vncClient.sendClientCutText(text);
  return true;
}

function sendRemoteText(text) {
  return typeRemoteText(text);
}

function sendRemoteShortcut(modifierKeysym, keyKeysym) {
  if (!vncClient || !canForwardCanvasInput()) return false;
  if (modifierKeysym) vncClient.sendKeyEvent(modifierKeysym, true);
  vncClient.sendKeyEvent(keyKeysym, true);
  vncClient.sendKeyEvent(keyKeysym, false);
  if (modifierKeysym) vncClient.sendKeyEvent(modifierKeysym, false);
  els.browserCanvas?.focus?.();
  return true;
}

export function closeBrowserPastePopover({ restoreFocus = false } = {}) {
  pastePopoverOpen = false;
  if (els.browserPastePopover) els.browserPastePopover.hidden = true;
  if (els.browserPasteBtn) els.browserPasteBtn.setAttribute("aria-expanded", "false");
  if (restoreFocus && canForwardCanvasInput() && typeof els.browserCanvas?.focus === "function") {
    els.browserCanvas.focus();
  }
}

function toggleBrowserPastePopover() {
  if (pastePopoverOpen) {
    closeBrowserPastePopover({ restoreFocus: true });
    return;
  }
  pastePopoverOpen = true;
  if (els.browserPastePopover) els.browserPastePopover.hidden = false;
  if (els.browserPasteBtn) els.browserPasteBtn.setAttribute("aria-expanded", "true");
  els.browserPasteInput?.focus?.();
}

async function reconnectBrowserPane() {
  retryAttempt = 0;
  reconnectExhausted = false;
  lastErrorDetail = "";
  clearRetryTimer();
  disconnectVnc({ clearError: true });
  renderBrowserUiOnly();
  await connectWithTicket();
}

export function snapshotBrowserToChat() {
  const canvas = els.browserCanvas;
  if (!canvas || !vncClient || vncClient.state !== "connected" || store.browserMasked) {
    showToast("Сначала откройте подключённый и незамаскированный экран браузера.", "amber");
    return;
  }
  const attachBlob = (blob) => {
    if (!blob || !blob.size) {
      showToast("Не удалось создать снимок экрана.", "error");
      return;
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const filename = `browser-${stamp}.png`;
    const file =
      typeof File === "function"
        ? new File([blob], filename, { type: "image/png" })
        : {
            name: filename,
            size: blob.size,
            type: "image/png",
            arrayBuffer: () => blob.arrayBuffer(),
          };
    if (attachFilesToComposer([file])) {
      showToast("Снимок браузера прикреплён к сообщению.", "ok");
    }
  };
  if (typeof canvas.toBlob === "function") {
    canvas.toBlob(attachBlob, "image/png");
    return;
  }
  showToast("Снимок экрана не поддерживается в текущем браузере.", "amber");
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
        reconnectExhausted = false;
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
      // Never silently overwrite host clipboard on untrusted ServerCutText; require explicit user copy click.
      latestRemoteClipboard = typeof text === "string" ? text : "";
      renderBrowserUiOnly();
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
  if (retryAttempt >= MAX_AUTO_RECONNECT_ATTEMPTS) {
    reconnectExhausted = true;
    renderBrowserUiOnly();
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
    connecting = false;
    client.setReadOnly(!canForwardCanvasInput());
    client.connect(wsUrl);
  } catch (err) {
    if (myGen !== connGen) return;
    connecting = false;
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
    const opening = els.browserPane.hidden && store.browserPaneOpen;
    const fullscreen = isBrowserFullscreenActive();
    const leavingFullscreen = els.browserPane.classList.contains("is-fullscreen") && !fullscreen;
    els.browserPane.hidden = !store.browserPaneOpen;
    els.browserPane.classList.toggle("is-connected", isConnected);
    els.browserPane.classList.toggle("is-takeover", takeover);
    els.browserPane.classList.toggle("is-native-scale", Boolean(store.browserNativeScale));
    els.browserPane.classList.toggle("is-fullscreen", fullscreen);
    if (opening || leavingFullscreen) setPaneWidth();
  }
  syncTopbarHeightVar();
  syncBrowserHeaderButton();
  syncBackgroundInertness();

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

  const activeTool = session.active_tool;
  const toolName = activeTool && typeof activeTool.name === "string" ? activeTool.name : "";
  const rawTarget = activeTool && typeof activeTool.target === "string" ? activeTool.target : "";
  if (els.browserPaneActivity) {
    if (st === "running" && toolName.startsWith("browser_")) {
      els.browserPaneActivity.textContent = rawTarget ? `${toolName}: ${rawTarget}` : toolName;
      els.browserPaneActivity.hidden = false;
    } else {
      els.browserPaneActivity.textContent = "";
      els.browserPaneActivity.hidden = true;
    }
  }
  if (st !== "running" || !browserEnabled) {
    lastObservedBrowserUrl = "";
  } else if (toolName.startsWith("browser_") && rawTarget) {
    const safeToolTarget = sanitizeNonSecretUrl(rawTarget);
    if (safeToolTarget && /^https?:\/\//i.test(safeToolTarget)) {
      lastObservedBrowserUrl = safeToolTarget;
    }
  }
  if (els.browserSendAssessmentLink) {
    if (lastObservedBrowserUrl) {
      els.browserSendAssessmentLink.href = buildAssessmentHandoffUrl({ url: lastObservedBrowserUrl });
      els.browserSendAssessmentLink.hidden = false;
    } else if (st === "running" && browserEnabled) {
      els.browserSendAssessmentLink.href = "/assessment";
      els.browserSendAssessmentLink.hidden = false;
    } else {
      els.browserSendAssessmentLink.href = "/assessment";
      els.browserSendAssessmentLink.hidden = true;
    }
  }
  const canTakeoverInput = Boolean(isConnected && takeover && !store.browserMasked);
  for (const navBtn of [els.browserNavBackBtn, els.browserNavForwardBtn, els.browserNavReloadBtn]) {
    if (navBtn) navBtn.disabled = !canTakeoverInput;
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

  if (els.browserPasteBtn) {
    els.browserPasteBtn.disabled = !(isConnected && takeover && !store.browserMasked);
    els.browserPasteBtn.setAttribute("aria-expanded", String(Boolean(pastePopoverOpen)));
  }
  if (els.browserPastePopover && !(isConnected && takeover && !store.browserMasked) && pastePopoverOpen) {
    closeBrowserPastePopover({ restoreFocus: false });
  }
  if (els.browserCopyRemoteBtn) {
    els.browserCopyRemoteBtn.hidden = !latestRemoteClipboard;
  }
  if (els.browserSnapshotBtn) {
    els.browserSnapshotBtn.disabled = !(isConnected && !store.browserMasked);
  }
  if (els.browserScaleBtn) {
    const isNative = Boolean(store.browserNativeScale);
    els.browserScaleBtn.setAttribute("aria-pressed", String(isNative));
    const span =
      typeof els.browserScaleBtn.querySelector === "function"
        ? els.browserScaleBtn.querySelector("span")
        : null;
    if (span) span.textContent = isNative ? "Вписать" : "1:1";
  }
  if (els.browserFullscreenBtn) {
    els.browserFullscreenBtn.setAttribute("aria-pressed", String(isBrowserFullscreenActive()));
  }

  if (els.browserPrivacyOverlay) {
    els.browserPrivacyOverlay.hidden = !store.browserMasked;
  }
  if (els.browserCanvas) {
    // Skip the covered canvas when navigating an offline or hidden display.
    els.browserCanvas.tabIndex = isConnected && !store.browserMasked ? 0 : -1;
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
      } else if (reconnectExhausted) {
        els.browserOfflineTitle.textContent = "Не удалось переподключиться к экрану";
        els.browserOfflineSub.textContent =
          lastErrorDetail || "Автоматические попытки исчерпаны. Нажмите «Переподключить».";
      } else {
        els.browserOfflineTitle.textContent = "Соединение с экраном приостановлено";
        els.browserOfflineSub.textContent =
          lastErrorDetail || "Ожидаем повторного подключения к виртуальному дисплею...";
      }
    }
  }

  if (els.browserReconnectBtn) {
    els.browserReconnectBtn.hidden = !(
      st === "running" &&
      browserEnabled &&
      !store.authFailed &&
      !authStopped &&
      !isConnected
    );
    els.browserReconnectBtn.disabled = Boolean(connecting);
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
    releaseTakeoverPending = false;
  } else if (st === "running" && browserEnabled && !store.authFailed && !authStopped && !releaseTakeoverPending) {
    const toolName = String(session.active_tool?.name || "");
    if (ph !== "waiting_takeover" && store.browserUserDismissedKey === "waiting_takeover") {
      store.browserUserDismissedKey = "";
    }
    if (
      ph === "waiting_takeover" &&
      !store.browserPaneOpen &&
      store.browserUserDismissedKey !== "waiting_takeover"
    ) {
      store.browserPaneOpen = true;
    } else if (
      toolName.startsWith("browser_") &&
      !store.browserPaneOpen &&
      store.browserAutoOpenedKey !== "active" &&
      !store.browserUserDismissedKey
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
    releaseTakeoverPending = false;
    store.browserUserDismissedKey = "";
  }
  await renderBrowserPane();
}

export function closeBrowserPane({ userInitiated = false } = {}) {
  store.browserPaneOpen = false;
  closeBrowserPastePopover({ restoreFocus: false });
  if (fullscreenActive) {
    fullscreenActive = false;
  }
  const activeSession = isBrowserActiveInSession();
  const isTakeover = Boolean(store.state.session.browser_takeover);
  const waitingTakeover = store.state.session.phase === "waiting_takeover";
  const inFlightTakeover = Boolean(store.inFlight.browserTakeover);
  const shouldRelease = Boolean(userInitiated && activeSession && (isTakeover || waitingTakeover || inFlightTakeover));
  if (userInitiated && activeSession) {
    store.browserUserDismissedKey = waitingTakeover || inFlightTakeover ? "waiting_takeover" : "active";
  }
  disconnectVnc({ clearError: true });
  renderBrowserUiOnly();
  renderHeader();
  if (shouldRelease) {
    releaseTakeoverPending = true;
    void toggleBrowserTakeover(false);
  }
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
  if (!isBrowserActiveInSession()) return;
  if (desired) {
    releaseTakeoverPending = false;
  }
  if (store.inFlight.browserTakeover) {
    if (!desired) {
      releaseTakeoverPending = true;
      if (takeoverRequestPromise) {
        await takeoverRequestPromise;
      }
    }
    return;
  }
  if (!desired) {
    releaseTakeoverPending = false;
    if (vncClient) {
      vncClient.releaseAllKeys();
    }
    pointerMask = 0;
    if (
      typeof document !== "undefined" &&
      els.browserCanvas &&
      document.activeElement === els.browserCanvas &&
      typeof els.browserCanvas.blur === "function"
    ) {
      els.browserCanvas.blur();
    }
  }
  store.inFlight.browserTakeover = true;
  renderBrowserUiOnly();
  renderPhaseBanner();
  const reqPromise = (async () => {
    try {
      const res = await apiPost("/api/browser/takeover", { enabled: desired });
      if (res && (typeof res.state_seq === "number" || res.session)) {
        applyState(res);
      } else {
        store.state.session.browser_takeover = desired;
      }
      if (
        desired &&
        !releaseTakeoverPending &&
        !store.browserPaneOpen &&
        !store.browserUserDismissedKey
      ) {
        store.browserPaneOpen = true;
      }
    } catch {
      if (!store.authFailed) {
        showToast("Не удалось переключить управление браузером. Попробуйте ещё раз.", "error");
      }
    } finally {
      store.inFlight.browserTakeover = false;
      if (takeoverRequestPromise === reqPromise) {
        takeoverRequestPromise = null;
      }
      const needsQueuedRelease = Boolean(
        desired &&
          releaseTakeoverPending &&
          !store.browserPaneOpen &&
          isBrowserActiveInSession() &&
          (store.state.session.browser_takeover || store.state.session.phase === "waiting_takeover")
      );
      if (!needsQueuedRelease) {
        releaseTakeoverPending = false;
      }
      if (vncClient) {
        vncClient.setReadOnly(!canForwardCanvasInput());
      }
      renderBrowserUiOnly();
      renderHeader();
      renderPhaseBanner();
      if (needsQueuedRelease) {
        releaseTakeoverPending = false;
        await toggleBrowserTakeover(false);
      }
    }
  })();
  takeoverRequestPromise = reqPromise;
  await reqPromise;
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
  reconnectExhausted = false;
  latestRemoteClipboard = "";
  lastObservedBrowserUrl = "";
  pastePopoverOpen = false;
  fullscreenActive = false;
  dragSplitterActive = false;
  splitterPointerId = null;
  paneWidthPx = null;
  takeoverRequestPromise = null;
  releaseTakeoverPending = false;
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
    if (!canForwardCanvasInput()) return;
    if (typeof canvas.focus === "function") {
      canvas.focus();
    }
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
    const scale = ev.deltaMode === 1 ? 16 : ev.deltaMode === 2 ? 120 : 1;
    const dy = Number(ev.deltaY || 0) * scale;
    const dx = Number(ev.deltaX || 0) * scale;
    let wheelBit = 0;
    let primaryDelta = 0;
    if (Math.abs(dy) >= Math.abs(dx)) {
      primaryDelta = dy;
      if (dy < 0) wheelBit = 8;
      else if (dy > 0) wheelBit = 16;
    } else if (dx < 0) {
      primaryDelta = dx;
      wheelBit = 32;
    } else if (dx > 0) {
      primaryDelta = dx;
      wheelBit = 64;
    }
    if (!wheelBit) return;
    const steps = Math.max(1, Math.min(5, Math.round(Math.abs(primaryDelta) / 40) || 1));
    flushPendingWheelRelease();
    for (let i = 0; i < steps - 1; i++) {
      vncClient.sendPointerEvent(pt.x, pt.y, pointerMask | wheelBit);
      vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
    }
    vncClient.sendPointerEvent(pt.x, pt.y, pointerMask | wheelBit);
    const releasePt = { x: pt.x, y: pt.y };
    pendingWheelReleasePoint = releasePt;
    wheelResetTimerId = setTimeout(() => {
      wheelResetTimerId = null;
      pendingWheelReleasePoint = null;
      if (canForwardCanvasInput()) {
        vncClient.sendPointerEvent(releasePt.x, releasePt.y, pointerMask);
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
      sendRemoteText(text);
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
  bindButtonClick(els.browserNavBackBtn, () => {
    sendRemoteShortcut(0xffe9, 0xff51);
  });
  bindButtonClick(els.browserNavForwardBtn, () => {
    sendRemoteShortcut(0xffe9, 0xff53);
  });
  bindButtonClick(els.browserNavReloadBtn, () => {
    sendRemoteShortcut(0xffe3, 0x0072);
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
  bindButtonClick(els.browserPasteBtn, () => {
    toggleBrowserPastePopover();
  });
  bindButtonClick(els.browserPasteCloseBtn, () => {
    closeBrowserPastePopover({ restoreFocus: true });
  });
  bindButtonClick(els.browserPasteSendBtn, () => {
    const text = els.browserPasteInput?.value || "";
    if (!text) return;
    if (typeRemoteText(text)) {
      if (els.browserPasteInput) els.browserPasteInput.value = "";
      closeBrowserPastePopover({ restoreFocus: true });
    }
  });
  bindButtonClick(els.browserPasteClipboardBtn, () => {
    const text = els.browserPasteInput?.value || "";
    if (!text) return;
    if (sendRemoteClipboardText(text)) {
      if (els.browserPasteInput) els.browserPasteInput.value = "";
      closeBrowserPastePopover({ restoreFocus: true });
    }
  });
  if (els.browserPasteInput && !boundTargets.has(els.browserPasteInput)) {
    boundTargets.add(els.browserPasteInput);
    els.browserPasteInput.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        els.browserPasteSendBtn?.click();
      }
    });
  }
  bindButtonClick(els.browserCopyRemoteBtn, async () => {
    if (!latestRemoteClipboard) return;
    if (await copyText(latestRemoteClipboard)) {
      showToast("Текст из буфера браузера скопирован.", "ok");
    }
  });
  bindButtonClick(els.browserSnapshotBtn, () => {
    snapshotBrowserToChat();
  });
  bindButtonClick(els.browserScaleBtn, () => {
    store.browserNativeScale = !store.browserNativeScale;
    renderBrowserUiOnly();
  });
  bindButtonClick(els.browserFullscreenBtn, () => {
    if (typeof document !== "undefined" && document.fullscreenElement === els.browserPane) {
      document.exitFullscreen?.().catch(() => {});
      return;
    }
    if (!fullscreenActive && typeof els.browserPane?.requestFullscreen === "function") {
      els.browserPane.requestFullscreen().catch(() => {
        if (!store.browserPaneOpen) return;
        fullscreenActive = true;
        renderBrowserUiOnly();
      });
      return;
    }
    fullscreenActive = !fullscreenActive;
    renderBrowserUiOnly();
  });
  bindButtonClick(els.browserReconnectBtn, () => {
    void reconnectBrowserPane();
  });

  if (els.browserSplitter && !boundTargets.has(els.browserSplitter)) {
    boundTargets.add(els.browserSplitter);
    els.browserSplitter.addEventListener("pointerdown", (ev) => {
      ev.preventDefault();
      dragSplitterActive = true;
      splitterPointerId = ev.pointerId ?? null;
      if (ev.pointerId !== undefined) {
        els.browserSplitter.setPointerCapture?.(ev.pointerId);
      }
    });
    els.browserSplitter.addEventListener("pointermove", (ev) => {
      if (!dragSplitterActive || typeof window === "undefined" || !window.innerWidth) return;
      setPaneWidth(window.innerWidth - Number(ev.clientX || 0));
    });
    const stopPointerDrag = (ev) => {
      if (!dragSplitterActive) return;
      dragSplitterActive = false;
      if (splitterPointerId !== null) {
        els.browserSplitter.releasePointerCapture?.(splitterPointerId);
        splitterPointerId = null;
      } else if (ev?.pointerId !== undefined) {
        els.browserSplitter.releasePointerCapture?.(ev.pointerId);
      }
    };
    els.browserSplitter.addEventListener("pointerup", stopPointerDrag);
    els.browserSplitter.addEventListener("pointercancel", stopPointerDrag);
    els.browserSplitter.addEventListener("mousedown", (ev) => {
      if (typeof window !== "undefined" && "PointerEvent" in window) return;
      ev.preventDefault();
      dragSplitterActive = true;
    });
    els.browserSplitter.addEventListener("keydown", (ev) => {
      const current = paneWidthPx || els.browserPane?.getBoundingClientRect?.().width || 480;
      if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        setPaneWidth(current + 32);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        setPaneWidth(current - 32);
      } else if (ev.key === "Home") {
        ev.preventDefault();
        setPaneWidth(null);
      }
    });
  }

  bindCanvasEvents(els.browserCanvas);

  if (typeof document !== "undefined" && !boundDocs.has(document)) {
    boundDocs.add(document);
    document.addEventListener("fullscreenchange", () => {
      fullscreenActive = document.fullscreenElement === els.browserPane;
      renderBrowserUiOnly();
    });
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

  if (typeof ResizeObserver === "function" && els.topbar && !topbarResizeObserver) {
    topbarResizeObserver = new ResizeObserver(() => syncTopbarHeightVar());
    topbarResizeObserver.observe(els.topbar);
  }

  if (typeof window !== "undefined" && !boundWins.has(window)) {
    boundWins.add(window);
    window.addEventListener("resize", () => {
      syncTopbarHeightVar();
      setPaneWidth();
    });
    window.addEventListener("mousemove", (ev) => {
      if (dragSplitterActive && window.innerWidth) {
        setPaneWidth(window.innerWidth - Number(ev.clientX || 0));
        return;
      }
      if (pointerMask !== 0 && ev.target !== els.browserCanvas && canForwardCanvasInput()) {
        const pt = computeCanvasPoint(ev);
        if (pt) {
          vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
        }
      }
    });
    window.addEventListener("mouseup", (ev) => {
      if (dragSplitterActive) {
        dragSplitterActive = false;
      }
      const bit = mouseButtonBit(ev.button);
      if (pointerMask !== 0 && (pointerMask & bit) !== 0) {
        pointerMask &= ~bit;
        if (canForwardCanvasInput()) {
          const pt = computeCanvasPoint(ev);
          if (pt) {
            vncClient.sendPointerEvent(pt.x, pt.y, pointerMask);
          }
        }
      }
    });
    window.addEventListener("blur", () => {
      dragSplitterActive = false;
      pointerMask = 0;
      if (vncClient) {
        vncClient.releaseAllKeys();
      }
    });
  }

  renderBrowserUiOnly();
}
