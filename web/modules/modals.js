import { MAX_LOGS } from "./constants.js";
import { els } from "./dom.js";
import { formatBytes, formatTimestamp, isSafeHttpUrl } from "./utils.js";
import { isScrolledNearBottom } from "./messages.js";
import { store } from "./state.js";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "summary",
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

const modalPrevFocus = new Map();
let sidebarPrevFocus = null;
let scopeOriginalContent = "";
let backdropPointerDownModal = null;

let renderedFilterKey = "";
const logsRenderState = {
  filter: "all",
  epoch: -1,
  lastSeq: 0,
  lastTailKey: "",
  count: 0,
};

const caidoRenderState = {
  epoch: -1,
  lastSeq: 0,
  lastTailKey: "",
  count: 0,
};

let mobileMediaQuery = null;

function isElementVisibleForFocus(el) {
  if (!el || el.hidden) return false;
  if (el.closest("[hidden]")) return false;
  if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") return false;
  }
  return true;
}

function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== "function") return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(isElementVisibleForFocus);
}

function trapTabKey(ev, container) {
  if (ev.key !== "Tab") return;
  const focusables = getFocusableElements(container);
  if (focusables.length === 0) {
    ev.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;

  if (ev.shiftKey) {
    if (active === first || !container.contains(active)) {
      ev.preventDefault();
      last.focus();
    }
  } else if (active === last || !container.contains(active)) {
    ev.preventDefault();
    first.focus();
  }
}

export function hasOpenModal() {
  return Boolean(
    (els.scopeModal && !els.scopeModal.hidden) ||
      (els.caidoLoginModal && !els.caidoLoginModal.hidden) ||
      (els.logsModal && !els.logsModal.hidden)
  );
}

export function getTopOpenModal() {
  if (els.logsModal && !els.logsModal.hidden) return els.logsModal;
  if (els.caidoLoginModal && !els.caidoLoginModal.hidden) return els.caidoLoginModal;
  if (els.scopeModal && !els.scopeModal.hidden) return els.scopeModal;
  return null;
}

export function syncBackgroundInertness() {
  const modalOpen = hasOpenModal();
  const sidebarOpen = isMobileSidebarOpen();
  const shell =
    els.appShell || (typeof document !== "undefined" ? document.querySelector(".app-shell") : null);
  if (shell) {
    shell.inert = modalOpen;
  }
  const topbar =
    els.topbar || (typeof document !== "undefined" ? document.querySelector(".topbar") : null);
  if (topbar) {
    topbar.inert = !modalOpen && sidebarOpen;
  }
  const mainPane =
    els.mainPane || (typeof document !== "undefined" ? document.querySelector(".main-pane") : null);
  if (mainPane) {
    mainPane.inert = !modalOpen && sidebarOpen;
  }
}

export function isScopeModalDirty() {
  if (!els.scopeModal || els.scopeModal.hidden || !els.scopeEditorTextarea) return false;
  return els.scopeEditorTextarea.value !== scopeOriginalContent;
}

export function openModal(modalEl) {
  if (!modalEl) return;
  if (
    typeof document !== "undefined" &&
    document.activeElement &&
    typeof document.activeElement.focus === "function"
  ) {
    modalPrevFocus.set(modalEl, document.activeElement);
  }
  modalEl.hidden = false;
  syncBackgroundInertness();

  if (modalEl === els.logsModal) {
    store.unreadLogsCount = 0;
    renderLogsBadge();
    renderLogsModal({ forceFull: true });
  } else if (modalEl === els.caidoLoginModal) {
    renderCaidoLoginModal({ forceFull: true });
  }

  let initialTarget = null;
  if (modalEl === els.scopeModal && els.scopeEditorTextarea) {
    initialTarget = els.scopeEditorTextarea;
  } else if (modalEl === els.caidoLoginModal) {
    const candidate =
      els.caidoLoginStartBtn && !els.caidoLoginStartBtn.hidden && !els.caidoLoginStartBtn.disabled
        ? els.caidoLoginStartBtn
        : els.caidoLoginStopBtn && !els.caidoLoginStopBtn.hidden && !els.caidoLoginStopBtn.disabled
          ? els.caidoLoginStopBtn
          : null;
    initialTarget = candidate || getFocusableElements(modalEl)[0] || null;
  } else {
    initialTarget = getFocusableElements(modalEl)[0] || null;
  }

  if (initialTarget && typeof initialTarget.focus === "function") {
    initialTarget.focus();
  }
}

export function closeModal(modalEl, { force = false } = {}) {
  if (!modalEl || modalEl.hidden) return true;
  if (modalEl === els.scopeModal && !force && isScopeModalDirty()) {
    const ok =
      typeof window !== "undefined" && typeof window.confirm === "function"
        ? window.confirm("Есть несохранённые изменения в SCOPE.md. Закрыть без сохранения?")
        : true;
    if (!ok) return false;
  }

  modalEl.hidden = true;
  syncBackgroundInertness();
  const prev = modalPrevFocus.get(modalEl);
  modalPrevFocus.delete(modalEl);
  if (prev && prev.isConnected && isElementVisibleForFocus(prev) && typeof prev.focus === "function") {
    prev.focus();
  }
  return true;
}

export function updateScopeStats() {
  if (!els.scopeEditorTextarea || !els.scopeEditorStats) return;
  const text = els.scopeEditorTextarea.value || "";
  const bytes = new TextEncoder().encode(text).length;
  const lines = text ? text.split("\n").length : 0;
  els.scopeEditorStats.textContent = `${formatBytes(bytes)} байт • ${lines} строк`;
  if (els.scopeSaveBtn) {
    els.scopeSaveBtn.disabled = Boolean(store.inFlight.scopeSave) || !isScopeModalDirty();
  }
}

export function openScopeModal() {
  if (!store.initialStateLoaded) return;
  const initialText = store.state.scope.content || "";
  scopeOriginalContent = initialText;
  if (els.scopeEditorTextarea) {
    els.scopeEditorTextarea.value = initialText;
  }
  openModal(els.scopeModal);
  updateScopeStats();
}

export function syncScopeOriginalContent(savedContent) {
  scopeOriginalContent = String(savedContent ?? "");
  updateScopeStats();
}

export function isMobileSidebarOpen() {
  return Boolean(els.sidebar && els.sidebar.classList.contains("is-open"));
}

export function syncSidebarAccessibility() {
  if (!els.sidebar) return;
  const isMobileViewport = Boolean(mobileMediaQuery && mobileMediaQuery.matches);
  const isHiddenMobile = isMobileViewport && !els.sidebar.classList.contains("is-open");

  els.sidebar.inert = isHiddenMobile;
  if (isHiddenMobile) {
    els.sidebar.setAttribute("aria-hidden", "true");
  } else {
    els.sidebar.removeAttribute("aria-hidden");
  }
  if (!isMobileViewport && els.sidebar.classList.contains("is-open")) {
    els.sidebar.classList.remove("is-open");
    if (els.sidebarBackdrop) els.sidebarBackdrop.hidden = true;
    if (els.sidebarToggleBtn) els.sidebarToggleBtn.setAttribute("aria-expanded", "false");
  }
  syncBackgroundInertness();
}

export function initSidebarResponsiveness() {
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    mobileMediaQuery = window.matchMedia("(max-width: 960px)");
    const listener = () => syncSidebarAccessibility();
    if (typeof mobileMediaQuery.addEventListener === "function") {
      mobileMediaQuery.addEventListener("change", listener);
    } else if (typeof mobileMediaQuery.addListener === "function") {
      mobileMediaQuery.addListener(listener);
    }
  }
  syncSidebarAccessibility();
}

export function openMobileSidebar() {
  if (!els.sidebar) return;
  if (
    typeof document !== "undefined" &&
    document.activeElement &&
    typeof document.activeElement.focus === "function"
  ) {
    sidebarPrevFocus = document.activeElement;
  }
  els.sidebar.classList.add("is-open");
  if (els.sidebarBackdrop) els.sidebarBackdrop.hidden = false;
  if (els.sidebarToggleBtn) els.sidebarToggleBtn.setAttribute("aria-expanded", "true");
  syncSidebarAccessibility();
  if (els.sidebarCloseBtn && isElementVisibleForFocus(els.sidebarCloseBtn)) {
    els.sidebarCloseBtn.focus();
  } else {
    const first = getFocusableElements(els.sidebar)[0];
    if (first) first.focus();
  }
}

export function closeMobileSidebar({ restoreFocus = true } = {}) {
  if (!els.sidebar) return;
  const wasOpen = els.sidebar.classList.contains("is-open");
  els.sidebar.classList.remove("is-open");
  if (els.sidebarBackdrop) els.sidebarBackdrop.hidden = true;
  if (els.sidebarToggleBtn) els.sidebarToggleBtn.setAttribute("aria-expanded", "false");
  syncSidebarAccessibility();

  if (restoreFocus && wasOpen) {
    const target =
      sidebarPrevFocus && sidebarPrevFocus.isConnected && isElementVisibleForFocus(sidebarPrevFocus)
        ? sidebarPrevFocus
        : els.sidebarToggleBtn;
    sidebarPrevFocus = null;
    if (target && typeof target.focus === "function") {
      target.focus();
    }
  } else {
    sidebarPrevFocus = null;
  }
}

export function handleOverlayFocusTrap(ev) {
  if (ev.key !== "Tab") return;
  const openModalEl = getTopOpenModal();
  if (openModalEl) {
    const panel = openModalEl.querySelector(".modal-dialog, .drawer-panel") || openModalEl;
    trapTabKey(ev, panel);
    return;
  }
  if (isMobileSidebarOpen() && els.sidebar) {
    trapTabKey(ev, els.sidebar);
  }
}

export function bindModalBackdropGuards() {
  [els.scopeModal, els.caidoLoginModal, els.logsModal].forEach((modal) => {
    if (!modal) return;
    modal.addEventListener("pointerdown", (ev) => {
      backdropPointerDownModal = ev.target === modal ? modal : null;
    });
    modal.addEventListener("click", (ev) => {
      const startedOnBackdrop = backdropPointerDownModal === modal;
      backdropPointerDownModal = null;
      if (startedOnBackdrop && ev.target === modal) {
        closeModal(modal);
      }
    });
  });

  if (typeof document !== "undefined") {
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.dataset.closeModal);
        if (target) closeModal(target);
      });
    });
  }
}

export function renderLogsBadge() {
  if (!els.logsBadge) return;
  const show = store.unreadLogsCount > 0;
  els.logsBadge.hidden = !show;
  if (show) {
    els.logsBadge.textContent = store.unreadLogsCount > 99 ? "99+" : String(store.unreadLogsCount);
  }
}

function createLogLineElement(entry) {
  const line = document.createElement("div");
  line.className = "log-line";

  const ts = document.createElement("span");
  ts.className = "log-ts";
  ts.textContent = formatTimestamp(entry.ts);

  const src = document.createElement("span");
  src.className = "log-src";
  src.textContent = `[${entry.source || "log"}]`;

  const txt = document.createElement("span");
  txt.className = "log-text";
  txt.textContent = entry.text || "";

  line.append(ts, src, txt);
  return line;
}

function buildLogTailKey(entry) {
  if (!entry) return "";
  return `${entry.seq ?? ""}\u0000${entry.ts || ""}\u0000${entry.source || ""}\u0000${entry.text || ""}`;
}

function renderLogEntriesFull(targetEl, items, autoScroll) {
  if (!targetEl) return;
  targetEl.replaceChildren();
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted-empty";
    empty.textContent = "Записей пока нет.";
    targetEl.appendChild(empty);
    return;
  }
  const frag = document.createDocumentFragment();
  for (const entry of items) {
    frag.appendChild(createLogLineElement(entry));
  }
  targetEl.appendChild(frag);
  if (autoScroll) {
    targetEl.scrollTop = targetEl.scrollHeight;
  }
}

function appendSingleLogLine(targetEl, entry, autoScroll) {
  if (!targetEl) return;
  const emptyNode = targetEl.querySelector(":scope > .muted-empty");
  if (emptyNode) emptyNode.remove();
  targetEl.appendChild(createLogLineElement(entry));
  while (targetEl.childElementCount > MAX_LOGS) {
    targetEl.firstElementChild?.remove();
  }
  if (autoScroll) {
    targetEl.scrollTop = targetEl.scrollHeight;
  }
}

function updateLogsFilterTabs(sources) {
  if (!els.logsFilterBar) return;
  const sourceList = Array.from(sources);
  const nextKey = sourceList.join("\u0000");

  if (nextKey !== renderedFilterKey) {
    renderedFilterKey = nextKey;
    const hadFocusInTabs = Boolean(
      typeof document !== "undefined" &&
        document.activeElement &&
        els.logsFilterBar.contains(document.activeElement)
    );
    let activeTabBtn = null;
    const buttons = sourceList.map((src, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.id = `logs-filter-tab-${idx}`;
      btn.dataset.logSource = src;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-controls", "logs-stream");
      const active = store.activeLogFilter === src;
      btn.className = `filter-tab ${active ? "is-active" : ""}`.trim();
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.tabIndex = active ? 0 : -1;
      btn.textContent = src === "all" ? "Все" : src;
      if (active) activeTabBtn = btn;
      btn.addEventListener("click", () => {
        if (store.activeLogFilter === src) return;
        store.activeLogFilter = src;
        renderLogsModal({ forceFull: true });
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key !== "ArrowRight" && ev.key !== "ArrowLeft" && ev.key !== "Home" && ev.key !== "End") {
          return;
        }
        const tabs = Array.from(els.logsFilterBar.querySelectorAll('[role="tab"]'));
        const curIdx = tabs.indexOf(btn);
        if (curIdx === -1 || tabs.length === 0) return;
        ev.preventDefault();
        let nextIdx = curIdx;
        if (ev.key === "ArrowRight") nextIdx = (curIdx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = tabs.length - 1;
        const nextTab = tabs[nextIdx];
        if (nextTab) {
          nextTab.focus();
          nextTab.click();
        }
      });
      return btn;
    });
    els.logsFilterBar.replaceChildren(...buttons);
    if (activeTabBtn?.id && els.logsStream) {
      els.logsStream.setAttribute("aria-labelledby", activeTabBtn.id);
    }
    if (hadFocusInTabs && activeTabBtn && typeof activeTabBtn.focus === "function") {
      activeTabBtn.focus();
    }
    return;
  }

  let activeTabBtn = null;
  for (const btn of els.logsFilterBar.querySelectorAll('[role="tab"]')) {
    const active = btn.dataset.logSource === store.activeLogFilter;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
    if (active) activeTabBtn = btn;
  }
  if (activeTabBtn?.id && els.logsStream) {
    els.logsStream.setAttribute("aria-labelledby", activeTabBtn.id);
  }
}

function recordAppendedLogState(renderState, entry) {
  const seq = Number(entry?.seq);
  if (Number.isFinite(seq) && seq > 0) renderState.lastSeq = seq;
  renderState.lastTailKey = buildLogTailKey(entry);
  renderState.count = Math.min(MAX_LOGS, renderState.count + 1);
}

export function appendLogToLogsModal(entry) {
  if (!els.logsModal || els.logsModal.hidden || !entry) return;
  const src = entry.source || "server";
  if (!(store.logSources instanceof Set) || store.logSources.size === 0) {
    store.logSources = new Set(["all"]);
  }
  const prevSize = store.logSources.size;
  if (entry.source) {
    store.logSources.add(entry.source);
  }
  if (!store.logSources.has(store.activeLogFilter)) {
    store.activeLogFilter = "all";
  }
  if (store.logSources.size !== prevSize || !renderedFilterKey) {
    updateLogsFilterTabs(store.logSources);
  }

  if (store.activeLogFilter === "all" || src === store.activeLogFilter) {
    appendSingleLogLine(els.logsStream, entry, Boolean(els.logsAutoscroll?.checked));
    recordAppendedLogState(logsRenderState, entry);
  }
}

function findIncrementalTailItems(items, lastSeq, lastTailKey) {
  if (!Array.isArray(items) || items.length === 0) return null;
  if (lastSeq > 0) {
    const newItems = [];
    for (let i = items.length - 1; i >= 0; i -= 1) {
      const s = Number(items[i]?.seq);
      if (Number.isFinite(s) && s > lastSeq) {
        newItems.push(items[i]);
      } else if (Number.isFinite(s) && s > 0) {
        break;
      }
    }
    newItems.reverse();
    if (
      newItems.length < MAX_LOGS &&
      (newItems.length > 0 || buildLogTailKey(items[items.length - 1]) === lastTailKey)
    ) {
      return newItems;
    }
    return null;
  }

  if (lastTailKey) {
    const minIdx = Math.max(0, items.length - MAX_LOGS);
    for (let i = items.length - 1; i >= minIdx; i -= 1) {
      if (buildLogTailKey(items[i]) === lastTailKey) {
        const deltaCount = items.length - 1 - i;
        if (deltaCount < MAX_LOGS) {
          return items.slice(i + 1);
        }
        return null;
      }
    }
  }
  return null;
}

/**
 * Incrementally append new tail entries or perform a full re-render on filter/epoch changes.
 * @param {Element|null} targetEl
 * @param {Array} items
 * @param {object} renderState
 * @param {object} [opts]
 */
function renderLogStreamIncremental(
  targetEl,
  items,
  renderState,
  {
    forceFull = false,
    autoScroll = true,
    filter = null,
    skipIfTailUnchanged = false,
    preserveSeqOnIncremental = false,
  } = {}
) {
  if (!targetEl) return;
  const last = items[items.length - 1];
  const lastTailKey = buildLogTailKey(last);

  if (
    skipIfTailUnchanged &&
    !forceFull &&
    renderState.epoch === store.logEpoch &&
    lastTailKey &&
    lastTailKey === renderState.lastTailKey &&
    items.length === renderState.count
  ) {
    return;
  }

  const shouldScroll = typeof autoScroll === "function" ? Boolean(autoScroll()) : Boolean(autoScroll);
  const filterMatches = filter === null || renderState.filter === filter;
  const canIncremental =
    !forceFull &&
    filterMatches &&
    renderState.epoch === store.logEpoch &&
    renderState.count > 0 &&
    items.length >= renderState.count;

  let incrementalApplied = false;
  if (canIncremental) {
    const newItems = findIncrementalTailItems(items, renderState.lastSeq, renderState.lastTailKey);
    if (newItems !== null) {
      for (const item of newItems) {
        appendSingleLogLine(targetEl, item, shouldScroll);
      }
      incrementalApplied = true;
    }
  }

  if (!incrementalApplied) {
    renderLogEntriesFull(targetEl, items, shouldScroll);
  }

  const lastSeq = Number(last?.seq);
  if (filter !== null) {
    renderState.filter = filter;
  }
  renderState.epoch = store.logEpoch;
  if (Number.isFinite(lastSeq) && lastSeq > 0) {
    renderState.lastSeq = lastSeq;
  } else if (!(incrementalApplied && preserveSeqOnIncremental)) {
    renderState.lastSeq = 0;
  }
  renderState.lastTailKey = lastTailKey;
  renderState.count = items.length;
}

export function renderLogsModal({ forceFull = false } = {}) {
  if (!els.logsStream || !els.logsBuildStatus) return;
  const building = Boolean(store.state.health.docker.building);
  const imageLabel = String(store.state.health.docker?.image || "").trim();
  const imageSuffix = imageLabel ? ` ${imageLabel}` : "";
  els.logsBuildStatus.textContent = building
    ? `Идёт сборка Docker-образа${imageSuffix}...`
    : "Поток событий контейнеров, сборки Docker и сервера";

  if (!(store.logSources instanceof Set) || store.logSources.size === 0 || forceFull) {
    const sources = new Set(["all"]);
    for (const entry of store.state.logs) {
      if (entry?.source) sources.add(entry.source);
    }
    store.logSources = sources;
  }
  if (!store.logSources.has(store.activeLogFilter)) {
    store.activeLogFilter = "all";
    forceFull = true;
  }
  updateLogsFilterTabs(store.logSources);

  const filtered =
    store.activeLogFilter === "all"
      ? store.state.logs
      : store.state.logs.filter((l) => (l.source || "server") === store.activeLogFilter);

  renderLogStreamIncremental(els.logsStream, filtered, logsRenderState, {
    forceFull,
    autoScroll: Boolean(els.logsAutoscroll?.checked),
    filter: store.activeLogFilter,
  });
}

export function getCaidoLogItems() {
  const caidoLogs = store.state.logs.filter((l) => {
    const src = String(l.source || "").toLowerCase();
    return src.includes("caido");
  });
  return caidoLogs.length > 0 ? caidoLogs : store.state.logs.slice(-40);
}

export function appendLogToCaidoModal(entry) {
  if (!els.caidoLoginLogs || !els.caidoLoginModal || els.caidoLoginModal.hidden) return;
  const wasNearBottom = isScrolledNearBottom(els.caidoLoginLogs);
  appendSingleLogLine(els.caidoLoginLogs, entry, wasNearBottom);
  recordAppendedLogState(caidoRenderState, entry);
}

export function renderCaidoLoginLogs({ forceFull = false } = {}) {
  if (!els.caidoLoginLogs) return;
  const toShow = getCaidoLogItems();
  renderLogStreamIncremental(els.caidoLoginLogs, toShow, caidoRenderState, {
    forceFull,
    autoScroll: () => forceFull || isScrolledNearBottom(els.caidoLoginLogs),
    skipIfTailUnchanged: true,
    preserveSeqOnIncremental: true,
  });
}

export function renderCaidoLoginModal({ forceFull = false } = {}) {
  if (!els.caidoLoginModal) return;
  const tokenExists = Boolean(store.state.health.caido.token_exists);
  const cl = store.state.caido_login || { running: false, url: null, code: null };

  if (els.caidoModalTokenBadge) {
    els.caidoModalTokenBadge.className = `badge ${tokenExists ? "badge-ok" : "badge-amber"}`;
    els.caidoModalTokenBadge.textContent = tokenExists ? "Токен: сохранён" : "Токен: не найден";
  }

  if (els.caidoModalRunningBadge) {
    els.caidoModalRunningBadge.className = `badge ${cl.running ? "badge-cyan" : "badge-neutral"}`;
    els.caidoModalRunningBadge.textContent = cl.running ? "Идёт авторизация..." : "Процесс остановлен";
  }

  if (els.caidoLoginStartBtn) {
    els.caidoLoginStartBtn.hidden = Boolean(cl.running);
    els.caidoLoginStartBtn.disabled = Boolean(cl.running || store.inFlight.caidoStart);
  }
  if (els.caidoLoginStopBtn) {
    els.caidoLoginStopBtn.hidden = !cl.running;
    els.caidoLoginStopBtn.disabled = Boolean(!cl.running || store.inFlight.caidoStop);
  }

  const hasUrl = Boolean(cl.url);
  const hasCode = Boolean(cl.code);
  if (els.caidoAuthBox) els.caidoAuthBox.hidden = !(hasUrl || hasCode);

  if (els.caidoUrlRow) els.caidoUrlRow.hidden = !hasUrl;
  if (hasUrl && els.caidoAuthUrl && els.caidoAuthUrlText) {
    const trimmedUrl = String(cl.url).trim();
    if (isSafeHttpUrl(trimmedUrl)) {
      els.caidoAuthUrl.hidden = false;
      els.caidoAuthUrlText.hidden = true;
      els.caidoAuthUrl.href = trimmedUrl;
      els.caidoAuthUrl.textContent = cl.url;
    } else {
      els.caidoAuthUrl.hidden = true;
      els.caidoAuthUrlText.hidden = false;
      els.caidoAuthUrlText.textContent = cl.url;
    }
  }

  if (els.caidoCodeRow) els.caidoCodeRow.hidden = !hasCode;
  if (hasCode && els.caidoAuthCode) {
    els.caidoAuthCode.textContent = cl.code;
  }

  renderCaidoLoginLogs({ forceFull });
}

export function resetModalStateForTest() {
  modalPrevFocus.clear();
  sidebarPrevFocus = null;
  scopeOriginalContent = "";
  backdropPointerDownModal = null;
  renderedFilterKey = "";
  logsRenderState.filter = "all";
  logsRenderState.epoch = -1;
  logsRenderState.lastSeq = 0;
  logsRenderState.lastTailKey = "";
  logsRenderState.count = 0;
  caidoRenderState.epoch = -1;
  caidoRenderState.lastSeq = 0;
  caidoRenderState.lastTailKey = "";
  caidoRenderState.count = 0;
  mobileMediaQuery = null;
}
