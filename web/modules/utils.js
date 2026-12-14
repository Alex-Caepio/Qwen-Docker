import { THEME_STORAGE_KEY } from "./constants.js";
import { els } from "./dom.js";

let boundThemeWindow = null;
let boundThemeToggleBtn = null;

function handleThemeStorageSync(event) {
  if (
    event?.key === THEME_STORAGE_KEY &&
    (event.newValue === "light" || event.newValue === "dark")
  ) {
    applyTheme(event.newValue, boundThemeToggleBtn ?? els.themeToggleBtn, { persist: false });
  }
}

/**
 * Initialize document theme from localStorage and keep tabs synced via storage events.
 * @param {object} [opts]
 */
export function initTheme({ toggleBtn = els.themeToggleBtn } = {}) {
  let saved = "dark";
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === "light" || val === "dark") saved = val;
  } catch (_) {
    /* ignore storage errors */
  }
  applyTheme(saved, toggleBtn);
  boundThemeToggleBtn = toggleBtn;
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    if (boundThemeWindow !== window) {
      window.addEventListener("storage", handleThemeStorageSync);
      boundThemeWindow = window;
    }
  }
}

/**
 * Apply and optionally persist light/dark theme along with toggle button accessibility labels.
 * @param {string} theme
 * @param {Element|null} [toggleBtn]
 * @param {object} [opts]
 * @returns {string}
 */
export function applyTheme(theme, toggleBtn = els.themeToggleBtn, { persist = true } = {}) {
  const normalized = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", normalized);
  const nextLabel = normalized === "dark" ? "Включить светлую тему" : "Включить тёмную тему";
  if (toggleBtn) {
    toggleBtn.setAttribute("aria-label", nextLabel);
    toggleBtn.title = nextLabel;
  }
  if (!persist) return normalized;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, normalized);
  } catch (_) {
    /* ignore */
  }
  return normalized;
}

/**
 * Toggle between light and dark theme.
 * @param {object} [opts]
 * @returns {string}
 */
export function toggleTheme({ toggleBtn = els.themeToggleBtn } = {}) {
  const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
  return applyTheme(cur === "dark" ? "light" : "dark", toggleBtn);
}

export function isSafeHttpUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (_) {
    return false;
  }
}

export function formatBytes(n) {
  const num = Number(n) || 0;
  return num.toLocaleString("ru-RU");
}

/**
 * Format a byte size into compact human-readable Russian units.
 * @param {number} n
 * @returns {string}
 */
export function formatHumanBytes(n) {
  const num = Math.max(0, Number(n) || 0);
  if (num < 1024) return `${Math.round(num)} Б`;
  const units = ["КБ", "МБ", "ГБ", "ТБ"];
  let val = num / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const fixed = val >= 100 ? val.toFixed(0) : val.toFixed(1).replace(/\.0$/, "");
  return `${fixed} ${units[idx]}`;
}

export function formatTimestamp(ts) {
  if (!ts) return "";
  if (/^\d{2}:\d{2}(:\d{2})?$/.test(ts)) return ts;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatDateTime(ts) {
  if (!ts) return "";
  const raw = String(ts).trim();
  if (!raw) return "";
  if (/^\d{2}:\d{2}(:\d{2})?$/.test(raw)) return raw;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Return local YYYY-MM-DD calendar day key for a timestamp, or "" if date-less/invalid.
 * @param {string|number} ts
 * @returns {string}
 */
export function getDayKey(ts) {
  if (!ts) return "";
  const raw = String(ts).trim();
  if (!raw || /^\d{2}:\d{2}(:\d{2})?$/.test(raw)) return "";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return "";
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function isSameCalendarDay(a, b) {
  return (
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  );
}

/**
 * Format a timestamp relative to today/yesterday when possible, falling back to DD.MM.YYYY, HH:MM.
 * @param {string|number} ts
 * @param {Date} [now]
 * @returns {string}
 */
export function formatRelativeDateTime(ts, now = new Date()) {
  if (!ts) return "";
  const raw = String(ts).trim();
  if (!raw) return "";
  if (/^\d{2}:\d{2}(:\d{2})?$/.test(raw)) return raw;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  const hm = d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
  if (isSameCalendarDay(d, now)) return `Сегодня, ${hm}`;
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (isSameCalendarDay(d, yesterday)) return `Вчера, ${hm}`;
  return formatDateTime(raw);
}

/**
 * Format a message timestamp: time-only today, date+time on earlier days.
 * @param {string|number} ts
 * @param {Date} [now]
 * @returns {string}
 */
export function formatMessageTimestamp(ts, now = new Date()) {
  if (!ts) return "";
  const raw = String(ts).trim();
  if (!raw) return "";
  if (/^\d{2}:\d{2}(:\d{2})?$/.test(raw)) return raw;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  const timePart = formatTimestamp(raw);
  if (isSameCalendarDay(d, now)) return timePart;
  const datePart = d.toLocaleDateString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
  return `${datePart} ${timePart}`;
}

/**
 * Format a day separator pill label (Сегодня / Вчера / DD month [YYYY]).
 * @param {string|number} ts
 * @param {Date} [now]
 * @returns {string}
 */
export function formatDayDividerLabel(ts, now = new Date()) {
  if (!ts) return "";
  const raw = String(ts).trim();
  if (!raw || /^\d{2}:\d{2}(:\d{2})?$/.test(raw)) return "";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return "";
  if (isSameCalendarDay(d, now)) return "Сегодня";
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (isSameCalendarDay(d, yesterday)) return "Вчера";
  const opts =
    d.getFullYear() === now.getFullYear()
      ? { day: "numeric", month: "long" }
      : { day: "numeric", month: "long", year: "numeric" };
  return d.toLocaleDateString("ru-RU", opts);
}

export function formatElapsed(ms) {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (v) => String(v).padStart(2, "0");
  if (hrs > 0) return `${hrs}:${pad(mins)}:${pad(secs)}`;
  return `${mins}:${pad(secs)}`;
}

export function parseArguments(args) {
  if (args && typeof args === "object" && !Array.isArray(args)) return args;
  if (typeof args === "string") {
    try {
      const parsed = JSON.parse(args);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch (_) {
      /* ignore */
    }
    return { raw: args };
  }
  return {};
}

export function getToolCategory(name) {
  const n = String(name || "");
  if (n === "bash" || n.startsWith("shell_")) {
    return { id: "shell", label: "Shell", cls: "cat-shell" };
  }
  if (n.startsWith("browser_")) {
    return { id: "playwright", label: "Playwright", cls: "cat-playwright" };
  }
  if (n.startsWith("assessment_")) {
    return { id: "assessment", label: "Аудит", cls: "cat-mcp" };
  }
  return { id: "mcp", label: "MCP", cls: "cat-mcp" };
}

export function showToast(message, type = "info") {
  const isError = type === "error";
  const targetRegion = isError
    ? els.toastAssertive || els.toastContainer
    : els.toastPolite || els.toastContainer;
  if (!targetRegion) return;

  const toast = document.createElement("div");
  const typeCls = isError
    ? "toast-error"
    : type === "ok"
      ? "toast-ok"
      : type === "amber"
        ? "toast-amber"
        : "";
  toast.className = `toast ${typeCls}`.trim();
  const span = document.createElement("span");
  span.textContent = message;
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-xs";
  closeBtn.textContent = "×";
  closeBtn.setAttribute("aria-label", "Закрыть уведомление");
  closeBtn.addEventListener("click", () => toast.remove());
  toast.append(span, closeBtn);
  targetRegion.appendChild(toast);
  setTimeout(() => {
    if (toast.isConnected) toast.remove();
  }, 5200);
}

export async function copyText(text, triggerBtn) {
  const value = String(text ?? "");
  let copied = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch (_) {
      copied = false;
    }
  }
  if (!copied) {
    const ta = document.createElement("textarea");
    ta.value = value;
    ta.className = "sr-only-copy";
    ta.setAttribute("readonly", "");
    ta.setAttribute("aria-hidden", "true");
    ta.tabIndex = -1;
    document.body.appendChild(ta);
    ta.select();
    try {
      copied = document.execCommand("copy");
    } catch (_) {
      copied = false;
    }
    document.body.removeChild(ta);
  }
  if (!copied) {
    showToast("Не удалось скопировать в буфер обмена", "error");
    return;
  }
  if (triggerBtn) {
    const orig = triggerBtn.textContent;
    triggerBtn.textContent = "Скопировано";
    triggerBtn.disabled = true;
    setTimeout(() => {
      triggerBtn.textContent = orig;
      triggerBtn.disabled = false;
    }, 1400);
  }
}

export function isEditableTarget(el) {
  if (!el || typeof el !== "object") return false;
  if (el.isContentEditable) return true;
  if (typeof el.closest === "function") {
    return Boolean(
      el.closest('textarea, input, select, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]')
    );
  }
  const tag = el.tagName;
  return tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT";
}

export function isBrowserViewportTarget(el) {
  if (!el || typeof el !== "object") return false;
  if (el.id === "browser-canvas") return true;
  if (typeof el.closest === "function") {
    return Boolean(el.closest("#browser-canvas"));
  }
  return false;
}

export function isInteractiveTarget(el, { allowButtons = [], allowContainers = [] } = {}) {
  if (!el || typeof el !== "object") return false;
  if (isEditableTarget(el)) return true;
  if (typeof el.closest !== "function") return false;
  const hit = el.closest(
    'a, summary, button, details, input, textarea, select, [role="button"], [tabindex]'
  );
  if (!hit) return false;
  if (allowButtons.includes(hit)) return false;
  if (
    allowContainers.some(
      (container) =>
        container &&
        (hit === container ||
          (typeof container.contains === "function" && container.contains(hit)))
    )
  ) {
    return false;
  }
  return true;
}

export function scheduleFrame(cb) {
  if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
    return window.requestAnimationFrame(cb);
  }
  return setTimeout(cb, 0);
}

export function cancelFrame(id) {
  if (typeof window !== "undefined" && typeof window.cancelAnimationFrame === "function") {
    window.cancelAnimationFrame(id);
    return;
  }
  clearTimeout(id);
}

/**
 * Selects the Russian plural form for an integer count.
 */
export function formatRuPlural(count, one, few, many) {
  const abs = Math.abs(Math.trunc(Number(count) || 0));
  const mod100 = abs % 100;
  if (mod100 >= 11 && mod100 <= 14) return many;
  const mod10 = abs % 10;
  if (mod10 === 1) return one;
  if (mod10 >= 2 && mod10 <= 4) return few;
  return many;
}

const boundBackdropDialogs = new WeakSet();

/**
 * Close a modal <dialog> when clicking on its backdrop area outside the dialog box.
 * @param {HTMLDialogElement|null} dialog
 * @param {string} [returnValue]
 */
export function bindDialogBackdropClose(dialog, returnValue = "cancel") {
  if (!dialog || typeof dialog.addEventListener !== "function" || boundBackdropDialogs.has(dialog)) {
    return;
  }
  boundBackdropDialogs.add(dialog);
  let pointerDownOnBackdrop = false;
  const isOutsideDialog = (ev) => {
    if (ev?.target !== dialog) return false;
    if (typeof dialog.getBoundingClientRect === "function" && typeof ev.clientX === "number") {
      const rect = dialog.getBoundingClientRect();
      if (rect && rect.width > 0 && rect.height > 0) {
        return (
          ev.clientX < rect.left ||
          ev.clientX > rect.right ||
          ev.clientY < rect.top ||
          ev.clientY > rect.bottom
        );
      }
    }
    return true;
  };
  dialog.addEventListener("pointerdown", (ev) => {
    pointerDownOnBackdrop = isOutsideDialog(ev);
  });
  dialog.addEventListener("click", (ev) => {
    const shouldClose = pointerDownOnBackdrop && isOutsideDialog(ev);
    pointerDownOnBackdrop = false;
    if (shouldClose && dialog.open && typeof dialog.close === "function") {
      dialog.close(returnValue);
    }
  });
}
