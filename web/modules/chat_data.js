import { $ } from "./dom.js";
import { store } from "./state.js";
import { apiGet, apiPost } from "./transport.js";
import { bindDialogBackdropClose, formatHumanBytes, showToast } from "./utils.js";

const count = new Intl.NumberFormat("ru-RU");
const dollars = new Intl.NumberFormat("ru-RU", {
  style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 6,
});

let generation = 0;
let lastSignature = "";
let lastRetention = 0;
let pendingRefresh;

function renderReport(data, edit) {
  const panel = $("chat-data");
  if (!panel) return;
  const form = $("chat-rates");
  const amount = (cost, limit) => {
    const value = cost === 0 && data.incomplete ? "—" : dollars.format(cost);
    return limit ? `${value} / ${dollars.format(limit)}` : value;
  };
  $("chat-usage-model").textContent = data.model;
  $("chat-tokens").textContent = `${count.format(data.input)} / ${count.format(data.output)}`;
  $("chat-cached").textContent = data.cache_reports ? count.format(data.cached) : "—";
  $("chat-requests").textContent = count.format(data.requests);
  $("chat-cost").textContent = amount(data.costs.session);
  $("chat-daily").textContent = amount(data.costs.daily, data.daily);
  $("chat-monthly").textContent = amount(data.costs.monthly, data.monthly);
  $("chat-usage-note").textContent = [
    "Оценка по сохранённым ответам и текущим тарифам. Фактический счёт может отличаться.",
    data.incomplete ? "Часть цен, дат или данных о токенах отсутствует." : "",
    data.editable ? "" : "В этом режиме учитывается только текущий чат.",
  ].filter(Boolean).join(" ");
  $("chat-models").textContent = Object.entries(data.models).map(([name, item]) =>
    `${name} · ${count.format(item.tokens)} ток. · ${amount(item.cost)}${item.unknown ? " (неполно)" : ""}`
  ).join("\n") || "Пока нет данных.";
  const warning = $("chat-budget-warning");
  warning.hidden = !data.warnings.length;
  warning.textContent = data.warnings.join(" ");
  $("chat-data-privacy").hidden = form.hidden = !data.editable;
  if (!data.editable) return;
  if (edit || form.dataset.model !== data.model) {
    form.dataset.model = data.model;
    for (const key of ["input", "output", "cached", "daily", "monthly"]) {
      form.elements.namedItem(key).value = (["daily", "monthly"].includes(key) ? data[key] : data.rate[key]) ?? "";
    }
  }
  const dbSizeEl = $("chat-db-size");
  const storageBytes = Number(data.storage_bytes) || 0;
  dbSizeEl.textContent = `Файл SQLite · ${formatHumanBytes(storageBytes)}`;
  dbSizeEl.title = `${count.format(storageBytes)} байт`;
  lastRetention = data.retention;
  $("chat-retention").value = String(lastRetention);
}

export function resetChatDataForTest() {
  generation = 0;
  lastSignature = "";
  lastRetention = 0;
  clearTimeout(pendingRefresh);
  pendingRefresh = undefined;
}

async function refreshReport(edit = false) {
  const seq = ++generation;
  try {
    const data = await apiGet("/api/chat/usage");
    if (seq === generation) renderReport(data, edit);
  } catch (error) {
    if (seq === generation && $("chat-data")?.open) showToast(error.message, "error");
  }
}

export function refreshUsageIfChanged() {
  if (!$("chat-data") || !store.initialStateLoaded) return;
  const { session, messages } = store.state;
  if (session.phase !== "idle") return;
  const lastMsg = messages.at(-1);
  const signature = [
    session.active_session_id,
    session.flags?.model,
    session.flags?.provider,
    messages.length,
    lastMsg?.id,
    lastMsg?.streaming ? "1" : "0",
    lastMsg?.finish_reason || "",
    lastMsg?.usage ? "1" : "0",
    store.state.sessions.length,
  ].join("|");
  if (signature === lastSignature) return;
  lastSignature = signature;
  clearTimeout(pendingRefresh);
  pendingRefresh = setTimeout(() => refreshReport(), 250);
}

export function bindChatData() {
  const panel = $("chat-data");
  if (!panel) return;
  panel.addEventListener("toggle", () => { if (panel.open) refreshReport(true); });
  const form = $("chat-rates");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const values = { model: form.dataset.model };
    for (const [k, v] of new FormData(form)) values[k] = v === "" ? null : Number(v);
    try {
      const result = await apiPost("/api/chat/rates", values);
      generation++;
      renderReport(result, true);
      showToast("Тариф и бюджет сохранены.", "ok");
    } catch (error) {
      showToast(error.message, "error");
    }
  });
  const retention = $("chat-retention");
  retention.addEventListener("change", async () => {
    const days = Number(retention.value);
    if (days && !window.confirm("Старые незакреплённые диалоги будут удалены сразу. Продолжить?")) {
      retention.value = String(lastRetention);
      return;
    }
    try {
      const result = await apiPost("/api/sessions/retention", { days });
      showToast(`Срок хранения изменён. Удалено диалогов: ${result.removed}.`, "ok");
      await refreshReport();
    } catch (error) {
      retention.value = String(lastRetention);
      showToast(error.message, "error");
    }
  });
  $("chat-clear-all").addEventListener("click", async () => {
    if (!window.confirm("Удалить все диалоги SQLite, включая закреплённые, и журнал? Исходные JSON и выгруженные файлы останутся. Отменить удаление нельзя.")) return;
    try {
      await apiPost("/api/sessions/clear", { confirm: true });
      showToast("История SQLite очищена.", "ok");
      await refreshReport();
    } catch (error) {
      showToast(error.message, "error");
    }
  });
}

export function exportText(data, format, logs = false) {
  if (format !== "json") return String(data.markdown || "");
  const content = { ...data };
  if (!logs) delete content.logs;
  return JSON.stringify(content, null, 2);
}

export function previewExport(data, format) {
  const dialog = $("chat-export-preview");
  if (!dialog?.showModal) return Promise.resolve(exportText(data, format));
  bindDialogBackdropClose(dialog, "cancel");
  const preview = $("export-text");
  const logs = $("export-logs");
  logs.checked = false;
  $("export-log-label").hidden = format !== "json";
  const update = () => { preview.textContent = exportText(data, format, logs.checked); };
  update();
  dialog.returnValue = "";
  return new Promise((resolve) => {
    logs.onchange = update;
    $("export-close").onclick = () => dialog.close("cancel");
    $("export-confirm").onclick = () => dialog.close("download");
    dialog.addEventListener("close", () => {
      const text = dialog.returnValue === "download" ? preview.textContent : null;
      preview.textContent = "";
      logs.onchange = null;
      resolve(text);
    }, { once: true });
    dialog.showModal();
  });
}
