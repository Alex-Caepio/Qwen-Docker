import { els } from "./dom.js";
import { store } from "./state.js";
import { showToast } from "./utils.js";

const MAX_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 4;
const imageTypes = new Map([
  ["png", "image/png"], ["jpg", "image/jpeg"], ["jpeg", "image/jpeg"],
  ["gif", "image/gif"], ["webp", "image/webp"],
]);
const documents = new Set(["pdf", "docx", "txt", "md", "csv", "json", "log"]);

export function fileSize(bytes) {
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 * 1024) return `${Math.ceil(bytes / 1024)} КиБ`;
  return `${(bytes / 1024 / 1024).toLocaleString("ru-RU", { maximumFractionDigits: 2 })} МиБ`;
}

function describeFile(file, usedNames = null) {
  let name = file.name || "";
  if (!name.includes(".")) {
    const ext = [...imageTypes].find(([, type]) => type === file.type)?.[0];
    if (ext) {
      const stem = name || "Снимок";
      let candidate = `${stem}.${ext}`;
      if (usedNames) {
        let idx = 2;
        while (usedNames.has(candidate.toLowerCase())) {
          candidate = `${stem}-${idx}.${ext}`;
          idx += 1;
        }
      }
      name = candidate;
    }
  }
  const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  if (!imageTypes.has(ext) && !documents.has(ext)) {
    throw new Error("Поддерживаются PNG, JPEG, GIF, WebP, PDF, DOCX, TXT, MD, CSV, JSON и LOG.");
  }
  if (!file.size) throw new Error("Нельзя прикрепить пустой файл.");
  if (name.length > 255 || /[\\/\x00-\x1f]/.test(name)) throw new Error("Переименуйте файл и повторите попытку.");
  usedNames?.add(name.toLowerCase());
  return { name, size: file.size, ext, data: "" };
}

function encode(bytes) {
  if (bytes.toBase64) return bytes.toBase64();
  let result = "";
  // Multiples of three keep padding confined to the final fragment.
  for (let i = 0; i < bytes.length; i += 24576) {
    result += btoa(String.fromCharCode(...bytes.subarray(i, i + 24576)));
  }
  return result;
}

function addFiles(files, render) {
  if (!files.length) return false;
  if (store.inFlight.prompt || store.state.session.attachment_busy) {
    showToast("Дождитесь окончания отправки.", "amber");
    return false;
  }
  const draft = store.composerFiles;
  if (draft.length + files.length > MAX_FILES) {
    showToast(`Можно прикрепить до 4 файлов (сейчас уже ${draft.length}).`, "error");
    return false;
  }
  if ([...draft, ...files].reduce((sum, file) => sum + file.size, 0) > MAX_BYTES) {
    showToast("Суммарный размер вложений превышает лимит 8 МиБ.", "error");
    return false;
  }
  const usedNames = new Set(draft.map((f) => String(f.name || "").toLowerCase()));
  let pending;
  try {
    pending = files.map((file) => describeFile(file, usedNames));
  } catch (error) {
    showToast(error.message, "error");
    return false;
  }
  // Reserve every slot before starting I/O so Enter cannot send a partial question.
  store.composerFiles = draft.concat(pending);
  render();
  els.composerInput?.focus();
  pending.forEach(async (item, index) => {
    try {
      const buffer = await files[index].arrayBuffer();
      if (!store.composerFiles.includes(item)) return;
      if (!buffer.byteLength) throw new Error();
      const ready = { ...item, data: encode(new Uint8Array(buffer)) };
      store.composerFiles = store.composerFiles.map((file) => file === item ? ready : file);
    } catch {
      if (!store.composerFiles.includes(item)) return;
      store.composerFiles = store.composerFiles.filter((file) => file !== item);
      showToast(`Не удалось прочитать файл «${item.name}».`, "error");
    }
    render();
  });
  return true;
}

function transferFiles(transfer) {
  if (transfer?.files?.length) return Array.from(transfer.files);
  return Array.from(transfer?.items || [])
    .filter((item) => item.kind === "file")
    .map((item) => item.getAsFile()).filter(Boolean);
}

let registeredRender = null;

export function attachFilesToComposer(files, render = null) {
  return addFiles(Array.isArray(files) ? files : Array.from(files || []), render || registeredRender || (() => {}));
}

export function bindAttachments(render) {
  registeredRender = render;
  const { composerForm: form, composerFileInput: picker } = els;
  els.composerAttachBtn?.addEventListener("click", () => picker?.click());
  picker?.addEventListener("change", () => {
    const files = Array.from(picker.files);
    picker.value = "";
    addFiles(files, render);
  });
  els.composerInput?.addEventListener("paste", (event) => {
    const files = transferFiles(event.clipboardData);
    if (!files.length) return;
    event.preventDefault();
    addFiles(files, render);
  });
  form?.addEventListener("dragover", (event) => {
    if (!Array.from(event.dataTransfer?.types || []).includes("Files")) return;
    event.preventDefault();
    form.classList.add("is-dragging");
  });
  form?.addEventListener("dragleave", (event) => {
    if (!form.contains(event.relatedTarget)) form.classList.remove("is-dragging");
  });
  form?.addEventListener("drop", (event) => {
    form.classList.remove("is-dragging");
    const files = transferFiles(event.dataTransfer);
    if (!files.length) return;
    event.preventDefault();
    addFiles(files, render);
  });
}

function preview(file, render) {
  const chip = document.createElement("div");
  chip.className = "composer-file";
  const mime = imageTypes.get(file.ext);
  if (mime && file.data) {
    const img = document.createElement("img");
    img.alt = "";
    img.src = `data:${mime};base64,${file.data}`;
    chip.append(img);
  } else {
    const type = document.createElement("span");
    type.className = "composer-file-type";
    type.textContent = file.ext.toUpperCase();
    chip.append(type);
  }
  const info = document.createElement("div");
  const name = document.createElement("div");
  name.className = "composer-file-name";
  name.textContent = name.title = file.name;
  const size = document.createElement("small");
  size.textContent = file.data ? fileSize(file.size) : "Чтение…";
  info.append(name, size);
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "icon-btn";
  remove.setAttribute("aria-label", `Убрать файл ${file.name}`);
  remove.textContent = "×";
  remove.addEventListener("click", () => {
    store.composerFiles = store.composerFiles.filter((item) => item !== file);
    render();
    els.composerInput?.focus();
  });
  chip.append(info, remove);
  return chip;
}

// Reuse image nodes on keystrokes and state updates. Drop references on reset.
const rendered = new WeakMap();

export function renderAttachments(render, model) {
  const files = store.composerFiles;
  const reading = files.some((file) => !file.data);
  const busy = Boolean(store.inFlight.prompt || store.state.session.attachment_busy);
  const sending = Boolean(store.state.session.attachment_busy || (files.length && store.inFlight.prompt));
  if (els.composerSendLabel) {
    els.composerSendLabel.textContent = sending ? "Ожидание…" : reading ? "Чтение…" : "Отправить";
  }
  if (els.composerAttachBtn) els.composerAttachBtn.disabled = busy || files.length >= MAX_FILES;
  const list = els.composerFileList;
  if (!list) return;
  els.composerFiles.hidden = !files.length;
  if (rendered.get(list) !== files) {
    list.replaceChildren(...files.map((file) => preview(file, render)));
    rendered.set(list, files);
  }
  if (!files.length) return;
  for (const button of list.querySelectorAll("button")) button.disabled = busy;
  const total = files.reduce((sum, file) => sum + file.size, 0);
  const note = `${files.length}/4 · ${fileSize(total)} из 8 МиБ · ${model} · Отдельный запрос без истории и инструментов`;
  if (els.composerFileNote.textContent !== note) els.composerFileNote.textContent = note;
}
