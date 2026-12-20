import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { setImmediate as tick } from "node:timers/promises";
import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { els, refreshEls } from "../web/modules/dom.js";
import {
  applyIncrementalEvent, applyState, registerStateCallbacks, resetStateCallbacksForTest,
  resetStateStoreForTest, store,
} from "../web/modules/state.js";
import { captureCsrfToken, resetTransportStateForTest } from "../web/modules/transport.js";
import { bindEvents, handleComposerSubmit, handleContinueTurn, handleRetryPrompt } from "../web/modules/actions.js";
import { renderComposer } from "../web/modules/views.js";
import { createMessageEntry } from "../web/modules/messages.js";
import { plainTurns } from "../web/modules/chat_commands.js";

function pick(...files) {
  els.composerFileInput.files = files;
  els.composerFileInput.dispatchEvent({ type: "change" });
}

function paste(clipboardData) {
  return els.composerInput.dispatchEvent({ type: "paste", clipboardData });
}

describe("Chat attachments", () => {
  let env, calls, originalFetch;

  beforeEach(() => {
    resetStateStoreForTest();
    resetTransportStateForTest();
    resetStateCallbacksForTest();
    env = installMockDom();
    installWorkbenchElements(env);
    captureCsrfToken({ csrf_token: "unit" });
    registerStateCallbacks({ onRenderComposer: renderComposer, onRenderAll: renderComposer });
    calls = [];
    originalFetch = globalThis.fetch;
    globalThis.fetch = async (path, opts) => {
      calls.push([path, JSON.parse(opts.body)]);
      return Response.json({ ok: true });
    };
    bindEvents();
    applyState({
      state_seq: 1,
      session: {
        status: "running", phase: "idle", active_session_id: "one",
        flags: { provider: "openai", model: "test-model" },
      },
      health: { llm: { provider: "openai", api_keys_set: { openai: true } } },
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    resetTransportStateForTest();
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    env.restore();
    refreshEls();
  });

  it("keeps ordinary paste native and previews a clipboard image until removed", async () => {
    assert.equal(paste({ files: [], items: [{ kind: "string" }] }), true);
    const file = new File(["screenshot"], "", { type: "image/png" });
    assert.equal(paste({ items: [{ kind: "file", getAsFile: () => file }] }), false);
    await tick();
    assert.equal(els.composerFiles.hidden, false);
    assert.match(els.composerFileNote.textContent, /test-model/);
    assert.match(els.composerFileList.querySelector("img").src, /^data:image\/png;base64,/);
    assert.equal(els.composerSendBtn.disabled, false);
    assert.equal(calls.length, 0);
    els.composerFileList.querySelector("button").click();
    assert.equal(els.composerFiles.hidden, true);
    assert.equal(els.composerFileList.children.length, 0);
    assert.equal(els.composerSendBtn.disabled, true);
    assert.equal(store.composerFiles.length, 0);
  });

  it("handles drop and picker together and sends the files once, without a caption", async () => {
    let opened = false;
    els.composerFileInput.addEventListener("click", () => { opened = true; });
    els.composerAttachBtn.click();
    assert.ok(opened);
    pick(new File(["a"], "letter.docx"));
    const dataTransfer = { types: ["Files"], files: [new File(["b"], "photo.JPEG")] };
    assert.equal(els.composerForm.dispatchEvent({ type: "dragover", dataTransfer }), false);
    assert.ok(els.composerForm.classList.contains("is-dragging"));
    assert.equal(els.composerForm.dispatchEvent({ type: "drop", dataTransfer }), false);
    assert.ok(!els.composerForm.classList.contains("is-dragging"));
    await tick();
    assert.equal(els.composerFileList.children.length, 2);
    assert.equal(JSON.stringify(store.state).includes("letter.docx"), false);
    await Promise.all([handleComposerSubmit(), handleComposerSubmit()]);
    assert.deepEqual(calls, [["/api/chat/attachments", {
      session_id: "one", text: "",
      files: [{ name: "letter.docx", data: "YQ==" }, { name: "photo.JPEG", data: "Yg==" }],
    }]]);
    assert.equal(els.composerFiles.hidden, true);
    assert.equal(store.composerFiles.length, 0);
  });

  it("explains a missing upload route and never resends the draft as plain text", async (t) => {
    pick(new File(["hello"], "note.txt"));
    await tick();
    els.composerInput.value = "Переведи";
    els.toastAssertive = env.doc.createElement("div");
    t.mock.method(globalThis, "setTimeout", () => 0);
    globalThis.fetch = async (path) => {
      calls.push(path);
      return Response.json({ error: "Not found" }, { status: 404 });
    };
    await handleComposerSubmit();
    assert.deepEqual(calls, ["/api/chat/attachments"]);
    assert.match(els.toastAssertive.textContent, /404.*Перезапустите.*qwen-ui/);
    assert.equal(store.composerFiles[0].name, "note.txt");
    assert.equal(els.composerInput.value, "Переведи");
    assert.equal(els.composerSendBtn.disabled, false);

    els.composerFileList.querySelector("button").click();
    els.toastAssertive.replaceChildren();
    await handleComposerSubmit();
    assert.deepEqual(calls, ["/api/chat/attachments", "/api/chat/prompt"]);
    assert.match(els.toastAssertive.textContent, /Not found/);
    assert.doesNotMatch(els.toastAssertive.textContent, /qwen-ui/);
  });

  it("keeps failed drafts and preserves text typed while waiting for the model", async () => {
    paste({ files: [new File(["привет"], "текст.txt")] });
    await tick();
    els.composerInput.value = "Переведи";
    const success = globalThis.fetch;
    globalThis.fetch = async () => Response.json({ error: "Unsupported file" }, { status: 422 });
    await handleComposerSubmit();
    assert.equal(store.composerFiles.length, 1);
    assert.equal(els.composerInput.value, "Переведи");
    assert.equal(els.composerSendBtn.disabled, false);
    globalThis.fetch = success;
    const pending = handleComposerSubmit();
    assert.equal(els.composerFileList.querySelector("button").disabled, true);
    els.composerInput.value = "Следующий вопрос";
    await pending;
    assert.equal(calls[0][1].text, "Переведи");
    assert.equal(els.composerInput.value, "Следующий вопрос");
    assert.equal(store.composerFiles.length, 0);
    await handleComposerSubmit();
    assert.deepEqual(calls[1], ["/api/chat/prompt", { session_id: "one", text: "Следующий вопрос" }]);
  });

  it("binds plain, retry and continue prompts to the visible chat and keeps a rejected draft", async (t) => {
    t.mock.method(globalThis, "setTimeout", () => 0);
    globalThis.fetch = async (path, opts) => {
      calls.push([path, JSON.parse(opts.body)]);
      return Response.json({ error: "Активный чат изменился" }, { status: 409 });
    };
    els.composerInput.value = "Черновик";
    await handleComposerSubmit();
    assert.equal(els.composerInput.value, "Черновик");
    assert.equal(els.composerSendBtn.disabled, false);
    await handleRetryPrompt("Повтор");
    await handleContinueTurn();
    assert.deepEqual(calls, ["Черновик", "Повтор", "продолжай"].map(text => [
      "/api/chat/prompt", { session_id: "one", text },
    ]));
    assert.equal(els.composerInput.value, "Черновик");
  });

  it("rejects unsupported, empty and oversized batches without losing existing files", async () => {
    const file = new File(["1"], "one.md");
    pick(file);
    await tick();
    pick(file, new File(["2"], "two.exe"));
    pick(new File([], "empty.csv"));
    pick({ name: "large.pdf", size: 8 * 1024 * 1024 });
    pick(file, file, file, file);
    await tick();
    assert.equal(store.composerFiles.length, 1);
    els.composerInput.value = "/new";
    await handleComposerSubmit();
    assert.equal(calls.length, 0);
    assert.equal(store.composerFiles.length, 1);
  });

  it("blocks partial submission and ignores a late read after switching sessions", async () => {
    let finish;
    els.composerInput.value = "Что здесь?";
    pick({ name: "notes.txt", size: 4, arrayBuffer: () => new Promise(resolve => { finish = resolve; }) });
    assert.equal(els.composerSendBtn.disabled, true);
    await handleComposerSubmit();
    assert.equal(calls.length, 0);
    applyState({ ...store.state, state_seq: 2, session: { ...store.state.session, active_session_id: "two" } });
    finish(new Uint8Array([1, 2, 3, 4]).buffer);
    await tick();
    assert.equal(store.composerFiles.length, 0);
    assert.equal(els.composerFiles.hidden, true);
    pick(new File(["hello"], "text.txt"));
    await tick();
    applyIncrementalEvent("sessions", { state_seq: 3, active_session_id: "three" });
    assert.equal(store.composerFiles.length, 0);
    assert.equal(els.composerFiles.hidden, true);
  });

  it("renders metadata as text and excludes attachment turns from editable copies", () => {
    const msg = { id: "2", role: "user", content: "Прочитай", attachment_turn: true,
      attachments: [{ name: "<img>.txt", size: 12 }] };
    const { node } = createMessageEntry(msg);
    assert.match(node.textContent, /<img>.txt · 12 Б/);
    assert.equal(node.querySelector("img"), null);
    assert.equal(plainTurns([{ id: "1", role: "user", content: "Привет" }, msg], "user").length, 1);
  });
});
