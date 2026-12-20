import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { els, refreshEls } from "../web/modules/dom.js";
import {
  cancelScheduledStreamingFlush,
  flushStreamingUpdates,
  handleAssistantDelta,
  handleReasoningDelta,
  registerMessageCallbacks,
  renderMessages,
  scheduleStreamingFlush,
} from "../web/modules/messages.js";
import { handleLoadSession } from "../web/modules/session_actions.js";
import {
  applyIncrementalEvent,
  applyState,
  registerStateCallbacks,
  resetStateCallbacksForTest,
  resetStateStoreForTest,
  store,
} from "../web/modules/state.js";
import {
  connectSSE,
  fetchState,
  handleSseIndicatorClick,
  registerTransportCallbacks,
  resetTransportStateForTest,
  setMemoryAuthToken,
  submitReauthToken,
} from "../web/modules/transport.js";

const session = { status: "running", phase: "idle", active_session_id: "one" };
const prompt = { id: "u", role: "user", content: "Вопрос" };
const snapshot = (seq, messages = [prompt]) => ({
  state_seq: seq, session, health: {}, messages, logs: [{ seq, text: "Запись" }],
});

describe("Chat streaming and history", () => {
  let env;
  let sources;

  beforeEach(() => {
    env = installMockDom();
    installWorkbenchElements(env);
    registerStateCallbacks({
      onRenderAll: renderMessages,
      onRenderMessages: renderMessages,
      onCancelStreamFlush: cancelScheduledStreamingFlush,
      onStreamRecovered: scheduleStreamingFlush,
    });
    registerTransportCallbacks({ onAssistantDelta: handleAssistantDelta });
    sources = [];
    globalThis.EventSource = class extends globalThis.EventSource {
      constructor(path) {
        super(path);
        sources.push(this);
      }
      emit(type, payload) {
        for (const listener of this.listeners.get(type)) listener({ data: JSON.stringify(payload) });
      }
    };
  });

  afterEach(() => {
    cancelScheduledStreamingFlush();
    resetStateCallbacksForTest();
    resetTransportStateForTest();
    resetStateStoreForTest();
    env.restore();
    refreshEls();
  });

  for (const [field, delta] of [["content", handleAssistantDelta], ["reasoning", handleReasoningDelta]]) {
    it(`renders the last ${field} chunk when idle cancels the pending frame`, () => {
      applyState(snapshot(1));
      const neighbor = els.messagesList.children[0];
      delta({ id: "a", delta: "Начало", state_seq: 2 });
      flushStreamingUpdates();
      const card = els.messagesList.children[1];
      const details = card.querySelector("details.thinking-block");
      if (details) {
        for (const open of [false, true]) {
          details.open = open;
          details.dispatchEvent({ type: "toggle" });
        }
      }
      delta({ id: "a", delta: " и конец", state_seq: 3 });
      applyIncrementalEvent("session_status", { state_seq: 4, session });
      assert.equal(store.state.messages[1][field], "Начало и конец");
      assert.match(card.textContent, /Начало и конец/);
      assert.equal(card.querySelector(".streaming-badge"), null);
      assert.equal(els.messagesList.getAttribute("aria-busy"), "false");
      applyIncrementalEvent("message", {
        state_seq: 5, session,
        message: { id: "a", role: "assistant", [field]: "Начало и конец" },
      });
      assert.equal(els.messagesList.children.length, 2);
      assert.equal(els.messagesList.children[0], neighbor);
      assert.equal(els.messagesList.children[1], card);
      if (details) assert.equal(details.open, true);
    });
  }

  it("distinguishes incomplete output, limits, attachments and manual interruption", () => {
    let continued = 0;
    registerMessageCallbacks({ onContinueTurn: () => { continued += 1; } });
    const answer = { id: "a", role: "assistant", content: "Текст" };
    const variants = [
      [{ incomplete_stream: true, streaming: true }, null],
      [{ incomplete_stream: true }, /поток/i],
      [{ incomplete_stream: true, truncated: true }, /поток/i],
      [{ truncated: true }, /не полностью/i],
      [{ finish_reason: "length" }, /лимит/i],
      [{ finish_reason: "max_tokens" }, /лимит/i],
      [{ interrupted: true, incomplete_stream: true }, null],
      [{ attachment_turn: true, incomplete_stream: true }, null],
      [{ attachment_turn: true, finish_reason: "length", truncated: true }, null],
      [{ attachment_turn: true, finish_reason: "max_tokens", truncated: true }, null],
      [{ attachment_turn: true, finish_reason: "stop" }, null],
      [{ finish_reason: "stop" }, null],
    ];
    for (const [index, [flags, reason]] of variants.entries()) {
      applyState(snapshot(index + 1, [{ ...answer, ...flags }]));
      const card = els.messagesList.children[0];
      const button = card.querySelector(".msg-continue-btn");
      renderMessages();
      assert.equal(card.querySelectorAll(".msg-continue-btn").length, reason ? 1 : 0);
      assert.equal(card.querySelector(".msg-continue-btn"), button);
      assert.equal(card.querySelector(".md-body").textContent, "Текст");
      if (reason) assert.match(card.querySelector(".msg-action-note").textContent, reason);
      if (flags.attachment_turn && flags.incomplete_stream) assert.match(card.textContent, /поток/i);
      if (flags.attachment_turn && flags.truncated) assert.match(card.textContent, /лимит/i);
      if (flags.finish_reason === "stop") assert.equal(card.querySelector(".msg-action-note"), null);
      if (flags.interrupted) assert.doesNotMatch(card.textContent, /поток/i);
    }
    assert.equal(continued, 0);
  });

  it("keeps a draft on first save, failed load and same chat refresh, clears it on a switch", async () => {
    const unsaved = { ...session, active_session_id: "" };
    const files = [{ name: "note.txt", ext: "txt", size: 1, data: "QQ==" }];
    applyState({ ...snapshot(1), session: unsaved });
    store.composerFiles = files;
    els.composerInput.value = "Черновик";
    applyState(snapshot(2));
    applyState(snapshot(3));
    assert.equal(store.composerFiles, files);
    assert.equal(els.composerInput.value, "Черновик");

    applyState({ ...snapshot(4), session: unsaved });
    store.composerFiles = files;
    store.messagesVisibleLimit = 200;
    store.thinkingOpenState.set("a", true);
    store.toolOpenState.set("b", true);
    store.sessionsRenamingId = "one";
    store.sessionsOrganizingId = "two";
    setMemoryAuthToken("test");
    globalThis.fetch = async () => Response.json({ error: "Сбой" }, { status: 500 });
    assert.equal(await handleLoadSession("one"), false);
    assert.equal(store.composerFiles, files);
    assert.equal(els.composerInput.value, "Черновик");
    globalThis.fetch = async () => Response.json({ state: snapshot(5) });
    assert.equal(await handleLoadSession("one"), true);
    assert.deepEqual(store.composerFiles, []);
    assert.equal(store.messagesVisibleLimit, 100);
    assert.equal(store.thinkingOpenState.size + store.toolOpenState.size, 0);
    assert.equal(store.sessionsRenamingId + store.sessionsOrganizingId, "");
    store.composerFiles = files;
    applyIncrementalEvent("sessions", { state_seq: 6, active_session_id: "two" });
    assert.deepEqual(store.composerFiles, []);
  });

  for (const reconnect of [handleSseIndicatorClick, submitReauthToken]) {
    it(`${reconnect.name} accepts a new snapshot once and ignores old HTTP and SSE replies`, async () => {
      applyState(snapshot(43));
      connectSSE();
      let finishOld;
      globalThis.fetch = () => new Promise(resolve => { finishOld = resolve; });
      const old = fetchState({ useSinceSeq: true });
      const requested = [];
      globalThis.fetch = async path => {
        requested.push(path);
        return Response.json(snapshot(1));
      };
      reconnect("test");
      assert.deepEqual(requested, ["/api/state"]);
      assert.equal(await fetchState(), true);
      assert.equal(store.lastSeenLogSeq, 1);
      assert.equal(store.unreadLogsCount, 0);
      const current = sources.at(-1);
      const delta = { id: "a", state_seq: 2, delta: "Новый текст" };
      current.emit("assistant_delta", delta);
      current.emit("assistant_delta", delta);
      current.emit("log", { seq: 2, text: "Новая запись" });
      current.emit("state", snapshot(1, []));
      sources[0].emit("state", snapshot(44, []));
      finishOld(Response.json(snapshot(45, [])));
      assert.equal(await old, false);
      flushStreamingUpdates();
      assert.equal(store.state.messages[1].content, delta.delta);
      assert.match(els.messagesList.textContent, /Новый текст/);
      assert.equal(store.lastDeltaSeq, 2);
      assert.equal(store.lastSeenLogSeq, 2);
      assert.equal(store.unreadLogsCount, 1);
    });
  }

  it("keeps the previous screen on reconnect failure and accepts an SSE snapshot before HTTP", async () => {
    applyState(snapshot(43));
    globalThis.fetch = async () => Response.json({}, { status: 503 });
    handleSseIndicatorClick();
    assert.equal(await fetchState(), false);
    assert.match(els.messagesList.textContent, /Вопрос/);
    let resolve;
    globalThis.fetch = () => new Promise(done => { resolve = done; });
    const retry = fetchState({ useSinceSeq: true });
    const source = sources.at(-1);
    source.emit("snapshot", snapshot(1));
    source.emit("assistant_delta", { state_seq: 3, id: "a", delta: "Ответ" });
    resolve(Response.json(snapshot(2, [])));
    await retry;
    assert.equal(store.state.messages[1].content, "Ответ");
    connectSSE();
    sources.at(-1).emit("snapshot", snapshot(1, []));
    assert.equal(store.state.messages[1].content, "Ответ");
  });

  it("does not release the current request when the old connection fails first", async () => {
    applyState(snapshot(43));
    const replies = [];
    globalThis.fetch = () => new Promise(resolve => replies.push(resolve));
    const old = fetchState();
    handleSseIndicatorClick();
    replies[0](Response.json({ error: "Старый ответ" }, { status: 503 }));
    assert.equal(await old, false);
    const current = fetchState();
    assert.equal(replies.length, 2);
    replies[1](Response.json(snapshot(44)));
    assert.equal(await current, true);
    assert.equal(store.lastStateSeq, 44);
    assert.equal(store.unreadLogsCount, 0);
  });
});
