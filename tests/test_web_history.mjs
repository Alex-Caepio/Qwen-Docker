import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { refreshEls, els } from "../web/modules/dom.js";
import {
  applyIncrementalEvent,
  applyState,
  normalizeState,
  registerStateCallbacks,
  resetStateCallbacksForTest,
  resetStateStoreForTest,
  store,
} from "../web/modules/state.js";
import { connectSSE, resetTransportStateForTest } from "../web/modules/transport.js";
import { handleOverlayFocusTrap, openModal, resetModalStateForTest } from "../web/modules/modals.js";
import { filterSessions, renderSessionsModal, resetSessionCallbacksForTest } from "../web/modules/sessions.js";
import { formatBytes } from "../web/modules/utils.js";
import { renderSessionAndBudget } from "../web/modules/views.js";
import {
  bindEvents,
  handleChatExport,
  handleDeleteSession,
  handleExportSession,
  handleGlobalKeydown,
  handleLoadSession,
  handleOpenSessionsModal,
  handleSaveCurrentSession,
  handleSessionStart,
} from "../web/modules/actions.js";

describe("Session history, persistence, drawer UI, and export actions", () => {
  let domEnv;

  beforeEach(() => {
    resetStateCallbacksForTest();
    resetSessionCallbacksForTest();
    resetStateStoreForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetSessionCallbacksForTest();
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    domEnv.restore();
    refreshEls();
  });

  it("normalizeState normalizes active_session_id, active_session_title, sessions list, and preserves active metadata across session_status updates", () => {
    const normalized = normalizeState({
      state_seq: 4,
      session: {
        status: "stopped",
        active_session_id: "sess-abc-1234",
        active_session_title: "Аудит API заказа",
      },
      sessions: [
        {
          id: "sess-abc-1234",
          title: "Аудит API заказа",
          created_at: "2026-12-08T10:00:00.000Z",
          updated_at: "2026-12-08T10:15:00.000Z",
          provider: "openai",
          model: "gpt-4o-mini",
          message_count: 6,
          user_message_count: 3,
          history_bytes: 4096,
          history_limit: 768000,
          preview: "Проверь эндпоинт /api/orders",
          is_active: true,
        },
        { id: "" }, // invalid item filtered out
      ],
    });

    assert.equal(normalized.session.active_session_id, "sess-abc-1234");
    assert.equal(normalized.session.active_session_title, "Аудит API заказа");
    assert.equal(normalized.sessions.length, 1);
    assert.equal(normalized.sessions[0].provider, "openai");
    assert.equal(normalized.sessions[0].message_count, 6);
    assert.equal(normalized.sessions[0].is_active, true);

    applyState(normalized);
    // Partial session_status event without active_session_id/title must not clobber them
    const updated = applyIncrementalEvent("session_status", {
      state_seq: 5,
      session: { status: "running", phase: "thinking", flags: {} },
    });
    assert.equal(updated, true);
    assert.equal(store.state.session.active_session_id, "sess-abc-1234");
    assert.equal(store.state.session.active_session_title, "Аудит API заказа");
  });

  it("handles incremental 'sessions' SSE events via applyIncrementalEvent and EventSource", () => {
    let sessionsModalRenders = 0;
    let sessionBudgetRenders = 0;
    registerStateCallbacks({
      onRenderSessionAndBudget: () => (sessionBudgetRenders += 1),
      onRenderSessionsModal: () => (sessionsModalRenders += 1),
      isSessionsModalOpen: () => Boolean(els.sessionsModal && !els.sessionsModal.hidden),
    });

    applyState({
      state_seq: 1,
      session: { status: "stopped", active_session_id: "sess-1111", active_session_title: "Старт" },
      sessions: [],
    });
    els.sessionsModal.hidden = false;

    const applied = applyIncrementalEvent("sessions", {
      state_seq: 2,
      active_session_id: "sess-2222",
      active_session_title: "Новая сессия",
      sessions: [
        {
          id: "sess-2222",
          title: "Новая сессия",
          updated_at: "2026-12-08T12:00:00.000Z",
          provider: "aimlapi",
          model: "aimlapi/qwen4-35b-a3b-uncensored",
          message_count: 2,
          history_bytes: 512,
          preview: "Проверка SCOPE.md",
          is_active: true,
        },
      ],
    });
    assert.equal(applied, true);
    assert.equal(store.state.session.active_session_id, "sess-2222");
    assert.equal(store.state.session.active_session_title, "Новая сессия");
    assert.equal(store.state.sessions.length, 1);
    assert.ok(sessionBudgetRenders >= 1);
    assert.equal(sessionsModalRenders, 1);

    // EventSource SSE listener also subscribes to 'sessions'
    let createdSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class CapturingES extends OrigEventSource {
      constructor(url) {
        super(url);
        createdSource = this;
      }
    };
    try {
      connectSSE({ silent: true });
      const listeners = createdSource.listeners.get("sessions") || [];
      assert.equal(listeners.length, 1);
      listeners[0]({
        data: JSON.stringify({
          state_seq: 3,
          active_session_id: "sess-2222",
          active_session_title: "Обновлённое имя",
          sessions: [
            {
              id: "sess-2222",
              title: "Обновлённое имя",
              updated_at: "2026-12-08T12:05:00.000Z",
              provider: "aimlapi",
              message_count: 4,
              history_bytes: 1024,
              is_active: true,
            },
          ],
        }),
      });
      assert.equal(store.state.session.active_session_title, "Обновлённое имя");
      assert.equal(store.state.sessions[0].title, "Обновлённое имя");
    } finally {
      globalThis.EventSource = OrigEventSource;
    }
  });

  it("handleSessionStart passes preserve_messages: true when messages exist and false when empty", async () => {
    const startBodies = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-pm" }), { status: 200 });
      }
      if (url === "/api/session/start") {
        startBodies.push(JSON.parse(init.body));
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    applyState({ state_seq: 1, session: { status: "stopped", flags: { provider: "aimlapi" } }, messages: [] });
    await handleSessionStart();
    assert.equal(startBodies.length, 1);
    assert.equal(startBodies[0].preserve_messages, false);

    store.state.messages = [{ id: "u1", role: "user", content: "Restored message" }];
    await handleSessionStart();
    assert.equal(startBodies.length, 2);
    assert.equal(startBodies[1].preserve_messages, true);
  });

  it("renders #sessions-badge, #session-active-title, session cards, search filtering, empty state, and busy guards", () => {
    const sampleSessions = [
      {
        id: "sess-alpha-1",
        title: "Аудит авторизации",
        updated_at: "2026-12-08T10:00:00.000Z",
        provider: "aimlapi",
        model: "aimlapi/qwen4-35b-a3b-uncensored",
        message_count: 4,
        history_bytes: 2048,
        preview: "Проверка JWT и куки сессии",
        is_active: true,
      },
      {
        id: "sess-beta-2",
        title: "Проверка GraphQL",
        updated_at: "2026-12-07T09:30:00.000Z",
        provider: "openai",
        model: "gpt-4o",
        message_count: 2,
        history_bytes: 1500,
        preview: "Introspection query test",
        is_active: false,
      },
    ];

    assert.equal(filterSessions(sampleSessions, "graphql").length, 1);
    assert.equal(filterSessions(sampleSessions, "jwt").length, 1);
    assert.equal(filterSessions(sampleSessions, "gpt-4o").length, 1);
    assert.equal(filterSessions(sampleSessions, "openai").length, 1);
    assert.equal(filterSessions(sampleSessions, "nonexistent").length, 0);

    applyState({
      state_seq: 1,
      session: {
        status: "running",
        phase: "idle",
        active_session_id: "sess-alpha-1",
        active_session_title: "Аудит авторизации",
      },
      messages: [{ id: "m1", role: "user", content: "hi" }],
      sessions: sampleSessions,
    });
    renderSessionAndBudget();

    assert.equal(els.sessionsBadge.hidden, false);
    assert.equal(els.sessionsBadge.textContent, "2");
    assert.equal(els.sessionActiveTitle.hidden, false);
    assert.equal(els.sessionActiveTitle.textContent, "Аудит авторизации");
    assert.equal(els.sessionSaveBtn.disabled, false);
    assert.equal(els.chatExportBtn.disabled, false);

    openModal(els.sessionsModal);
    assert.equal(els.sessionsModal.hidden, false);
    assert.equal(els.appShell.inert, true);
    assert.equal(domEnv.doc.activeElement, els.sessionsSearchInput);
    assert.equal(els.sessionsEmpty.hidden, true);

    const cards = els.sessionsList.querySelectorAll(".session-card");
    assert.equal(cards.length, 2);
    assert.ok(cards[0].classList.contains("is-active"));
    assert.match(cards[0].textContent, /Текущая/);
    assert.match(cards[0].textContent, /4 сообщения/);
    assert.ok(cards[0].textContent.includes(formatBytes(2048)));
    assert.match(cards[0].textContent, /Проверка JWT и куки сессии/);
    assert.equal(cards[0].querySelector(".session-open-btn").disabled, false);

    // While turn is busy, Открыть button is disabled
    store.state.session.phase = "thinking";
    renderSessionsModal({ force: true });
    assert.equal(els.sessionsList.querySelector(".session-open-btn").disabled, true);
    store.state.session.phase = "idle";

    // Filter with no matches shows #sessions-empty
    store.sessionsSearchQuery = "missing-query";
    renderSessionsModal({ force: true });
    assert.equal(els.sessionsList.hidden, true);
    assert.equal(els.sessionsEmpty.hidden, false);
    assert.match(els.sessionsEmpty.textContent, /не найдены/);

    // Clear search and verify empty list state
    store.sessionsSearchQuery = "";
    store.state.sessions = [];
    store.state.messages = [];
    store.state.session.active_session_title = "";
    renderSessionAndBudget();
    renderSessionsModal({ force: true });
    assert.equal(els.sessionsBadge.hidden, true);
    assert.equal(els.sessionActiveTitle.hidden, true);
    assert.equal(els.sessionSaveBtn.disabled, true);
    assert.equal(els.chatExportBtn.disabled, true);
    assert.equal(els.sessionsEmpty.hidden, false);
    assert.match(els.sessionsEmpty.textContent, /Сохранённых сессий пока нет/);
  });

  it("supports save, load (closes drawer + renders & scrolls), inline rename without prompt, delete with confirm, and export (.md/.json) via Blob URL", async () => {
    const calls = [];
    const createdDownloads = [];
    const revokedUrls = [];
    let promptCalled = false;
    domEnv.win.prompt = () => {
      promptCalled = true;
      return "should-not-use";
    };

    const origCreateElement = domEnv.doc.createElement.bind(domEnv.doc);
    domEnv.doc.createElement = (tag) => {
      const el = origCreateElement(tag);
      if (String(tag).toLowerCase() === "a") {
        const origClick = el.click.bind(el);
        el.click = () => {
          createdDownloads.push({ href: el.href, download: el.download });
          origClick();
        };
      }
      return el;
    };

    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    const capturedBlobs = [];
    URL.createObjectURL = (blob) => {
      capturedBlobs.push(blob);
      return `blob:mock-${capturedBlobs.length}`;
    };
    URL.revokeObjectURL = (u) => {
      revokedUrls.push(u);
    };

    const stateAfterSave = {
      state_seq: 10,
      session: {
        status: "stopped",
        phase: "idle",
        flags: { provider: "aimlapi" },
        active_session_id: "sess-1000",
        active_session_title: "Первая проверка",
      },
      health: { llm: { ok: true }, docker: { ok: true, image_exists: true } },
      messages: [{ id: "u1", role: "user", content: "Найди баги" }],
      sessions: [
        {
          id: "sess-1000",
          title: "Первая проверка",
          updated_at: "2026-12-08T13:00:00.000Z",
          provider: "aimlapi",
          model: "aimlapi/qwen4-35b-a3b-uncensored",
          message_count: 1,
          history_bytes: 120,
          preview: "Найди баги",
          is_active: true,
        },
        {
          id: "sess-2000",
          title: "Старый аудит",
          updated_at: "2026-12-07T11:00:00.000Z",
          provider: "openai",
          model: "gpt-4o-mini",
          message_count: 2,
          history_bytes: 340,
          preview: "Старый запрос",
          is_active: false,
        },
      ],
    };

    let mockSeq = 9;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-sess" }), { status: 200 });
      }
      if (url === "/api/sessions") {
        return new Response(
          JSON.stringify({
            ok: true,
            active_session_id: "sess-1000",
            active_session_title: "Первая проверка",
            persistence_enabled: true,
            sessions: stateAfterSave.sessions,
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/save") {
        return new Response(
          JSON.stringify({
            ok: true,
            session: stateAfterSave.sessions[0],
            sessions: stateAfterSave.sessions,
            state: { ...stateAfterSave, state_seq: ++mockSeq },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/rename") {
        const updatedList = stateAfterSave.sessions.map((s) =>
          s.id === body.id ? { ...s, title: body.title } : s
        );
        return new Response(
          JSON.stringify({
            ok: true,
            session: updatedList[0],
            sessions: updatedList,
            state: {
              ...stateAfterSave,
              state_seq: ++mockSeq,
              session: { ...stateAfterSave.session, active_session_title: body.title },
              sessions: updatedList,
            },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/load") {
        return new Response(
          JSON.stringify({
            ok: true,
            synced_live: false,
            state: {
              ...stateAfterSave,
              state_seq: ++mockSeq,
              session: {
                ...stateAfterSave.session,
                active_session_id: "sess-2000",
                active_session_title: "Старый аудит",
              },
              messages: [
                { id: "old-u1", role: "user", content: "Старый запрос" },
                { id: "old-a1", role: "assistant", content: "Старый ответ" },
              ],
            },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/delete") {
        const remaining = stateAfterSave.sessions.filter((s) => s.id !== body.id);
        return new Response(
          JSON.stringify({
            ok: true,
            sessions: remaining,
            state: { ...stateAfterSave, state_seq: ++mockSeq, sessions: remaining },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/export" || url === "/api/chat/export") {
        return new Response(
          JSON.stringify({
            ok: true,
            exported_at: "2026-12-08T14:00:00.000Z",
            session: { title: "Старый аудит", status: "stopped" },
            messages: [{ role: "user", content: "Старый запрос" }],
            logs: [],
            markdown: "# Экспорт\n\nСтарый запрос",
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    try {
      bindEvents();
      applyState({
        state_seq: 1,
        session: { status: "stopped", phase: "idle", flags: { provider: "aimlapi" } },
        messages: [{ id: "u1", role: "user", content: "Найди баги" }],
      });

      // 1) Save current session via sidebar quick button
      assert.equal(await handleSaveCurrentSession(), true);
      assert.ok(calls.some((c) => c.url === "/api/sessions/save"));
      assert.equal(els.sessionActiveTitle.textContent, "Первая проверка");

      // 2) Open Sessions drawer (triggers GET /api/sessions)
      els.openSessionsBtn.focus();
      await handleOpenSessionsModal();
      assert.equal(els.sessionsModal.hidden, false);
      assert.ok(calls.some((c) => c.method === "GET" && c.url === "/api/sessions"));

      // 3) Inline rename without window.prompt; first Escape cancels rename, second closes modal
      const firstCard = els.sessionsList.children[0];
      firstCard.querySelector(".session-rename-btn").click();
      assert.equal(promptCalled, false);
      const renameForm = els.sessionsList.children[0].querySelector(".session-rename-form");
      assert.ok(renameForm, "Inline rename form must appear inside card");
      const renameInput = renameForm.querySelector(".session-rename-input");
      assert.equal(domEnv.doc.activeElement, renameInput);

      // Escape cancels active inline rename while keeping modal open
      handleGlobalKeydown({ key: "Escape", target: renameInput, preventDefault() {} });
      assert.equal(els.sessionsModal.hidden, false);
      assert.equal(els.sessionsList.children[0].querySelector(".session-rename-form"), null);

      // Trigger inline rename again and submit new title
      els.sessionsList.children[0].querySelector(".session-rename-btn").click();
      const form2 = els.sessionsList.children[0].querySelector(".session-rename-form");
      form2.querySelector(".session-rename-input").value = "Новое имя";
      form2.dispatchEvent({ type: "submit" });
      await new Promise((r) => setTimeout(r, 10));
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/sessions/rename" &&
            c.body?.id === "sess-1000" &&
            c.body?.title === "Новое имя"
        )
      );
      assert.equal(els.sessionActiveTitle.textContent, "Новое имя");

      // 4) Export .md and .json from session card + quick #chat-export-btn
      await handleExportSession("sess-2000", "md");
      await handleExportSession("sess-2000", "json");
      await handleChatExport("md");
      assert.equal(createdDownloads.length, 3);
      assert.match(createdDownloads[0].download, /\.md$/);
      assert.match(createdDownloads[1].download, /\.json$/);
      assert.match(createdDownloads[2].download, /\.md$/);
      assert.equal(await capturedBlobs[0].text(), "# Экспорт\n\nСтарый запрос");
      const parsedJsonExport = JSON.parse(await capturedBlobs[1].text());
      assert.equal(parsedJsonExport.ok, true);
      assert.ok(calls.some((c) => c.url === "/api/chat/export"));

      // 5) Delete respects window.confirm cancel vs confirm
      domEnv.win.confirm = () => false;
      assert.equal(await handleDeleteSession("sess-2000"), false);
      assert.equal(calls.some((c) => c.url === "/api/sessions/delete"), false);

      domEnv.win.confirm = () => true;
      assert.equal(await handleDeleteSession("sess-2000"), true);
      assert.ok(
        calls.some((c) => c.url === "/api/sessions/delete" && c.body?.id === "sess-2000")
      );

      // 6) Load session closes drawer, restores messages, and scrolls chat to bottom
      els.chatScroll.scrollHeight = 1200;
      els.chatScroll.scrollTop = 0;
      assert.equal(await handleLoadSession("sess-2000"), true);
      assert.equal(els.sessionsModal.hidden, true);
      assert.equal(store.state.session.active_session_id, "sess-2000");
      assert.equal(els.messagesList.children.length, 2);
      assert.equal(els.chatScroll.scrollTop, 1200);

      // 7) Focus trap wraps Tab within #sessions-modal and Escape closes it restoring focus
      openModal(els.sessionsModal);
      const modalFocusables = els.sessionsModal.querySelectorAll(
        "button:not([disabled]), input:not([disabled])"
      );
      const lastFocusable = modalFocusables[modalFocusables.length - 1];
      assert.ok(lastFocusable);
      lastFocusable.focus();
      let tabPrevented = false;
      handleOverlayFocusTrap({
        key: "Tab",
        shiftKey: false,
        preventDefault() {
          tabPrevented = true;
        },
      });
      assert.equal(tabPrevented, true);
      assert.equal(domEnv.doc.activeElement, els.sessionsSearchInput);

      handleGlobalKeydown({ key: "Escape", target: els.sessionsSearchInput, preventDefault() {} });
      assert.equal(els.sessionsModal.hidden, true);
      assert.equal(els.appShell.inert, false);
    } finally {
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it("reports failed writes, allows retry without an active chat and disables saving in memory mode", () => {
    store.state.session.save_status = "error";
    renderSessionAndBudget();
    assert.equal(els.sessionSaveStatus.hidden, false);
    assert.match(els.sessionSaveStatus.textContent, /Ошибка записи/);
    assert.equal(els.sessionSaveBtn.disabled, false);
    store.state.messages = [{ role: "user", content: "Hi" }];
    store.state.session.save_status = "disabled";
    renderSessionAndBudget();
    assert.equal(els.sessionSaveBtn.disabled, true);
    assert.match(els.sessionSaveStatus.textContent, /не записывается/);
  });

  it("shows ten recent chats and navigates to the next page", () => {
    bindEvents();
    store.state.session.history_backend = "sqlite";
    store.state.sessions = Array.from({ length: 11 }, (_, i) => ({
      id: String(i), title: "Chat " + i, provider: "openai", pinned: false,
    }));
    openModal(els.sessionsModal);
    assert.equal(els.sessionsList.children.length, 10);
    assert.equal(els.sessionsNext.hidden, false);
    els.sessionsNext.click();
    assert.equal(els.sessionsList.children.length, 1);
    assert.equal(els.sessionsPrev.hidden, false);
    assert.equal(els.sessionsNext.hidden, true);
    els.sessionsPrev.click();
    assert.equal(els.sessionsList.children.length, 10);
  });
});
