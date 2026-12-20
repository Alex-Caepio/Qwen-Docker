import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { flushMicrotasks, waitForCondition } from "./test_helpers.mjs";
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
import { connectSSE, resetTransportStateForTest, setMemoryAuthToken } from "../web/modules/transport.js";
import { handleOverlayFocusTrap, openModal, resetModalStateForTest } from "../web/modules/modals.js";
import {
  filterSessions,
  getSessionGroupLabel,
  historyPage,
  renderSessionsBadge,
  renderSessionsModal,
  resetSessionCallbacksForTest,
} from "../web/modules/sessions.js";
import { formatBytes, formatHumanBytes } from "../web/modules/utils.js";
import { handleRenameSession, runSessionSearch } from "../web/modules/session_actions.js";
import { renderSessionAndBudget } from "../web/modules/views.js";
import {
  bindEvents,
  handleChatExport,
  handleDeleteSession,
  handleExportSession,
  handleGlobalKeydown,
  handleLoadSession,
  handleOpenSessionsModal,
  handleRefreshSessions,
  handleSaveCurrentSession,
  handleSessionStart,
} from "../web/modules/actions.js";

function installExtraSessionElements(env) {
  const modal = env.byId.get("sessions-modal");
  const list = env.byId.get("sessions-list");
  for (const el of [
    env.registerEl("sessions-sort", "select", modal, { value: "updated" }),
    env.registerEl("sessions-page-size", "select", modal, { value: "10" }),
    env.registerEl("sessions-search-status", "span", modal, { hidden: true }),
    env.registerEl("sessions-active-chip", "div", modal, { hidden: true }),
    env.registerEl("sessions-folder-list", "datalist", modal),
  ]) {
    modal.insertBefore(el, list);
  }
  const chip = env.byId.get("sessions-active-chip");
  env.registerEl("sessions-active-chip-label", "span", chip);
  env.registerEl("sessions-active-chip-clear", "button", chip);
  const bottom = env.registerEl("sessions-pagination-bottom", "div", modal, { hidden: true });
  env.registerEl("sessions-prev-bottom", "button", bottom);
  env.registerEl("sessions-page-label-bottom", "span", bottom);
  env.registerEl("sessions-next-bottom", "button", bottom);
  refreshEls();
}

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
    installExtraSessionElements(domEnv);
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

  it("ignores a delayed history refresh after switching chats, preserving the new draft", async () => {
    const old = { active_session_id: "chat-a", active_session_title: "First" };
    applyState({ state_seq: 1, session: old });
    let reply;
    globalThis.fetch = () => new Promise((resolve) => { reply = resolve; });
    const refresh = handleRefreshSessions();

    applyState({
      state_seq: 2,
      session: { active_session_id: "chat-b", active_session_title: "Second" },
      messages: [{ id: "m2", role: "user", content: "Second message" }],
      sessions: [{ id: "chat-b", title: "Second" }],
    });
    store.composerFiles = [{ name: "draft.txt", data: "YWJj" }];
    reply(Response.json({ ...old, sessions: [{ id: "chat-a", title: "First" }] }));

    const applied = await refresh;
    assert.equal(store.state.session.active_session_id, "chat-b");
    assert.equal(store.state.session.active_session_title, "Second");
    assert.equal(store.state.messages[0].id, "m2");
    assert.equal(store.state.sessions[0].id, "chat-b");
    assert.equal(store.composerFiles[0]?.name, "draft.txt");
    assert.equal(applied, false);
  });

  it("does not switch the active chat from a history list ahead of the full snapshot", async () => {
    applyState({
      state_seq: 1,
      session: { active_session_id: "chat-a", active_session_title: "First" },
      messages: [{ id: "m1", role: "user", content: "First message" }],
    });
    store.composerFiles = [{ name: "first.txt", data: "YWJj" }];
    globalThis.fetch = async () => Response.json({
      active_session_id: "chat-b", active_session_title: "Second", sessions: [],
    });
    await handleRefreshSessions();
    assert.equal(store.state.session.active_session_id, "chat-a");
    assert.equal(store.state.session.active_session_title, "First");
    assert.equal(store.composerFiles[0]?.name, "first.txt");
  });

  it("keeps a newer sessions event when a refresh of the same chat returns late", async () => {
    const old = { active_session_id: "chat-a", active_session_title: "First" };
    applyState({ state_seq: 1, session: old });
    let reply;
    globalThis.fetch = () => new Promise((resolve) => { reply = resolve; });
    const refresh = handleRefreshSessions();
    applyIncrementalEvent("sessions", {
      state_seq: 2,
      active_session_id: "chat-a", active_session_title: "Renamed",
      sessions: [{ id: "chat-a", title: "Renamed" }],
    });
    reply(Response.json({ ...old, sessions: [{ id: "chat-a", title: "First" }] }));
    await refresh;
    assert.equal(store.state.session.active_session_title, "Renamed");
    assert.equal(store.state.sessions[0].title, "Renamed");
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
    assert.ok(cards[0].textContent.includes(formatHumanBytes(2048)));
    assert.ok(
      cards[0]
        .querySelectorAll(".session-card-meta-item")
        .some((el) => el.title.includes(formatBytes(2048)))
    );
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
      const firstCard = els.sessionsList.querySelector(".session-card");
      firstCard.querySelector(".session-rename-btn").click();
      assert.equal(promptCalled, false);
      const renameForm = els.sessionsList.querySelector(".session-card").querySelector(".session-rename-form");
      assert.ok(renameForm, "Inline rename form must appear inside card");
      const renameInput = renameForm.querySelector(".session-rename-input");
      assert.equal(domEnv.doc.activeElement, renameInput);

      // Escape cancels active inline rename while keeping modal open
      handleGlobalKeydown({ key: "Escape", target: renameInput, preventDefault() {} });
      assert.equal(els.sessionsModal.hidden, false);
      assert.equal(els.sessionsList.querySelector(".session-card").querySelector(".session-rename-form"), null);

      // Trigger inline rename again and submit new title
      els.sessionsList.querySelector(".session-card").querySelector(".session-rename-btn").click();
      const form2 = els.sessionsList.querySelector(".session-card").querySelector(".session-rename-form");
      form2.querySelector(".session-rename-input").value = "Новое имя";
      form2.dispatchEvent({ type: "submit" });
      await waitForCondition(() => els.sessionActiveTitle.textContent === "Новое имя");
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/sessions/rename" &&
            c.body?.id === "sess-1000" &&
            c.body?.title === "Новое имя"
        )
      );
      assert.equal(els.sessionActiveTitle.textContent, "Новое имя");
      assert.equal(
        domEnv.doc.activeElement,
        els.sessionsList.querySelector(".session-card").querySelector(".session-rename-btn")
      );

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
      const modalFocusables = els.sessionsModal
        .querySelectorAll("button:not([disabled]), input:not([disabled])")
        .filter((el) => !el.hidden && !el.closest("[hidden]"));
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

  it("shows ten recent chats and navigates to the next page (top & bottom pagination)", () => {
    bindEvents();
    store.state.session.history_backend = "sqlite";
    store.state.sessions = Array.from({ length: 11 }, (_, i) => ({
      id: String(i), title: "Chat " + i, provider: "openai", pinned: false,
    }));
    openModal(els.sessionsModal);
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 10);
    assert.equal(els.sessionsNext.hidden, false);
    assert.equal(els.sessionsPaginationBottom.hidden, false);
    assert.equal(els.sessionsNextBottom.hidden, false);
    els.sessionsNextBottom.click();
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 1);
    assert.equal(els.sessionsPrev.hidden, false);
    assert.equal(els.sessionsNext.hidden, true);
    assert.equal(els.sessionsPrevBottom.hidden, false);
    assert.equal(els.sessionsNextBottom.hidden, true);
    els.sessionsPrev.click();
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 10);
  });

  it("supports >999 badge cap, date grouping, sorting, page-size selector, and persistenceDisabled hiding", () => {
    bindEvents();
    store.state.session.history_backend = "sqlite";
    const now = new Date();
    const todayIso = now.toISOString();
    const yesterdayIso = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 12, 0, 0).toISOString();
    const oldIso = new Date(now.getFullYear() - 1, 2, 10, 9, 0, 0).toISOString();

    assert.equal(getSessionGroupLabel({ pinned: true, updated_at: oldIso }, now), "Закреплённые");
    assert.equal(getSessionGroupLabel({ pinned: false, updated_at: todayIso }, now), "Сегодня");
    assert.equal(getSessionGroupLabel({ pinned: false, updated_at: yesterdayIso }, now), "Вчера");
    assert.match(getSessionGroupLabel({ pinned: false, updated_at: oldIso }, now), new RegExp(String(now.getFullYear() - 1)));

    store.state.sessions = Array.from({ length: 1005 }, (_, i) => ({
      id: `s-${i}`,
      title: `Session ${i}`,
      updated_at: i === 0 ? oldIso : i === 1 ? yesterdayIso : todayIso,
      provider: "openai",
      message_count: i + 1,
      user_message_count: 1,
      history_bytes: (1005 - i) * 512,
      pinned: i === 50,
    }));
    renderSessionsBadge();
    assert.equal(els.sessionsBadge.textContent, "999+");
    assert.match(els.sessionsBadge.title, /1005/);

    openModal(els.sessionsModal);
    const headings = els.sessionsList.querySelectorAll(".session-group-heading").map((el) => el.textContent);
    assert.equal(headings[0], "Закреплённые");
    assert.ok(headings.includes("Сегодня"));
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 10);

    // Page size 25
    els.sessionsPageSize.value = "25";
    els.sessionsPageSize.dispatchEvent({ type: "change" });
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 25);

    // Sort by messages removes date group headings and orders descending
    els.sessionsSort.value = "messages";
    els.sessionsSort.dispatchEvent({ type: "change" });
    assert.equal(els.sessionsList.querySelectorAll(".session-group-heading").length, 0);
    assert.equal(els.sessionsList.querySelector(".session-card").dataset.sessionId, "s-1004");

    // Sort by size puts largest first
    els.sessionsSort.value = "size";
    els.sessionsSort.dispatchEvent({ type: "change" });
    assert.equal(els.sessionsList.querySelector(".session-card").dataset.sessionId, "s-0");

    // Sort by oldest puts pinned first then oldest unpinned first
    els.sessionsSort.value = "oldest";
    els.sessionsSort.dispatchEvent({ type: "change" });
    const oldestCards = els.sessionsList.querySelectorAll(".session-card");
    assert.equal(oldestCards[0].dataset.sessionId, "s-50");
    assert.equal(oldestCards[1].dataset.sessionId, "s-0");
    assert.ok(els.sessionsList.querySelectorAll(".session-group-heading").length >= 2);

    // persistenceDisabled hides all filter/sort/pagination/chip controls
    store.sessionsPersistenceEnabled = false;
    renderSessionsModal({ force: true });
    assert.equal(els.sessionsFilter.hidden, true);
    assert.equal(els.sessionsSort.hidden, true);
    assert.equal(els.sessionsPageSize.hidden, true);
    assert.equal(els.sessionsPrev.hidden, true);
    assert.equal(els.sessionsNext.hidden, true);
    assert.equal(els.sessionsPaginationBottom.hidden, true);
    assert.equal(els.sessionsSearchInput.disabled, true);
    assert.equal(els.sessionsEmpty.hidden, false);
  });

  it("edits folder/tags inline without prompt, populates folder datalist, and filters by clickable chips", async () => {
    let promptCalled = false;
    domEnv.win.prompt = () => {
      promptCalled = true;
      return "unexpected";
    };
    const organizeCalls = [];
    let failNextOrganize = true;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-org" }), { status: 200 });
      }
      if (url === "/api/sessions/organize") {
        organizeCalls.push(body);
        if (failNextOrganize) {
          failNextOrganize = false;
          return new Response(JSON.stringify({ error: "DB locked" }), { status: 500 });
        }
        const updated = store.state.sessions.map((s) =>
          s.id === body.id ? { ...s, ...body } : s
        );
        return new Response(
          JSON.stringify({ ok: true, sessions: updated }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    bindEvents();
    applyState({
      state_seq: 1,
      session: { status: "stopped", history_backend: "sqlite" },
      sessions: [
        { id: "c1", title: "Alpha", folder: "Backend", tags: "api, idor", provider: "openai" },
        { id: "c2", title: "Beta", folder: "Frontend", tags: "xss", provider: "openai" },
      ],
    });
    openModal(els.sessionsModal);

    // Datalist populated with unique folders
    assert.deepEqual(
      els.sessionsFolderList.querySelectorAll("option").map((o) => o.value),
      ["Backend", "Frontend"]
    );

    // Click chip to filter by tag #xss
    const tagBtn = els.sessionsList.querySelectorAll(".session-chip-tag").find((b) => b.textContent === "#xss");
    assert.ok(tagBtn);
    tagBtn.focus();
    tagBtn.click();
    const activeTag = els.sessionsList.querySelectorAll(".session-chip-tag").find((b) => b.textContent === "#xss");
    assert.equal(activeTag.getAttribute("aria-pressed"), "true");
    assert.ok(activeTag.classList.contains("is-active"));
    assert.equal(domEnv.doc.activeElement, activeTag);
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 1);
    assert.equal(els.sessionsList.querySelector(".session-card").dataset.sessionId, "c2");
    assert.equal(els.sessionsActiveChip.hidden, false);
    assert.match(els.sessionsActiveChipLabel.textContent, /#xss/);

    // Reset chip filter
    els.sessionsActiveChipClear.click();
    assert.equal(els.sessionsActiveChip.hidden, true);
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 2);
    const clearedTag = els.sessionsList.querySelectorAll(".session-chip-tag").find((b) => b.textContent === "#xss");
    assert.equal(clearedTag.getAttribute("aria-pressed"), "false");
    assert.equal(clearedTag.classList.contains("is-active"), false);

    // Open inline organize form (no window.prompt), Escape cancels restoring focus
    const firstCard = els.sessionsList.querySelector(".session-card");
    firstCard.querySelector(".session-organize-btn").click();
    assert.equal(promptCalled, false);
    const orgForm = els.sessionsList.querySelector(".session-organize-form");
    assert.ok(orgForm);
    const folderInput = orgForm.querySelector(".session-folder-input");
    assert.equal(folderInput.value, "Backend");
    assert.equal(domEnv.doc.activeElement, folderInput);

    handleGlobalKeydown({ key: "Escape", target: folderInput, preventDefault() {} });
    assert.equal(els.sessionsModal.hidden, false);
    assert.equal(els.sessionsList.querySelector(".session-organize-form"), null);

    // Re-open, edit and submit: first attempt fails (500) -> controls stay enabled
    els.sessionsList.querySelector(".session-card").querySelector(".session-organize-btn").click();
    const orgForm2 = els.sessionsList.querySelector(".session-organize-form");
    orgForm2.querySelector(".session-folder-input").value = "Auth";
    orgForm2.querySelector(".session-tags-input").value = "jwt, oauth";
    orgForm2.dispatchEvent({ type: "submit" });
    await waitForCondition(() => store.inFlight.sessionOrganize === false && organizeCalls.length === 1);

    const retryForm = els.sessionsList.querySelector(".session-organize-form");
    assert.ok(retryForm, "Failed organize keeps inline form open");
    assert.equal(store.inFlight.sessionOrganize, false);
    assert.equal(retryForm.querySelector(".session-folder-input").disabled, false);
    assert.equal(retryForm.querySelector(".session-tags-input").disabled, false);
    assert.equal(retryForm.querySelector(".session-organize-save-btn").disabled, false);
    assert.equal(retryForm.querySelector(".session-organize-cancel-btn").disabled, false);
    assert.equal(domEnv.doc.activeElement, retryForm.querySelector(".session-folder-input"));

    // Retry submit succeeds -> closes form and restores focus to .session-organize-btn
    retryForm.dispatchEvent({ type: "submit" });
    await waitForCondition(() => organizeCalls.length === 2 && !els.sessionsList.querySelector(".session-organize-form"));

    assert.equal(organizeCalls.length, 2);
    assert.deepEqual(organizeCalls[1], { id: "c1", folder: "Auth", tags: "jwt, oauth" });
    assert.equal(els.sessionsList.querySelector(".session-organize-form"), null);
    assert.equal(store.state.sessions[0].folder, "Auth");
    assert.equal(
      domEnv.doc.activeElement,
      els.sessionsList.querySelector(".session-card").querySelector(".session-organize-btn")
    );
  });

  it("re-enables inline rename form controls on API failure and restores focus on success", async () => {
    let failNextRename = true;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-ren" }), { status: 200 });
      }
      if (url === "/api/sessions/rename") {
        if (failNextRename) {
          failNextRename = false;
          return new Response(JSON.stringify({ error: "Rename failed" }), { status: 500 });
        }
        const updated = store.state.sessions.map((s) =>
          s.id === body.id ? { ...s, title: body.title } : s
        );
        return new Response(
          JSON.stringify({ ok: true, sessions: updated }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    bindEvents();
    applyState({
      state_seq: 1,
      session: { status: "stopped", history_backend: "sqlite" },
      sessions: [{ id: "r1", title: "Original", provider: "openai" }],
    });
    openModal(els.sessionsModal);

    els.sessionsList.querySelector(".session-card").querySelector(".session-rename-btn").click();
    const form = els.sessionsList.querySelector(".session-rename-form");
    form.querySelector(".session-rename-input").value = "Updated Title";
    form.dispatchEvent({ type: "submit" });
    await waitForCondition(() => store.inFlight.sessionRename === false);

    const retryForm = els.sessionsList.querySelector(".session-rename-form");
    assert.ok(retryForm, "Failed rename keeps inline form open");
    assert.equal(store.inFlight.sessionRename, false);
    assert.equal(retryForm.querySelector(".session-rename-input").disabled, false);
    assert.equal(retryForm.querySelector(".session-rename-save-btn").disabled, false);
    assert.equal(retryForm.querySelector(".session-rename-cancel-btn").disabled, false);
    assert.equal(domEnv.doc.activeElement, retryForm.querySelector(".session-rename-input"));

    retryForm.dispatchEvent({ type: "submit" });
    await waitForCondition(() => !els.sessionsList.querySelector(".session-rename-form"));

    assert.equal(els.sessionsList.querySelector(".session-rename-form"), null);
    assert.equal(store.state.sessions[0].title, "Updated Title");
    assert.equal(
      domEnv.doc.activeElement,
      els.sessionsList.querySelector(".session-card").querySelector(".session-rename-btn")
    );
  });

  it("handles non-flashing search, include_snippets XSS-safe <mark> highlights, and refresh re-search", async () => {
    const searchCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-srch" }), { status: 200 });
      }
      if (url === "/api/sessions") {
        return new Response(
          JSON.stringify({
            ok: true,
            persistence_enabled: true,
            sessions: store.state.sessions,
          }),
          { status: 200 }
        );
      }
      if (url === "/api/sessions/search") {
        searchCalls.push(body);
        return new Response(
          JSON.stringify({
            ids: ["s-match"],
            snippets: {
              "s-match": "Found <img src=x onerror=alert(1)> needle inside body",
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    bindEvents();
    applyState({
      state_seq: 1,
      session: { status: "stopped", history_backend: "sqlite" },
      sessions: [
        { id: "s-match", title: "Deep chat", preview: "First line", provider: "openai" },
        { id: "s-other", title: "Other chat", preview: "Unrelated", provider: "openai" },
      ],
    });
    openModal(els.sessionsModal);

    els.sessionsSearchInput.value = "needle";
    els.sessionsSearchInput.dispatchEvent({ type: "input" });
    // Before 200ms debounce finishes: shows searching state, NOT "не найдены"
    assert.equal(store.sessionsSearching, true);
    assert.equal(els.sessionsSearchStatus.hidden, false);
    assert.doesNotMatch(els.sessionsEmpty.textContent, /не найдены/);
    assert.match(els.sessionsEmpty.textContent, /Поиск/);

    await waitForCondition(() => searchCalls.length === 1 && store.sessionsSearching === false);
    assert.equal(searchCalls.length, 1);
    assert.deepEqual(searchCalls[0], { query: "needle", include_snippets: true });
    assert.equal(store.sessionsSearching, false);
    assert.equal(els.sessionsSearchStatus.hidden, true);

    const cards = els.sessionsList.querySelectorAll(".session-card");
    assert.equal(cards.length, 1);
    assert.equal(cards[0].dataset.sessionId, "s-match");
    const snippetEl = cards[0].querySelector(".session-card-snippet");
    assert.ok(snippetEl);
    assert.equal(snippetEl.querySelectorAll("img").length, 0);
    const marks = snippetEl.querySelectorAll("mark");
    assert.equal(marks.length, 1);
    assert.equal(marks[0].textContent, "needle");

    // Narrowing query keeps existing match visible without flashing empty
    els.sessionsSearchInput.value = "needle inside";
    els.sessionsSearchInput.dispatchEvent({ type: "input" });
    assert.equal(els.sessionsList.querySelectorAll(".session-card").length, 1);
    await waitForCondition(() => searchCalls.length === 2 && store.sessionsSearching === false);
    assert.equal(searchCalls.length, 2);

    // Refresh sessions re-runs active search
    await handleRefreshSessions({ quiet: true });
    assert.equal(searchCalls.length, 3);
  });

  it("rechecks a renamed SQLite result and ignores a late search from before the rename", async () => {
    setMemoryAuthToken("history-test");
    applyState({
      state_seq: 1,
      session: { history_backend: "sqlite" },
      sessions: [{ id: "s1", title: "November" }],
    });
    store.sessionsSearchQuery = "November";
    store.sessionsMatches.add("s1");
    store.sessionsSnippets.set("s1", "November");
    openModal(els.sessionsModal);
    let reply;
    globalThis.fetch = async (url, init) => {
      if (url === "/api/sessions/rename") {
        return Response.json({ sessions: [JSON.parse(init.body)] });
      }
      if (!reply) return new Promise((resolve) => { reply = resolve; });
      return Response.json({ ids: [], snippets: {} });
    };

    const earlier = runSessionSearch("November");
    assert.equal(await handleRenameSession("s1", "December"), true);
    reply(Response.json({ ids: ["s1"], snippets: { s1: "November" } }));
    await earlier;
    assert.equal(store.state.sessions[0].title, "December");
    assert.equal(store.sessionsMatches.has("s1"), false);
    assert.equal(store.sessionsSnippets.has("s1"), false);
    assert.equal(els.sessionsList.querySelector(".session-card"), null);
    assert.match(els.sessionsEmpty.textContent, /не найдены/);
  });

  it("refreshes SQLite snippets after folder and tag edits without losing the current page or focus", async () => {
    setMemoryAuthToken("history-test");
    bindEvents();
    const sessions = Array.from({ length: 11 }, (_, i) => ({
      id: "s" + i, title: "Notes", folder: "November", tags: "November",
    }));
    applyState({ state_seq: 1, session: { history_backend: "sqlite" }, sessions });
    store.sessionsPage = 1;
    store.sessionsSearchQuery = "November";
    store.sessionsMatches = new Set(sessions.map(s => s.id));
    store.sessionsSnippets.set("s10", "November");
    openModal(els.sessionsModal);
    const searches = [];
    globalThis.fetch = async (url, init) => {
      const body = JSON.parse(init.body);
      if (url === "/api/sessions/organize") {
        return Response.json({ sessions: sessions.map(s => s.id === body.id ? { ...s, ...body } : s) });
      }
      searches.push(body);
      // The chat still matches in its message text, outside the local preview.
      return Response.json({ ids: sessions.map(s => s.id), snippets: { s10: "Early November plans" } });
    };
    els.sessionsList.querySelector(".session-organize-btn").click();
    const form = els.sessionsList.querySelector(".session-organize-form");
    form.querySelector(".session-folder-input").value = "December";
    form.querySelector(".session-tags-input").value = "winter";
    form.dispatchEvent({ type: "submit" });
    await waitForCondition(() => !store.inFlight.sessionOrganize && !store.sessionsSearching);

    assert.equal(store.state.sessions[10].folder, "December");
    assert.deepEqual(searches, [{ query: "November", include_snippets: true }]);
    assert.equal(store.sessionsSnippets.get("s10"), "Early November plans");
    assert.equal(store.sessionsPage, 1);
    assert.equal(domEnv.doc.activeElement, els.sessionsList.querySelector(".session-organize-btn"));
  });

  it("updates string tags without a timestamp change and follows chip focus by value", () => {
    applyState({
      state_seq: 1,
      session: { status: "stopped", history_backend: "sqlite" },
      sessions: [{ id: "s1", tags: "книга, лето", folder: "книга", pinned: true }],
    });
    openModal(els.sessionsModal);
    renderSessionsModal();
    const tags = () => els.sessionsList.querySelectorAll(".session-chip-tag");
    const update = (patch) => {
      store.state.sessions = [{ ...store.state.sessions[0], ...patch }];
      renderSessionsModal();
    };
    tags()[0].focus();
    update({ tags: "книга, осень" });
    assert.deepEqual(tags().map((button) => button.textContent), ["#книга", "#осень"]);
    assert.equal(domEnv.doc.activeElement, tags()[0]);
    update({ tags: "осень, книга" });
    assert.equal(domEnv.doc.activeElement, tags()[1]);
    els.sessionsList.querySelector(".session-chip-folder").focus();
    update({ pinned: false });
    assert.equal(domEnv.doc.activeElement, els.sessionsList.querySelector(".session-chip-folder"));
    update({ folder: "" });
    assert.equal(domEnv.doc.activeElement, els.sessionsList.querySelector(".session-open-btn"));
    tags()[0].focus();
    tags()[0].click();
    update({ tags: "книга" });
    assert.equal(domEnv.doc.activeElement, els.sessionsSearchInput);
  });

  it("reuses unchanged session cards, preserves focused card button across re-renders, and refreshes open drawer on save", async () => {
    installExtraSessionElements(domEnv);
    refreshEls();
    setMemoryAuthToken("tok-hist-p1");

    let sessionsList = [
      {
        id: "s-stay",
        title: "Stable session",
        updated_at: "2026-12-14T10:00:00Z",
        message_count: 4,
        history_bytes: 512,
      },
      {
        id: "s-upd",
        title: "Updating session",
        updated_at: "2026-12-14T09:00:00Z",
        message_count: 2,
        history_bytes: 256,
      },
    ];
    let refreshCount = 0;
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/sessions") {
        refreshCount += 1;
        return new Response(JSON.stringify({ ok: true, sessions: sessionsList }), { status: 200 });
      }
      if (url === "/api/sessions/save") {
        const body = JSON.parse(init.body || "{}");
        const saved = {
          id: "s-saved",
          title: body.title || "Saved session",
          updated_at: "2026-12-14T11:00:00Z",
          message_count: 1,
          history_bytes: 128,
        };
        sessionsList = [saved, ...sessionsList];
        return new Response(
          JSON.stringify({ ok: true, persisted: true, session: saved, csrf_token: "csrf-save-p1" }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    applyState({
      state_seq: 1,
      session: { status: "stopped", history_backend: "sqlite", active_session_id: "s-saved" },
      messages: [{ id: "m1", role: "user", content: "Hello" }],
      sessions: sessionsList,
    });
    openModal(els.sessionsModal);
    renderSessionsModal();

    const firstCards = els.sessionsList.querySelectorAll(".session-card");
    const stayCardBefore = firstCards.find((c) => c.dataset.sessionId === "s-stay");
    const updCardBefore = firstCards.find((c) => c.dataset.sessionId === "s-upd");
    assert.ok(stayCardBefore);
    assert.ok(updCardBefore);

    const focusedBtn = stayCardBefore.querySelector(".session-export-md-btn");
    assert.ok(focusedBtn);
    focusedBtn.focus();
    assert.equal(domEnv.doc.activeElement, focusedBtn);

    // Updating s-upd reuses s-stay's exact DOM card and preserves focus on its export button
    store.state.sessions = [
      sessionsList[0],
      { ...sessionsList[1], title: "Updated title", message_count: 5 },
    ];
    renderSessionsModal();
    const nextCards = els.sessionsList.querySelectorAll(".session-card");
    const stayCardAfter = nextCards.find((c) => c.dataset.sessionId === "s-stay");
    const updCardAfter = nextCards.find((c) => c.dataset.sessionId === "s-upd");
    assert.equal(stayCardAfter, stayCardBefore);
    assert.notEqual(updCardAfter, updCardBefore);
    assert.equal(domEnv.doc.activeElement, stayCardAfter.querySelector(".session-export-md-btn"));

    // Saving while #sessions-modal is open triggers quiet refresh and renders saved session
    const ok = await handleSaveCurrentSession("Saved session");
    assert.equal(ok, true);
    assert.equal(refreshCount, 1);
    assert.ok(
      els.sessionsList.querySelectorAll(".session-card").some((c) => c.dataset.sessionId === "s-saved")
    );
  });
});
