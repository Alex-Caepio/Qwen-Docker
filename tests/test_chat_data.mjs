import assert from "node:assert/strict";
import { test } from "node:test";

import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { flushMicrotasks, waitForCondition } from "./test_helpers.mjs";
import { bindCommands, compareTurns, plainTurns } from "../web/modules/chat_commands.js";
import { els } from "../web/modules/dom.js";
import { initSidebarResponsiveness, resetModalStateForTest } from "../web/modules/modals.js";
import {
  bindChatData,
  exportText,
  previewExport,
  refreshUsageIfChanged,
  resetChatDataForTest,
} from "../web/modules/chat_data.js";
import { historyPage } from "../web/modules/sessions.js";
import { applyState, normalizeSessionSummary, resetStateStoreForTest, store } from "../web/modules/state.js";
import { captureCsrfToken, resetTransportStateForTest } from "../web/modules/transport.js";
import {
  formatBytes,
  formatDayDividerLabel,
  formatHumanBytes,
  formatMessageTimestamp,
  formatRelativeDateTime,
  getDayKey,
} from "../web/modules/utils.js";

test("history pagination and labels survive normalization", () => {
  const list = Array.from({ length: 14 }, (_, id) => normalizeSessionSummary({
    id: String(id), title: "Test", pinned: id === 11, archived: id === 1,
    tags: id === 12 ? "улицы" : "", folder: id === 3 ? "Варшава" : "",
  }));
  const first = historyPage(list, { filter: "recent" });
  assert.equal(first.total, 13);
  assert.equal(first.items.length, 10);
  assert.equal(first.items[0].id, "11");
  assert.equal(historyPage(list, { page: 10 }).items.length, 3);
  assert.equal(historyPage(list, { filter: "archived" }).items[0].id, "1");
  assert.equal(historyPage(list, { filter: "pinned" }).total, 1);
  assert.equal(historyPage(list, { filter: "all" }).total, 14);
  assert.equal(historyPage(list, { query: "УЛИЦЫ" }).items[0].id, "12");
  assert.equal(historyPage(list, { query: "варшава" }).items[0].id, "3");
  assert.equal(historyPage(list, { query: "body", matches: new Set(["8"]) }).items[0].id, "8");
  assert.equal(list[0].id, "0");
});

test("export omits logs by default and does not mutate the source", () => {
  const data = { logs: ["log"], markdown: "# Title", messages: [] };
  assert.equal(exportText(data, "md"), "# Title");
  assert.equal("logs" in JSON.parse(exportText(data, "json")), false);
  assert.deepEqual(JSON.parse(exportText(data, "json", true)).logs, ["log"]);
  assert.deepEqual(data.logs, ["log"]);
});

test("preview cancellation and opt-in inclusion reflect the exact file contents", async (t) => {
  const dialog = new EventTarget();
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = (value) => {
    dialog.returnValue = value;
    dialog.open = false;
    dialog.dispatchEvent(new Event("close"));
  };
  const doc = globalThis.document;
  const elements = { "chat-export-preview": dialog };
  globalThis.document = { getElementById: (key) => elements[key] ??= {} };
  t.after(() => { if (doc) globalThis.document = doc; else delete globalThis.document; });
  const data = { markdown: "Text", logs: ["info"] };
  const cancelled = previewExport(data, "md");
  elements["export-close"].onclick();
  assert.equal(await cancelled, null);
  const approved = previewExport(data, "json");
  assert.equal(elements["export-logs"].checked, false);
  elements["export-logs"].checked = true;
  elements["export-logs"].onchange();
  const shown = elements["export-text"].textContent;
  elements["export-confirm"].onclick();
  assert.equal(await approved, shown);
  assert.equal(JSON.parse(shown).logs[0], "info");
  assert.equal(elements["export-text"].textContent, "");
});

test("text copies and comparisons only include the plain-text prefix", () => {
  const messages = [
    { role: "user", id: "one", content: "Question" },
    { role: "assistant", id: "two", content: "Reply" },
    { role: "assistant", content: "More", tool_calls: [{}] },
    { role: "user", content: "Later" },
    { role: "tool", name: "bash", content: "exit=0" },
    { role: "assistant", id: "three", content: "Final answer after tools" },
  ];
  assert.deepEqual(plainTurns(messages, "user"), [{ index: 0, text: "Question", id: "one" }]);
  assert.deepEqual(plainTurns(messages, "assistant"), [{ index: 1, text: "Reply", id: "two" }]);
  assert.deepEqual(compareTurns(messages, "assistant"), [
    { index: 1, text: "Reply", id: "two" },
    { index: 5, text: "Final answer after tools", id: "three" },
  ]);
});

test("formatHumanBytes, formatRelativeDateTime, and message day/time formatters work cleanly", () => {
  assert.equal(formatHumanBytes(0), "0 Б");
  assert.equal(formatHumanBytes(840), "840 Б");
  assert.equal(formatHumanBytes(2048), "2 КБ");
  assert.equal(formatHumanBytes(12698), "12.4 КБ");
  assert.equal(formatHumanBytes(1887437), "1.8 МБ");

  const now = new Date(2026, 11, 14, 15, 30, 0);
  const todayIso = new Date(2026, 11, 14, 9, 5, 0).toISOString();
  const yesterdayIso = new Date(2026, 11, 13, 18, 45, 0).toISOString();
  const olderIso = new Date(2026, 10, 5, 11, 20, 0).toISOString();

  assert.match(formatRelativeDateTime(todayIso, now), /^Сегодня, /);
  assert.match(formatRelativeDateTime(yesterdayIso, now), /^Вчера, /);
  assert.doesNotMatch(formatRelativeDateTime(olderIso, now), /^Сегодня|^Вчера/);

  assert.equal(formatMessageTimestamp("12:00:00", now), "12:00:00");
  assert.doesNotMatch(formatMessageTimestamp(todayIso, now), /\d{2}\.\d{2}\.\d{4}/);
  assert.match(formatMessageTimestamp(yesterdayIso, now), /^\d{2}\.\d{2}\.\d{4} /);
  assert.equal(formatDayDividerLabel(todayIso, now), "Сегодня");
  assert.equal(formatDayDividerLabel(yesterdayIso, now), "Вчера");
  assert.ok(getDayKey(todayIso) !== getDayKey(yesterdayIso));
  assert.equal(getDayKey("12:00:00"), "");
});

test("chat_data renders human DB size, refreshes usage when streaming finishes, and saves retention 0", async (t) => {
  resetStateStoreForTest();
  resetTransportStateForTest();
  resetChatDataForTest();
  const env = installMockDom();
  installWorkbenchElements(env);
  captureCsrfToken({ csrf_token: "csrf-usage" });
  const sidebar = env.byId.get("sidebar");

  const chatData = env.registerEl("chat-data", "details", sidebar);
  const form = env.registerEl("chat-rates", "form", chatData);
  const rateInputs = {};
  for (const key of ["input", "output", "cached", "daily", "monthly"]) {
    rateInputs[key] = env.registerEl(`rate-${key}`, "input", form, { name: key });
  }
  form.elements = { namedItem: (k) => rateInputs[k] };
  for (const id of [
    "chat-usage-model", "chat-tokens", "chat-cached", "chat-requests",
    "chat-cost", "chat-daily", "chat-monthly", "chat-usage-note",
    "chat-models", "chat-budget-warning", "chat-data-privacy", "chat-db-size",
  ]) {
    env.registerEl(id, "div", chatData);
  }
  const retention = env.registerEl("chat-retention", "select", chatData, { value: "7" });
  env.registerEl("chat-clear-all", "button", chatData);

  let usageCalls = 0;
  let warnings = [];
  let delayed;
  let retentionPayload = null;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    if (url === "/api/chat/usage") {
      usageCalls += 1;
      if (delayed) return delayed;
      return Response.json({
        model: "gpt-4o-mini",
        input: 100,
        output: 250,
        cached: 0,
        cache_reports: 0,
        requests: usageCalls,
        costs: { session: 0.01, daily: 0.02, monthly: 0.05 },
        daily: null,
        monthly: null,
        models: {},
        warnings,
        incomplete: false,
        editable: true,
        rate: { input: 0.15, output: 0.6, cached: null },
        storage_bytes: 1887437,
        retention: 0,
      });
    }
    if (url === "/api/sessions/retention") {
      retentionPayload = JSON.parse(init.body);
      return Response.json({ ok: true, removed: 0 });
    }
    return Response.json({ ok: true });
  };
  t.after(() => {
    globalThis.fetch = origFetch;
    resetChatDataForTest();
    resetTransportStateForTest();
    resetStateStoreForTest();
    env.restore();
  });

  bindChatData();
  chatData.open = true;
  chatData.dispatchEvent({ type: "toggle" });
  await waitForCondition(() => Boolean(env.byId.get("chat-db-size").textContent));

  assert.equal(usageCalls, 1);
  assert.equal(env.byId.get("chat-db-size").textContent, `Файл SQLite · ${formatHumanBytes(1887437)}`);
  assert.match(env.byId.get("chat-db-size").title, new RegExp(formatBytes(1887437)));

  // refreshUsageIfChanged triggers again when streaming finishes on same message id
  applyState({
    state_seq: 1,
    session: { status: "running", phase: "idle", active_session_id: "s1", flags: { provider: "openai", model: "gpt-4o-mini" } },
    messages: [{ id: "m1", role: "assistant", content: "hi", streaming: true }],
    sessions: [],
  });
  refreshUsageIfChanged();
  await waitForCondition(() => usageCalls >= 2);
  await flushMicrotasks();
  const callsAfterStreamingStart = usageCalls;
  assert.ok(callsAfterStreamingStart >= 2);

  store.state.messages = [{
    id: "m1",
    role: "assistant",
    content: "hi there",
    streaming: false,
    finish_reason: "stop",
    usage: { total_tokens: 15 },
  }];
  refreshUsageIfChanged();
  await waitForCondition(() => usageCalls === callsAfterStreamingStart + 1);
  await flushMicrotasks();
  assert.equal(usageCalls, callsAfterStreamingStart + 1);

  // Retention 0 ("Бессрочно") saves without window.confirm
  let confirmed = false;
  env.win.confirm = () => { confirmed = true; return true; };
  retention.value = "0";
  retention.dispatchEvent({ type: "change" });
  await waitForCondition(() => retentionPayload !== null);
  await flushMicrotasks();
  assert.equal(confirmed, false);
  assert.deepEqual(retentionPayload, { days: 0 });

  // A collapsed panel still shows budget changes once per completed turn.
  t.mock.timers.enable({ apis: ["setTimeout"] });
  chatData.open = false;
  const warning = env.byId.get("chat-budget-warning");
  rateInputs.daily.value = "42";
  const callsWhileClosed = usageCalls;
  store.state.session.phase = "thinking";
  store.state.messages.push({ id: "m2", role: "assistant", content: "new", streaming: true });
  refreshUsageIfChanged();
  t.mock.timers.tick(500);
  await flushMicrotasks();
  assert.equal(usageCalls, callsWhileClosed);
  store.state.session.phase = "idle";
  store.state.messages.at(-1).streaming = false;
  warnings = ["Дневной лимит достигнут"];
  refreshUsageIfChanged();
  refreshUsageIfChanged();
  t.mock.timers.tick(249);
  assert.equal(usageCalls, callsWhileClosed);
  t.mock.timers.tick(1);
  await flushMicrotasks();
  assert.equal(usageCalls, callsWhileClosed + 1);
  assert.equal(warning.hidden, false);
  assert.equal(warning.textContent, warnings[0]);
  assert.equal(rateInputs.daily.value, "42");
  refreshUsageIfChanged();
  t.mock.timers.tick(500);
  await flushMicrotasks();
  assert.equal(usageCalls, callsWhileClosed + 1);

  let finishOld;
  delayed = new Promise((resolve) => { finishOld = resolve; });
  store.state.messages.push({ id: "m3", role: "assistant", content: "more" });
  refreshUsageIfChanged();
  t.mock.timers.tick(250);
  await flushMicrotasks();
  assert.equal(usageCalls, callsWhileClosed + 2);
  delayed = null;
  store.state.session.active_session_id = "s2";
  warnings = [];
  refreshUsageIfChanged();
  finishOld(Response.json({ warnings: ["Устаревшее предупреждение"] }));
  await flushMicrotasks();
  assert.notEqual(warning.textContent, "Устаревшее предупреждение");
  t.mock.timers.tick(250);
  await flushMicrotasks();
  assert.equal(usageCalls, callsWhileClosed + 3);
  assert.equal(warning.hidden, true);
  assert.equal(warning.textContent, "");
  t.mock.timers.reset();

  // If retention POST succeeds but subsequent refresh fails, retention select keeps the newly saved value
  chatData.open = true;
  globalThis.fetch = async (url, init = {}) => {
    if (url === "/api/sessions/retention") {
      retentionPayload = JSON.parse(init.body);
      return Response.json({ ok: true, removed: 2 });
    }
    return Response.json({ error: "usage refresh transient failure" }, { status: 500 });
  };
  const opt30 = env.doc.createElement("option");
  opt30.value = "30";
  retention.appendChild(opt30);
  retention.value = "30";
  retention.dispatchEvent({ type: "change" });
  await waitForCondition(() => retentionPayload?.days === 30);
  await flushMicrotasks();
  assert.equal(retention.value, "30");
});

test("chat_commands compares replies across tool calls with export caching and backdrop close", async (t) => {
  resetStateStoreForTest();
  resetTransportStateForTest();
  const env = installMockDom();
  installWorkbenchElements(env);
  captureCsrfToken({ csrf_token: "csrf-cmd" });

  const dialog = env.registerEl("chat-commands", "dialog");
  dialog.open = false;
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = (val) => {
    dialog.returnValue = val;
    dialog.open = false;
    dialog.dispatchEvent({ type: "close" });
  };

  for (const [id, tag] of [
    ["open-commands", "button"],
    ["commands-title", "h3"],
    ["commands-close", "button"],
    ["command-history", "button"],
    ["command-cost", "button"],
    ["command-copy", "button"],
    ["command-compare", "button"],
    ["font-label", "span"],
    ["chat-size", "select"],
    ["commands-language", "select"],
    ["chat-copy", "section"],
    ["copy-label", "span"],
    ["copy-turn", "select"],
    ["copy-text", "textarea"],
    ["copy-note", "p"],
    ["copy-submit", "button"],
    ["chat-compare", "section"],
    ["compare-note", "p"],
    ["compare-session-a", "select"],
    ["compare-turn-a", "select"],
    ["compare-answer-a", "pre"],
    ["compare-session-b", "select"],
    ["compare-turn-b", "select"],
    ["compare-answer-b", "pre"],
    ["compare-diff-summary", "div"],
    ["command-status", "p"],
    ["export-heading", "h3"],
    ["export-close", "button"],
    ["export-confirm", "button"],
  ]) {
    env.registerEl(id, tag, dialog);
  }
  env.byId.get("chat-size").value = "14";
  env.byId.get("commands-language").value = "ru";

  const exportCalls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    if (url === "/api/sessions/export") {
      const body = JSON.parse(init.body);
      exportCalls.push(body.id);
      return Response.json({
        messages: [
          { role: "user", content: "Scan" },
          { role: "assistant", content: "", tool_calls: [{ function: { name: "bash" } }] },
          { role: "tool", name: "bash", content: "exit=0" },
          { role: "assistant", content: "x\nx" },
          { role: "assistant", content: "x" },
          { role: "assistant", content: `Final result for ${body.id}` },
        ],
      });
    }
    return Response.json({ ok: true });
  };
  t.after(() => {
    globalThis.fetch = origFetch;
    resetModalStateForTest();
    resetTransportStateForTest();
    resetStateStoreForTest();
    env.restore();
  });

  store.state.session.history_backend = "sqlite";
  store.state.sessions = [
    { id: "s1", title: "Session One", model: "gpt-4o" },
    { id: "s2", title: "Session Two", model: "qwen4" },
  ];

  bindCommands(() => {}, async () => {});
  env.byId.get("open-commands").click();
  assert.equal(dialog.open, true);

  env.byId.get("command-compare").click();
  await waitForCondition(
    () =>
      env.byId.get("compare-answer-a").textContent === "Final result for s1" &&
      env.byId.get("compare-answer-b").textContent === "Final result for s2"
  );
  assert.deepEqual(exportCalls, ["s1", "s2"]);
  assert.equal(env.byId.get("compare-answer-a").textContent, "Final result for s1");
  assert.equal(env.byId.get("compare-answer-b").textContent, "Final result for s2");

  // Switch side B to s1: served from cache without extra fetch
  env.byId.get("compare-session-b").value = "s1";
  env.byId.get("compare-session-b").onchange();
  await waitForCondition(() => env.byId.get("compare-answer-b").textContent === "Final result for s1");
  assert.deepEqual(exportCalls, ["s1", "s2"]);
  assert.equal(env.byId.get("compare-answer-b").textContent, "Final result for s1");

  await t.test("matches each repeated line once in both directions", () => {
    const a = env.byId.get("compare-turn-a");
    const b = env.byId.get("compare-turn-b");
    const diff = env.byId.get("compare-diff-summary");
    const compare = (left, right) => {
      a.value = left;
      b.value = right;
      a.onchange();
      b.onchange();
      return [...diff.children].map(node => node.textContent);
    };
    assert.deepEqual(compare("0", "1"), ["Сравнение строк: общих 1 • − 1 (A) • + 0 (B)", "− x"]);
    assert.deepEqual(compare("1", "0"), ["Сравнение строк: общих 1 • − 0 (A) • + 1 (B)", "+ x"]);
    assert.deepEqual(compare("0", "0"), ["Сравнение строк: общих 2 • − 0 (A) • + 0 (B)"]);
  });

  // Backdrop click closes dialog
  dialog.dispatchEvent({ type: "pointerdown", target: dialog, clientX: 10, clientY: 10 });
  dialog.dispatchEvent({ type: "click", target: dialog, clientX: 10, clientY: 10 });
  assert.equal(dialog.open, false);

  // #command-cost honors 960px mobile breakpoint (opens sidebar so it is not inert before focusing #chat-data)
  env.win.matchMedia = (q) => ({
    matches: q === "(max-width: 960px)",
    addEventListener() {},
    removeEventListener() {},
  });
  initSidebarResponsiveness();
  assert.equal(els.sidebar.inert, true);
  const chatDataEl = env.registerEl("chat-data", "details", els.sidebar);
  chatDataEl.open = false;
  chatDataEl.scrollIntoView = () => {};
  const chatDataSummary = env.doc.createElement("summary");
  chatDataEl.appendChild(chatDataSummary);

  env.byId.get("open-commands").click();
  assert.equal(dialog.open, true);
  env.byId.get("command-cost").click();
  assert.equal(dialog.open, false);
  assert.equal(els.sidebar.classList.contains("is-open"), true);
  assert.equal(els.sidebar.inert, false);
  assert.equal(chatDataEl.open, true);
  assert.equal(env.doc.activeElement, chatDataSummary);
});

test("plainTurns stops on assistant attachment_turn without affecting later compareTurns", () => {
  const messages = [
    { role: "user", id: "u1", content: "First question" },
    { role: "assistant", id: "a1", content: "Plain reply" },
    { role: "assistant", id: "a-att", content: "[attached]", attachment_turn: true },
    { role: "user", id: "u2", content: "After attachment" },
    { role: "assistant", id: "a2", content: "Final reply" },
  ];
  assert.deepEqual(plainTurns(messages, "user"), [{ index: 0, text: "First question", id: "u1" }]);
  assert.deepEqual(plainTurns(messages, "assistant"), [{ index: 1, text: "Plain reply", id: "a1" }]);
  assert.deepEqual(compareTurns(messages, "assistant"), [
    { index: 1, text: "Plain reply", id: "a1" },
    { index: 4, text: "Final reply", id: "a2" },
  ]);
});

test("bindCommands localizes export controls without removing #export-logs checkbox and refreshes history on branch", async (t) => {
  resetStateStoreForTest();
  resetTransportStateForTest();
  const env = installMockDom();
  installWorkbenchElements(env);
  captureCsrfToken({ csrf_token: "csrf-branch" });

  const dialog = env.registerEl("chat-commands", "dialog");
  dialog.open = false;
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = (val) => {
    dialog.returnValue = val;
    dialog.open = false;
    dialog.dispatchEvent({ type: "close" });
  };

  for (const [id, tag] of [
    ["open-commands", "button"],
    ["commands-title", "h3"],
    ["commands-close", "button"],
    ["command-history", "button"],
    ["command-cost", "button"],
    ["command-copy", "button"],
    ["command-compare", "button"],
    ["font-label", "span"],
    ["chat-size", "select"],
    ["commands-language", "select"],
    ["chat-copy", "section"],
    ["copy-label", "span"],
    ["copy-turn", "select"],
    ["copy-text", "textarea"],
    ["copy-note", "p"],
    ["copy-submit", "button"],
    ["chat-compare", "section"],
    ["compare-note", "p"],
    ["compare-session-a", "select"],
    ["compare-turn-a", "select"],
    ["compare-answer-a", "pre"],
    ["compare-session-b", "select"],
    ["compare-turn-b", "select"],
    ["compare-answer-b", "pre"],
    ["command-status", "p"],
    ["export-heading", "h3"],
    ["export-close", "button"],
    ["export-confirm", "button"],
    ["export-note", "p"],
  ]) {
    env.registerEl(id, tag, dialog);
  }
  const exportLogLabel = env.registerEl("export-log-label", "label", dialog);
  const exportLogsCheckbox = env.registerEl("export-logs", "input", exportLogLabel, { type: "checkbox" });
  const exportLogLabelText = env.registerEl("export-log-label-text", "span", exportLogLabel);
  env.byId.get("chat-size").value = "14";
  env.byId.get("commands-language").value = "ru";

  const branchCalls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    if (url === "/api/sessions/branch") {
      branchCalls.push(JSON.parse(init.body));
      return Response.json({ ok: true, id: "s-branch" });
    }
    return Response.json({ ok: true });
  };
  t.after(() => {
    globalThis.fetch = origFetch;
    resetModalStateForTest();
    resetTransportStateForTest();
    resetStateStoreForTest();
    env.restore();
  });

  store.state.session.history_backend = "sqlite";
  store.state.session.active_session_id = "s-orig";
  store.state.messages = [
    { role: "user", id: "u1", content: "Original prompt" },
    { role: "assistant", id: "a1", content: "Original reply" },
  ];
  store.state.sessions = [];

  let refreshCount = 0;
  const refreshHistory = async () => {
    refreshCount += 1;
    if (branchCalls.length > 0) {
      store.state.sessions = [
        { id: "s-orig", title: "Original" },
        { id: "s-branch", title: "Branched" },
      ];
    }
  };

  bindCommands(() => {}, refreshHistory);

  // Switching to English updates export labels cleanly while preserving #export-logs checkbox node
  env.byId.get("commands-language").value = "en";
  env.byId.get("commands-language").dispatchEvent({ type: "change" });
  assert.equal(exportLogLabelText.textContent, "Include event log in JSON");
  assert.match(env.byId.get("export-note").textContent, /^Review messages/);
  assert.equal(exportLogLabel.contains(exportLogsCheckbox), true);
  assert.equal(env.byId.get("export-logs"), exportLogsCheckbox);

  // Branching refreshes history and enables #command-compare
  env.byId.get("open-commands").click();
  await waitForCondition(() => refreshCount === 1);
  assert.equal(env.byId.get("command-compare").disabled, true);

  env.byId.get("command-copy").click();
  assert.equal(env.byId.get("copy-text").value, "Original prompt");
  env.byId.get("copy-text").value = "Edited prompt";
  env.byId.get("copy-submit").click();
  await waitForCondition(() => refreshCount === 2);

  assert.equal(branchCalls.length, 1);
  assert.deepEqual(branchCalls[0], {
    id: "s-orig",
    message_id: "u1",
    index: 0,
    text: "Edited prompt",
  });
  assert.equal(refreshCount, 2);
  assert.equal(env.byId.get("command-compare").disabled, false);
});

test("chat_data gates #chat-db-backup-btn strictly to SQLite mode and downloads .sqlite3 backup", async (t) => {
  resetStateStoreForTest();
  resetTransportStateForTest();
  resetChatDataForTest();
  const env = installMockDom();
  installWorkbenchElements(env);
  captureCsrfToken({ csrf_token: "csrf-backup" });

  const sidebar = env.byId.get("sidebar");
  const chatData = env.registerEl("chat-data", "details", sidebar);
  const form = env.registerEl("chat-rates", "form", chatData);
  const rateInputs = {};
  for (const key of ["input", "output", "cached", "daily", "monthly"]) {
    rateInputs[key] = env.registerEl(`rate-${key}`, "input", form, { name: key });
  }
  form.elements = { namedItem: (k) => rateInputs[k] };
  for (const id of [
    "chat-usage-model", "chat-tokens", "chat-cached", "chat-requests",
    "chat-cost", "chat-daily", "chat-monthly", "chat-usage-note",
    "chat-models", "chat-budget-warning", "chat-data-privacy", "chat-db-size",
  ]) {
    env.registerEl(id, "div", chatData);
  }
  env.registerEl("chat-retention", "select", chatData, { value: "0" });
  env.registerEl("chat-clear-all", "button", chatData);
  const backupBtn = env.registerEl("chat-db-backup-btn", "button", chatData, {
    hidden: true,
    disabled: true,
  });
  const toastPolite = env.registerEl("toast-polite", "div", env.doc.body);
  const toastAssertive = env.registerEl("toast-assertive", "div", env.doc.body);
  els.toastPolite = toastPolite;
  els.toastAssertive = toastAssertive;

  let usageEditable = true;
  let backupMode = "ok";
  const backupHeadersSeen = [];
  const origFetch = globalThis.fetch;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;
  const createdUrls = [];
  const revokedUrls = [];
  const clickedDownloads = [];
  const origCreateElement = env.doc.createElement.bind(env.doc);
  env.doc.createElement = (tag) => {
    const el = origCreateElement(tag);
    if (String(tag).toLowerCase() === "a") {
      el.click = () => clickedDownloads.push({ href: el.href, download: el.download });
    }
    return el;
  };
  URL.createObjectURL = (blob) => {
    const url = `blob:sqlite-${createdUrls.length + 1}`;
    createdUrls.push({ url, size: blob.size, type: blob.type });
    return url;
  };
  URL.revokeObjectURL = (url) => revokedUrls.push(url);

  globalThis.fetch = async (url, init = {}) => {
    if (url === "/api/chat/usage") {
      return Response.json({
        model: "gpt-4o-mini",
        input: 10,
        output: 20,
        cached: 0,
        cache_reports: 0,
        requests: 1,
        costs: { session: 0.001, daily: 0.001, monthly: 0.001 },
        daily: null,
        monthly: null,
        models: {},
        warnings: [],
        incomplete: false,
        editable: usageEditable,
        rate: { input: 0.15, output: 0.6, cached: null },
        storage_bytes: usageEditable ? 4096 : null,
        retention: 0,
      });
    }
    if (url === "/api/chat/db-backup") {
      backupHeadersSeen.push(init.headers);
      if (backupMode === "fail") {
        return Response.json({ error: "Резервное копирование недоступно" }, { status: 500 });
      }
      return new Response(new Uint8Array([0x53, 0x51, 0x4c, 0x69, 0x74, 0x65]), {
        status: 200,
        headers: {
          "Content-Type": "application/x-sqlite3",
          "Content-Disposition": 'attachment; filename="qwen-history-backup.sqlite3"',
        },
      });
    }
    return Response.json({ ok: true });
  };

  t.after(() => {
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
    globalThis.fetch = origFetch;
    resetChatDataForTest();
    resetTransportStateForTest();
    resetStateStoreForTest();
    env.restore();
  });

  bindChatData();

  // 1) JSON mode hides and disables #chat-db-backup-btn
  store.state.session.history_backend = "json";
  usageEditable = false;
  chatData.open = true;
  chatData.dispatchEvent({ type: "toggle" });
  await waitForCondition(() => env.byId.get("chat-usage-model").textContent === "gpt-4o-mini");
  assert.equal(backupBtn.hidden, true);
  assert.equal(backupBtn.disabled, true);

  // 2) SQLite mode reveals and enables #chat-db-backup-btn; clicking fetches blob with CSRF and downloads .sqlite3
  store.state.session.history_backend = "sqlite";
  store.sessionsPersistenceEnabled = true;
  usageEditable = true;
  chatData.dispatchEvent({ type: "toggle" });
  await waitForCondition(() => backupBtn.hidden === false && backupBtn.disabled === false);

  backupBtn.click();
  await waitForCondition(() => clickedDownloads.length === 1);
  assert.equal(backupHeadersSeen.length, 1);
  assert.equal(backupHeadersSeen[0]["X-Qwen-CSRF"], "csrf-backup");
  assert.equal(createdUrls[0].size, 6);
  assert.equal(clickedDownloads[0].download, "qwen-history-backup.sqlite3");
  assert.match(toastPolite.textContent, /Резервная копия SQLite скачана/);

  // 3) Failure surfaces server error via toastAssertive without throwing
  backupMode = "fail";
  toastAssertive.replaceChildren();
  backupBtn.click();
  await waitForCondition(() => toastAssertive.textContent.includes("Резервное копирование недоступно"));
  assert.equal(backupBtn.disabled, false);

  // 4) --temporary / disabled persistence hides and disables backup button even if editable flag were set
  store.sessionsPersistenceEnabled = false;
  chatData.dispatchEvent({ type: "toggle" });
  await waitForCondition(() => backupBtn.hidden === true && backupBtn.disabled === true);
});
