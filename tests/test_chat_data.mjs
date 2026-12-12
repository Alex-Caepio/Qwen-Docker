import assert from "node:assert/strict";
import { test } from "node:test";

import { plainTurns } from "../web/modules/chat_commands.js";
import { exportText, previewExport } from "../web/modules/chat_data.js";
import { historyPage } from "../web/modules/sessions.js";
import { normalizeSessionSummary } from "../web/modules/state.js";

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
  ];
  assert.deepEqual(plainTurns(messages, "user"), [{ index: 0, text: "Question", id: "one" }]);
  assert.deepEqual(plainTurns(messages, "assistant"), [{ index: 1, text: "Reply", id: "two" }]);
});
