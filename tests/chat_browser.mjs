// Opt-in browser regression test. The Python process serves the real UI on an ephemeral port.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const { chromium } = createRequire(import.meta.url)("playwright");
const executablePath = process.env.CHROMIUM_BIN || ["/usr/bin/chromium", "/usr/bin/google-chrome"].find(existsSync);
const browser = await chromium.launch({ executablePath });
const server = spawn("python3", ["-m", "tests.chat_browser_server"], { stdio: ["pipe", "pipe", "inherit"] });
const closed = once(server, "close");
const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
async function step(command) {
  if (command) server.stdin.write((typeof command === "string" ? command : JSON.stringify(command)) + "\n");
  const { value, done } = await lines.next();
  assert.ok(!done, "Test server exited unexpectedly");
  return JSON.parse(value);
}

try {
  const { port, code } = await step();
  const base = `http://127.0.0.1:${port}`;
  const context = await browser.newContext({ locale: "ru-RU", viewport: { width: 1440, height: 900 } });
  context.setDefaultTimeout(7500);
  const errors = [];
  context.on("page", p => p.on("pageerror", e => errors.push(e.message)));
  const chat = await context.newPage();
  await chat.goto(base + "/?code=" + code);
  await chat.waitForSelector("#sse-indicator.sse-connected");
  assert.equal(chat.url(), base + "/");
  const input = chat.locator("#composer-input");
  await input.fill("Как сохранить заметку?");
  const [response] = await Promise.all([
    chat.waitForResponse(r => r.url() === base + "/api/chat/prompt"),
    input.press("Enter"),
  ]);
  assert.equal(response.status(), 200);
  await chat.locator("#messages-list").getByText("Как сохранить заметку?", { exact: true }).waitFor();
  await step({ event: "assistant_start", id: "one" });
  await step({ event: "assistant_delta", id: "one", delta: "Откройте редактор" });
  await chat.getByText("Откройте редактор", { exact: true }).waitFor();
  await step({ event: "assistant_delta", id: "one", delta: " и введите текст." });
  await step({ event: "status", state: "idle" });
  const answer = "Откройте редактор и введите текст.";
  await chat.getByText(answer, { exact: true }).waitFor();
  await chat.waitForSelector(".streaming-badge", { state: "hidden" });
  await step({ event: "assistant", id: "one", content: answer });
  const oldSeq = await step({ event: "assistant", id: "two", content: "После этого", incomplete_stream: true });
  await chat.getByText("Поток ответа прервался").waitFor();
  assert.equal(await chat.locator(".msg-continue-btn").count(), 1);
  const messageSize = () => chat.locator(".md-body").first().evaluate(el => getComputedStyle(el).fontSize);
  assert.equal(await messageSize(), "16px");
  await chat.click("#open-commands");
  await chat.selectOption("#chat-size", "18");
  await chat.keyboard.press("Escape");
  assert.equal(await messageSize(), "18px");
  for (const width of [320, 390, 768, 1024, 1440]) {
    await chat.setViewportSize({ width, height: 850 });
    const mobile = width <= 960;
    if (mobile) await chat.locator("#sidebar-toggle-btn").press("Enter");
    await chat.locator("#open-model-settings").press("Enter");
    assert.equal(await chat.evaluate(() => document.activeElement.id), "flag-provider");
    assert.equal(await chat.locator("#llm-setup-details").evaluate(el => el.open), true);
    for (const selector of ["#topbar", ".sidebar-scroll", "#main-pane", "#chat-scroll", "#composer-form"]) {
      const overflow = await chat.locator(selector).evaluate(el => el.scrollWidth - el.clientWidth);
      assert.equal(overflow, 0, `${selector} overflows at ${width}px`);
    }
    if (mobile) {
      await chat.keyboard.press("Escape");
      assert.equal(await chat.evaluate(() => document.activeElement.id), "sidebar-toggle-btn");
    }
  }
  await input.fill("Черновик вопроса");
  const [snapshot] = await Promise.all([
    chat.waitForResponse(r => r.url() === base + "/api/state"),
    chat.waitForRequest(r => r.url() === base + "/api/events"),
    chat.click("#sse-indicator"),
  ]);
  assert.equal(snapshot.status(), 200);
  await chat.waitForSelector("#sse-indicator.sse-connected");
  assert.equal(await input.inputValue(), "Черновик вопроса");

  const report = await context.newPage();
  await report.goto(base + "/assessment");
  const connected = '#assessment-connection[data-status="connected"]';
  await report.waitForSelector(connected);
  await report.fill("#assessment-asset-name", "Личные заметки");
  await report.locator("#assessment-asset-form button").click();
  await report.click("#assessment-manual summary");
  const note = report.locator("#assessment-finding-title");
  await note.fill("Черновик заметки");

  const next = await step("restart");
  assert.equal(next.port, port);
  assert.equal(next.restored.one.content, answer);
  assert.equal(next.restored.two.incomplete_stream, true);
  await Promise.all([
    chat.waitForSelector("#auth-error-banner", { timeout: 20000 }),
    report.waitForSelector("#assessment-auth-banner", { timeout: 20000 }),
  ]);
  await chat.fill("#reauth-token-input", next.token);
  await chat.click("#reauth-submit-btn");
  await chat.waitForSelector("#sse-indicator.sse-connected");
  await report.fill("#assessment-reauth-token-input", next.token);
  await report.click("#assessment-reauth-submit");
  await report.waitForSelector(connected);
  const newSeq = await step({ event: "assistant", id: "three", content: "Связь восстановлена." });
  assert.ok(newSeq < oldSeq, "The new server should have a lower event counter");
  await chat.getByText("Связь восстановлена.", { exact: true }).waitFor();
  assert.equal(await chat.getByText(answer, { exact: true }).count(), 1);
  assert.equal(await input.inputValue(), "Черновик вопроса");
  assert.equal(await note.inputValue(), "Черновик заметки");

  await step({ event: "assistant", id: "four", content: "Строка\nСтрока" });
  await step({ event: "assistant", id: "five", content: "Строка" });
  await chat.click("#open-commands");
  await chat.click("#command-compare");
  await chat.waitForSelector("#compare-diff-summary");
  await chat.selectOption("#compare-turn-a", "3");
  await chat.selectOption("#compare-turn-b", "4");
  assert.match(await chat.locator(".compare-diff-meta").innerText(), /общих 1 .*− 1 .*\+ 0/);
  await chat.keyboard.press("Escape");

  await chat.click("#open-sessions-btn");
  async function renameChat(title) {
    await chat.click(".session-rename-btn");
    await chat.fill(".session-rename-input", title);
    await chat.click(".session-rename-save-btn");
  }
  await renameChat("November");
  await chat.locator(".session-card-title").filter({ hasText: "November" }).waitFor();
  await chat.fill("#sessions-search-input", "November");
  await chat.locator(".session-card-snippet").filter({ hasText: "November" }).waitFor();
  await renameChat("December");
  await chat.waitForSelector("#sessions-empty");
  assert.equal(await chat.locator(".session-card").count(), 0);
  await chat.keyboard.press("Escape");

  // Another tab starts a fresh chat after Enter, before the original POST arrives.
  const promptUrl = base + "/api/chat/prompt";
  await chat.route(promptUrl, async route => {
    await step({ event: "history_cleared" });
    await route.continue();
  }, { times: 1 });
  const [stale] = await Promise.all([chat.waitForResponse(promptUrl), input.press("Enter")]);
  assert.equal(stale.status(), 409);
  await chat.locator(".toast-error").filter({ hasText: "Активный чат изменился" }).waitFor();
  await chat.getByText("Связь восстановлена.", { exact: true }).waitFor({ state: "hidden" });
  assert.equal(await input.inputValue(), "Черновик вопроса");
  assert.equal(await chat.locator("#messages-list").getByText("Черновик вопроса").count(), 0);
  assert.deepEqual(errors, []);
  console.log(`Chromium ${browser.version()} at ${base} — chat, SSE, SQLite restart (${oldSeq} → ${newSeq}), drafts, comparison, search, stale tab OK`);
} finally {
  server.stdin.end();
  await browser.close();
  const [status] = await closed;
  assert.equal(status, 0, "Test server failed");
}
