"""Real headless Chromium CDP end-to-end tests for / and /assessment."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import threading

import pytest

from qwen_ui_server.controller import AppController
from qwen_ui_server.http_server import create_http_server

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _find_chromium() -> str | None:
    for binary in ("chromium", "google-chrome", "chromium-browser"):
        resolved = shutil.which(binary)
        if resolved:
            return resolved
    return None


CHROMIUM_BIN = _find_chromium()
NODE_BIN = shutil.which("node")

pytestmark = pytest.mark.skipif(
    CHROMIUM_BIN is None or NODE_BIN is None,
    reason="headless chromium or node not available",
)

_DEVTOOLS_URL_RE = re.compile(r"DevTools listening on (ws://[^\s]+)")

_CDP_DRIVER_JS = r"""
import assert from "node:assert/strict";

const cfg = JSON.parse(process.env.QWEN_E2E_CONFIG || "{}");
assert.ok(cfg.browserWsUrl, "Missing browserWsUrl");
assert.ok(cfg.baseUrl, "Missing baseUrl");
assert.ok(cfg.token, "Missing token");

class CdpClient {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.nextId = 1;
    this.pending = new Map();
    this.handlers = new Map();
    this.closed = false;
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", () => resolve(), { once: true });
      this.ws.addEventListener("error", (ev) => reject(new Error(`CDP WS error: ${ev.message || "unknown"}`)), {
        once: true,
      });
    });
    this.ws.addEventListener("close", () => {
      this.closed = true;
      for (const { reject } of this.pending.values()) {
        reject(new Error("CDP WebSocket closed"));
      }
      this.pending.clear();
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (typeof msg.id === "number") {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.reject(new Error(`${msg.error.message} (${msg.error.code})`));
        } else {
          entry.resolve(msg.result || {});
        }
        return;
      }
      if (msg.method) {
        for (const fn of this.handlers.get(msg.method) || []) {
          fn(msg.params || {}, msg.sessionId || "");
        }
      }
    });
  }

  on(method, fn) {
    if (!this.handlers.has(method)) this.handlers.set(method, new Set());
    this.handlers.get(method).add(fn);
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout calling ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
      this.ws.send(JSON.stringify(payload));
    });
  }

  close() {
    if (!this.closed) {
      this.ws.close();
    }
  }
}

async function waitForEval(cdp, sessionId, expression, { timeoutMs = 15000, intervalMs = 50, label = "condition" } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastVal;
  while (Date.now() < deadline) {
    const res = await cdp.send(
      "Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: true },
      sessionId
    );
    if (res.exceptionDetails) {
      throw new Error(`Eval exception waiting for ${label}: ${JSON.stringify(res.exceptionDetails)}`);
    }
    lastVal = res.result?.value;
    if (lastVal) return lastVal;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label}; last value: ${JSON.stringify(lastVal)}`);
}

async function evalValue(cdp, sessionId, expression) {
  const res = await cdp.send(
    "Runtime.evaluate",
    { expression, returnByValue: true, awaitPromise: true },
    sessionId
  );
  if (res.exceptionDetails) {
    throw new Error(`Eval failed: ${JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result?.value;
}

const cdp = new CdpClient(cfg.browserWsUrl);
await cdp.ready;

const exceptions = [];
const logErrors = [];
const consoleErrors = [];
const httpErrors = [];
const seenRequests = new Map();

cdp.on("Runtime.exceptionThrown", (params) => {
  const desc =
    params.exceptionDetails?.exception?.description ||
    params.exceptionDetails?.text ||
    JSON.stringify(params);
  exceptions.push(desc);
});

cdp.on("Log.entryAdded", (params) => {
  const entry = params.entry || {};
  if (entry.level === "error" || entry.source === "security") {
    logErrors.push(`${entry.source || "log"}:${entry.level || "err"}: ${entry.text || ""}`);
  }
});

cdp.on("Runtime.consoleAPICalled", (params) => {
  if (params.type === "error") {
    const text = (params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
    consoleErrors.push(text);
  }
});

cdp.on("Network.requestWillBeSent", (params) => {
  if (params.requestId) {
    seenRequests.set(params.requestId, params.request?.url || "");
  }
});

cdp.on("Network.responseReceived", (params) => {
  const url = params.response?.url || "";
  const status = Number(params.response?.status || 0);
  if (url.startsWith(cfg.baseUrl) && (status === 404 || status >= 500)) {
    httpErrors.push(`${status} ${url}`);
  }
});

cdp.on("Network.loadingFailed", (params) => {
  const url = seenRequests.get(params.requestId) || "";
  if (url.startsWith(cfg.baseUrl) && !params.canceled) {
    httpErrors.push(`LOAD_FAIL ${url}: ${params.errorText || "unknown"}`);
  }
});

let targetId = "";
try {
  const created = await cdp.send("Target.createTarget", { url: "about:blank" });
  targetId = created.targetId;
  const attached = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const sessionId = attached.sessionId;

  let backupDownloadDone = false;
  cdp.on("Browser.downloadProgress", (params) => {
    if (params.state === "completed") backupDownloadDone = true;
  });
  await cdp.send("Browser.setDownloadBehavior", {
    behavior: "allow",
    downloadPath: cfg.downloadDir,
    eventsEnabled: true,
  });

  await cdp.send("Page.enable", {}, sessionId);
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send("Log.enable", {}, sessionId);
  await cdp.send("Network.enable", {}, sessionId);

  // 1) Workbench /?token=... bootstrap -> cookie auth, strip query, load ES modules, SSE connect
  await cdp.send(
    "Page.navigate",
    { url: `${cfg.baseUrl}/?token=${encodeURIComponent(cfg.token)}` },
    sessionId
  );

  await waitForEval(
    cdp,
    sessionId,
    `(() => {
      const sse = document.getElementById("sse-indicator");
      return (
        document.readyState === "complete" &&
        window.location.search === "" &&
        Boolean(document.getElementById("theme-toggle-btn")) &&
        Boolean(document.getElementById("composer-input")) &&
        Boolean(sse && sse.classList.contains("sse-connected"))
      );
    })()`,
    { label: "workbench bootstrap & SSE connected" }
  );

  const loadedResources = await evalValue(
    cdp,
    sessionId,
    `performance.getEntriesByType("resource").map((r) => new URL(r.name).pathname)`
  );
  for (const requiredPath of [
    "/app.js",
    "/styles/tokens.css",
    "/styles/base.css",
    "/styles/workbench.css",
    "/styles/browser_pane.css",
    "/styles/modals.css",
  ]) {
    assert.ok(loadedResources.includes(requiredPath), `Expected resource ${requiredPath} in ${JSON.stringify(loadedResources)}`);
  }

  // Theme toggle flips data-theme cleanly and keeps dark #browser-offline-overlay light text high-contrast in both themes
  const initialTheme = await evalValue(cdp, sessionId, `document.documentElement.dataset.theme`);
  const darkOverlayColors = await evalValue(
    cdp,
    sessionId,
    `(() => {
      const ov = document.getElementById("browser-offline-overlay");
      const sub = document.getElementById("browser-offline-sub");
      return {
        fg: getComputedStyle(ov).color,
        subFg: getComputedStyle(sub).color,
        bg: getComputedStyle(ov).backgroundColor,
      };
    })()`
  );
  assert.equal(darkOverlayColors.fg, "rgb(241, 245, 249)");
  assert.equal(darkOverlayColors.subFg, "rgb(203, 213, 225)");

  await evalValue(cdp, sessionId, `document.getElementById("theme-toggle-btn").click()`);
  const toggledTheme = await evalValue(cdp, sessionId, `document.documentElement.dataset.theme`);
  assert.notEqual(toggledTheme, initialTheme);
  const lightOverlayColors = await evalValue(
    cdp,
    sessionId,
    `(() => {
      const ov = document.getElementById("browser-offline-overlay");
      const sub = document.getElementById("browser-offline-sub");
      return {
        fg: getComputedStyle(ov).color,
        subFg: getComputedStyle(sub).color,
      };
    })()`
  );
  assert.equal(lightOverlayColors.fg, "rgb(241, 245, 249)");
  assert.equal(lightOverlayColors.subFg, "rgb(203, 213, 225)");
  await evalValue(cdp, sessionId, `document.getElementById("theme-toggle-btn").click()`);
  assert.equal(await evalValue(cdp, sessionId, `document.documentElement.dataset.theme`), initialTheme);

  // Invalid attachment rejection toast on paste & composer /new command
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const dt = new DataTransfer();
      dt.items.add(new File(["bin"], "bad.exe", { type: "application/octet-stream" }));
      const ev = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(ev, "clipboardData", { value: dt });
      document.getElementById("composer-input").dispatchEvent(ev);
    })()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("toast-assertive").textContent.includes("Поддерживаются PNG")`,
    { label: "attachment rejection toast" }
  );

  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const input = document.getElementById("composer-input");
      input.value = "/new";
      input.dispatchEvent(new Event("input", { bubbles: true }));
      document.getElementById("composer-form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    })()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("composer-input").value === "" && document.getElementById("toast-polite").textContent.includes("Открыт новый чат")`,
    { label: "composer /new reset" }
  );

  // Sessions modal sets #app-shell.inert and Escape closes + clears inert
  await evalValue(cdp, sessionId, `document.getElementById("open-sessions-btn").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `!document.getElementById("sessions-modal").hidden && document.getElementById("app-shell").inert === true`,
    { label: "sessions modal open + inert" }
  );
  await cdp.send(
    "Input.dispatchKeyEvent",
    { type: "rawKeyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 },
    sessionId
  );
  await cdp.send(
    "Input.dispatchKeyEvent",
    { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 },
    sessionId
  );
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("sessions-modal").hidden === true && document.getElementById("app-shell").inert === false`,
    { label: "sessions modal closed + inert cleared" }
  );

  // Native <dialog id="chat-commands"> sets #app-shell.inert on open and clears on close
  await evalValue(cdp, sessionId, `document.getElementById("open-commands").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("chat-commands").open === true && document.getElementById("app-shell").inert === true`,
    { label: "chat-commands dialog open + inert" }
  );
  await evalValue(cdp, sessionId, `document.getElementById("commands-close").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("chat-commands").open === false && document.getElementById("app-shell").inert === false`,
    { label: "chat-commands dialog closed + inert cleared" }
  );

  // Opening #chat-data reveals #chat-db-backup-btn in SQLite mode and downloads /api/chat/db-backup
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const sb = document.getElementById("sidebar");
      if (sb?.inert) document.getElementById("sidebar-toggle-btn")?.click();
    })()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("sidebar")?.inert === false`,
    { label: "sidebar accessible for chat-data" }
  );
  await evalValue(cdp, sessionId, `document.querySelector("#chat-data summary").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `(() => {
      const btn = document.getElementById("chat-db-backup-btn");
      return Boolean(btn && btn.hidden === false && btn.disabled === false);
    })()`,
    { label: "sqlite backup button ready" }
  );
  await evalValue(cdp, sessionId, `document.getElementById("chat-db-backup-btn").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("toast-polite").textContent.includes("Резервная копия SQLite скачана")`,
    { label: "sqlite backup download toast" }
  );
  const dlDeadline = Date.now() + 8000;
  while (!backupDownloadDone && Date.now() < dlDeadline) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(backupDownloadDone, true, "Chromium did not complete SQLite backup download");
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const sb = document.getElementById("sidebar");
      if (sb?.classList.contains("is-open")) document.getElementById("sidebar-close-btn")?.click();
    })()`
  );

  // Navigate cleanly via about:blank so live SSE stream tears down without aborted-load noise
  await cdp.send("Page.navigate", { url: "about:blank" }, sessionId);
  await waitForEval(cdp, sessionId, `window.location.href === "about:blank"`, { label: "blank hop" });

  // 2) /assessment handoff (?url=&method=&mode=) prefill, secret redaction, replaceState strip, SSE & theme
  const handoffUrl =
    `${cfg.baseUrl}/assessment?url=${encodeURIComponent("https://staging.example.org/v1/items?token=secret123")}` +
    `&method=POST&mode=api`;
  await cdp.send("Page.navigate", { url: handoffUrl }, sessionId);

  const assessState = await waitForEval(
    cdp,
    sessionId,
    `(() => {
      const urlInput = document.getElementById("assessment-api-url");
      const methodSelect = document.getElementById("assessment-api-method");
      const assetSelect = document.getElementById("assessment-asset");
      const msgEl = document.getElementById("assessment-api-message");
      if (
        document.readyState !== "complete" ||
        window.location.search !== "" ||
        !urlInput ||
        !urlInput.value
      ) {
        return null;
      }
      return {
        urlValue: urlInput.value,
        methodValue: methodSelect?.value || "",
        assetText: assetSelect?.selectedOptions?.[0]?.textContent || "",
        msgText: msgEl?.textContent || "",
        themeBefore: document.documentElement.dataset.theme || "",
      };
    })()`,
    { label: "/assessment handoff prefill" }
  );

  assert.equal(assessState.urlValue, "https://staging.example.org/v1/items?token=%5BREDACTED%5D");
  assert.doesNotMatch(assessState.urlValue, /secret123/);
  assert.equal(assessState.methodValue, "POST");
  assert.equal(assessState.assetText, "https://staging.example.org");
  assert.match(assessState.msgText, /подставлены из перехода/);

  const assessResources = await evalValue(
    cdp,
    sessionId,
    `performance.getEntriesByType("resource").map((r) => new URL(r.name).pathname)`
  );
  for (const requiredPath of ["/assessment.js", "/styles/tokens.css", "/styles/base.css", "/styles/assessment.css"]) {
    assert.ok(assessResources.includes(requiredPath), `Expected resource ${requiredPath} in ${JSON.stringify(assessResources)}`);
  }

  await evalValue(cdp, sessionId, `document.getElementById("assessment-theme-toggle").click()`);
  const assessThemeAfter = await evalValue(cdp, sessionId, `document.documentElement.dataset.theme`);
  assert.notEqual(assessThemeAfter, assessState.themeBefore);

  // Computed theme color contrast sanity across dark and light on /assessment
  const contrastPairs = await evalValue(
    cdp,
    sessionId,
    `(() => {
      const readPair = () => {
        const s = getComputedStyle(document.body);
        return { theme: document.documentElement.dataset.theme, fg: s.color, bg: s.backgroundColor };
      };
      const first = readPair();
      document.getElementById("assessment-theme-toggle").click();
      const second = readPair();
      return { first, second };
    })()`
  );
  assert.notEqual(contrastPairs.first.fg, contrastPairs.first.bg);
  assert.notEqual(contrastPairs.second.fg, contrastPairs.second.bg);
  assert.notEqual(contrastPairs.first.bg, contrastPairs.second.bg);

  // Local HTTP check submit -> severity bar & findings rendered
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      document.getElementById("assessment-kind").value = "http";
      document.getElementById("assessment-artifact").value = "HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nSet-Cookie: sid=1; Path=/\\r\\n\\r\\n<html></html>";
      document.getElementById("assessment-check-form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    })()`
  );
  const afterLocalCheck = await waitForEval(
    cdp,
    sessionId,
    `(() => {
      const bar = document.getElementById("assessment-severity-bar");
      const rows = document.getElementById("assessment-findings").children.length;
      if (bar.hidden || rows < 4) return null;
      return { rows, visibleText: document.getElementById("assessment-visible-count").textContent };
    })()`,
    { label: "local check findings rendered" }
  );
  assert.ok(afterLocalCheck.rows >= 4);

  // Manual finding submit
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      document.getElementById("assessment-finding-title").value = "Unique XSS probe <img src=x>";
      document.getElementById("assessment-finding-severity").value = "high";
      document.getElementById("assessment-finding-evidence").value = "Reflected payload on /items";
      document.getElementById("assessment-finding-form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    })()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("assessment-findings").textContent.includes("Unique XSS probe <img src=x>")`,
    { label: "manual finding added" }
  );

  // Text + /regex/ search filter and bulk triage (apply + confirm delete)
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const s = document.getElementById("assessment-search-filter");
      s.value = "Unique XSS";
      s.dispatchEvent(new Event("input", { bubbles: true }));
    })()`
  );
  assert.equal(
    await evalValue(cdp, sessionId, `document.getElementById("assessment-findings").children.length`),
    1
  );
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const s = document.getElementById("assessment-search-filter");
      s.value = "/Unique XSS|http\\\\.csp/i";
      s.dispatchEvent(new Event("input", { bubbles: true }));
    })()`
  );
  assert.equal(
    await evalValue(cdp, sessionId, `document.getElementById("assessment-findings").children.length`),
    2
  );

  await evalValue(
    cdp,
    sessionId,
    `(() => {
      document.getElementById("assessment-bulk-status").value = "verified";
      document.getElementById("assessment-bulk-apply").click();
    })()`
  );
  assert.equal(
    await evalValue(
      cdp,
      sessionId,
      `Array.from(document.querySelectorAll("#assessment-findings select")).every((sel) => sel.value === "verified")`
    ),
    true
  );

  // OpenAPI parse & autofill
  await evalValue(
    cdp,
    sessionId,
    `(() => {
      const details = document.getElementById("assessment-openapi-panel");
      if (!details.open) details.querySelector("summary").click();
      document.getElementById("assessment-openapi-spec").value = JSON.stringify({
        openapi: "3.0.3",
        info: { title: "E2E API", version: "1.0" },
        servers: [{ url: "https://openapi.example.org" }],
        paths: { "/v2/orders": { post: { summary: "Create order" } } }
      });
      document.getElementById("assessment-openapi-parse").click();
    })()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `!document.getElementById("assessment-openapi-results").hidden`,
    { label: "OpenAPI parse results visible" }
  );
  await evalValue(cdp, sessionId, `document.getElementById("assessment-openapi-fill-api").click()`);
  assert.equal(
    await evalValue(cdp, sessionId, `document.getElementById("assessment-api-url").value`),
    "https://openapi.example.org/v2/orders"
  );
  assert.equal(
    await evalValue(cdp, sessionId, `document.getElementById("assessment-api-method").value`),
    "POST"
  );

  // SARIF & HTML export payload inspection via intercepted Blob URLs (zero disk download side effects)
  const exportsText = await evalValue(
    cdp,
    sessionId,
    `(async () => {
      const captured = [];
      const origCreate = URL.createObjectURL;
      const origClick = HTMLAnchorElement.prototype.click;
      URL.createObjectURL = (blob) => { captured.push(blob); return origCreate.call(URL, blob); };
      HTMLAnchorElement.prototype.click = function () {
        if (this.download && this.download.startsWith("qwen-assessment-")) return;
        return origClick.call(this);
      };
      try {
        document.getElementById("assessment-export").click();
        document.getElementById("assessment-export-sarif").click();
        document.getElementById("assessment-export-html").click();
        return await Promise.all(captured.map((b) => b.text()));
      } finally {
        URL.createObjectURL = origCreate;
        HTMLAnchorElement.prototype.click = origClick;
      }
    })()`
  );
  assert.equal(exportsText.length, 3);
  const jsonObj = JSON.parse(exportsText[0]);
  assert.equal(jsonObj.version, 1);
  assert.ok(jsonObj.findings.length >= 5);
  const sarifObj = JSON.parse(exportsText[1]);
  assert.equal(sarifObj.version, "2.1.0");
  assert.ok(sarifObj.runs[0].results.length >= 5);
  assert.match(exportsText[2], /default-src 'none'/);
  assert.match(exportsText[2], /@media print/);
  assert.ok(exportsText[2].includes("&lt;img src=x&gt;"));

  // Bulk delete confirmed removes filtered findings via accessible <dialog>, then reset-draft clears state/beforeunload cleanly
  await evalValue(
    cdp,
    sessionId,
    `document.getElementById("assessment-bulk-delete").click()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `Boolean(document.getElementById("qwen-confirm-dialog")?.open && document.getElementById("qwen-dialog-confirm"))`,
    { label: "accessible confirm dialog open for bulk delete" }
  );
  await evalValue(cdp, sessionId, `document.getElementById("qwen-dialog-confirm").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("assessment-findings").children.length === 0 && !document.getElementById("qwen-confirm-dialog")`,
    { label: "bulk delete finished" }
  );

  // Also exercise OpenAPI multi-select to queue & Replay/Scan/Preset/SectionNav controls on /assessment
  const wave7AssessmentCheck = await evalValue(
    cdp,
    sessionId,
    `(() => {
      document.getElementById("assessment-openapi-select-all").click();
      document.getElementById("assessment-openapi-add-queue").click();
      document.getElementById("assessment-preset-apply").click();
      return {
        queueVal: document.getElementById("assessment-active-queue").value.trim(),
        hasReplay: Boolean(document.getElementById("assessment-replay-panel")),
        hasScan: Boolean(document.getElementById("assessment-scan-panel")),
        navLinks: document.querySelectorAll("#assessment-section-nav a").length,
      };
    })()`
  );
  assert.match(wave7AssessmentCheck.queueVal, /openapi\.example\.org\/v2\/orders/);
  assert.equal(wave7AssessmentCheck.hasReplay, true);
  assert.equal(wave7AssessmentCheck.hasScan, true);
  assert.ok(wave7AssessmentCheck.navLinks >= 8);

  await evalValue(
    cdp,
    sessionId,
    `document.getElementById("assessment-reset-draft").click()`
  );
  await waitForEval(
    cdp,
    sessionId,
    `Boolean(document.getElementById("qwen-confirm-dialog")?.open && document.getElementById("qwen-dialog-confirm"))`,
    { label: "accessible confirm dialog open for reset draft" }
  );
  await evalValue(cdp, sessionId, `document.getElementById("qwen-dialog-confirm").click()`);
  await waitForEval(
    cdp,
    sessionId,
    `document.getElementById("assessment-severity-bar").hidden === true && !document.getElementById("qwen-confirm-dialog")`,
    { label: "reset draft cleared severity bar" }
  );

  await cdp.send("Page.navigate", { url: "about:blank" }, sessionId);
  await waitForEval(cdp, sessionId, `window.location.href === "about:blank"`, { label: "final blank" });

  assert.deepEqual(exceptions, [], `Runtime exceptions: ${JSON.stringify(exceptions)}`);
  assert.deepEqual(logErrors, [], `Browser/CSP log errors: ${JSON.stringify(logErrors)}`);
  assert.deepEqual(consoleErrors, [], `Console errors: ${JSON.stringify(consoleErrors)}`);
  assert.deepEqual(httpErrors, [], `HTTP failures: ${JSON.stringify(httpErrors)}`);

  console.log(JSON.stringify({ ok: true, initialTheme, toggledTheme, assessState, assessThemeAfter }));
} finally {
  if (targetId) {
    await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
  }
  cdp.close();
}
"""


@contextlib.contextmanager
def _launch_chromium(user_data_dir: Path):
    """Start headless Chromium with CDP enabled and terminate cleanly on exit."""
    base_args = [
        str(CHROMIUM_BIN),
        "--headless",
        "--disable-gpu",
        "--remote-debugging-port=0",
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "about:blank",
    ]

    def _start_once(extra_args: list[str]):
        proc = subprocess.Popen(
            [*base_args[:-1], *extra_args, base_args[-1]],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        ws_q: queue.Queue[str | None] = queue.Queue(maxsize=1)

        def _drain_stderr() -> None:
            sent = False
            try:
                assert proc.stderr is not None
                for line in proc.stderr:
                    if not sent:
                        match = _DEVTOOLS_URL_RE.search(line)
                        if match:
                            ws_q.put(match.group(1))
                            sent = True
            except Exception:
                pass
            finally:
                if not sent:
                    try:
                        ws_q.put_nowait(None)
                    except queue.Full:
                        pass

        reader = threading.Thread(target=_drain_stderr, daemon=True)
        reader.start()
        try:
            ws_url = ws_q.get(timeout=15.0)
        except queue.Empty:
            ws_url = None
        return proc, reader, ws_url

    proc, reader, ws_url = _start_once([])
    if not ws_url:
        _stop_process(proc, reader)
        proc, reader, ws_url = _start_once(["--no-sandbox"])
    if not ws_url:
        _stop_process(proc, reader)
        pytest.fail("Failed to launch headless Chromium and capture DevTools WebSocket URL")
    try:
        yield proc, ws_url
    finally:
        _stop_process(proc, reader)


def _stop_process(proc: subprocess.Popen[str], reader: threading.Thread) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
    finally:
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass
        reader.join(timeout=2.0)


def test_real_chromium_cdp_workbench_and_assessment_e2e(tmp_path: Path) -> None:
    """Exercise real / and /assessment flows end-to-end inside headless Chromium via CDP."""
    ctrl = AppController(
        base_dir=tmp_path / "app",
        token="e2e-secret-token",
        state_file=tmp_path / "history.sqlite3",
    )
    ctrl.web_dir = REPO_ROOT / "web"
    srv = create_http_server(ctrl, 0)
    server_thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    server_thread.start()
    base_url = f"http://127.0.0.1:{ctrl.port}"

    try:
        profile_dir = tmp_path / "chrome-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        downloads_dir = tmp_path / "downloads"
        downloads_dir.mkdir(parents=True, exist_ok=True)
        with _launch_chromium(profile_dir) as (_proc, ws_url):
            env = dict(os.environ)
            env["QWEN_E2E_CONFIG"] = json.dumps(
                {
                    "browserWsUrl": ws_url,
                    "baseUrl": base_url,
                    "token": ctrl.token,
                    "downloadDir": str(downloads_dir),
                }
            )
            result = subprocess.run(
                [str(NODE_BIN), "--input-type=module", "-"],
                input=_CDP_DRIVER_JS,
                text=True,
                capture_output=True,
                timeout=45,
                env=env,
                check=False,
            )
            assert result.returncode == 0, (
                f"Chromium CDP E2E failed (rc={result.returncode}):\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
            )
            summary = json.loads(result.stdout.strip().splitlines()[-1])
            assert summary["ok"] is True
            downloaded_files = list(downloads_dir.glob("*.sqlite3"))
            assert len(downloaded_files) == 1, f"Expected downloaded .sqlite3 in {downloads_dir}: {list(downloads_dir.iterdir())}"
            assert downloaded_files[0].read_bytes().startswith(b"SQLite format 3\x00")
    finally:
        srv.shutdown()
        srv.server_close()
        server_thread.join(timeout=2.0)
        ctrl.shutdown()
