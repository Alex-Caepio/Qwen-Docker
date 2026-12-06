import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

class MockTextNode {
  constructor(value) {
    this.nodeType = 3;
    this.nodeValue = String(value ?? "");
  }

  get textContent() {
    return this.nodeValue;
  }
}

class MockElement {
  constructor(tagName) {
    this.nodeType = 1;
    this.tagName = String(tagName || "div").toUpperCase();
    this.childNodes = [];
    this.attributes = new Map();
    this.className = "";
    this.type = "";
    this.href = "";
    this.target = "";
    this.rel = "";
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }

  get lastChild() {
    return this.childNodes.length > 0 ? this.childNodes[this.childNodes.length - 1] : null;
  }

  get textContent() {
    return this.childNodes.map((n) => n.textContent).join("");
  }

  set textContent(val) {
    this.childNodes =
      val === "" || val === null || val === undefined ? [] : [new MockTextNode(String(val))];
  }

  appendChild(node) {
    this.childNodes.push(node);
    return node;
  }

  append(...nodes) {
    for (const node of nodes) {
      this.childNodes.push(typeof node === "string" ? new MockTextNode(node) : node);
    }
  }

  replaceChildren(...nodes) {
    this.childNodes = [];
    this.append(...nodes);
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  addEventListener() {}

  querySelectorAll(selector) {
    const targetTag = String(selector || "").toUpperCase();
    const matches = [];
    const walk = (root) => {
      for (const child of root.children || []) {
        if (child.tagName === targetTag) {
          matches.push(child);
        }
        walk(child);
      }
    };
    walk(this);
    return matches;
  }
}

function installMockDocument() {
  const prevDocument = globalThis.document;
  globalThis.document = {
    createElement: (tag) => new MockElement(tag),
    createTextNode: (text) => new MockTextNode(text),
    getElementById: () => null,
    documentElement: {
      setAttribute() {},
      getAttribute: () => "dark",
    },
  };
  return () => {
    if (prevDocument === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDocument;
    }
  };
}

import {
  createCodeBlockElement,
  renderInlineMarkdown,
  renderMarkdown,
} from "../web/modules/markdown.js";
import {
  applyIncrementalEvent,
  applyState,
  resetStateStoreForTest,
  store,
} from "../web/modules/state.js";
import {
  computeFlagsDiffState,
  getBaseUrlConfirmationState,
  getLlmKeyMeta,
} from "../web/modules/flags.js";
import { getApparmorBannerState, getSecurityHint } from "../web/modules/security_hints.js";
import { createSseFrameParser } from "../web/modules/transport.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "../web/assessment_checks.js";
import { toHtml, toSarif } from "../web/assessment_exports.js";

describe("assessment_exports.js", () => {
  it("exports SARIF 2.1.0 and escapes untrusted HTML evidence", () => {
    const report = {
      assets: [{ id: "asset", name: "<target>", scope: "scope" }],
      findings: [{ assetId: "asset", rule: "active.reflection", severity: "medium",
        status: "open", title: "<script>alert(1)</script>", evidence: "<img src=x onerror=alert(1)>",
        recommendation: "escape & validate" }],
    };
    const sarif = toSarif(report);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results[0].ruleId, "active.reflection");
    assert.equal(sarif.runs[0].results[0].properties.asset, "<target>");
    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(!html.includes("<script>"));
  });
});

describe("markdown.js", () => {
  let restoreDoc;

  beforeEach(() => {
    restoreDoc = installMockDocument();
  });

  afterEach(() => {
    restoreDoc();
  });

  it("renders valid code span before trailing unmatched backtick (#54 bugfix)", () => {
    const host = globalThis.document.createElement("p");
    renderInlineMarkdown("`ok` trailing `", host);
    const codes = host.querySelectorAll("code");
    assert.equal(codes.length, 1);
    assert.equal(codes[0].textContent, "ok");
    assert.equal(host.textContent, "ok trailing `");
  });

  it("skips valid code spans inside emphasis when a trailing backtick is unmatched", () => {
    const host = globalThis.document.createElement("p");
    renderInlineMarkdown("*`ok` trailing `*", host);
    const ems = host.querySelectorAll("em");
    const codes = host.querySelectorAll("code");
    assert.equal(ems.length, 1);
    assert.equal(codes.length, 1);
    assert.equal(codes[0].textContent, "ok");
  });

  it("prevents nested <a> tags inside markdown link labels and blocks javascript: URLs", () => {
    const root = renderMarkdown(
      "[outer [inner](https://inner.example) text](https://outer.example) and [bad](javascript:alert(1))"
    );
    const links = root.querySelectorAll("a");
    assert.equal(links.length, 1);
    assert.equal(links[0].href, "https://outer.example");
    assert.equal(links[0].querySelectorAll("a").length, 0);
    assert.ok(root.textContent.includes("[bad](javascript:alert(1))"));
  });

  it("handles huge unmatched emphasis and backticks in O(N) time", () => {
    const hostile = `${"*a `ok` ".repeat(100)}${"* ".repeat(15000)}${"`".repeat(15000)}`;
    const t0 = performance.now();
    const out = renderMarkdown(hostile);
    const elapsedMs = performance.now() - t0;
    assert.ok(out.children.length >= 1);
    assert.ok(elapsedMs < 1000, `Expected O(N) markdown parse < 1000ms, got ${elapsedMs.toFixed(1)}ms`);
  });

  it("sets aria-label on code block copy buttons and preserves Python dunders", () => {
    const block = createCodeBlockElement("python", "print(1)");
    const buttons = block.querySelectorAll("button");
    assert.equal(buttons.length, 1);
    assert.equal(buttons[0].getAttribute("aria-label"), "Копировать код (python)");

    const p = globalThis.document.createElement("p");
    renderInlineMarkdown("obj.__init__() and __name__", p);
    assert.equal(p.querySelectorAll("strong").length, 0);
  });
});

describe("state.js, flags.js & security_hints.js", () => {
  beforeEach(() => {
    resetStateStoreForTest();
  });

  it("applyState enforces monotonic state_seq and initializes flags safely", () => {
    assert.equal(store.draftFlags.bypass_permissions, false);
    assert.equal(store.initialStateLoaded, false);

    const applied = applyState({
      state_seq: 5,
      session: {
        status: "running",
        phase: "idle",
        flags: { provider: "aimlapi", model: "qwen", bypass_permissions: false },
      },
      logs: [{ seq: 1, ts: "12:00:00", source: "server", text: "boot" }],
    });
    assert.equal(applied, true);
    assert.equal(store.initialStateLoaded, true);
    assert.equal(store.lastStateSeq, 5);
    assert.equal(store.draftFlags.provider, "aimlapi");

    const stale = applyState({ state_seq: 4, session: { status: "stopped" } });
    assert.equal(stale, false);
    assert.equal(store.state.session.status, "running");
  });

  it("applyIncrementalEvent updates health, scope, and reconciles active streaming message", () => {
    applyState({
      state_seq: 10,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "__stream_active__", role: "assistant", text: "par", streaming: true }],
    });

    assert.equal(
      applyIncrementalEvent("scope", { state_seq: 11, scope: { content: "example.com" } }),
      true
    );
    assert.equal(store.state.scope.content, "example.com");

    assert.equal(
      applyIncrementalEvent("message", {
        state_seq: 12,
        message: { id: "m-1", role: "assistant", text: "partial final", streaming: false },
        session: { status: "running", phase: "idle" },
      }),
      true
    );
    assert.equal(store.state.messages.length, 1);
    assert.equal(store.state.messages[0].id, "m-1");
    assert.equal(store.state.messages[0].text, "partial final");
    assert.equal(store.state.session.phase, "idle");
  });

  it("getBaseUrlConfirmationState distinguishes default, server, and custom URLs", () => {
    applyState({
      state_seq: 1,
      session: {
        status: "stopped",
        flags: { provider: "openai", base_url: "https://server.local/v1" },
      },
    });

    assert.equal(getBaseUrlConfirmationState("ollama", "https://ignored.local").isConfirmed, true);
    const def = getBaseUrlConfirmationState("aimlapi", "https://api.aimlapi.com/v1/");
    assert.equal(def.isDefaultUrl, true);
    assert.equal(def.isCustomUrl, false);
    assert.equal(def.isConfirmed, true);

    const srv = getBaseUrlConfirmationState("openai", "https://server.local/v1/");
    assert.equal(srv.isServerUrl, true);
    assert.equal(srv.isConfirmed, true);

    const custom = getBaseUrlConfirmationState("openai", "https://custom.local/v1");
    assert.equal(custom.isCustomUrl, true);
    assert.equal(custom.isConfirmed, false);

    store.confirmedBaseUrls.add(custom.cacheKey);
    assert.equal(getBaseUrlConfirmationState("openai", "https://custom.local/v1").isConfirmed, true);
  });

  it("computeFlagsDiffState, getLlmKeyMeta, and security_hints work cleanly without DOM", () => {
    const diff = computeFlagsDiffState(
      { provider: "aimlapi", model: "m1", base_url: "", caido: true, security: "auto" },
      { provider: "ollama", model: "m1", base_url: "", caido: true, security: "auto" }
    );
    assert.equal(diff.isLlmDiff, true);
    assert.equal(diff.isContainerDiff, false);

    const keyMeta = getLlmKeyMeta(
      {
        provider: "aimlapi",
        api_keys_set: { aimlapi: true, openai: false },
        key_sources: { aimlapi: "session", openai: "none" },
      },
      "openai"
    );
    assert.equal(keyMeta.isSet, false);
    assert.equal(keyMeta.keySource, "none");

    const hint = getSecurityHint("auto", { ok: true, image_exists: true, apparmor_loaded: false });
    assert.equal(hint.cls, "is-info");
    const banner = getApparmorBannerState(
      { ok: true, image_exists: true, apparmor_loaded: false, apparmor_restrict_userns: true },
      "apparmor"
    );
    assert.equal(banner.visible, true);
    assert.equal(banner.variant, "warn");
  });
});

describe("transport.js", () => {
  it("createSseFrameParser handles chunk splits, CRLF, comments, and multi-line data", () => {
    const events = [];
    const comments = [];
    const parser = createSseFrameParser({
      onEvent: (event, data) => events.push({ event, data }),
      onComment: (c) => comments.push(c),
    });

    parser.push(": heartbeat\r");
    parser.push("\nevent: health\r\ndata: {\"ok\":");
    parser.push("true}\r\n\r\n");
    parser.push("event: assistant_delta\ndata: line1\ndata: line2\n\n");
    parser.push("", { flush: true });

    assert.deepEqual(comments, [" heartbeat"]);
    assert.deepEqual(events, [
      { event: "health", data: "{\"ok\":true}" },
      { event: "assistant_delta", data: "line1\nline2" },
    ]);
  });
});

describe("assessment_checks.js", () => {
  it("flags insecure HTTP headers and cookies", () => {
    const res = runAssessmentChecks(
      "http",
      [
        "HTTP/1.1 200 OK",
        "Content-Type: text/html; charset=utf-8",
        "Set-Cookie: sid=abc; Path=/",
        "",
        "<html></html>",
      ].join("\r\n")
    );
    const rules = new Set(res.map((f) => f.rule));
    assert.ok(rules.has("http.csp"));
    assert.ok(rules.has("http.frame-protection"));
    assert.ok(rules.has("http.nosniff"));
    assert.ok(rules.has("http.cookie-secure"));
    assert.ok(rules.has("http.cookie-httponly"));
  });

  it("flags insecure docker inspect config", () => {
    const payload = JSON.stringify([
      {
        Config: { User: "root" },
        HostConfig: {
          Privileged: true,
          NetworkMode: "host",
          CapAdd: ["SYS_ADMIN"],
          SecurityOpt: ["apparmor=unconfined"],
          ReadonlyRootfs: false,
        },
        Mounts: [{ Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock" }],
      },
    ]);
    const rules = new Set(runAssessmentChecks("docker", payload).map((f) => f.rule));
    assert.ok(rules.has("docker.privileged"));
    assert.ok(rules.has("docker.host-namespace"));
    assert.ok(rules.has("docker.capabilities"));
    assert.ok(rules.has("docker.unconfined"));
    assert.ok(rules.has("docker.daemon-socket"));
    assert.ok(rules.has("docker.writable-root"));
    assert.ok(rules.has("docker.root-user"));
  });

  it("flags risky package.json dependencies and Python source patterns", () => {
    const pkgFindings = runAssessmentChecks(
      "dependencies",
      JSON.stringify({
        dependencies: { lodash: "latest" },
        scripts: { postinstall: "node setup.js" },
      })
    );
    const pkgRules = new Set(pkgFindings.map((f) => f.rule));
    assert.ok(pkgRules.has("deps.floating-version"));
    assert.ok(pkgRules.has("deps.install-lifecycle"));
    assert.ok(pkgRules.has("deps.package-manager"));

    const pyFindings = runAssessmentChecks(
      "source",
      [
        "# app.run(debug=True)",
        "requests.get('https://example.com', verify=False)",
        "app.run(host='0.0.0.0', debug=True)",
      ].join("\n")
    );
    const pyRules = new Set(pyFindings.map((f) => f.rule));
    assert.ok(pyRules.has("source.python.debug"));
    assert.ok(pyRules.has("source.python.tls-verification"));
    assert.ok(pyRules.has("source.python.bind-all-interfaces"));
  });

  it("enforces unified 512 KiB UTF-8 byte limit on multi-byte Russian input", () => {
    assert.equal(MAX_ARTIFACT_BYTES, 512 * 1024);
    assert.equal(utf8ByteLength("Привет"), 12);

    const russianOverByteLimit = `# ${"А".repeat(300 * 1024)}`;
    assert.ok(russianOverByteLimit.length < MAX_ARTIFACT_BYTES);
    assert.ok(utf8ByteLength(russianOverByteLimit) > MAX_ARTIFACT_BYTES);
    assert.throws(() => runAssessmentChecks("source", russianOverByteLimit), /512 КиБ/);

    const asciiUnderLimit = `# ${"A".repeat(300 * 1024)}`;
    assert.deepEqual(runAssessmentChecks("source", asciiUnderLimit), []);
  });
});
